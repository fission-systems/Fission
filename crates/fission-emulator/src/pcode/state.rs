use crate::os::linux::image_info::PiePlacement;
use crate::pcode::page_map::PageMap;
use crate::pcode::persistent_map::PersistentMap;
use crate::pcode::spaces::SpaceLayout;
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// A persistent map keyed by an address-space id or a page address: cloning
/// it (every snapshot, every restore) shares storage, and a write copies only
/// what it touches. See [`PersistentMap`].
pub type AddrMap<V> = PersistentMap<V>;

#[derive(Clone, Serialize, Deserialize)]
pub enum MemoryPage {
    /// Pure concrete page (e.g. .text or un-tainted RAM). Length is always page_size.
    Concrete(Arc<Vec<u8>>),
    /// Page containing symbolic values at concrete offsets.
    /// The `shadow` vector stores the SymNodeId for each tainted byte.
    Symbolic {
        concrete: Arc<Vec<u8>>,
        shadow: Arc<Vec<Option<u32>>>,
    },
    /// A full fallback to SMT Array theory when a symbolic pointer is written.
    /// `array_id` is the SymNodeId of the current ArrayStore AST node.
    ArrayTheory { array_id: u32 },
}

impl MemoryPage {
    fn exact_eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Concrete(a), Self::Concrete(b)) => {
                Arc::ptr_eq(a, b) || a.as_slice() == b.as_slice()
            }
            (
                Self::Symbolic {
                    concrete: ac,
                    shadow: ash,
                },
                Self::Symbolic {
                    concrete: bc,
                    shadow: bsh,
                },
            ) => {
                (Arc::ptr_eq(ac, bc) || ac.as_slice() == bc.as_slice())
                    && (Arc::ptr_eq(ash, bsh) || ash.as_slice() == bsh.as_slice())
            }
            (Self::ArrayTheory { array_id: a }, Self::ArrayTheory { array_id: b }) => a == b,
            _ => false,
        }
    }

    pub fn new_concrete(page_size: usize) -> Self {
        Self::Concrete(Arc::new(vec![0; page_size]))
    }

    pub fn make_symbolic(&mut self) {
        if let Self::Concrete(data) = self {
            let len = data.len();
            *self = Self::Symbolic {
                concrete: data.clone(), // COW
                shadow: Arc::new(vec![None; len]),
            };
        }
    }
}

/// Represents a single address space in the emulated machine (e.g. ram, register, unique).
#[derive(Clone, Serialize, Deserialize)]
pub struct AddressSpace {
    pub name: String,
    // Hybrid Page-based memory allocation (4KB pages)
    pub pages: AddrMap<MemoryPage>,
    pub page_size: u64,
    /// Root symbolic array representing this address space in SMT Array Theory
    pub theory_array_id: Option<u32>,
}

impl AddressSpace {
    fn exact_eq(&self, other: &Self) -> bool {
        if self.name != other.name
            || self.page_size != other.page_size
            || self.theory_array_id != other.theory_array_id
            || self.pages.len() != other.pages.len()
        {
            return false;
        }
        self.pages.iter().all(|(key, page)| {
            other
                .pages
                .get(key)
                .is_some_and(|other_page| page.exact_eq(other_page))
        })
    }

    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            pages: AddrMap::default(),
            page_size: 0x1000,
            theory_array_id: None,
        }
    }

    fn get_page_mut(&mut self, addr: u64) -> &mut MemoryPage {
        let page_addr = addr & !(self.page_size - 1);
        let ps = self.page_size as usize;
        // One lookup, not two: `contains_key` then `get_mut` would hash the
        // same address twice on every access.
        self.pages
            .get_or_insert_with(page_addr, || MemoryPage::new_concrete(ps))
    }

    fn get_page(&self, addr: u64) -> Option<&MemoryPage> {
        let page_addr = addr & !(self.page_size - 1);
        self.pages.get(&page_addr)
    }

    /// Read into a caller's buffer.
    ///
    /// `read` allocates a `Vec` for its result, and the JIT's memory callback
    /// wants eight bytes at most -- so the allocator was showing up as the
    /// single largest cost in a loop that reads one register slot. This is the
    /// primitive; `read` is a thin wrapper that allocates once at the boundary.
    pub fn read_into(&self, addr: u64, buf: &mut [u8]) {
        buf.fill(0);
        let ps = self.page_size as usize;
        let mut done = 0usize;
        while done < buf.len() {
            let current = addr.wrapping_add(done as u64);
            let offset = (current & (self.page_size - 1)) as usize;
            let take = (buf.len() - done).min(ps - offset);
            match self.get_page(current) {
                Some(MemoryPage::Concrete(data)) => {
                    buf[done..done + take].copy_from_slice(&data[offset..offset + take]);
                }
                Some(MemoryPage::Symbolic { concrete, .. }) => {
                    buf[done..done + take].copy_from_slice(&concrete[offset..offset + take]);
                }
                Some(MemoryPage::ArrayTheory { .. }) | None => {}
            }
            done += take;
        }
    }

    /// Read `size` bytes, a page span at a time.
    ///
    /// Not byte at a time: each byte used to cost its own page lookup, and a
    /// lookup is a hash into a persistent map, so an eight-byte guest load
    /// hashed the same page address eight times. Accesses that stay inside one
    /// page -- nearly all of them -- now hash once.
    pub fn read(&self, addr: u64, size: usize) -> Result<Vec<u8>> {
        let mut result = vec![0u8; size];
        self.read_into(addr, &mut result);
        Ok(result)
    }

    /// Write `data`, a page span at a time.
    ///
    /// Same reason as [`AddressSpace::read`], plus one more: `Arc::make_mut`
    /// is an atomic refcount check, and the byte loop ran it once per byte of
    /// every store.
    pub fn write(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        self.write_inner(addr, data, true)
    }

    pub fn write_concrete_only(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        self.write_inner(addr, data, false)
    }

    fn write_inner(&mut self, addr: u64, data: &[u8], clear_shadow: bool) -> Result<()> {
        let ps = self.page_size as usize;
        let page_mask = self.page_size - 1;
        let mut done = 0usize;
        while done < data.len() {
            let current = addr.wrapping_add(done as u64);
            let offset = (current & page_mask) as usize;
            let take = (data.len() - done).min(ps - offset);
            let chunk = &data[done..done + take];
            match self.get_page_mut(current) {
                MemoryPage::Concrete(page_data) => {
                    Arc::make_mut(page_data)[offset..offset + take].copy_from_slice(chunk);
                }
                MemoryPage::Symbolic { concrete, shadow } => {
                    Arc::make_mut(concrete)[offset..offset + take].copy_from_slice(chunk);
                    if clear_shadow {
                        // Concrete bytes replace whatever the shadow said about
                        // them, byte for byte.
                        Arc::make_mut(shadow)[offset..offset + take].fill(None);
                    }
                }
                // A concrete write to an array-theory page is not modelled;
                // it was ignored before this and still is.
                MemoryPage::ArrayTheory { .. } => {}
            }
            done += take;
        }
        Ok(())
    }

    pub fn get_shadow(&self, addr: u64) -> Option<u32> {
        let current_addr = addr;
        let offset = (current_addr & (self.page_size - 1)) as usize;
        match self.get_page(current_addr) {
            Some(MemoryPage::Symbolic { shadow, .. }) => shadow[offset],
            _ => None,
        }
    }

    pub fn set_shadow(&mut self, addr: u64, node: u32) -> Option<u32> {
        let current_addr = addr;
        let offset = (current_addr & (self.page_size - 1)) as usize;
        let page = self.get_page_mut(current_addr);

        // Ensure the page is symbolic
        page.make_symbolic();

        if let MemoryPage::Symbolic { shadow, .. } = page {
            let shadow_mut = Arc::make_mut(shadow);
            let old = shadow_mut[offset];
            shadow_mut[offset] = Some(node);
            old
        } else {
            None
        }
    }

    pub fn clear_shadow(&mut self, addr: u64) -> Option<u32> {
        let current_addr = addr;
        let offset = (current_addr & (self.page_size - 1)) as usize;
        let page_addr = addr & !(self.page_size - 1);
        if let Some(MemoryPage::Symbolic { shadow, .. }) = self.pages.get_mut(&page_addr) {
            let shadow_mut = Arc::make_mut(shadow);
            let old = shadow_mut[offset];
            shadow_mut[offset] = None;
            old
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum AccessKind {
    Read,
    Write,
    Execute,
}

#[derive(Clone)]
pub struct MemoryAccess {
    pub kind: AccessKind,
    pub space_id: u64,
    pub addr: u64,
    pub size: usize,
    /// For small writes or reads, we can optionally provide the value.
    pub data: Option<Vec<u8>>,
}

/// The most a single [`MachineState::read_space`] returns. Far more than any
/// guest buffer this emulator handles, and the point is only that a length
/// the guest made up is refused as an error instead of being allocated.
pub const MAX_GUEST_BUFFER: usize = 1 << 30;

/// Optional full-system memory backend intercepting guest RAM accesses.
pub trait SystemRamAccess: Send + Sync {
    fn read_ram(&self, addr: u64, buf: &mut [u8]) -> Result<()>;
    fn write_ram(&self, addr: u64, data: &[u8]) -> Result<()>;
}

pub type MemoryAccessHook = std::sync::Arc<dyn Fn(&MemoryAccess) + Send + Sync>;

/// The contents of RAM nobody mapped, byte by byte.
///
/// A harness that runs code against an initial state it defines everywhere
/// -- every byte a pure function of the address -- installs one. An access to
/// an unmapped page then maps it readable and writable, filled from this,
/// rather than faulting. Two evaluators given the same function read the
/// same bytes at every address without either knowing which values are
/// pointers.
pub type LazyMemory = std::sync::Arc<dyn Fn(u64) -> u8 + Send + Sync>;

/// Unique space -- p-code's temporaries -- as a page table, for as long as no
/// shadow (taint or symbolic node) has been put on it.
///
/// Every op reads or writes temporaries, and the address-space map is a
/// persistent map: each access paid a lookup in the space map, one in the
/// page map, and a copy-on-write check on both. Temporaries live only within
/// one instruction, so nothing else needs them in that form. Offsets past
/// [`UNIQUE_FILE_LIMIT`] stay in the map.
#[derive(Clone, Default)]
pub struct UniqueFile {
    pages: Vec<Option<Box<[u8; UNIQUE_PAGE]>>>,
}

const UNIQUE_PAGE: usize = 0x1000;
/// Covers every temporary the shipped specs allocate (x86-64 reaches
/// 0xd7e01); a page is allocated when first written.
pub const UNIQUE_FILE_LIMIT: u64 = 1 << 21;

impl UniqueFile {
    fn exact_eq(&self, other: &Self) -> bool {
        self.pages.len() == other.pages.len()
            && self
                .pages
                .iter()
                .zip(&other.pages)
                .all(|(a, b)| match (a, b) {
                    (None, None) => true,
                    (Some(a), Some(b)) => a.as_ref() == b.as_ref(),
                    _ => false,
                })
    }

    /// Whether `[addr, addr + len)` lies in the table's range.
    #[inline]
    fn covers(addr: u64, len: usize) -> bool {
        addr.checked_add(len as u64)
            .is_some_and(|end| end <= UNIQUE_FILE_LIMIT)
    }

    fn read(&self, addr: u64, buf: &mut [u8]) {
        let mut done = 0;
        while done < buf.len() {
            let at = addr as usize + done;
            let (page, offset) = (at / UNIQUE_PAGE, at % UNIQUE_PAGE);
            let take = (buf.len() - done).min(UNIQUE_PAGE - offset);
            match self.pages.get(page).and_then(Option::as_ref) {
                Some(bytes) => {
                    buf[done..done + take].copy_from_slice(&bytes[offset..offset + take])
                }
                None => buf[done..done + take].fill(0),
            }
            done += take;
        }
    }

    fn write(&mut self, addr: u64, data: &[u8]) {
        let mut done = 0;
        while done < data.len() {
            let at = addr as usize + done;
            let (page, offset) = (at / UNIQUE_PAGE, at % UNIQUE_PAGE);
            let take = (data.len() - done).min(UNIQUE_PAGE - offset);
            if self.pages.len() <= page {
                self.pages.resize(page + 1, None);
            }
            let bytes = self.pages[page].get_or_insert_with(|| Box::new([0; UNIQUE_PAGE]));
            bytes[offset..offset + take].copy_from_slice(&data[done..done + take]);
            done += take;
        }
    }

    #[inline(always)]
    pub(crate) fn load_endian(&self, addr: u64, size: usize, big_endian: bool) -> u64 {
        let at = addr as usize;
        let (page, offset) = (at / UNIQUE_PAGE, at % UNIQUE_PAGE);
        if offset + size <= UNIQUE_PAGE {
            return match self.pages.get(page).and_then(Option::as_ref) {
                Some(bytes) if big_endian => be_load(&bytes[offset..offset + size]),
                Some(bytes) => le_load(&bytes[offset..offset + size]),
                None => 0,
            };
        }
        let mut buf = [0u8; 8];
        self.read(addr, &mut buf[..size]);
        decode_u64(&buf[..size], big_endian)
    }

    #[inline(always)]
    pub(crate) fn store_endian(&mut self, addr: u64, size: usize, value: u64, big_endian: bool) {
        let at = addr as usize;
        let (page, offset) = (at / UNIQUE_PAGE, at % UNIQUE_PAGE);
        if offset + size <= UNIQUE_PAGE
            && let Some(Some(bytes)) = self.pages.get_mut(page)
        {
            if big_endian {
                be_store(&mut bytes[offset..offset + size], value);
            } else {
                le_store(&mut bytes[offset..offset + size], value);
            }
            return;
        }
        let bytes = encode_u64(value, size, big_endian);
        self.write(addr, &bytes[..size]);
    }

    /// The pages written so far, as `(address, bytes)`, emptying the table.
    fn drain(&mut self) -> Vec<(u64, Box<[u8; UNIQUE_PAGE]>)> {
        std::mem::take(&mut self.pages)
            .into_iter()
            .enumerate()
            .filter_map(|(i, page)| page.map(|bytes| ((i * UNIQUE_PAGE) as u64, bytes)))
            .collect()
    }
}

fn yes() -> bool {
    true
}

/// A little-endian value of 1 to 8 bytes, without a `memcpy` call for the
/// common widths.
#[inline(always)]
pub(crate) fn le_load(bytes: &[u8]) -> u64 {
    match bytes.len() {
        8 => u64::from_le_bytes(bytes.try_into().expect("8 bytes")),
        4 => u64::from(u32::from_le_bytes(bytes.try_into().expect("4 bytes"))),
        2 => u64::from(u16::from_le_bytes(bytes.try_into().expect("2 bytes"))),
        1 => u64::from(bytes[0]),
        _ => {
            let mut buf = [0u8; 8];
            buf[..bytes.len()].copy_from_slice(bytes);
            u64::from_le_bytes(buf)
        }
    }
}

/// Store the low `bytes.len()` (1..=8) bytes of `value` in little-endian order.
#[inline(always)]
pub(crate) fn le_store(bytes: &mut [u8], value: u64) {
    match bytes.len() {
        8 => bytes.copy_from_slice(&value.to_le_bytes()),
        4 => bytes.copy_from_slice(&(value as u32).to_le_bytes()),
        2 => bytes.copy_from_slice(&(value as u16).to_le_bytes()),
        1 => bytes[0] = value as u8,
        n => bytes.copy_from_slice(&value.to_le_bytes()[..n]),
    }
}

/// How many pages [`RamTlb`] remembers.
const RAM_TLB_ENTRIES: usize = 64;

/// The protection flags of recently used RAM pages: a software TLB in front
/// of [`PageMap::page_flags`].
///
/// Every guest load and store asks the page map whether its page allows
/// the access, which is a binary search over the mappings, and every store
/// asks again whether it hit code. An entry here answers both for one page,
/// and is good only while the page map's [`PageMap::generation`] is the one
/// it was read under -- any map, unmap, `mprotect` or restored layout gives
/// the map a new one, and a page map built or deserialised anew has one no
/// entry can hold. So nothing has to invalidate it, and a clone of the state
/// can keep it: the clone's page map has the same generation exactly as
/// long as it has the same mappings.
///
/// Flags only. The page's bytes stay in `spaces`, the one store snapshots
/// and restores see; a cached reference to them is what would need
/// invalidating.
#[derive(Clone)]
pub struct RamTlb {
    entries: [RamTlbEntry; RAM_TLB_ENTRIES],
    /// Never fill: every check goes to the page map. For tests comparing
    /// the two.
    pub(crate) disabled: bool,
}

#[derive(Clone, Copy, Default)]
struct RamTlbEntry {
    page: u64,
    /// Zero, which no page map has, marks an empty entry.
    generation: u64,
    flags: u8,
}

impl Default for RamTlb {
    fn default() -> Self {
        Self {
            entries: [RamTlbEntry::default(); RAM_TLB_ENTRIES],
            disabled: false,
        }
    }
}

/// A big-endian value of 1 to 8 bytes.
#[inline(always)]
pub(crate) fn be_load(bytes: &[u8]) -> u64 {
    match bytes.len() {
        8 => u64::from_be_bytes(bytes.try_into().expect("8 bytes")),
        4 => u64::from(u32::from_be_bytes(bytes.try_into().expect("4 bytes"))),
        2 => u64::from(u16::from_be_bytes(bytes.try_into().expect("2 bytes"))),
        1 => u64::from(bytes[0]),
        _ => {
            let mut val = 0u64;
            for &b in bytes.iter().take(8) {
                val = (val << 8) | u64::from(b);
            }
            val
        }
    }
}

impl RamTlb {
    #[inline]
    fn slot(page: u64) -> usize {
        (page >> crate::pcode::page_map::PAGE_SHIFT) as usize % RAM_TLB_ENTRIES
    }

    /// The flags of the mapped page at `page` (page-aligned), from the cache
    /// or else from `map`, which then fills the cache. `None`: not mapped.
    #[inline]
    fn page_flags(&mut self, map: &PageMap, page: u64) -> Option<u8> {
        let generation = map.generation();
        let entry = &mut self.entries[Self::slot(page)];
        if entry.page == page && entry.generation == generation {
            return Some(entry.flags);
        }
        let flags = map.page_flags(page)?;
        if !self.disabled {
            *entry = RamTlbEntry {
                page,
                generation,
                flags,
            };
        }
        Some(flags)
    }
}

/// The page holding all of `[addr, addr + size)`, when one does (and
/// `size` is not zero).
#[inline]
fn single_page(addr: u64, size: usize) -> Option<u64> {
    use crate::pcode::page_map::{PAGE_MASK, PAGE_SIZE};
    let offset = addr & !PAGE_MASK;
    (size != 0 && (size as u64) <= PAGE_SIZE - offset).then_some(addr & PAGE_MASK)
}

/// Store the low `bytes.len()` (1..=8) bytes of `value` in big-endian order.
#[inline(always)]
pub(crate) fn be_store(bytes: &mut [u8], value: u64) {
    match bytes.len() {
        8 => bytes.copy_from_slice(&value.to_be_bytes()),
        4 => bytes.copy_from_slice(&(value as u32).to_be_bytes()),
        2 => bytes.copy_from_slice(&(value as u16).to_be_bytes()),
        1 => bytes[0] = value as u8,
        n => {
            let be = value.to_be_bytes();
            bytes.copy_from_slice(&be[8 - n..]);
        }
    }
}

#[inline(always)]
pub(crate) fn decode_u64(bytes: &[u8], big_endian: bool) -> u64 {
    if big_endian {
        be_load(bytes)
    } else {
        le_load(bytes)
    }
}

#[inline(always)]
pub(crate) fn encode_u64(value: u64, size: usize, big_endian: bool) -> [u8; 8] {
    let mut out = [0u8; 8];
    let n = size.min(8);
    if big_endian {
        be_store(&mut out[..n], value);
    } else {
        le_store(&mut out[..n], value);
    }
    out
}

/// Holds the complete state of the emulated machine.
#[derive(Clone, Serialize, Deserialize)]
pub struct MachineState {
    pub spaces: AddrMap<AddressSpace>,

    /// Guest virtual memory map + protections (user-mode).
    /// Cleanroom design inspired by QEMU linux-user page flags; no vendor dependency.
    pub page_map: PageMap,

    /// SLA-native address space indices (ram / register / unique / …).
    pub spaces_layout: SpaceLayout,

    /// When true, RAM accesses must hit a mapped page with matching R/W prot.
    /// Unmapped or wrong-prot accesses return [`crate::pcode::page_map::PageFault`].
    pub enforce_page_faults: bool,

    #[serde(skip)]
    pub hooks: Vec<MemoryAccessHook>,

    /// Optional full-system RAM/MMU/MMIO backend (`ADR 0043`). `None` for all
    /// user-mode HLE runs so existing memory behavior and speed stay intact.
    #[serde(skip)]
    pub system_ram: Option<std::sync::Arc<dyn SystemRamAccess>>,

    /// What unmapped RAM holds. `None` (the default) leaves an access to an
    /// unmapped page a fault. See [`LazyMemory`].
    #[serde(skip)]
    pub lazy_memory: Option<LazyMemory>,

    /// Where the ELF loader maps a position-independent main image. A load
    /// setting, not guest state: set it before loading. A saved snapshot does
    /// not carry it.
    #[serde(skip)]
    pub pie_placement: PiePlacement,

    #[serde(skip)]
    pub tracing_memory: bool,
    #[serde(skip)]
    pub trace_mem_reads: Vec<(u64, Vec<u8>)>,
    #[serde(skip)]
    pub trace_mem_writes: Vec<(u64, Vec<u8>, Vec<u8>)>, // (addr, old_bytes, new_bytes)

    /// Shadow register mapping: (register_offset) -> SymNodeId.
    /// We can treat register space as just another address space, but usually
    /// registers are accessed by name/offset, so a separate map or just using shadow_memory with space_id=2 works.
    /// Let's use shadow_memory with space_id=2 for registers, so we don't need a separate field!

    #[serde(skip)]
    pub trace_shadow_writes: Vec<(u64, u64, Option<u32>, Option<u32>)>, // (space_id, address, old_node, new_node)

    /// Vestigial: the register slot cache is gone (`host_reg_file` is the
    /// register file, so a cache in front of it cost a SipHash to save an
    /// eight-byte copy). Kept at zero so the metrics shape does not change.
    #[serde(skip)]
    pub reg_cache_hits: u64,
    #[serde(skip)]
    pub reg_cache_misses: u64,

    /// Register space, as one flat array: the low `HOST_REG_FILE_SIZE` bytes
    /// of it are stored here and nowhere else.
    ///
    /// Serialised with the rest: a snapshot saved without it lost every
    /// register -- and loaded back as an empty slice, which the first
    /// register access then indexed past.
    pub host_reg_file: Box<[u8]>,

    /// Unique space while [`Self::unique_shadowed`] is false. Not serialised:
    /// temporaries do not outlive an instruction, and a state is saved
    /// between instructions.
    #[serde(skip)]
    pub unique_file: UniqueFile,

    /// Whether a shadow may sit on register space. Until one does, a
    /// register write goes to `host_reg_file` alone; after, it also goes to
    /// the space's pages, whose shadow a concrete write has to clear. A
    /// deserialised state does not know, so it assumes one may.
    #[serde(skip, default = "yes")]
    pub register_shadowed: bool,
    /// The same for unique space, which until then lives in `unique_file`.
    #[serde(skip, default = "yes")]
    pub unique_shadowed: bool,

    /// Recently checked RAM pages' flags. See [`RamTlb`].
    #[serde(skip)]
    pub ram_tlb: RamTlb,
}

/// How much of register space is mirrored in the flat host array.
///
/// Large enough for every architecture this emulator runs, which is what makes
/// the mirror worth having: a register outside it takes a call-out on every
/// access instead of a load. aarch64 puts `x0` at 0x4000 and its `V` registers
/// above 0x5000, so the old 0x2000 covered x86 and nothing else -- every
/// aarch64 register access was a call, and worse, a value written to one was
/// not visible in the backing store until the block exited.
pub const HOST_REG_FILE_SIZE: usize = 0x8000;

impl MachineState {
    /// Full guest-visible equality of two machine states.
    ///
    /// Compares all address-space pages (concrete bytes and per-byte shadows),
    /// the guest page map, register mirror, unique temporaries, and execution
    /// flags. Analysis hooks and TLB caches are not part of guest state; a
    /// non-empty hook list makes the states incomparable (returns `false`).
    pub fn exact_eq(&self, other: &Self) -> bool {
        if !self.hooks.is_empty() || !other.hooks.is_empty() {
            return false;
        }
        if self.spaces.len() != other.spaces.len() {
            return false;
        }
        if !self.spaces.iter().all(|(key, space)| {
            other
                .spaces
                .get(key)
                .is_some_and(|other_space| space.exact_eq(other_space))
        }) {
            return false;
        }
        let lazy_equal = match (&self.lazy_memory, &other.lazy_memory) {
            (None, None) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        };
        lazy_equal
            && self.pie_placement == other.pie_placement
            && self.page_map.mappings() == other.page_map.mappings()
            && self.page_map.mmap_hint == other.page_map.mmap_hint
            && self.page_map.brk == other.page_map.brk
            && self.page_map.brk_base == other.page_map.brk_base
            && self.page_map.is_64bit == other.page_map.is_64bit
            && self.spaces_layout.const_space == other.spaces_layout.const_space
            && self.spaces_layout.unique == other.spaces_layout.unique
            && self.spaces_layout.register == other.spaces_layout.register
            && self.spaces_layout.ram == other.spaces_layout.ram
            && self.spaces_layout.big_endian == other.spaces_layout.big_endian
            && self.spaces_layout.by_name == other.spaces_layout.by_name
            && self.enforce_page_faults == other.enforce_page_faults
            && self.tracing_memory == other.tracing_memory
            && self.trace_mem_reads == other.trace_mem_reads
            && self.trace_mem_writes == other.trace_mem_writes
            && self.trace_shadow_writes == other.trace_shadow_writes
            && self.reg_cache_hits == other.reg_cache_hits
            && self.reg_cache_misses == other.reg_cache_misses
            && self.host_reg_file.as_ref() == other.host_reg_file.as_ref()
            && self.unique_file.exact_eq(&other.unique_file)
            && self.register_shadowed == other.register_shadowed
            && self.unique_shadowed == other.unique_shadowed
    }
}

impl fission_solver::solver::MemoryOracle for MachineState {
    fn read_concrete(&self, space_id: u64, addr: u64) -> Option<u8> {
        self.read_space_readonly(space_id, addr, 1)
            .ok()
            .map(|v| v[0])
    }
}

impl MachineState {
    pub fn new() -> Self {
        Self::with_layout(SpaceLayout::fallback())
    }

    pub fn with_layout(layout: SpaceLayout) -> Self {
        let mut spaces = AddrMap::default();
        spaces.insert(layout.unique, AddressSpace::new("unique"));
        spaces.insert(layout.register, AddressSpace::new("register"));
        spaces.insert(layout.ram, AddressSpace::new("ram"));
        // Also materialize any other named spaces from the SLA table.
        for (name, &idx) in &layout.by_name {
            if !spaces.contains_key(&idx) {
                spaces.insert(idx, AddressSpace::new(name.clone()));
            }
        }
        Self {
            spaces,
            page_map: PageMap::new(),
            spaces_layout: layout,
            enforce_page_faults: false,
            hooks: Vec::new(),
            system_ram: None,
            lazy_memory: None,
            pie_placement: PiePlacement::default(),
            tracing_memory: false,
            trace_mem_reads: Vec::new(),
            trace_mem_writes: Vec::new(),
            trace_shadow_writes: Vec::new(),
            reg_cache_hits: 0,
            reg_cache_misses: 0,
            host_reg_file: vec![0u8; HOST_REG_FILE_SIZE].into_boxed_slice(),
            unique_file: UniqueFile::default(),
            register_shadowed: false,
            unique_shadowed: false,
            ram_tlb: RamTlb::default(),
        }
    }

    /// Become a copy of `src`, the way a caller that restores one saved
    /// state over and over wants it: `self`'s buffers are reused instead of
    /// reallocated, and what is not part of a saved state stays.
    ///
    /// - the register file is copied into this state's own buffer (the same
    ///   length after [`Self::normalize_host_reg_file`]), not reallocated;
    /// - the unique (temporary) file is kept: temporaries do not outlive an
    ///   instruction, and a state is restored between instructions, so what
    ///   it holds is never read before it is written -- while reallocating
    ///   its pages cost a zeroed 4 KiB allocation per page per restore;
    /// - host hooks are kept, and the memory trace buffers emptied.
    ///
    /// Destructures `src` in full, so a field added to `MachineState` does
    /// not compile here until it says how it is restored.
    pub fn restore_from(&mut self, src: &MachineState) {
        let MachineState {
            spaces,
            page_map,
            spaces_layout,
            enforce_page_faults,
            hooks: _,
            system_ram: _,
            lazy_memory,
            pie_placement,
            tracing_memory,
            trace_mem_reads: _,
            trace_mem_writes: _,
            trace_shadow_writes: _,
            reg_cache_hits,
            reg_cache_misses,
            host_reg_file,
            unique_file: _,
            register_shadowed,
            unique_shadowed,
            // Kept, not copied: an entry is valid only while its page map's
            // generation is current, and `page_map` (generation included) is
            // copied below. Generations are never reused, so an entry from
            // before the restore matches only the mappings it was read from.
            ram_tlb: _,
        } = src;
        self.spaces = spaces.clone();
        self.page_map.clone_from(page_map);
        self.spaces_layout.clone_from(spaces_layout);
        self.enforce_page_faults = *enforce_page_faults;
        self.lazy_memory.clone_from(lazy_memory);
        self.pie_placement = *pie_placement;
        self.tracing_memory = *tracing_memory;
        self.trace_mem_reads.clear();
        self.trace_mem_writes.clear();
        self.trace_shadow_writes.clear();
        self.reg_cache_hits = *reg_cache_hits;
        self.reg_cache_misses = *reg_cache_misses;
        if self.host_reg_file.len() == host_reg_file.len() {
            self.host_reg_file.copy_from_slice(host_reg_file);
        } else {
            self.host_reg_file = host_reg_file.clone();
        }
        self.register_shadowed = *register_shadowed;
        self.unique_shadowed = *unique_shadowed;
    }

    /// Clear the host register file (TTD restore / snapshot).
    pub fn invalidate_reg_cache(&mut self) {
        self.host_reg_file.fill(0);
    }

    #[inline]
    pub fn host_reg_in_range(&self, offset: u64, size: usize) -> bool {
        usize::try_from(offset)
            .ok()
            .and_then(|start| start.checked_add(size))
            .is_some_and(|end| end <= self.host_reg_file.len())
    }

    /// Give the register file its full `HOST_REG_FILE_SIZE`: one of any other
    /// length -- a state from somewhere that did not carry it -- is replaced,
    /// keeping what it held.
    pub fn normalize_host_reg_file(&mut self) {
        if self.host_reg_file.len() != HOST_REG_FILE_SIZE {
            let mut mirror = vec![0u8; HOST_REG_FILE_SIZE];
            let keep = self.host_reg_file.len().min(HOST_REG_FILE_SIZE);
            mirror[..keep].copy_from_slice(&self.host_reg_file[..keep]);
            self.host_reg_file = mirror.into_boxed_slice();
        }
    }

    /// Enable PageFault checks on the RAM space (user-mode).
    pub fn with_page_faults(mut self, enabled: bool) -> Self {
        self.enforce_page_faults = enabled;
        self
    }

    #[inline]
    pub fn ram_space(&self) -> u64 {
        self.spaces_layout.ram
    }

    #[inline]
    pub fn register_space(&self) -> u64 {
        self.spaces_layout.register
    }

    #[inline]
    pub fn unique_space(&self) -> u64 {
        self.spaces_layout.unique
    }

    pub fn get_theory_array_id(&self, space_id: u64) -> Option<u32> {
        self.spaces.get(&space_id).and_then(|s| s.theory_array_id)
    }

    pub fn set_theory_array_id(&mut self, space_id: u64, id: u32) {
        let space = self
            .spaces
            .get_or_insert_with(space_id, || AddressSpace::new(format!("space_{space_id}")));
        space.theory_array_id = Some(id);
    }

    /// Read into a caller's buffer, without allocating.
    ///
    /// A register read wants at most eight bytes and used to get a freshly
    /// allocated `Vec` for every one, which put `malloc`/`free` at the
    /// top of the profile in a loop that reads a single register slot.
    ///
    /// The register slot cache went at the same time. `host_reg_file` *is*
    /// register space -- a flat array -- so the cache was paying a SipHash to
    /// avoid an eight-byte copy, and every block exit then paid another
    /// callback to invalidate it.
    pub fn read_into(&mut self, space_id: u64, addr: u64, buf: &mut [u8]) -> Result<()> {
        if space_id == 0 {
            bail!("Attempted to read from const space via memory read");
        }
        let size = buf.len();
        if let Some(head) = self.register_window_head(space_id, addr, size) {
            self.read_into(self.spaces_layout.register, addr, &mut buf[..head])?;
            if head == size {
                return Ok(());
            }
            return self.read_into(space_id, addr + head as u64, &mut buf[head..]);
        }
        // Hot path: register space is the host register file, directly.
        if space_id == self.spaces_layout.register && self.host_reg_in_range(addr, size) {
            let start = addr as usize;
            buf.copy_from_slice(&self.host_reg_file[start..start + size]);
            return Ok(());
        }
        if space_id == self.spaces_layout.unique
            && !self.unique_shadowed
            && UniqueFile::covers(addr, size)
        {
            self.unique_file.read(addr, buf);
            return Ok(());
        }
        if space_id == self.spaces_layout.ram
            && let Some(sys) = &self.system_ram
        {
            return sys.read_ram(addr, buf);
        }
        self.check_ram_access(
            space_id,
            addr,
            size,
            crate::pcode::page_map::AccessKind::Read,
        )?;
        // A read needs no `get_or_insert_with`: that takes the map's nodes for writing
        // (a copy-on-write check on each), and memory reads come through
        // here. A space read before it exists is still created, as before.
        match self.spaces.get(&space_id) {
            Some(space) => space.read_into(addr, buf),
            None => self
                .spaces
                .get_or_insert_with(space_id, || AddressSpace::new(format!("space_{space_id}")))
                .read_into(addr, buf),
        }

        if self.tracing_memory && space_id == self.spaces_layout.ram {
            self.trace_mem_reads.push((addr, buf.to_vec()));
        }
        Ok(())
    }

    /// Read a guest-endian scalar of at most eight bytes without allocating a return buffer.
    pub fn read_space_u64(&mut self, space_id: u64, addr: u64, size: usize) -> Result<u64> {
        if size > 8 {
            bail!("guest scalar read of {size} bytes does not fit in u64");
        }
        let big_endian = self.spaces_layout.big_endian;
        let mut bytes = [0u8; 8];
        if big_endian {
            self.read_into(space_id, addr, &mut bytes[8 - size..])?;
        } else {
            self.read_into(space_id, addr, &mut bytes[..size])?;
        }
        Ok(decode_u64(&bytes, big_endian))
    }

    /// Map every unmapped page `[addr, addr + size)` touches, filled from
    /// [`Self::lazy_memory`]. A page already mapped is left as it is --
    /// including its protection, so a write to read-only memory still
    /// faults. The fill is the page's initial content, not an access: it is
    /// neither traced nor observed.
    fn map_lazy_pages(&mut self, addr: u64, size: usize) {
        use crate::pcode::page_map::{PAGE_SIZE, page_align_down, prot};
        let Some(fill) = self.lazy_memory.clone() else {
            return;
        };
        let last = addr.wrapping_add(size.max(1) as u64 - 1);
        let mut page = page_align_down(addr);
        loop {
            if !self.page_map.is_mapped(page) {
                self.page_map
                    .map_region(page, PAGE_SIZE, prot::READ | prot::WRITE, true);
                let bytes: Vec<u8> = (0..PAGE_SIZE).map(|i| fill(page.wrapping_add(i))).collect();
                let ram = self.spaces_layout.ram;
                let space = self
                    .spaces
                    .get_or_insert_with(ram, || AddressSpace::new(format!("space_{ram}")));
                let _ = space.write(page, &bytes);
            }
            if page >= page_align_down(last) {
                break;
            }
            page = page.wrapping_add(PAGE_SIZE);
        }
    }

    /// Read `size` bytes into a fresh buffer.
    ///
    /// `size` is very often the guest's own number -- the count of a `write`,
    /// the length of a string it says it has -- so one beyond
    /// [`MAX_GUEST_BUFFER`] is refused before a host buffer of that size is
    /// asked for. Building the buffer first meant a count of `(size_t)-1`
    /// took the host down (`capacity overflow`) on its way to a page fault.
    pub fn read_space(&mut self, space_id: u64, addr: u64, size: usize) -> Result<Vec<u8>> {
        if size > MAX_GUEST_BUFFER {
            // Preserve page faults without populating lazy pages for a
            // request that will be rejected regardless of the mapping.
            if self.enforce_page_faults && space_id == self.spaces_layout.ram {
                self.page_map
                    .check_range(addr, size, crate::pcode::page_map::AccessKind::Read)
                    .map_err(|e| anyhow::anyhow!(e))?;
            }
            bail!("guest read of {size} bytes at 0x{addr:X} is larger than any buffer it could be");
        }
        let mut out = vec![0u8; size];
        self.read_into(space_id, addr, &mut out)?;
        Ok(out)
    }

    /// The page-protection check of a RAM access, when faults are enforced.
    /// Anything else -- another space, or enforcement off -- passes.
    fn check_ram_access(
        &mut self,
        space_id: u64,
        addr: u64,
        size: usize,
        kind: crate::pcode::page_map::AccessKind,
    ) -> Result<()> {
        if !self.enforce_page_faults || space_id != self.spaces_layout.ram {
            return Ok(());
        }
        // One page, and it allows the access: what `check_range` answers
        // for an access inside a mapped page, without searching the map.
        // Anything else -- unmapped, refused, spanning pages -- takes the
        // whole path below, faults and demand paging included.
        if let Some(page) = single_page(addr, size)
            && let Some(flags) = self.ram_tlb.page_flags(&self.page_map, page)
            && PageMap::flags_allow(flags, kind)
        {
            return Ok(());
        }
        if self.page_map.check_range(addr, size, kind).is_err() {
            self.map_lazy_pages(addr, size);
            self.page_map
                .check_range(addr, size, kind)
                .map_err(|e| anyhow::anyhow!(e))?;
        }
        Ok(())
    }

    /// The executable pages a write of `size` bytes at `addr` touches: the
    /// pages whose cached blocks it makes stale.
    /// [`PageMap::exec_pages_in_range`], with a write inside one mapped
    /// page that is not executable -- nearly every store -- answered from
    /// [`RamTlb`] without building a list.
    pub fn exec_pages_written(&mut self, addr: u64, size: usize) -> Vec<u64> {
        if let Some(page) = single_page(addr, size)
            && let Some(flags) = self.ram_tlb.page_flags(&self.page_map, page)
        {
            return if flags & crate::pcode::page_map::prot::EXEC == 0 {
                Vec::new()
            } else {
                vec![page]
            };
        }
        self.page_map.exec_pages_in_range(addr, size)
    }

    /// Make `[addr, addr + len)` of RAM read as zero, as a kernel does when
    /// it hands out fresh pages.
    ///
    /// Not a guest access: no protection check (a mapping may be created
    /// read-only or with no access at all, and is zero all the same), no
    /// hooks. And not a write of `len` zeros: a page nothing has been stored
    /// in already reads as zero, so the cost is in the pages that exist, and
    /// a page wholly inside the range is dropped rather than overwritten.
    /// `len` is the guest's to choose -- an `mmap` length, a `.bss` size --
    /// and must not become host memory by being asked for.
    ///
    /// Under TTD tracing the bytes and shadow that go are recorded like any
    /// other write, so a seek back restores them.
    pub fn zero_range(&mut self, addr: u64, len: u64) {
        if len == 0 {
            return;
        }
        let ram = self.spaces_layout.ram;
        let Some(space) = self.spaces.get_mut(&ram) else {
            return;
        };
        let page_size = space.page_size;
        let last = addr.saturating_add(len - 1);
        let first_page = addr & !(page_size - 1);
        let last_page = last & !(page_size - 1);
        let span = (last_page - first_page) / page_size + 1;
        // Whichever is shorter: the pages of the range, or the pages there are.
        let mut pages: Vec<u64> = if span <= space.pages.len() as u64 {
            (0..span)
                .map(|i| first_page + i * page_size)
                .filter(|page| space.pages.contains_key(page))
                .collect()
        } else {
            space
                .pages
                .keys()
                .copied()
                .filter(|page| (first_page..=last_page).contains(page))
                .collect()
        };
        pages.sort_unstable();

        for page in pages {
            let from = addr.max(page);
            let to = last.min(page + (page_size - 1));
            let n = (to - from + 1) as usize;
            if self.tracing_memory {
                let mut old = vec![0u8; n];
                space.read_into(from, &mut old);
                if old.iter().any(|byte| *byte != 0) {
                    self.trace_mem_writes.push((from, old, vec![0u8; n]));
                }
                for offset in 0..n as u64 {
                    if let Some(node) = space.get_shadow(from + offset) {
                        self.trace_shadow_writes
                            .push((ram, from + offset, Some(node), None));
                    }
                }
            }
            if n as u64 == page_size {
                space.pages.remove(&page);
            } else {
                // `AddressSpace::write` clears the shadow of what it writes.
                let _ = space.write(from, &vec![0u8; n]);
            }
        }
    }

    /// Store `data` in RAM as the loader or the emulator itself does, not as
    /// the guest's program does: image and relocation writes, process setup
    /// (auxv, PEB/TEB, CRT globals, stack guards), lazy GOT binding, the
    /// emulator's own scratch. Watchpoints and memory observers do not see
    /// it. A write a stub or syscall makes on the guest's behalf goes through
    /// `Emulator::hle_write` instead, which they do see.
    pub fn write_ram_unwatched(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        let ram = self.spaces_layout.ram;
        self.write_space(ram, addr, data)
    }

    /// Store `data` in RAM the way a kernel fills a page it is handing out --
    /// a file's bytes behind a new mapping -- which no page protection
    /// applies to: a read-only mapping of a file holds the file. Otherwise a
    /// write like any other (traced, and it clears the shadow).
    pub fn write_ram_unprotected(&mut self, addr: u64, data: &[u8]) -> Result<()> {
        let enforce = std::mem::replace(&mut self.enforce_page_faults, false);
        let ram = self.spaces_layout.ram;
        let result = self.write_space(ram, addr, data);
        self.enforce_page_faults = enforce;
        result
    }

    /// Place a piece of a program image -- a segment, a section -- at `addr`:
    /// `bytes` first, zeros for the rest of its `len`.
    ///
    /// `len` is what the file's headers claim and `bytes` is what the file
    /// has. Only the second is copied; the remainder (`.bss`, usually) is
    /// zero without being written, so a header naming a segment of a
    /// terabyte costs what its mapping costs and no more. It used to be
    /// built as one host buffer of `len` bytes and then stored page by page.
    pub fn load_image_range(&mut self, addr: u64, len: u64, bytes: &[u8]) -> Result<()> {
        self.zero_range(addr, len);
        let take = bytes.len().min(usize::try_from(len).unwrap_or(usize::MAX));
        self.write_ram_unprotected(addr, &bytes[..take])
    }

    /// How many of the `max_len` bytes at `addr` a guest read reaches before
    /// it would fault or wrap past the guest address space. All of them where
    /// faults are not enforced, and stopping at mapped unreadable pages even
    /// under demand paging.
    pub fn readable_len(&self, addr: u64, max_len: usize) -> usize {
        self.accessible_len(addr, max_len, crate::pcode::page_map::AccessKind::Read)
    }

    /// How many of the `max_len` bytes at `addr` a guest write reaches before
    /// it would fault or wrap past the guest address space.
    pub fn writable_len(&self, addr: u64, max_len: usize) -> usize {
        self.accessible_len(addr, max_len, crate::pcode::page_map::AccessKind::Write)
    }

    fn accessible_len(
        &self,
        addr: u64,
        max_len: usize,
        kind: crate::pcode::page_map::AccessKind,
    ) -> usize {
        let capped = crate::pcode::page_map::guest_addr_span(addr, self.page_map.is_64bit)
            .min(max_len as u64) as usize;
        if !self.enforce_page_faults {
            return capped;
        }
        self.page_map
            .accessible_extent(addr, capped, kind, self.lazy_memory.is_some())
    }

    pub fn read_space_readonly(&self, space_id: u64, addr: u64, size: usize) -> Result<Vec<u8>> {
        if space_id == 0 {
            bail!("Attempted to read from const space via memory read");
        }
        if let Some(head) = self.register_window_head(space_id, addr, size) {
            let mut out = self.read_space_readonly(self.spaces_layout.register, addr, head)?;
            if head < size {
                let tail = addr + head as u64;
                out.extend(self.read_space_readonly(space_id, tail, size - head)?);
            }
            return Ok(out);
        }
        if space_id == self.spaces_layout.register && self.host_reg_in_range(addr, size) {
            let start = addr as usize;
            return Ok(self.host_reg_file[start..start + size].to_vec());
        }
        if space_id == self.spaces_layout.unique
            && !self.unique_shadowed
            && UniqueFile::covers(addr, size)
        {
            let mut out = vec![0; size];
            self.unique_file.read(addr, &mut out);
            return Ok(out);
        }
        if space_id == self.spaces_layout.ram
            && let Some(sys) = &self.system_ram
        {
            let mut out = vec![0; size];
            sys.read_ram(addr, &mut out)?;
            return Ok(out);
        }
        if let Some(space) = self.spaces.get(&space_id) {
            space.read(addr, size)
        } else {
            Ok(vec![0; size])
        }
    }

    /// Write concrete bytes into `space_id`. A concrete write clears the
    /// shadow of the bytes it overwrites.
    pub fn write_space(&mut self, space_id: u64, addr: u64, data: &[u8]) -> Result<()> {
        self.write_space_impl(space_id, addr, data, true)
    }

    /// Write concrete bytes without clearing or changing the per-byte shadow.
    ///
    /// Used by concolic replay to install solver-model input values while
    /// keeping the symbolic variables attached to those bytes.
    pub fn write_space_preserving_shadow(
        &mut self,
        space_id: u64,
        addr: u64,
        data: &[u8],
    ) -> Result<()> {
        self.write_space_impl(space_id, addr, data, false)
    }

    /// Restore the concrete component of a TTD snapshot. Shadow changes are
    /// restored separately from their ordered deltas, and the restore itself
    /// must not append to the guest's trace.
    pub(crate) fn restore_space(&mut self, space_id: u64, addr: u64, data: &[u8]) -> Result<()> {
        self.write_space_impl(space_id, addr, data, false)
    }

    fn write_space_impl(
        &mut self,
        space_id: u64,
        addr: u64,
        data: &[u8],
        guest_write: bool,
    ) -> Result<()> {
        if space_id == 0 {
            bail!("Attempted to write to const space");
        }

        if let Some(head) = self.register_window_head(space_id, addr, data.len()) {
            let register = self.spaces_layout.register;
            self.write_space_impl(register, addr, &data[..head], guest_write)?;
            if head == data.len() {
                return Ok(());
            }
            let tail = addr + head as u64;
            return self.write_space_impl(space_id, tail, &data[head..], guest_write);
        }

        if guest_write
            && space_id == self.spaces_layout.ram
            && let Some(sys) = &self.system_ram
        {
            return sys.write_ram(addr, data);
        }

        self.check_ram_access(
            space_id,
            addr,
            data.len(),
            crate::pcode::page_map::AccessKind::Write,
        )?;

        if guest_write && self.tracing_memory && space_id == self.spaces_layout.ram {
            // Read the old value before overwriting so TTD can reconstruct undo deltas.
            let old = if let Some(space) = self.spaces.get(&space_id) {
                space
                    .read(addr, data.len())
                    .unwrap_or_else(|_| vec![0; data.len()])
            } else {
                vec![0; data.len()]
            };
            self.trace_mem_writes.push((addr, old, data.to_vec()));
        }

        let is_reg = space_id == self.spaces_layout.register;
        let host_ok = is_reg && self.host_reg_in_range(addr, data.len());
        // The register file is register space; its pages only matter once a
        // shadow may be there to clear.
        if host_ok && !self.register_shadowed {
            let start = addr as usize;
            self.host_reg_file[start..start + data.len()].copy_from_slice(data);
            return Ok(());
        }
        if space_id == self.spaces_layout.unique
            && !self.unique_shadowed
            && UniqueFile::covers(addr, data.len())
        {
            self.unique_file.write(addr, data);
            return Ok(());
        }
        // Record the shadow that this concrete write will remove, *before*
        // it removes it. Only visit symbolic pages; ordinary untainted stores
        // and writes outside TTD recording do not pay a per-byte trace cost.
        if guest_write
            && self.tracing_memory
            && (space_id == self.spaces_layout.ram || is_reg)
            && let Some(space) = self.spaces.get(&space_id)
        {
            let ps = space.page_size as usize;
            let mut done = 0;
            while done < data.len() {
                let current = addr.wrapping_add(done as u64);
                let offset = (current & (space.page_size - 1)) as usize;
                let take = (data.len() - done).min(ps - offset);
                if let Some(MemoryPage::Symbolic { shadow, .. }) = space.get_page(current) {
                    for (i, old) in shadow[offset..offset + take].iter().enumerate() {
                        if let Some(node) = *old {
                            self.trace_shadow_writes.push((
                                space_id,
                                current.wrapping_add(i as u64),
                                Some(node),
                                None,
                            ));
                        }
                    }
                }
                done += take;
            }
        }
        let space = self
            .spaces
            .get_or_insert_with(space_id, || AddressSpace::new(format!("space_{space_id}")));
        if guest_write {
            space.write(addr, data)?;
        } else {
            space.write_concrete_only(addr, data)?;
        }

        // The host register file *is* register space, so keeping it current is
        // the whole of the bookkeeping -- there is no cache in front of it to
        // invalidate any more.
        if is_reg && host_ok {
            let start = addr as usize;
            self.host_reg_file[start..start + data.len()].copy_from_slice(data);
        }

        Ok(())
    }

    /// How many leading bytes of an access to `space_id` are registers
    /// ([`crate::pcode::spaces::RegisterWindow`]), if any are.
    #[inline]
    fn register_window_head(&self, space_id: u64, addr: u64, size: usize) -> Option<usize> {
        let window = self.spaces_layout.register_window?;
        (window.space == space_id && addr < window.len && size > 0)
            .then(|| (window.len - addr).min(size as u64) as usize)
    }

    /// The space that holds the byte at `addr` of `space_id`: its shadow is
    /// there too.
    #[inline]
    fn backing_space(&self, space_id: u64, addr: u64) -> u64 {
        if self.register_window_head(space_id, addr, 1).is_some() {
            self.spaces_layout.register
        } else {
            space_id
        }
    }

    pub fn set_shadow_memory(&mut self, space_id: u64, addr: u64, node: u32) {
        let space_id = self.backing_space(space_id, addr);
        if space_id == self.spaces_layout.register {
            self.register_shadowed = true;
        }
        if space_id == self.spaces_layout.unique && !self.unique_shadowed {
            // From here on the temporaries live in the space's pages, with
            // their shadow: move what the table holds there first.
            self.unique_shadowed = true;
            let pages = self.unique_file.drain();
            let space = self
                .spaces
                .get_or_insert_with(space_id, || AddressSpace::new(format!("space_{space_id}")));
            for (at, bytes) in pages {
                let _ = space.write(at, &bytes[..]);
            }
        }
        let space = self
            .spaces
            .get_or_insert_with(space_id, || AddressSpace::new(format!("space_{space_id}")));
        let old_node = space.set_shadow(addr, node);
        if self.tracing_memory {
            self.trace_shadow_writes
                .push((space_id, addr, old_node, Some(node)));
        }
    }

    pub fn get_shadow_memory(&self, space_id: u64, addr: u64) -> Option<u32> {
        let space_id = self.backing_space(space_id, addr);
        self.spaces.get(&space_id).and_then(|s| s.get_shadow(addr))
    }

    pub fn clear_shadow_memory(&mut self, space_id: u64, addr: u64) {
        let space_id = self.backing_space(space_id, addr);
        if let Some(space) = self.spaces.get_mut(&space_id) {
            let old_node = space.clear_shadow(addr);
            if self.tracing_memory && old_node.is_some() {
                self.trace_shadow_writes
                    .push((space_id, addr, old_node, None));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mapped_state() -> MachineState {
        use crate::pcode::page_map::prot;
        let mut state = MachineState::new();
        state.enforce_page_faults = true;
        state.page_map.map_region(0x10_0000, 0x4000, prot::RW, true);
        state
    }

    fn ram_pages(state: &MachineState) -> usize {
        state
            .spaces
            .get(&state.ram_space())
            .map_or(0, |space| space.pages.len())
    }

    #[test]
    fn read_space_u64_matches_guest_endian_reads_without_widening_bytes() {
        for big_endian in [false, true] {
            for size in 0..=8 {
                let mut state = MachineState::new();
                state.spaces_layout.big_endian = big_endian;
                let space = state.register_space();
                let bytes = encode_u64(0x1234_5678_9abc_def0, size, big_endian);
                state
                    .write_space(space, 0x20, &bytes[..size])
                    .expect("write test register");

                let expected = decode_u64(&bytes[..size], big_endian);
                assert_eq!(
                    state
                        .read_space_u64(space, 0x20, size)
                        .expect("read scalar"),
                    expected,
                    "big_endian={big_endian}, size={size}"
                );
            }
        }
    }

    #[test]
    fn read_space_u64_rejects_values_wider_than_eight_bytes() {
        let mut state = MachineState::new();
        assert!(state.read_space_u64(state.register_space(), 0, 9).is_err());
    }

    /// The RAM TLB against no TLB at all: the same random run -- maps,
    /// unmaps, `mprotect`s, restored layouts, restored state clones,
    /// `restore_from` a saved state, page
    /// faults switched on and off, demand paging, tracing, shadow -- on a
    /// state that caches page flags and on one that never does, compared
    /// after every step. A cached entry outliving the mapping it was read
    /// from shows up as one side reading or writing where the other faults.
    #[test]
    fn ram_tlb_agrees_with_the_page_map_through_every_change_to_it() {
        use crate::pcode::page_map::{AccessKind, prot};
        let mut rng = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move |bound: u64| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng % bound
        };
        const BASE: u64 = 0x40_0000;
        const PAGES: u64 = 8;
        let prots = [
            prot::NONE,
            prot::READ,
            prot::RW,
            prot::RX,
            prot::RWX,
            prot::WRITE,
        ];
        let mut fast = MachineState::new();
        fast.enforce_page_faults = true;
        fast.page_map
            .map_region(BASE, PAGES * 0x1000, prot::RW, true);
        let mut slow = fast.clone();
        slow.ram_tlb.disabled = true;
        let ram = fast.ram_space();
        let mut saved = (fast.clone(), slow.clone());
        let mut layout = fast.page_map.snapshot_layout();
        let mut hits = 0usize;
        let mut refusals = 0usize;

        for step in 0..20_000 {
            let page = BASE + next(PAGES + 2) * 0x1000;
            let len = (1 + next(3)) * 0x1000;
            let p = prots[next(prots.len() as u64) as usize];
            let what = next(100);
            let both = |f: &mut dyn FnMut(&mut MachineState)| {
                f(&mut fast);
                f(&mut slow);
            };
            let mut both = both;
            match what {
                0..=5 => both(&mut |s| s.page_map.map_region(page, len, p, true)),
                6..=8 => both(&mut |s| s.page_map.unmap_region(page, len)),
                9..=16 => both(&mut |s| {
                    s.page_map.mprotect(page, len, p);
                }),
                17 => layout = fast.page_map.snapshot_layout(),
                18 => {
                    let l = layout.clone();
                    both(&mut |s| s.page_map.restore_layout(l.clone()));
                }
                19 => saved = (fast.clone(), slow.clone()),
                20 => {
                    fast = saved.0.clone();
                    slow = saved.1.clone();
                }
                21 => both(&mut |s| s.enforce_page_faults = !s.enforce_page_faults),
                22 => both(&mut |s| {
                    s.lazy_memory = match s.lazy_memory {
                        Some(_) => None,
                        None => Some(std::sync::Arc::new(|a| (a as u8) ^ 0x33)),
                    }
                }),
                23 => both(&mut |s| s.tracing_memory = !s.tracing_memory),
                // A restore in place, as a fuzzer resets to its snapshot: the
                // TLB is kept across it while the page map (and its
                // generation) comes from the saved state.
                25 | 26 => {
                    fast.restore_from(&saved.0);
                    slow.restore_from(&saved.1);
                }
                24 => {
                    let at = page + next(0x1000);
                    both(&mut |s| s.set_shadow_memory(ram, at, 7));
                }
                _ => {
                    // An access, sometimes straddling a page boundary.
                    let at = page + next(0x1000);
                    let size = [1usize, 2, 4, 8, 16][next(5) as usize];
                    if next(2) == 0 {
                        let mut a = vec![0u8; size];
                        let mut b = vec![0u8; size];
                        let ra = fast.read_into(ram, at, &mut a).map_err(|e| e.to_string());
                        let rb = slow.read_into(ram, at, &mut b).map_err(|e| e.to_string());
                        assert_eq!(ra, rb, "read of {size} at {at:#x}, step {step}");
                        assert_eq!(a, b, "bytes read at {at:#x}, step {step}");
                        hits += usize::from(ra.is_ok());
                        refusals += usize::from(ra.is_err());
                    } else {
                        let data: Vec<u8> = (0..size).map(|i| (step + i) as u8).collect();
                        let ra = fast.write_space(ram, at, &data).map_err(|e| e.to_string());
                        let rb = slow.write_space(ram, at, &data).map_err(|e| e.to_string());
                        assert_eq!(ra, rb, "write of {size} at {at:#x}, step {step}");
                        hits += usize::from(ra.is_ok());
                        refusals += usize::from(ra.is_err());
                    }
                    assert_eq!(
                        fast.exec_pages_written(at, size),
                        slow.page_map.exec_pages_in_range(at, size),
                        "executable pages under {at:#x}, step {step}"
                    );
                }
            }
            assert_eq!(
                fast.page_map.mappings(),
                slow.page_map.mappings(),
                "step {step}"
            );
            assert_eq!(fast.trace_mem_reads, slow.trace_mem_reads, "step {step}");
            assert_eq!(fast.trace_mem_writes, slow.trace_mem_writes, "step {step}");
            if step % 512 == 0 {
                // Spot-check the whole window byte for byte.
                let mut a = vec![0u8; (PAGES as usize + 2) * 0x1000];
                let mut b = a.clone();
                fast.spaces.get(&ram).expect("ram").read_into(BASE, &mut a);
                slow.spaces.get(&ram).expect("ram").read_into(BASE, &mut b);
                assert!(a == b, "memory differs at step {step}");
            }
        }
        // The run exercised both answers, and the cache was used.
        assert!(
            hits > 1000 && refusals > 1000,
            "{hits} ok, {refusals} refused"
        );
        assert!(
            fast.ram_tlb.entries.iter().any(|e| e.generation != 0),
            "the TLB was never filled"
        );
        assert!(slow.ram_tlb.entries.iter().all(|e| e.generation == 0));
        let _ = AccessKind::Read;
    }

    #[test]
    fn concrete_write_traces_shadow_clears_across_pages() {
        let mut state = mapped_state();
        let ram = state.ram_space();
        let at = 0x10_0fff;
        state.set_shadow_memory(ram, at, 7);
        state.set_shadow_memory(ram, at + 2, 9);
        state.set_shadow_memory(ram, at + 3, 11);
        state.tracing_memory = true;
        state.write_space(ram, at, b"abc").unwrap();
        assert_eq!(
            state.trace_shadow_writes,
            [(ram, at, Some(7), None), (ram, at + 2, Some(9), None)]
        );
        assert_eq!(state.get_shadow_memory(ram, at), None);
        assert_eq!(state.get_shadow_memory(ram, at + 2), None);
        assert_eq!(state.get_shadow_memory(ram, at + 3), Some(11));

        state.set_shadow_memory(ram, at, 7);
        let shadow_trace_len = state.trace_shadow_writes.len();
        let memory_trace_len = state.trace_mem_writes.len();
        state.restore_space(ram, at, b"x").unwrap();
        assert_eq!(state.get_shadow_memory(ram, at), Some(7));
        assert_eq!(state.trace_shadow_writes.len(), shadow_trace_len);
        assert_eq!(state.trace_mem_writes.len(), memory_trace_len);
    }

    /// A read the guest sized is refused before a buffer of that size exists:
    /// `vec![0; usize::MAX]` is a panic (`capacity overflow`), and it came
    /// before the page check that would have refused the read.
    #[test]
    fn a_read_of_an_impossible_size_is_an_error_not_an_allocation() {
        let mut state = mapped_state();
        let ram = state.ram_space();
        for size in [usize::MAX, isize::MAX as usize, 1 << 40] {
            assert!(state.read_space(ram, 0x10_0000, size).is_err());
        }
        // The same without page protection to refuse it first.
        state.enforce_page_faults = false;
        assert!(state.read_space(ram, 0x10_0000, usize::MAX).is_err());
        assert!(
            state
                .read_space(ram, 0x10_0000, MAX_GUEST_BUFFER + 1)
                .is_err()
        );

        // Positive control: a read that fits is served.
        state.write_space(ram, 0x10_0000, b"abc").unwrap();
        assert_eq!(state.read_space(ram, 0x10_0000, 3).unwrap(), b"abc");
    }

    /// `zero_range` makes the range read as zero, drops the pages wholly
    /// inside it instead of storing zeros in them, and touches nothing
    /// outside it -- for any length, in time that depends on the pages there
    /// are and not on the length asked for.
    #[test]
    fn zero_range_drops_whole_pages_and_clears_the_edges() {
        let mut state = mapped_state();
        let ram = state.ram_space();
        state.write_space(ram, 0x10_0000, &[0xAA; 0x4000]).unwrap();
        assert_eq!(ram_pages(&state), 4);

        state.zero_range(0x10_0800, 0x2800);
        assert_eq!(ram_pages(&state), 2, "the two pages wholly inside are gone");
        let after = state.read_space(ram, 0x10_0000, 0x4000).unwrap();
        assert!(
            after[..0x800].iter().all(|b| *b == 0xAA),
            "before the range"
        );
        assert!(after[0x800..0x3000].iter().all(|b| *b == 0), "the range");
        assert!(
            after[0x3000..].iter().all(|b| *b == 0xAA),
            "after the range"
        );

        // A length no host could back, over the same memory.
        state.zero_range(0, u64::MAX);
        assert_eq!(ram_pages(&state), 0);
        assert_eq!(state.read_space(ram, 0x10_3ff0, 16).unwrap(), [0u8; 16]);
    }

    /// Zeroing is not subject to the mapping's protection (a fresh read-only
    /// mapping is zero too), and under tracing it records what it removed so
    /// that a seek back can restore it.
    #[test]
    fn zero_range_ignores_protection_and_is_traced() {
        use crate::pcode::page_map::prot;
        let mut state = mapped_state();
        let ram = state.ram_space();
        state.write_space(ram, 0x10_1000, b"secret").unwrap();
        state.set_shadow_memory(ram, 0x10_1002, 7);
        state.page_map.mprotect(0x10_0000, 0x4000, prot::READ);
        assert!(state.write_space(ram, 0x10_1000, b"x").is_err());

        state.tracing_memory = true;
        state.zero_range(0x10_1000, 0x1000);
        assert_eq!(state.read_space(ram, 0x10_1000, 6).unwrap(), [0u8; 6]);
        assert_eq!(state.get_shadow_memory(ram, 0x10_1002), None);
        let (addr, old, new) = state.trace_mem_writes.last().expect("recorded");
        assert_eq!(
            (*addr, &old[..6], new.len()),
            (0x10_1000, &b"secret"[..], 0x1000)
        );
        assert!(new.iter().all(|b| *b == 0));
        assert_eq!(
            state.trace_shadow_writes.last(),
            Some(&(ram, 0x10_1002, Some(7), None))
        );

        // A page that held nothing is not a change, and is not recorded.
        let recorded = state.trace_mem_writes.len();
        state.zero_range(0x10_2000, 0x1000);
        assert_eq!(state.trace_mem_writes.len(), recorded);
    }

    /// With lazy memory installed, an unmapped page reads what the function
    /// says, takes writes, and records neither its fill nor anything else as
    /// an access; a mapped page keeps its contents and its protection.
    #[test]
    fn lazy_memory_fills_unmapped_pages_and_leaves_mapped_ones_alone() {
        use crate::pcode::page_map::prot;
        let mut state = MachineState::new();
        state.enforce_page_faults = true;
        state.tracing_memory = true;
        let ram = state.ram_space();
        state.page_map.map_region(0x1000, 0x1000, prot::READ, true);

        // No provider: still a fault.
        assert!(state.read_space(ram, 0x9000, 4).is_err());

        state.lazy_memory = Some(std::sync::Arc::new(|addr| (addr as u8) ^ 0x5a));
        let want: Vec<u8> = (0x9ffeu64..0xa002).map(|a| (a as u8) ^ 0x5a).collect();
        assert_eq!(
            state.read_space(ram, 0x9ffe, 4).unwrap(),
            want,
            "a read across two unmapped pages reads both fills"
        );
        assert!(state.trace_mem_writes.is_empty(), "the fill is not a write");

        state.write_space(ram, 0x2_0004, &[1, 2]).unwrap();
        assert_eq!(
            state.read_space(ram, 0x2_0003, 4).unwrap(),
            [0x03 ^ 0x5a, 1, 2, 0x06 ^ 0x5a]
        );

        // The read-only page mapped before keeps its zeros and refuses writes.
        assert_eq!(state.read_space(ram, 0x1000, 2).unwrap(), [0, 0]);
        assert!(state.write_space(ram, 0x1000, &[9]).is_err());
    }

    #[test]
    fn test_hybrid_memory_model() {
        let mut state = MachineState::new();
        let ram = state.ram_space();
        // Read unitialized (concrete 0)
        let data = state.read_space(ram, 0x1000, 4).unwrap();
        assert_eq!(data, vec![0, 0, 0, 0]);

        // Write concrete
        state
            .write_space(ram, 0x1000, &[0xDE, 0xAD, 0xBE, 0xEF])
            .unwrap();
        let data = state.read_space(ram, 0x1000, 4).unwrap();
        assert_eq!(data, vec![0xDE, 0xAD, 0xBE, 0xEF]);

        // Shadow memory starts empty
        assert_eq!(state.get_shadow_memory(ram, 0x1000), None);

        // Set shadow memory on first two bytes
        state.set_shadow_memory(ram, 0x1000, 42);
        state.set_shadow_memory(ram, 0x1001, 43);

        assert_eq!(state.get_shadow_memory(ram, 0x1000), Some(42));
        assert_eq!(state.get_shadow_memory(ram, 0x1001), Some(43));
        assert_eq!(state.get_shadow_memory(ram, 0x1002), None);

        // Read concrete after shadow is set
        let data = state.read_space(ram, 0x1000, 4).unwrap();
        assert_eq!(data, vec![0xDE, 0xAD, 0xBE, 0xEF]);

        // Write concrete to partially clear shadow memory
        state.write_space(ram, 0x1001, &[0xCC, 0xDD]).unwrap();
        assert_eq!(state.get_shadow_memory(ram, 0x1000), Some(42)); // Unaffected
        assert_eq!(state.get_shadow_memory(ram, 0x1001), None); // Cleared
        assert_eq!(state.get_shadow_memory(ram, 0x1002), None); // Cleared

        let data = state.read_space(ram, 0x1000, 4).unwrap();
        assert_eq!(data, vec![0xDE, 0xCC, 0xDD, 0xEF]);
    }
}
