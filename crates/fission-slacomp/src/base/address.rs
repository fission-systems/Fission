//! Addresses, operation sequence numbers and ranges, from
//! `decompiler/cpp/address.{hh,cc}`.
//!
//! An address identifies a space and byte offset; registers use their own
//! space. [`AddrSpacePtr`] also represents invalid/minimal and maximal
//! sentinels.
//!
//! [`Address`] equality uses space identity and offset; ordering uses sentinel
//! rank, space index and offset. Consistency requires each compared index to
//! identify one space, as within one [`AddrSpaceManager`]. [`SeqNum`] equality
//! uses only the unique ID, while ordering uses (address, ID); equal IDs must
//! identify the same address in the comparison domain. [`Range`] equality and
//! ordering use (space index, first), excluding the last offset, so equality
//! describes equivalence in a range tree rather than identical endpoints.
//!
//! Register-name decoding uses the manager's installed
//! [`RegisterLookup`](crate::base::space::RegisterLookup). Join normalization takes
//! an explicit manager reference.

use std::cmp::Ordering;
use std::rc::Rc;

use crate::base::error::{SlaError, SlaResult};
use crate::base::marshal::{
    AttributeId, Decoder, ElementId, Encoder, ATTRIB_NAME, ATTRIB_SPACE,
};
use crate::base::space::{spacetype, AddrSpace, AddrSpaceManager};
use crate::base::types::Wrap;

pub const ATTRIB_FIRST: AttributeId = AttributeId::new("first", 27);
pub const ATTRIB_LAST: AttributeId = AttributeId::new("last", 28);
pub const ATTRIB_UNIQ: AttributeId = AttributeId::new("uniq", 29);

pub const ELEM_ADDR: ElementId = ElementId::new("addr", 11);
pub const ELEM_RANGE: ElementId = ElementId::new("range", 12);
pub const ELEM_RANGELIST: ElementId = ElementId::new("rangelist", 13);
pub const ELEM_REGISTER: ElementId = ElementId::new("register", 14);
pub const ELEM_SEQNUM: ElementId = ElementId::new("seqnum", 15);
pub const ELEM_VARNODE: ElementId = ElementId::new("varnode", 16);

// ---------------------------------------------------------------------------
// AddrSpacePtr — the C++ `AddrSpace *` of an Address, including sentinels
// ---------------------------------------------------------------------------

/// The space pointer of an [`Address`]: a real space, the null pointer
/// (invalid / minimal address), or the `(AddrSpace *)~0` sentinel (maximal
/// address).
#[derive(Debug, Clone)]
pub enum AddrSpacePtr {
    /// C++ null pointer (deliberately invalid / `m_minimal`)
    Null,
    /// A real address space
    Spc(Rc<AddrSpace>),
    /// C++ `(AddrSpace *) ~((uintp)0)` (`m_maximal` sentinel)
    Max,
}

impl PartialEq for AddrSpacePtr {
    /// Raw pointer equality, as in C++ (`Rc::ptr_eq` for real spaces).
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (AddrSpacePtr::Null, AddrSpacePtr::Null) => true,
            (AddrSpacePtr::Max, AddrSpacePtr::Max) => true,
            (AddrSpacePtr::Spc(a), AddrSpacePtr::Spc(b)) => Rc::ptr_eq(a, b),
            _ => false,
        }
    }
}
impl Eq for AddrSpacePtr {}

// ---------------------------------------------------------------------------
// Address
// ---------------------------------------------------------------------------

/// An enum for specifying extremal addresses (C++ `Address::mach_extreme`)
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum mach_extreme {
    /// Smallest possible address
    m_minimal,
    /// Biggest possible address
    m_maximal,
}

/// A byte offset within an address space, without a length. RAM and
/// registers can be represented by distinct spaces.
#[derive(Debug, Clone)]
pub struct Address {
    /// Pointer to our address space
    base: AddrSpacePtr,
    /// Offset (in bytes)
    offset: u64,
}

impl Default for Address {
    /// C++ `Address(void)`: a deliberately invalid address.  (The C++
    /// leaves `offset` uninitialized; it is zeroed here.)
    fn default() -> Self {
        Address { base: AddrSpacePtr::Null, offset: 0 }
    }
}

impl Address {
    /// This is the basic Address constructor.
    /// \param id is the space containing the address
    /// \param off is the offset of the address
    pub fn new(id: Rc<AddrSpace>, off: u64) -> Address {
        Address { base: AddrSpacePtr::Spc(id), offset: off }
    }

    /// A copyable ordering key: (sentinel rank, space index, byte offset).
    /// Ranks are 0 for invalid, 1 for a real space and 2 for maximal.
    /// It reproduces [`Ord`], including distinct spaces sharing an index.
    #[inline]
    pub fn sort_key(&self) -> (u8, i32, u64) {
        match &self.base {
            AddrSpacePtr::Null => (0, 0, self.offset),
            AddrSpacePtr::Spc(s) => (1, s.get_index(), self.offset),
            AddrSpacePtr::Max => (2, 0, self.offset),
        }
    }

    /// Create an invalid address (C++ `Address(void)`)
    pub fn new_invalid() -> Address {
        Address::default()
    }

    /// Initialize an extremal address.
    ///
    /// Some data structures sort on an Address, and it is convenient to be
    /// able to create an Address that is either bigger than or smaller than
    /// all other Addresses.
    /// \param ex is either \e m_minimal or \e m_maximal
    pub fn new_extreme(ex: mach_extreme) -> Address {
        if ex == mach_extreme::m_minimal {
            Address { base: AddrSpacePtr::Null, offset: 0 }
        } else {
            Address { base: AddrSpacePtr::Max, offset: u64::MAX }
        }
    }

    /// Construct from an explicit space pointer (which may be a sentinel)
    /// and offset — the C++ `Address(AddrSpace *,uintb)` with a raw pointer.
    pub fn from_space_ptr(base: AddrSpacePtr, off: u64) -> Address {
        Address { base, offset: off }
    }

    /// Determine if this is an invalid address. This only detects
    /// \e deliberate invalid addresses.
    pub fn is_invalid(&self) -> bool {
        matches!(self.base, AddrSpacePtr::Null)
    }

    /// The real space behind this address; panics on the null/max sentinels
    /// (where C++ would dereference an invalid pointer — UB, ADR 0004).
    fn space(&self) -> &Rc<AddrSpace> {
        match &self.base {
            AddrSpacePtr::Spc(s) => s,
            _ => panic!("Address: dereferencing a null/sentinel space pointer (C++ UB)"),
        }
    }

    /// Get the number of bytes needed to encode the \e offset for this
    /// address.
    pub fn get_addr_size(&self) -> i32 {
        self.space().get_addr_size() as i32
    }

    /// Determine if data stored at this address is big endian encoded.
    pub fn is_big_endian(&self) -> bool {
        self.space().is_big_endian()
    }

    /// Write a short-hand or debug version of this address to a stream.
    pub fn print_raw(&self, s: &mut String) -> SlaResult<()> {
        match &self.base {
            AddrSpacePtr::Null => {
                s.push_str("invalid_addr");
                Ok(())
            }
            AddrSpacePtr::Spc(base) => base.print_raw(s, self.offset),
            // C++ only checks for null and would dereference the ~0 sentinel
            AddrSpacePtr::Max => {
                panic!("Address::printRaw on m_maximal sentinel (C++ UB)")
            }
        }
    }

    /// Read in the address from a string (console syntax; see
    /// `AddrSpace::read`).  Mutates the offset and returns any size
    /// associated with the parsed string.  The `manage` parameter replaces
    /// the C++ manager back-pointer.
    pub fn read(&mut self, s: &str, manage: &AddrSpaceManager) -> SlaResult<i32> {
        let mut sz: i32 = 0;
        let off = self.space().read(s, &mut sz, manage)?;
        self.offset = off;
        Ok(sz)
    }

    /// Get the address space, or `None` for the null/max sentinels (C++
    /// returns the raw — possibly sentinel — pointer; use
    /// [`Address::base_ptr`] to observe the sentinel states).
    pub fn get_space(&self) -> Option<&Rc<AddrSpace>> {
        match &self.base {
            AddrSpacePtr::Spc(s) => Some(s),
            _ => None,
        }
    }

    /// The raw space pointer including sentinel states.
    pub fn base_ptr(&self) -> &AddrSpacePtr {
        &self.base
    }

    /// Get the offset of the address as an integer.
    pub fn get_offset(&self) -> u64 {
        self.offset
    }

    /// Get the shortcut character for the address space.
    ///
    /// Each address has a shortcut character associated with it for use with
    /// the read and printRaw methods.
    pub fn get_shortcut(&self) -> char {
        self.space().get_shortcut()
    }

    /// Determine if \e op2 range contains \b this range.
    ///
    /// Return \b true if the range starting at \b this extending the given
    /// number of bytes is contained by the second given range.
    /// \param sz is the given number of bytes in \b this range
    /// \param op2 is the start of the second given range
    /// \param sz2 is the number of bytes in the second given range
    pub fn contained_by(&self, sz: i32, op2: &Address, sz2: i32) -> bool {
        if self.base != op2.base {
            return false;
        }
        if op2.offset > self.offset {
            return false;
        }
        // offset + (sz-1): the int4 (sz-1) sign-extends into the uintb sum
        let off1 = self.offset.wadd((sz - 1) as i64 as u64);
        let off2 = op2.offset.wadd((sz2 - 1) as i64 as u64);
        off2 >= off1
    }

    /// Determine if \e op2 is the least significant part of \e this.
    ///
    /// Return -1 if (\e op2,\e sz2) is not properly contained in
    /// (\e this,\e sz).  If it is contained, return the endian aware offset
    /// of (\e op2,\e sz2).  I.e. if the least significant byte of the \e op2
    /// range falls on the least significant byte of the \e this range,
    /// return 0.  If it intersects the second least significant, return 1,
    /// etc.  The -forceleft- toggle causes the check to be made against the
    /// left (lowest address) side of the container, regardless of the
    /// endianness.  I.e. it forces a little endian interpretation.
    pub fn justified_contain(&self, sz: i32, op2: &Address, sz2: i32, forceleft: bool) -> i32 {
        if self.base != op2.base {
            return -1;
        }
        if op2.offset < self.offset {
            return -1;
        }
        let off1 = self.offset.wadd((sz - 1) as i64 as u64);
        let off2 = op2.offset.wadd((sz2 - 1) as i64 as u64);
        if off2 > off1 {
            return -1;
        }
        if self.space().is_big_endian() && !forceleft {
            return off1.wsub(off2) as i32;
        }
        op2.offset.wsub(self.offset) as i32
    }

    /// Determine how \b this address falls in a given address range.
    ///
    /// If \e this + \e skip falls in the range \e op to \e op + \e size,
    /// then a non-negative integer is returned indicating where in the
    /// interval it falls. I.e. if \e this + \e skip == \e op, then 0 is
    /// returned. Otherwise -1 is returned.
    pub fn overlap(&self, skip: i32, op: &Address, size: i32) -> i32 {
        if self.base != op.base {
            return -1; // Must be in same address space to overlap
        }
        let base = self.space();
        if base.get_type() == spacetype::IPTR_CONSTANT {
            return -1; // Must not be constants
        }
        // offset + skip - op.offset with int4 skip sign-extending
        let dist = base.wrap_offset(self.offset.wadd(skip as i64 as u64).wsub(op.offset));
        // mixed comparison: uintb dist vs int4 size (sign-extended up)
        if dist >= size as i64 as u64 {
            return -1; // but must fall before op+size
        }
        dist as i32
    }

    /// Determine how \b this falls in a possible \e join space address range.
    ///
    /// This method is equivalent to Address::overlap, but a range in the
    /// \e join space can be considered overlapped with its constituent
    /// pieces.
    pub fn overlap_join(&self, skip: i32, op: &Address, size: i32) -> SlaResult<i32> {
        op.space().overlap_join(op.get_offset(), size, self.space(), self.offset, skip)
    }

    /// Does \e this form a contiguous range with \e loaddr.
    ///
    /// Does the location \e this, \e sz form a contiguous region to
    /// \e loaddr, \e losz, where \e this forms the most significant piece of
    /// the logical whole.
    pub fn is_contiguous(&self, sz: i32, loaddr: &Address, losz: i32) -> bool {
        if self.base != loaddr.base {
            return false;
        }
        let base = self.space();
        if base.is_big_endian() {
            let nextoff = base.wrap_offset(self.offset.wadd(sz as i64 as u64));
            if nextoff == loaddr.offset {
                return true;
            }
        } else {
            let nextoff = base.wrap_offset(loaddr.offset.wadd(losz as i64 as u64));
            if nextoff == self.offset {
                return true;
            }
        }
        false
    }

    /// Is this a \e constant \e value.
    ///
    /// All constant values are represented as an offset into the \e constant
    /// \e space.
    pub fn is_constant(&self) -> bool {
        self.space().get_type() == spacetype::IPTR_CONSTANT
    }

    /// Make sure there is a backing JoinRecord if \b this is in the \e join
    /// space.
    ///
    /// If \b this is (originally) a \e join address, reevaluate it in terms
    /// of its new \e offset and \e size, changing the space and offset if
    /// necessary.  The `manage` parameter replaces the C++
    /// `base->getManager()` back-pointer.
    /// \param size is the new size in bytes of the underlying object
    pub fn renormalize(&mut self, size: i32, manage: &AddrSpaceManager) -> SlaResult<()> {
        if self.space().get_type() == spacetype::IPTR_JOIN {
            manage.renormalize_join_address(self, size)?;
        }
        Ok(())
    }

    /// Is this a \e join \e value (a set of joined memory locations).
    pub fn is_join(&self) -> bool {
        self.space().get_type() == spacetype::IPTR_JOIN
    }

    /// Encode \b this to a stream.
    ///
    /// Save an \<addr\> element corresponding to this address.  The exact
    /// format is determined by the address space, but this generally has a
    /// \e space and an \e offset attribute.
    pub fn encode(&self, encoder: &mut dyn Encoder) -> SlaResult<()> {
        encoder.open_element(&ELEM_ADDR);
        match &self.base {
            AddrSpacePtr::Null => {}
            AddrSpacePtr::Spc(base) => base.encode_attributes(encoder, self.offset)?,
            // C++ only guards against null; the ~0 sentinel would be
            // dereferenced (UB)
            AddrSpacePtr::Max => panic!("Address::encode on m_maximal sentinel (C++ UB)"),
        }
        encoder.close_element(&ELEM_ADDR);
        Ok(())
    }

    /// Encode \b this and a size to a stream.
    ///
    /// The element will include an extra \e size attribute so that it can
    /// describe an entire memory range.
    pub fn encode_sized(&self, encoder: &mut dyn Encoder, size: i32) -> SlaResult<()> {
        encoder.open_element(&ELEM_ADDR);
        match &self.base {
            AddrSpacePtr::Null => {}
            AddrSpacePtr::Spc(base) => base.encode_attributes_sized(encoder, self.offset, size)?,
            AddrSpacePtr::Max => panic!("Address::encode on m_maximal sentinel (C++ UB)"),
        }
        encoder.close_element(&ELEM_ADDR);
        Ok(())
    }

    /// Decode an address from a stream.
    ///
    /// This is usually used to decode an address from an \b \<addr\>
    /// element, but any element can be used if it has the appropriate
    /// attributes
    ///    - \e space indicates the address space of the tag
    ///    - \e offset indicates the offset within the space
    ///
    /// The register-name form uses the manager's installed register lookup.
    /// The shared attribute scan also serves [`Self::decode_sized`].
    pub fn decode(decoder: &mut dyn Decoder) -> SlaResult<Address> {
        let (space, offset, _size) = decode_varnode_attributes(decoder)?;
        Ok(match space {
            Some(spc) => Address::new(spc, offset),
            None => Address::from_space_ptr(AddrSpacePtr::Null, offset),
        })
    }

    /// Decode an address and size from a stream.
    ///
    /// If a size is recovered it is returned alongside the address.
    pub fn decode_sized(decoder: &mut dyn Decoder) -> SlaResult<(Address, i32)> {
        let (space, offset, size) = decode_varnode_attributes(decoder)?;
        let addr = match space {
            Some(spc) => Address::new(spc, offset),
            None => Address::from_space_ptr(AddrSpacePtr::Null, offset),
        };
        // uint4 -> int4 conversion as in `size = var.size`
        Ok((addr, size as i32))
    }
}

/// The (space, offset, size) attribute scan of `VarnodeData::decode`
/// (pcoderaw.cc), inlined pending the kuna-num pcoderaw port.
fn decode_varnode_attributes(
    decoder: &mut dyn Decoder,
) -> SlaResult<(Option<Rc<AddrSpace>>, u64, u32)> {
    let elem_id = decoder.open_element()?;
    let mut space: Option<Rc<AddrSpace>> = None;
    let mut size: u32 = 0;
    let mut offset: u64 = 0;
    loop {
        let attrib_id = decoder.get_next_attribute_id()?;
        if attrib_id == 0 {
            break; // It's possible to have no attributes in an <addr/> tag
        }
        if attrib_id == ATTRIB_SPACE {
            let spc = decoder.read_space()?;
            decoder.rewind_attributes();
            offset = spc.decode_attributes(decoder, &mut size)?;
            space = Some(spc);
            break;
        } else if attrib_id == ATTRIB_NAME {
            // C++: getDefaultCodeSpace()->getTrans()->getRegister(readString())
            let lookup = decoder
                .get_addr_space_manager()
                .register_lookup()
                .cloned()
                .ok_or_else(crate::base::space::no_register_lookup_err)?;
            let point =
                lookup.get_register(&String::from_utf8_lossy(&decoder.read_string()?))?;
            space = point.space.clone();
            offset = point.offset;
            size = point.size;
            break;
        }
    }
    decoder.close_element(elem_id)?;
    Ok((space, offset, size))
}

impl PartialEq for Address {
    /// Check if two addresses are equal. I.e. if their address space and
    /// offset are the same.  (Space comparison is by pointer, as in C++;
    /// see the module docs for the one-manager consistency invariant.)
    fn eq(&self, op2: &Address) -> bool {
        self.base == op2.base && self.offset == op2.offset
    }
}
impl Eq for Address {}

impl Ord for Address {
    /// Do an ordering comparison of two addresses.  Addresses are sorted
    /// first on space, then on offset.  So two addresses in the same space
    /// compare naturally based on their offset, but addresses in different
    /// spaces also compare. Different spaces are ordered by their index.
    /// The null pointer sorts before everything and the ~0 sentinel after
    /// everything, exactly as in the C++ `operator<`/`operator<=` pair.
    fn cmp(&self, op2: &Address) -> Ordering {
        // C++ `if (base != op2.base)`: distinct pointers ...
        if self.base != op2.base {
            let rank = |b: &AddrSpacePtr| -> i32 {
                match b {
                    AddrSpacePtr::Null => 0,
                    AddrSpacePtr::Spc(_) => 1,
                    AddrSpacePtr::Max => 2,
                }
            };
            let (r1, r2) = (rank(&self.base), rank(&op2.base));
            if r1 != r2 {
                return r1.cmp(&r2);
            }
            if let (AddrSpacePtr::Spc(a), AddrSpacePtr::Spc(b)) = (&self.base, &op2.base) {
                let ord = a.get_index().cmp(&b.get_index());
                if ord != Ordering::Equal {
                    return ord;
                }
                // Distinct spaces sharing an index: C++ treats these as
                // equivalent under operator< (cannot happen within one
                // manager); fall through to the offset comparison so the
                // order stays total.
            }
        }
        self.offset.cmp(&op2.offset)
    }
}

impl PartialOrd for Address {
    fn partial_cmp(&self, op2: &Address) -> Option<Ordering> {
        Some(self.cmp(op2))
    }
}

/// Increment address by a number of bytes (C++ `operator+(int8)`).
///
/// The addition takes into account the \e size of the address space, and the
/// Address will wrap around if necessary.
impl core::ops::Add<i64> for &Address {
    type Output = Address;
    fn add(self, off: i64) -> Address {
        let base = self.space();
        Address::new(Rc::clone(base), base.wrap_offset(self.offset.wadd(off as u64)))
    }
}

/// Decrement address by a number of bytes (C++ `operator-(int8)`).
impl core::ops::Sub<i64> for &Address {
    type Output = Address;
    fn sub(self, off: i64) -> Address {
        let base = self.space();
        Address::new(Rc::clone(base), base.wrap_offset(self.offset.wsub(off as u64)))
    }
}

// ---------------------------------------------------------------------------
// SeqNum
// ---------------------------------------------------------------------------






// ---------------------------------------------------------------------------
// Range / RangeProperties / RangeList
// ---------------------------------------------------------------------------

/// \brief A contiguous range of bytes in some address space
#[derive(Debug, Clone)]
pub struct Range {
    /// Space containing range
    spc: Rc<AddrSpace>,
    /// Offset of first byte in \b this Range
    first: u64,
    /// Offset of last byte in \b this Range
    last: u64,
}

impl Range {
    /// \brief Construct a Range from offsets
    ///
    /// Offsets must expressed in \e bytes as opposed to addressable \e words
    /// \param s is the address space containing the range
    /// \param f is the offset of the first byte in the range
    /// \param l is the offset of the last byte in the range
    pub fn new(s: Rc<AddrSpace>, f: u64, l: u64) -> Range {
        Range { spc: s, first: f, last: l }
    }

    /// Construct range out of basic properties
    /// (C++ `Range(const RangeProperties &,const AddrSpaceManager *)`).
    pub fn from_properties(
        properties: &RangeProperties,
        manage: &AddrSpaceManager,
    ) -> SlaResult<Range> {
        if properties.is_register {
            // C++: getDefaultCodeSpace()->getTrans()->getRegister(spaceName)
            let lookup = manage
                .register_lookup()
                .cloned()
                .ok_or_else(crate::base::space::no_register_lookup_err)?;
            let point = lookup.get_register(&properties.space_name)?;
            let spc = point
                .space
                .clone()
                .expect("register Range with a null space pointer (C++ UB downstream)");
            let first = point.offset;
            // last = (first-1) + point.size: uintb wraparound arithmetic
            let last = first.wsub(1).wadd(u64::from(point.size));
            return Ok(Range { spc, first, last });
        }
        let spc = match manage.get_space_by_name(&properties.space_name) {
            Some(spc) => Rc::clone(spc),
            None => {
                return Err(SlaError::lowlevel(format!(
                    "Undefined space: {}",
                    properties.space_name
                )))
            }
        };
        // (The C++ has a second, unreachable null check here — "No address
        // space indicated in range tag" — not transcribed.)
        let first = properties.first;
        let mut last = properties.last;
        if !properties.seen_last {
            last = spc.get_highest();
        }
        if first > spc.get_highest() || last > spc.get_highest() || last < first {
            return Err(SlaError::lowlevel("Illegal range tag"));
        }
        Ok(Range { spc, first, last })
    }

    /// Get the address space containing \b this Range
    pub fn get_space(&self) -> &Rc<AddrSpace> {
        &self.spc
    }

    /// Get the offset of the first byte in \b this Range
    pub fn get_first(&self) -> u64 {
        self.first
    }

    /// Get the offset of the last byte in \b this Range
    pub fn get_last(&self) -> u64 {
        self.last
    }

    /// Get the address of the first byte
    pub fn get_first_addr(&self) -> Address {
        Address::new(Rc::clone(&self.spc), self.first)
    }

    /// Get the address of the last byte
    pub fn get_last_addr(&self) -> Address {
        Address::new(Rc::clone(&self.spc), self.last)
    }

    /// Get address of first byte after \b this.
    ///
    /// Get the last address +1, updating the space, or returning the
    /// extremal address if necessary.
    /// \param manage is used to fetch the next address space
    pub fn get_last_addr_open(&self, manage: &AddrSpaceManager) -> Address {
        let mut curspc = AddrSpacePtr::Spc(Rc::clone(&self.spc));
        let mut curlast = self.last;
        if curlast == self.spc.get_highest() {
            curspc = manage.get_next_space_in_order(&curspc);
            curlast = 0;
        } else {
            curlast += 1;
        }
        if let AddrSpacePtr::Null = curspc {
            return Address::new_extreme(mach_extreme::m_maximal);
        }
        // NOTE: curspc may be the ~0 sentinel here, exactly as in C++
        Address::from_space_ptr(curspc, curlast)
    }

    /// Determine if the address is in \b this Range
    pub fn contains(&self, addr: &Address) -> bool {
        // C++ compares the raw space pointers
        match addr.get_space() {
            Some(spc) if Rc::ptr_eq(&self.spc, spc) => {}
            _ => return false,
        }
        if self.first > addr.get_offset() {
            return false;
        }
        if self.last < addr.get_offset() {
            return false;
        }
        true
    }

    /// Print \b this Range to a stream.
    /// Output a description of this Range like:  ram: 7f-9c
    pub fn print_bounds(&self, s: &mut String) {
        s.push_str(self.spc.get_name());
        s.push_str(": ");
        s.push_str(&format!("{:x}-{:x}", self.first, self.last));
    }

    /// Encode \b this Range to a stream as a \<range> element.
    pub fn encode(&self, encoder: &mut dyn Encoder) {
        encoder.open_element(&ELEM_RANGE);
        encoder.write_space(&ATTRIB_SPACE, &self.spc);
        encoder.write_unsigned_integer(&ATTRIB_FIRST, self.first);
        encoder.write_unsigned_integer(&ATTRIB_LAST, self.last);
        encoder.close_element(&ELEM_RANGE);
    }

    /// Restore \b this from a stream.
    /// Reconstruct this object from a \<range> or \<register> element.
    /// (The C++ mutates a default-constructed Range; the Rust constructs.)
    pub fn decode(decoder: &mut dyn Decoder) -> SlaResult<Range> {
        let elem_id = decoder.open_element()?;
        if elem_id != ELEM_RANGE && elem_id != ELEM_REGISTER {
            return Err(SlaError::decoder("Expecting <range> or <register> element"));
        }
        let range = Self::decode_from_attributes(decoder)?;
        decoder.close_element(elem_id)?;
        Ok(range)
    }

    /// Read \b this from attributes on another element.
    /// Reconstruct from attributes that may not be part of a \<range>
    /// element.
    pub fn decode_from_attributes(decoder: &mut dyn Decoder) -> SlaResult<Range> {
        let mut spc: Option<Rc<AddrSpace>> = None;
        let mut seen_last = false;
        let mut first: u64 = 0;
        let mut last: u64 = 0;
        loop {
            let attrib_id = decoder.get_next_attribute_id()?;
            if attrib_id == 0 {
                break;
            }
            if attrib_id == ATTRIB_SPACE {
                spc = Some(decoder.read_space()?);
            } else if attrib_id == ATTRIB_FIRST {
                first = decoder.read_unsigned_integer()?;
            } else if attrib_id == ATTRIB_LAST {
                last = decoder.read_unsigned_integer()?;
                seen_last = true;
            } else if attrib_id == ATTRIB_NAME {
                // C++: getDefaultCodeSpace()->getTrans()->getRegister(readString())
                let lookup = decoder
                    .get_addr_space_manager()
                    .register_lookup()
                    .cloned()
                    .ok_or_else(crate::base::space::no_register_lookup_err)?;
                let point =
                    lookup.get_register(&String::from_utf8_lossy(&decoder.read_string()?))?;
                let spc = point
                    .space
                    .clone()
                    .expect("register Range with a null space pointer (C++ UB downstream)");
                let first = point.offset;
                // last = (first-1) + point.size: uintb wraparound arithmetic
                let last = first.wsub(1).wadd(u64::from(point.size));
                // There should be no (space,first,last) attributes
                return Ok(Range { spc, first, last });
            }
        }
        let spc = match spc {
            Some(spc) => spc,
            None => {
                return Err(SlaError::lowlevel("No address space indicated in range tag"))
            }
        };
        if !seen_last {
            last = spc.get_highest();
        }
        if first > spc.get_highest() || last > spc.get_highest() || last < first {
            return Err(SlaError::lowlevel("Illegal range tag"));
        }
        Ok(Range { spc, first, last })
    }
}

impl PartialEq for Range {
    /// Tree-equivalence under the C++ `std::set<Range>` comparator (space
    /// index and `first` only — `last` does not participate; C++ defines no
    /// `operator==` for Range).
    fn eq(&self, op2: &Range) -> bool {
        self.cmp(op2) == Ordering::Equal
    }
}
impl Eq for Range {}

impl Ord for Range {
    /// \brief Sorting operator for Ranges
    ///
    /// Compare based on address space, then the starting offset
    fn cmp(&self, op2: &Range) -> Ordering {
        if self.spc.get_index() != op2.spc.get_index() {
            return self.spc.get_index().cmp(&op2.spc.get_index());
        }
        self.first.cmp(&op2.first)
    }
}

impl PartialOrd for Range {
    fn partial_cmp(&self, op2: &Range) -> Option<Ordering> {
        Some(self.cmp(op2))
    }
}

/// \brief A partially parsed description of a Range
///
/// Class that allows \<range> tags to be parsed, when the address space
/// doesn't yet exist
#[derive(Debug, Clone, Default)]
pub struct RangeProperties {
    /// Name of the address space containing the range
    space_name: String,
    /// Offset of first byte in the Range
    first: u64,
    /// Offset of last byte in the Range
    last: u64,
    /// Range is specified as a register name
    is_register: bool,
    /// End of the range is actively specified
    seen_last: bool,
}

impl RangeProperties {
    /// Construct with default values (C++ `RangeProperties(void)`)
    pub fn new() -> Self {
        Self::default()
    }

    /// Decode \b this from a stream
    pub fn decode(&mut self, decoder: &mut dyn Decoder) -> SlaResult<()> {
        let elem_id = decoder.open_element()?;
        if elem_id != ELEM_RANGE && elem_id != ELEM_REGISTER {
            return Err(SlaError::decoder("Expecting <range> or <register> element"));
        }
        loop {
            let attrib_id = decoder.get_next_attribute_id()?;
            if attrib_id == 0 {
                break;
            }
            if attrib_id == ATTRIB_SPACE {
                self.space_name = String::from_utf8_lossy(&decoder.read_string()?).into_owned();
            } else if attrib_id == ATTRIB_FIRST {
                self.first = decoder.read_unsigned_integer()?;
            } else if attrib_id == ATTRIB_LAST {
                self.last = decoder.read_unsigned_integer()?;
                self.seen_last = true;
            } else if attrib_id == ATTRIB_NAME {
                self.space_name = String::from_utf8_lossy(&decoder.read_string()?).into_owned();
                self.is_register = true;
            }
        }
        decoder.close_element(elem_id)
    }
}



// ---------------------------------------------------------------------------
// BitRange
// ---------------------------------------------------------------------------




// ---------------------------------------------------------------------------
// calc_mask and the other helper functions
// ---------------------------------------------------------------------------

/// Precalculated masks indexed by size (the non-UINTB4 table)
#[allow(non_upper_case_globals)]
pub const uintbmasks: [u64; 9] = [
    0,
    0xff,
    0xffff,
    0xffffff,
    0xffffffff,
    0xffffffffff,
    0xffffffffffff,
    0xffffffffffffff,
    0xffffffffffffffff,
];

/// Calculate a mask for a given byte size.
/// \param size is the desired size in bytes
/// \return a value appropriate for masking off the first \e size bytes
pub fn calc_mask(size: i32) -> u64 {
    // `((uint4)size) < 8 ? size : 8`: a negative size converts to a huge
    // uint4 and clamps to index 8
    uintbmasks[if (size as u32) < 8 { size as usize } else { 8 }]
}







/// \brief Sign extend above given bit
///
/// Sign extend \b val starting at \b bit
/// \param val is the value to be sign-extended
/// \param bit is the index of the bit to extend from (0=least significant bit)
pub fn sign_extend(val: i64, bit: i32) -> i64 {
    let sa = 64 - (bit + 1);
    val.wshl(sa as u32).wshr(sa as u32)
}

/// \brief Clear all bits above given bit
///
/// Zero extend \b val starting at \b bit
/// \param val is the value to be zero extended
/// \param bit is the index of the bit to extend from (0=least significant bit)
pub fn zero_extend(val: i64, bit: i32) -> i64 {
    let sa = 64 - (bit + 1);
    ((val as u64).wshl(sa as u32).wshr(sa as u32)) as i64
}





/// Swap bytes in the given value (C++ `void byte_swap(intb &,int4)`).
/// Swap the least significant \b size bytes in \b val.
pub fn byte_swap_inplace(val: &mut i64, mut size: i32) {
    let mut res: i64 = 0;
    while size > 0 {
        res = res.wshl(8);
        res |= *val & 0xff;
        *val >>= 8; // arithmetic shift, as in C++
        size -= 1;
    }
    *val = res;
}








// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

