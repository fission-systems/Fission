// Modified for Fission from kuna's decompiler/crates/kuna-num/src/pcoderaw.rs (Apache-2.0, kuna c6cf22c45f5eb608808e71d6f1e85ff59d243cfe); see the crate README.md.
//! Raw varnode and p-code operation storage, from
//! `decompiler/cpp/pcoderaw.{hh,cc}`.
//!
//! [`VarnodeData`] holds an optional shared address space, offset and size.
//! Space equality uses `Rc` identity. Address-space constants store a manager
//! index in the offset and resolve through [`AddrSpaceManager`].
//!
//! [`PcodeOpRaw`] owns its varnode values and shares its [`OpBehavior`] through
//! `Rc`. Named-register decoding uses the manager's installed register lookup;
//! it returns an error when no lookup is installed.

use std::cmp::Ordering;
use std::rc::Rc;

use crate::base::address::{AddrSpacePtr, Address};
use crate::base::error::SlaResult;
use crate::base::marshal::{AttributeId, Decoder, ElementId, ATTRIB_NAME, ATTRIB_SPACE};
use crate::base::space::{AddrSpace, AddrSpaceManager};
use crate::base::types::Wrap;

// Translation IDs shared with the SLEIGH layer; values are fixed by the wire format.

/// Marshaling attribute "code" (translate.cc: `AttributeId ATTRIB_CODE =
/// AttributeId("code",43)`)
pub const ATTRIB_CODE: AttributeId = AttributeId::new("code", 43);
/// Marshaling element \<spaceid\> (translate.cc: `ElementId ELEM_SPACEID =
/// ElementId("spaceid",30)`)
pub const ELEM_SPACEID: ElementId = ElementId::new("spaceid", 30);

/// \brief Data defining a specific memory location
///
/// Within the decompiler's model of a processor, any register,
/// memory location, or other variable can always be represented
/// as an address space, an offset within the space, and the
/// size of the sequence of bytes.  This is more commonly referred
/// to as a Varnode, but this is a bare-bones container
/// for the data that doesn't have the cached attributes and
/// the dataflow links of the Varnode within its syntax tree.
#[derive(Debug, Clone, Default)]
pub struct VarnodeData {
    /// The address space (C++ `AddrSpace *`; `None` is the null pointer)
    pub space: Option<Rc<AddrSpace>>,
    /// The offset within the space
    pub offset: u64,
    /// The number of bytes in the location
    pub size: u32,
}

/// C++ raw-pointer equality on the space fields (null == null).
fn space_ptr_eq(a: &Option<Rc<AddrSpace>>, b: &Option<Rc<AddrSpace>>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => Rc::ptr_eq(a, b),
        (None, None) => true,
        _ => false,
    }
}

impl PartialEq for VarnodeData {
    /// Compare VarnodeData for equality. The space, offset, and size
    /// must all be exactly equal
    /// \param op2 is the object being compared to
    /// \return true if \e this is equal to \e op2
    fn eq(&self, op2: &VarnodeData) -> bool {
        if !space_ptr_eq(&self.space, &op2.space) {
            return false;
        }
        if self.offset != op2.offset {
            return false;
        }
        self.size == op2.size
    }
}
impl Eq for VarnodeData {}

impl Ord for VarnodeData {
    /// An ordering for VarnodeData (C++ `operator<`).
    ///
    /// VarnodeData can be sorted in terms of the space its in
    /// (the space's \e index), the offset within the space,
    /// and finally by descending size.
    fn cmp(&self, op2: &VarnodeData) -> Ordering {
        // C++ `if (space != op2.space)` is a pointer compare; distinct
        // spaces order by their index.  Dereferencing a null space here is
        // C++ UB -> panic (ADR 0004).
        if !space_ptr_eq(&self.space, &op2.space) {
            let ind1 = self
                .space
                .as_ref()
                .expect("VarnodeData::cmp: null space pointer (C++ UB)")
                .get_index();
            let ind2 = op2
                .space
                .as_ref()
                .expect("VarnodeData::cmp: null space pointer (C++ UB)")
                .get_index();
            if ind1 != ind2 {
                return ind1.cmp(&ind2);
            }
            // Distinct space objects sharing an index cannot happen within
            // one manager; fall through so the order stays total.
        }
        if self.offset != op2.offset {
            return self.offset.cmp(&op2.offset);
        }
        op2.size.cmp(&self.size) // BIG sizes come first
    }
}

impl PartialOrd for VarnodeData {
    fn partial_cmp(&self, op2: &VarnodeData) -> Option<Ordering> {
        Some(self.cmp(op2))
    }
}

impl VarnodeData {
    /// Get the location of the varnode as an address.
    ///
    /// This is a convenience function to construct a full Address from the
    /// VarnodeData's address space and offset
    /// \return the address of the varnode
    pub fn get_addr(&self) -> Address {
        match &self.space {
            Some(spc) => Address::new(Rc::clone(spc), self.offset),
            // C++ would construct an Address with a null space pointer
            None => Address::from_space_ptr(AddrSpacePtr::Null, self.offset),
        }
    }

    /// Treat \b this as a constant and recover encoded address space.
    ///
    /// C++ reinterprets `offset` as a raw `AddrSpace *`
    /// (`(AddrSpace *)(uintp)offset`); the port stores the space's manager
    /// index in `offset` instead (see module docs and `PcodeOpRaw::decode`),
    /// so recovery goes through the manager the C++ pointer implied.
    /// \return the encoded AddrSpace
    pub fn get_space_from_const(&self, manage: &AddrSpaceManager) -> Option<Rc<AddrSpace>> {
        manage.get_space(self.offset as i32).cloned() // cast: stored manager index (see decode)
    }

    /// Recover this object from a stream.
    ///
    /// Build this VarnodeData from an \<addr\>, \<register\>, or \<varnode\>
    /// element.
    /// \param decoder is the stream decoder
    pub fn decode(&mut self, decoder: &mut dyn Decoder) -> SlaResult<()> {
        let elem_id = decoder.open_element()?;
        self.decode_from_attributes(decoder)?;
        decoder.close_element(elem_id)
    }

    /// Recover \b this object from attributes of the current open element.
    ///
    /// Collect attributes for the VarnodeData possibly from amidst other
    /// attributes
    /// \param decoder is the stream decoder
    pub fn decode_from_attributes(&mut self, decoder: &mut dyn Decoder) -> SlaResult<()> {
        self.space = None;
        self.size = 0;
        loop {
            let attrib_id = decoder.get_next_attribute_id()?;
            if attrib_id == 0 {
                break; // Its possible to have no attributes in an <addr/> tag
            }
            if attrib_id == ATTRIB_SPACE.get_id() {
                let spc = decoder.read_space()?;
                decoder.rewind_attributes();
                self.offset = spc.decode_attributes(decoder, &mut self.size)?;
                self.space = Some(spc);
                break;
            } else if attrib_id == ATTRIB_NAME.get_id() {
                let lookup = decoder
                    .get_addr_space_manager()
                    .register_lookup()
                    .cloned()
                    .ok_or_else(crate::base::space::no_register_lookup_err)?;
                let point =
                    lookup.get_register(&String::from_utf8_lossy(&decoder.read_string()?))?;
                self.space = point.space;
                self.offset = point.offset;
                self.size = point.size;
                break;
            }
        }
        Ok(())
    }

    /// Does \b this contain another given VarnodeData.
    ///
    /// Return \b true, if \b this, as an address range, contains the other
    /// address range
    /// \param op2 is the other VarnodeData to test for containment
    /// \return \b true if \b this contains the other
    pub fn contains(&self, op2: &VarnodeData) -> bool {
        if !space_ptr_eq(&self.space, &op2.space) {
            return false;
        }
        if op2.offset < self.offset {
            return false;
        }
        // C++ `offset + (size-1)`: size-1 wraps in uint4 (size 0 ->
        // 0xffffffff), zero-extends to uintb, and the add wraps mod 2^64
        if self.offset.wadd(u64::from(self.size.wsub(1)))
            < op2.offset.wadd(u64::from(op2.size.wsub(1)))
        {
            return false;
        }
        true
    }

    /// Is \b this contiguous (as the most significant piece) with the given
    /// VarnodeData.
    ///
    /// If \b this and \b lo form a contiguous range of bytes, where \b this
    /// makes up the most significant bytes and \b lo makes up the least
    /// significant bytes, return \b true.
    /// \param lo is the given VarnodeData to compare with
    /// \return \b true if the two byte ranges are contiguous and in order
    pub fn is_contiguous(&self, lo: &VarnodeData) -> bool {
        if !space_ptr_eq(&self.space, &lo.space) {
            return false;
        }
        // C++ dereferences the space pointer below: null is UB -> panic
        let space = self
            .space
            .as_ref()
            .expect("VarnodeData::is_contiguous: null space pointer (C++ UB)");
        if space.is_big_endian() {
            let nextoff = space.wrap_offset(self.offset.wadd(u64::from(self.size)));
            if nextoff == lo.offset {
                return true;
            }
        } else {
            let nextoff = space.wrap_offset(lo.offset.wadd(u64::from(lo.size)));
            if nextoff == self.offset {
                return true;
            }
        }
        false
    }
}
