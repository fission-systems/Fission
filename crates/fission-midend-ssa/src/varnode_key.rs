//! A hashable identity for a p-code [`Varnode`]: its space, offset and size,
//! and its value when it is a constant.

use fission_pcode_ir::Varnode;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VarnodeKey {
    pub space_id: u64,
    pub offset: u64,
    pub size: u32,
    pub is_constant: bool,
    pub constant_val: i64,
}

impl From<&Varnode> for VarnodeKey {
    fn from(value: &Varnode) -> Self {
        Self {
            space_id: value.space_id,
            offset: value.offset,
            size: value.size,
            is_constant: value.is_constant,
            constant_val: value.constant_val,
        }
    }
}
