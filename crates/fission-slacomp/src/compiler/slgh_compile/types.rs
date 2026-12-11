//! Compiler-only helper structs and the tagged semantic-value arena.

use super::*;

// ---------------------------------------------------------------------------
// Compiler-only helper structs (slgh_compile.hh:42-246)
// ---------------------------------------------------------------------------

/// P-code grammar values (`SLEIGHSTYPE`) held in one tagged arena and
/// referenced by the parser's `u32` handles.
#[derive(Debug)]
pub(super) enum RtlValue {
    /// `VarnodeTpl *` (varnode/jumpdest/intvn/lhsvarnode/exportvarnode).
    Varnode(VarnodeTpl),
    /// `ExprTree *` (`expr`).
    Expr(ExprTree),
    /// `vector<OpTpl *> *` (`statement`).
    OpList(Vec<OpTpl>),
    /// `StarQuality *` (`sizedstar`).
    Star(StarQuality),
    /// `ConstructTpl *` (an in-progress p-code section).
    Section(ConstructTpl),
    /// `SectionVector *` (`standaloneSection`/named sections).
    SecVec(SectionVector),
}

/// A named p-code section paired with its symbol scope (`RtlPair`,
/// slgh_compile.hh:42-47).
#[derive(Clone, Copy, Default, Debug)]
pub struct RtlPair {
    /// Section handle in the compiler's parser arena (or `None`).
    pub section: Option<u32>,
    /// Symbol scope id associated with the section (or `None`).
    pub scope: Option<u32>,
}

/// Main and named p-code sections for one constructor (`SectionVector`,
/// slgh_compile.hh:58-72).
#[derive(Default, Debug)]
pub struct SectionVector {
    /// Index of the section currently being parsed (`nextindex`).
    pub nextindex: i32,
    /// The main section (`main`).
    pub main: RtlPair,
    /// Named sections, by index (`named`).
    pub named: Vec<RtlPair>,
}

impl SectionVector {
    /// `SectionVector::SectionVector` (slgh_compile.cc:34).
    pub fn new(rtl: u32, scope: Option<u32>) -> SectionVector {
        SectionVector {
            nextindex: -1,
            main: RtlPair {
                section: Some(rtl),
                scope,
            },
            named: Vec::new(),
        }
    }
    /// `SectionVector::getMaxId` (slgh_compile.hh:70).
    pub fn get_max_id(&self) -> i32 {
        self.named.len() as i32
    }
    /// `SectionVector::setNextIndex` (slgh_compile.hh:69).
    pub fn set_next_index(&mut self, i: i32) {
        self.nextindex = i;
    }
    /// `SectionVector::getMainPair` (slgh_compile.hh).
    pub fn get_main_pair(&self) -> RtlPair {
        self.main
    }
    /// `SectionVector::getNamedPair(int4 i)` (slgh_compile.hh).
    pub fn get_named_pair(&self, i: i32) -> RtlPair {
        self.named[i as usize]
    }
    /// `SectionVector::releaseMainSection` (slgh_compile.cc:55): take the main
    /// section id, leaving `None`.
    pub fn release_main_section(&mut self) -> Option<u32> {
        self.main.section.take()
    }
    /// `SectionVector::releaseNamedSection(int4 index)` (slgh_compile.cc:65).
    pub fn release_named_section(&mut self, index: i32) -> Option<u32> {
        self.named[index as usize].section.take()
    }
    /// `SectionVector::append(ConstructTpl *rtl,SymbolScope *scope)`
    /// (slgh_compile.cc:76): grow `named` to fit `nextindex`, store the pair.
    pub fn append(&mut self, rtl: u32, scope: Option<u32>) {
        while (self.named.len() as i64) <= i64::from(self.nextindex) {
            self.named.push(RtlPair::default());
        }
        self.named[self.nextindex as usize] = RtlPair {
            section: Some(rtl),
            scope,
        };
    }
}

/// Address-space type, as parsed (`SpaceQuality::{ramtype,registertype}`,
/// slgh_compile.hh:80-83).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SpaceType {
    /// Normal indexed memory (`ramtype`).
    Ram,
    /// Register space (`registertype`).
    Register,
}

/// Parsed qualities of an address space prior to allocation (`SpaceQuality`,
/// slgh_compile.hh:78-90).
pub struct SpaceQuality {
    pub name: Vec<u8>,
    pub kind: SpaceType,
    pub size: u32,
    pub wordsize: u32,
    pub isdefault: bool,
}

impl SpaceQuality {
    /// `SpaceQuality::SpaceQuality` (slgh_compile.cc:87).
    pub fn new(nm: &[u8]) -> SpaceQuality {
        SpaceQuality {
            name: nm.to_vec(),
            kind: SpaceType::Ram,
            size: 0,
            wordsize: 1,
            isdefault: false,
        }
    }
}

/// Parsed qualities of a token/context field prior to allocation (`FieldQuality`,
/// slgh_compile.hh:97-105).
pub struct FieldQuality {
    pub name: Vec<u8>,
    pub low: u32,
    pub high: u32,
    pub signext: bool,
    pub flow: bool,
    pub hex: bool,
}

impl FieldQuality {
    /// `FieldQuality::FieldQuality` (slgh_compile.cc:102).
    pub fn new(nm: &[u8], l: u64, h: u64) -> FieldQuality {
        FieldQuality {
            name: nm.to_vec(),
            low: l as u32,
            high: h as u32,
            signext: false,
            flow: true,
            hex: true,
        }
    }

    /// Build from the parser's [`FieldQual`].
    pub(super) fn from_qual(q: FieldQual) -> FieldQuality {
        FieldQuality {
            name: q.name,
            low: q.low as u32,
            high: q.high as u32,
            signext: q.signext,
            flow: q.flow,
            hex: q.hex,
        }
    }
}

/// Header info applied across a `with` block (`WithBlock`, slgh_compile.hh:112-123).
#[derive(Default)]
pub struct WithBlock {
    /// Subtable each Constructor attaches to (`ss`), or `None` for the root table.
    pub ss: Option<SymbolId>,
    /// Pattern to prepend to each Constructor (`pateq`), an `EqId`, or `None`.
    pub pateq: Option<u32>,
    /// Context changes to associate with each Constructor (`contvec`).
    pub contvec: Vec<ContextChange>,
}

/// A context field's storage + qualities prior to layout (`FieldContext`,
/// slgh_compile.hh:241-246).  Sorts by least-significant-bit boundary.
pub struct FieldContext {
    /// Varnode symbol id backing the field's physical storage (`sym`).
    pub sym: SymbolId,
    /// The parsed field qualities (`qual`).
    pub qual: FieldQuality,
}
