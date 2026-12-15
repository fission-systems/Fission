//! Free helper items: comparison/binary kinds, path helpers, crossbuild unique shifting, opcode mapping.

use super::*;

#[derive(Clone, Copy)]
pub(super) enum CmpKind {
    Equal,
    NotEqual,
    Less,
    LessEqual,
    Greater,
    GreaterEqual,
}

#[derive(Clone, Copy)]
pub(super) enum BinKind {
    Plus,
    Sub,
    Mult,
    LeftShift,
    RightShift,
    And,
    Or,
    Xor,
    Div,
}

// ===========================================================================
// Path/file helpers (FileManage::splitPath / isAbsolutePath)
// ===========================================================================

/// C++ `FileManage::splitPath(full, path, base)`.
pub(super) fn split_path(full: &[u8]) -> (Vec<u8>, Vec<u8>) {
    match full.iter().rposition(|&c| c == b'/') {
        Some(pos) => (full[..=pos].to_vec(), full[pos + 1..].to_vec()),
        None => (Vec::new(), full.to_vec()),
    }
}

/// C++ `FileManage::isAbsolutePath`.
pub(super) fn is_absolute_path(p: &[u8]) -> bool {
    p.first() == Some(&b'/')
}

/// Normalize a source path lexically for active-include cycle checks. This
/// intentionally does not resolve symlinks, since a caller-supplied
/// `SourceReader` may serve virtual paths that do not exist on the host.
pub(super) fn normalize_source_path(path: &[u8]) -> Vec<u8> {
    use std::path::{Component, Path, PathBuf};

    let path = String::from_utf8_lossy(path);
    let input = Path::new(path.as_ref());
    let mut normalized = PathBuf::new();
    for component in input.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if normalized.file_name().is_some() {
                    normalized.pop();
                } else if !normalized.is_absolute() {
                    normalized.push(component.as_os_str());
                }
            }
            Component::Prefix(_) | Component::RootDir | Component::Normal(_) => {
                normalized.push(component.as_os_str());
            }
        }
    }
    normalized.to_string_lossy().as_bytes().to_vec()
}

// ===========================================================================
// CompilerHost callbacks for SleighPcode and MacroBuilder
// ===========================================================================

/// C++ `UNIQUE_CROSSBUILD_POSITION` / `UNIQUE_CROSSBUILD_NUMBITS`
/// (slgh_compile.cc): the bit field carved out of the unique-space offset for
/// the run-time crossbuild collision avoidance.
pub(super) const UNIQUE_CROSSBUILD_POSITION: u32 = 8;
pub(super) const UNIQUE_CROSSBUILD_NUMBITS: u32 = 8;

/// C++ `SleighCompile::insertCrossBuildRegion(uintb addr)` (slgh_compile.cc:3566).
pub(super) fn insert_cross_build_region(addr: u64) -> u64 {
    let upperbits = (addr >> UNIQUE_CROSSBUILD_POSITION)
        << (UNIQUE_CROSSBUILD_POSITION + UNIQUE_CROSSBUILD_NUMBITS);
    let lowerbits =
        (addr << (64 - UNIQUE_CROSSBUILD_POSITION)) >> (64 - UNIQUE_CROSSBUILD_POSITION);
    upperbits | lowerbits
}

/// C++ `SleighCompile::shiftUniqueVn(VarnodeTpl *vn)` (slgh_compile.cc:3577).
pub(super) fn shift_unique_vn(vn: &mut VarnodeTpl) {
    if vn.get_space().is_unique_space() && vn.get_offset().get_type() == ConstType::Real {
        let val = insert_cross_build_region(vn.get_offset().get_real());
        vn.set_offset(val);
    }
}

/// C++ `SleighCompile::shiftUniqueOp(OpTpl *op)` (slgh_compile.cc:3589).
pub(super) fn shift_unique_op(op: &mut OpTpl) {
    if let Some(outvn) = op.get_out_mut() {
        shift_unique_vn(outvn);
    }
    for i in 0..op.num_input() {
        shift_unique_vn(op.get_in_mut(i));
    }
}

/// C++ `SleighCompile::shiftUniqueHandle(HandleTpl *hand)` (slgh_compile.cc:3602).
pub(super) fn shift_unique_handle(hand: &mut HandleTpl) {
    if hand.get_space().is_unique_space()
        && hand.get_ptr_space().get_type() == ConstType::Real
        && hand.get_ptr_offset().get_type() == ConstType::Real
    {
        let val = insert_cross_build_region(hand.get_ptr_offset().get_real());
        hand.set_ptr_offset(val);
    } else if hand.get_ptr_space().is_unique_space()
        && hand.get_ptr_offset().get_type() == ConstType::Real
    {
        let val = insert_cross_build_region(hand.get_ptr_offset().get_real());
        hand.set_ptr_offset(val);
    }
    if hand.get_temp_space().is_unique_space()
        && hand.get_temp_offset().get_type() == ConstType::Real
    {
        let val = insert_cross_build_region(hand.get_temp_offset().get_real());
        hand.set_temp_offset(val);
    }
}

/// C++ `SleighCompile::shiftUniqueConstruct(ConstructTpl *tpl)` (slgh_compile.cc:3624).
pub(super) fn shift_unique_construct(tpl: &mut ConstructTpl) {
    if let Some(result) = tpl.get_result_mut() {
        shift_unique_handle(result);
    }
    for op in tpl.get_opvec_mut().iter_mut() {
        shift_unique_op(op);
    }
}

/// C++ `SleighCompile::findSize(const ConstTpl &offset,const ConstructTpl *ct)`
/// (slgh_compile.cc:3512): find a local temporary varnode with the given offset,
/// returning a copy of its size const.
pub(super) fn find_size(offset: &ConstTpl, ct: &ConstructTpl) -> Option<ConstTpl> {
    for op in ct.get_opvec() {
        if let Some(vn) = op.get_out() {
            if vn.is_local_temp() && vn.get_offset() == offset {
                return Some(vn.get_size().clone());
            }
        }
        for j in 0..op.num_input() {
            let vn = op.get_in(j);
            if vn.is_local_temp() && vn.get_offset() == offset {
                return Some(vn.get_size().clone());
            }
        }
    }
    None
}

/// C++ `contextMod` test: does the expression use `inst_next` (EndInstructionValue)
/// or `inst_next2` (Next2InstructionValue)?
pub(super) fn pattern_expression_uses_end_or_next2(pe: &PatternExpression) -> bool {
    let mut list: Vec<&PatternValue> = Vec::new();
    pe.list_values(&mut list);
    list.iter().any(|v| {
        matches!(
            v,
            PatternValue::EndInstructionValue(_) | PatternValue::Next2InstructionValue(_)
        )
    })
}

/// Map a parser-level [`PcodeOpc`] to the `kuna_num` [`OpCode`] the
/// `PcodeCompile` builders expect (the C++ `CPUI_*` constant the bison action
/// passes to `pcode.createOp`).
pub(super) fn pcode_opc_to_opcode(opc: PcodeOpc) -> OpCode {
    use OpCode::*;
    use PcodeOpc as P;
    match opc {
        P::IntAdd => CPUI_INT_ADD,
        P::IntSub => CPUI_INT_SUB,
        P::IntEqual => CPUI_INT_EQUAL,
        P::IntNotEqual => CPUI_INT_NOTEQUAL,
        P::IntLess => CPUI_INT_LESS,
        P::IntLessEqual => CPUI_INT_LESSEQUAL,
        P::IntSless => CPUI_INT_SLESS,
        P::IntSlessEqual => CPUI_INT_SLESSEQUAL,
        P::Int2Comp => CPUI_INT_2COMP,
        P::IntNegate => CPUI_INT_NEGATE,
        P::IntXor => CPUI_INT_XOR,
        P::IntAnd => CPUI_INT_AND,
        P::IntOr => CPUI_INT_OR,
        P::IntLeft => CPUI_INT_LEFT,
        P::IntRight => CPUI_INT_RIGHT,
        P::IntSright => CPUI_INT_SRIGHT,
        P::IntMult => CPUI_INT_MULT,
        P::IntDiv => CPUI_INT_DIV,
        P::IntSdiv => CPUI_INT_SDIV,
        P::IntRem => CPUI_INT_REM,
        P::IntSrem => CPUI_INT_SREM,
        P::BoolNegate => CPUI_BOOL_NEGATE,
        P::BoolXor => CPUI_BOOL_XOR,
        P::BoolAnd => CPUI_BOOL_AND,
        P::BoolOr => CPUI_BOOL_OR,
        P::FloatEqual => CPUI_FLOAT_EQUAL,
        P::FloatNotEqual => CPUI_FLOAT_NOTEQUAL,
        P::FloatLess => CPUI_FLOAT_LESS,
        P::FloatLessEqual => CPUI_FLOAT_LESSEQUAL,
        P::FloatAdd => CPUI_FLOAT_ADD,
        P::FloatSub => CPUI_FLOAT_SUB,
        P::FloatMult => CPUI_FLOAT_MULT,
        P::FloatDiv => CPUI_FLOAT_DIV,
        P::FloatNeg => CPUI_FLOAT_NEG,
        P::FloatAbs => CPUI_FLOAT_ABS,
        P::FloatSqrt => CPUI_FLOAT_SQRT,
        P::IntSext => CPUI_INT_SEXT,
        P::IntZext => CPUI_INT_ZEXT,
        P::IntCarry => CPUI_INT_CARRY,
        P::IntScarry => CPUI_INT_SCARRY,
        P::IntSborrow => CPUI_INT_SBORROW,
        P::FloatFloat2Float => CPUI_FLOAT_FLOAT2FLOAT,
        P::FloatInt2Float => CPUI_FLOAT_INT2FLOAT,
        P::FloatNan => CPUI_FLOAT_NAN,
        P::FloatTrunc => CPUI_FLOAT_TRUNC,
        P::FloatCeil => CPUI_FLOAT_CEIL,
        P::FloatFloor => CPUI_FLOAT_FLOOR,
        P::FloatRound => CPUI_FLOAT_ROUND,
        P::New => CPUI_NEW,
        P::Popcount => CPUI_POPCOUNT,
        P::Lzcount => CPUI_LZCOUNT,
        P::Subpiece => CPUI_SUBPIECE,
        P::Cpoolref => CPUI_CPOOLREF,
        P::Branch => CPUI_BRANCH,
        P::Cbranch => CPUI_CBRANCH,
        P::BranchInd => CPUI_BRANCHIND,
        P::Call => CPUI_CALL,
        P::CallInd => CPUI_CALLIND,
        P::Return => CPUI_RETURN,
    }
}
