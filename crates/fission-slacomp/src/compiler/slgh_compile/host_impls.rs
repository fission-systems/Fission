//! Compiler host, p-code compile and scanner host trait impls for `SleighCompile`.

use super::*;

impl CompilerHost for SleighCompile {
    fn get_unique_addr(&mut self) -> u32 {
        SleighCompile::get_unique_addr(self)
    }
    fn get_unique_space(&self) -> Rc<AddrSpace> {
        self.get_unique_space_rc()
    }
    fn get_constant_space(&self) -> Rc<AddrSpace> {
        self.get_constant_space_rc()
    }
    fn get_location(&self, symbol_name: &[u8]) -> Option<Location> {
        let id = self.base.symtab().find_symbol(symbol_name)?.get_id();
        self.symbol_loc.get(&id).cloned()
    }
    fn add_symbol(&mut self, sym: PcodeCompileSymbol) {
        // C++ `SleighCompile::addSymbol(SleighSymbol *)` (cc:2355): just
        // `symtab.addSymbol(sym)`.  `newOutput`/`newLocalDefinition` hand us a
        // VarnodeSymbol (the `Sleigh` variant).  The `Label` variant is never
        // produced here — the driver builds branch labels as `LabelTableSymbol`s
        // directly in `pcode_define_label` (see below), so `define_label`'s
        // `Rc<LabelSymbol>` path is unused by the compiler.
        match sym {
            PcodeCompileSymbol::Sleigh(boxed) => {
                self.add_sleigh_symbol(*boxed);
            }
            PcodeCompileSymbol::Label(_) => {
                // Not reached in the compiler path.
            }
        }
    }
    fn report_error(&mut self, loc: Option<&Location>, msg: &str) {
        self.report_error_loc(loc, msg);
    }
    fn report_warning(&mut self, loc: Option<&Location>, msg: &str) {
        self.report_warning_loc(loc, msg);
    }
}

// ===========================================================================
// P-code builders use the driver's symbol and space state. Temporary allocation
// uses SleighBase; label counts and local-name policy use SleighPcode.
// ===========================================================================

impl PcodeCompile for SleighCompile {
    fn get_default_space(&self) -> Option<Rc<AddrSpace>> {
        self.default_space
            .clone()
            .or_else(|| self.base.default_code_space())
    }
    fn get_constant_space(&self) -> Option<Rc<AddrSpace>> {
        self.constant_space
            .clone()
            .or_else(|| self.base.constant_space())
    }
    fn get_unique_space(&self) -> Option<Rc<AddrSpace>> {
        self.unique_space
            .clone()
            .or_else(|| self.base.unique_space())
    }
    fn is_enforce_local_key(&self) -> bool {
        self.pcode.enforce_local_key
    }
    fn allocate_temp(&mut self) -> u32 {
        self.get_unique_addr()
    }
    fn add_symbol(&mut self, sym: PcodeCompileSymbol) {
        <Self as CompilerHost>::add_symbol(self, sym);
    }
    fn get_location(&self, symbol_name: &[u8]) -> Option<Location> {
        <Self as CompilerHost>::get_location(self, symbol_name)
    }
    fn report_error(&mut self, loc: Option<&Location>, msg: &str) {
        self.report_error_loc(loc, msg);
    }
}

// ===========================================================================
// ScannerHost and ParserActions implementations
// ===========================================================================

impl ScannerHost for SleighCompile {
    fn next_line(&mut self) {
        SleighCompile::next_line(self)
    }
    fn source_depth(&self) -> usize {
        self.lineno.len()
    }
    fn end_directive(&mut self, depth: usize) {
        if self.scanner_error.is_some() {
            self.filename.truncate(depth);
            self.relpath.truncate(depth);
            self.lineno.truncate(depth);
        } else if let Some(line) = self.lineno[..depth].last_mut() {
            *line += 1;
        }
    }
    fn calc_context_layout(&mut self) {
        SleighCompile::calc_context_layout(self)
    }
    fn read_include(&mut self, fname: &[u8]) -> Result<Vec<u8>, String> {
        if let Some(path) = self.active_include_cycle(fname) {
            return Err(format!("Include cycle detected at {path}"));
        }
        self.parse_from_new_file(fname);
        let path = self.grab_current_file_path();
        match self.read_source(&String::from_utf8_lossy(&path)) {
            Some(contents) => Ok(contents),
            None => {
                self.parse_file_finished();
                Err(format!(
                    "Could not open included file {}",
                    String::from_utf8_lossy(fname)
                ))
            }
        }
    }
    fn parse_file_finished(&mut self) {
        SleighCompile::parse_file_finished(self)
    }
    fn parse_preproc_macro(&mut self) {
        SleighCompile::parse_preproc_macro(self)
    }
    fn get_preproc_value(&self, name: &[u8]) -> Option<Vec<u8>> {
        SleighCompile::get_preproc_value(self, name)
    }
    fn set_preproc_value(&mut self, name: &[u8], value: &[u8]) {
        SleighCompile::set_preproc_value(self, name, value)
    }
    fn undefine_preproc_value(&mut self, name: &[u8]) -> bool {
        SleighCompile::undefine_preproc_value(self, name)
    }
    fn find_symbol_kind(&self, name: &[u8]) -> Option<SymbolTokenKind> {
        let sym = self.base.symtab().find_symbol(name)?;
        Some(match sym.get_type() {
            SymbolType::Space => SymbolTokenKind::Space,
            SymbolType::Token => SymbolTokenKind::Token,
            SymbolType::UserOp => SymbolTokenKind::Userop,
            SymbolType::Value => SymbolTokenKind::Value,
            SymbolType::ValueMap => SymbolTokenKind::ValueMap,
            SymbolType::Name => SymbolTokenKind::Name,
            SymbolType::Varnode => SymbolTokenKind::Varnode,
            SymbolType::VarnodeList => SymbolTokenKind::VarnodeList,
            SymbolType::Operand => SymbolTokenKind::Operand,
            SymbolType::Start | SymbolType::End | SymbolType::Next2 => SymbolTokenKind::Jump,
            SymbolType::FlowDest | SymbolType::FlowRef => SymbolTokenKind::Jump,
            SymbolType::Subtable => SymbolTokenKind::Subtable,
            SymbolType::Macro => SymbolTokenKind::Macro,
            SymbolType::Section => SymbolTokenKind::Section,
            SymbolType::Bitrange => SymbolTokenKind::Bitrange,
            SymbolType::Context => SymbolTokenKind::Context,
            SymbolType::Epsilon => SymbolTokenKind::Spec,
            SymbolType::Label => SymbolTokenKind::Label,
            SymbolType::Dummy => return None,
        })
    }

    fn preproc_error(&mut self, msg: &str) {
        self.scanner_error.get_or_insert_with(|| {
            crate::base::error::SlaError::parse(format!("SLEIGH preprocessor error: {msg}"))
        });
    }

    fn take_preproc_error(&mut self) -> Option<crate::base::error::SlaError> {
        self.scanner_error.take()
    }
}
