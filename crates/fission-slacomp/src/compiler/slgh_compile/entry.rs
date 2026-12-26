//! Constructor, top-level compile entry, diagnostics and lexer-facing hooks of `SleighCompile`.

use super::*;

impl SleighCompile {
    /// `SleighCompile::SleighCompile` (slgh_compile.cc:1960).
    pub fn new() -> SleighCompile {
        SleighCompile {
            lenientconflicterrors: true,
            failinsensitivedups: true,
            ..Default::default()
        }
    }

    /// Collect warnings and errors instead of printing them to stderr, for
    /// callers that are not the `fission_slacomp` command line (a library
    /// must not write to its host's stderr). Read them with
    /// [`Self::take_diagnostics`].
    pub fn collect_diagnostics(&mut self) {
        self.diagnostics.get_or_insert_with(Vec::new);
    }

    /// The diagnostics collected since [`Self::collect_diagnostics`].
    pub fn take_diagnostics(&mut self) -> Vec<String> {
        self.diagnostics
            .as_mut()
            .map(std::mem::take)
            .unwrap_or_default()
    }

    fn emit(&mut self, line: String) {
        match self.diagnostics.as_mut() {
            Some(collected) => collected.push(line),
            None => eprintln!("{line}"),
        }
    }

    // --- top-level entry (slgh_compile.cc:3774) ---

    /// Compile `filein` (a `.slaspec`) to `fileout` (a `.sla`)
    /// (`run_compilation`, slgh_compile.cc:3774).  Returns 0 = success, 2 = error.
    pub fn run_compilation(&mut self, filein: &str, fileout: &str) -> SlaResult<i32> {
        let Some(bytes) = self.compile_to_bytes(filein)? else {
            return Ok(2);
        };
        if std::fs::write(fileout, &bytes).is_err() {
            eprintln!("Unable to open output file: {fileout}");
            return Ok(2);
        }
        Ok(0)
    }

    /// Open relative spec and `@include` paths from `dir` instead of the
    /// process's working directory.
    pub fn set_base_dir(&mut self, dir: impl Into<std::path::PathBuf>) {
        self.base_dir = Some(dir.into());
    }

    /// Read spec and `@include` files through `reader` instead of the host
    /// file system, for a caller whose sources are not files (a WebAssembly
    /// host serving them from memory).
    pub fn set_source_reader(&mut self, reader: crate::SourceReader) {
        self.reader = Some(reader);
    }

    pub(super) fn read_source(&self, path: &str) -> Option<Vec<u8>> {
        let path = match &self.base_dir {
            Some(dir) => dir.join(path),
            None => std::path::PathBuf::from(path),
        };
        match self.reader {
            Some(read) => read(&path).ok(),
            None => std::fs::read(&path).ok(),
        }
    }

    /// Compile `filein` and return the `.sla` image (or the XML debug form
    /// when that option is set). `None` means the spec failed to compile; the
    /// diagnostics have been printed to stderr, as `sleigh` prints them.
    pub fn compile_to_bytes(&mut self, filein: &str) -> SlaResult<Option<Vec<u8>>> {
        if !self.compile_source(filein)? {
            return Ok(None);
        }
        let bytes = if self.debugoutput {
            crate::compiler::encode::encode_to_xml_bytes(&self.base)?
        } else {
            crate::compiler::encode::encode_to_sla_bytes(&self.base)?
        };
        Ok(Some(bytes))
    }

    /// [`Self::compile_to_bytes`], returning the uncompressed packed element
    /// stream instead of the `.sla` image (debug output is not consulted).
    pub fn compile_to_stream(&mut self, filein: &str) -> SlaResult<Option<Vec<u8>>> {
        if !self.compile_source(filein)? {
            return Ok(None);
        }
        Ok(Some(crate::compiler::encode::encode_to_stream_bytes(
            &self.base,
        )?))
    }

    /// Scan, parse and process `filein`. `false` when it did not compile; the
    /// diagnostics have been printed.
    fn compile_source(&mut self, filein: &str) -> SlaResult<bool> {
        self.scanner_error = None;
        self.errors = 0;
        // A parser error can leave the current source and nested include
        // frames on these stacks. They describe only the active parse, so a
        // later compile on the same compiler must start with an empty stack.
        self.filename.clear();
        self.relpath.clear();
        self.lineno.clear();
        self.parse_from_new_file(filein.as_bytes());
        let Some(src) = self.read_source(filein) else {
            self.emit(format!("Unable to open specfile: {filein}"));
            return Ok(false);
        };
        let mut scanner = crate::compiler::slghscan::SleighScanner::new();
        scanner.open(src);
        let mut parser = crate::compiler::slghparse::SleighParser::new(scanner);
        let parseres = match parser.parse(self) {
            Ok(code) => code,
            Err(e) => {
                // the first error the parser cannot continue from, at the
                // file and line being read
                let near = String::from_utf8_lossy(parser.lexeme()).into_owned();
                match near.is_empty() {
                    true => self.report_error(e.explain()),
                    false => self.report_error(&format!("{} (at `{near}`)", e.explain())),
                }
                return Ok(false);
            }
        };
        if parseres == 0 {
            self.process()?;
        }
        if parseres == 0 && self.num_errors() == 0 {
            Ok(true)
        } else {
            self.emit("No output produced".to_string());
            Ok(false)
        }
    }

    /// Post-parse pipeline (`process`, slgh_compile.cc:2479).
    pub fn process(&mut self) -> SlaResult<()> {
        self.check_nops();
        self.check_case_sensitivity();
        if self.base.default_code_space().is_none() {
            self.report_error("No default space specified");
        }
        if self.errors > 0 {
            return Ok(());
        }
        self.check_consistency()?;
        if self.errors > 0 {
            return Ok(());
        }
        self.check_local_collisions();
        if self.errors > 0 {
            return Ok(());
        }
        self.build_patterns()?;
        if self.errors > 0 {
            return Ok(());
        }
        self.build_decision_trees()?;
        if self.errors > 0 {
            return Ok(());
        }
        self.check_unique_allocation();
        self.base.symtab_mut().purge();
        Ok(())
    }

    /// Set all compiler options at once (`setAllOptions`, slgh_compile.cc:3901).
    #[allow(clippy::too_many_arguments)]
    pub fn set_all_options(
        &mut self,
        defines: &BTreeMap<Vec<u8>, Vec<u8>>,
        unnecessary_pcode_warning: bool,
        lenient_conflict: bool,
        all_collision_warning: bool,
        all_nop_warning: bool,
        dead_temp_warning: bool,
        enforce_local_key_word: bool,
        case_sensitive_register_names: bool,
        debug_output: bool,
    ) {
        for (k, v) in defines {
            self.set_preproc_value(k, v);
        }
        self.warnunnecessarypcode = unnecessary_pcode_warning;
        self.lenientconflicterrors = lenient_conflict;
        self.warnalllocalcollisions = all_collision_warning;
        self.warnallnops = all_nop_warning;
        self.warndeadtemps = dead_temp_warning;
        self.pcode.enforce_local_key = enforce_local_key_word;
        self.failinsensitivedups = !case_sensitive_register_names;
        self.debugoutput = debug_output;
    }

    /// `numErrors` (slgh_compile.hh:371).
    pub fn num_errors(&self) -> i32 {
        self.errors
    }

    // --- error/warning reporting (slgh_compile.cc:2403-2464) ---

    pub(super) fn current_location(&self) -> Location {
        Location::new(
            self.filename.last().map(|f| f.as_slice()).unwrap_or(b""),
            self.lineno.last().copied().unwrap_or(0),
        )
    }

    pub(super) fn format_status_message(loc: Option<&Location>, msg: &str) -> String {
        match loc {
            Some(l) => format!("{}: {}", l.format(), msg),
            None => msg.to_string(),
        }
    }

    /// `reportError(msg)` (slgh_compile.cc:2430).
    pub fn report_error(&mut self, msg: &str) {
        let mut file = self.filename.last().map(|f| f.as_slice()).unwrap_or(b"");
        // every nested macro expansion appends the suffix again
        while file.ends_with(b":macro:macro") {
            file = &file[..file.len() - b":macro".len()];
        }
        let line = format!(
            "{}:{} - ERROR {}",
            String::from_utf8_lossy(file),
            self.lineno.last().copied().unwrap_or(0),
            msg
        );
        self.emit(line);
        self.errors += 1;
    }

    pub(super) fn report_error_loc(&mut self, loc: Option<&Location>, msg: &str) {
        let m = Self::format_status_message(loc, msg);
        self.report_error(&m);
    }

    /// `reportWarning(msg)` (slgh_compile.cc:2454).
    pub fn report_warning(&mut self, msg: &str) {
        self.emit(format!("WARN  {msg}"));
    }

    pub(super) fn report_warning_loc(&mut self, loc: Option<&Location>, msg: &str) {
        let m = Self::format_status_message(loc, msg);
        self.report_warning(&m);
    }

    // --- ConsistencyChecker glue (the `compiler` back-pointer callbacks) ---

    /// C++ `errors += 1` for a failed ConsistencyChecker pass.
    pub(crate) fn bump_error(&mut self) {
        self.errors += 1;
    }
    /// Plain (no-location) warning (`compiler->reportWarning(msg)`).
    pub(crate) fn report_warning_plain(&mut self, msg: &str) {
        self.report_warning(msg);
    }
    /// `compiler->reportError(compiler->getLocation(ct), msg)` keyed by ctor.
    pub(crate) fn cc_report_error_ct(&mut self, sym: SymbolId, ctidx: u32, msg: &str) {
        let loc = self.constructor_location(ConstructorRef {
            table_id: sym,
            ct_id: ctidx,
        });
        self.report_error_loc(Some(&loc), msg);
    }
    /// `compiler->reportWarning(compiler->getLocation(ct), msg)` keyed by ctor.
    pub(crate) fn cc_report_warning_ct(&mut self, sym: SymbolId, ctidx: u32, msg: &str) {
        let loc = self.constructor_location(ConstructorRef {
            table_id: sym,
            ct_id: ctidx,
        });
        self.report_warning_loc(Some(&loc), msg);
    }
    pub(crate) fn cc_warn_unnecessary(&self) -> bool {
        self.warnunnecessarypcode
    }
    pub(crate) fn cc_warn_deadtemps(&self) -> bool {
        self.warndeadtemps
    }
    pub(crate) fn cc_bump_unnecessary(&mut self) {
        self.cc_unnecessary += 1;
    }
    pub(crate) fn cc_take_unnecessary(&mut self) -> i32 {
        std::mem::take(&mut self.cc_unnecessary)
    }

    /// `addSymbol` (slgh_compile.cc:2355).  Returns the id (or `NO_SYMBOL` on a
    /// duplicate, which is reported as a parse error).
    pub(super) fn add_sleigh_symbol(&mut self, sym: SleighSymbol) -> SymbolId {
        let loc = self.current_location();
        match self.base.symtab_mut().add_symbol(sym) {
            Ok(id) => {
                self.symbol_loc.insert(id, loc);
                id
            }
            Err(e) => {
                self.report_error(&e.explain());
                NO_SYMBOL
            }
        }
    }

    // --- lexer-facing hooks (slgh_compile.cc:2515-2638) ---

    /// `predefinedSymbols` (slgh_compile.cc:1982).
    pub(super) fn predefined_symbols(&mut self) -> SlaResult<()> {
        self.base.symtab_mut().add_scope(); // global scope
        let root = self.add_sleigh_symbol(SleighSymbol::new_subtable(b"instruction"));
        self.base.set_root(root);
        let (constant, _other, unique) = self.base.create_predefined_spaces()?;
        self.constant_space = Some(Rc::clone(&constant));
        self.unique_space = Some(Rc::clone(&unique));
        self.add_sleigh_symbol(SleighSymbol::new_space(Rc::clone(&constant)));
        let other = self.base.space_by_name("OTHER").expect("OTHER inserted");
        self.add_sleigh_symbol(SleighSymbol::new_space(other));
        self.add_sleigh_symbol(SleighSymbol::new_space(Rc::clone(&unique)));
        self.add_sleigh_symbol(SleighSymbol::new_start(b"inst_start", Rc::clone(&constant)));
        self.add_sleigh_symbol(SleighSymbol::new_end(b"inst_next", Rc::clone(&constant)));
        self.add_sleigh_symbol(SleighSymbol::new_next2(b"inst_next2", Rc::clone(&constant)));
        self.add_sleigh_symbol(SleighSymbol::new_epsilon(b"epsilon", Rc::clone(&constant)));
        Ok(())
    }

    /// `calcContextLayout` (slgh_compile.cc:2515).
    pub fn calc_context_layout(&mut self) {
        if self.contextlock {
            return;
        }
        self.contextlock = true;
        let mut context_offset = 0;
        // C++ `stable_sort` with `FieldContext::operator<` (slgh_compile.cc:1777):
        // order by the containing varnode symbol's NAME, then by `qual->low` —
        // NOT by symbol id (the ids and names can order differently).
        let name_of = |id: SymbolId| -> Vec<u8> {
            self.base
                .symtab()
                .find_symbol_by_id(id)
                .map(|s| s.get_name().to_vec())
                .unwrap_or_default()
        };
        // Precompute names to avoid borrow issues inside the comparator.
        let names: BTreeMap<SymbolId, Vec<u8>> = self
            .contexttable
            .iter()
            .map(|fc| (fc.sym, name_of(fc.sym)))
            .collect();
        self.contexttable
            .sort_by(|a, b| (names.get(&a.sym), a.qual.low).cmp(&(names.get(&b.sym), b.qual.low)));
        let mut begin = 0usize;
        while begin < self.contexttable.len() {
            let mut sz = 1usize;
            while begin + sz < self.contexttable.len()
                && self.contexttable[begin + sz].sym == self.contexttable[begin].sym
            {
                sz += 1;
            }
            context_offset = self.calc_context_var_layout(begin as i32, sz as i32, context_offset);
            begin += sz;
        }
        self.contexttable.clear();
    }

    /// `parseFromNewFile` (slgh_compile.cc:2558).
    pub fn parse_from_new_file(&mut self, fname: &[u8]) {
        let (path, base) = split_path(fname);
        self.filename.push(base);
        if self.relpath.is_empty() || is_absolute_path(&path) {
            self.relpath.push(path);
        } else {
            let mut total = self.relpath.last().cloned().unwrap_or_default();
            total.extend_from_slice(&path);
            self.relpath.push(total);
        }
        self.lineno.push(1);
    }

    /// `parsePreprocMacro` (slgh_compile.cc:2575).
    pub fn parse_preproc_macro(&mut self) {
        let mut fname = self.filename.last().cloned().unwrap_or_default();
        fname.extend_from_slice(b":macro");
        self.filename.push(fname);
        self.relpath
            .push(self.relpath.last().cloned().unwrap_or_default());
        self.lineno.push(self.lineno.last().copied().unwrap_or(1));
    }

    /// `parseFileFinished` (slgh_compile.cc:2585).
    pub fn parse_file_finished(&mut self) {
        self.filename.pop();
        self.relpath.pop();
        self.lineno.pop();
    }

    /// `nextLine` (slgh_compile.hh:421).
    pub fn next_line(&mut self) {
        if let Some(l) = self.lineno.last_mut() {
            *l += 1;
        }
    }

    /// `grabCurrentFilePath` (slgh_compile.cc:2546).
    pub(super) fn grab_current_file_path(&self) -> Vec<u8> {
        if self.relpath.is_empty() {
            return Vec::new();
        }
        let mut p = self.relpath.last().cloned().unwrap_or_default();
        p.extend_from_slice(self.filename.last().map(|f| f.as_slice()).unwrap_or(b""));
        p
    }

    /// Return the normalized target path if an include would re-enter a source
    /// file that is still active. Completed includes are absent from these
    /// stacks, so including the same file again later remains valid.
    pub(super) fn active_include_cycle(&self, fname: &[u8]) -> Option<String> {
        let (path, base) = split_path(fname);
        let mut target = if self.relpath.is_empty() || is_absolute_path(&path) {
            path
        } else {
            let mut target = self.relpath.last().cloned().unwrap_or_default();
            target.extend_from_slice(&path);
            target
        };
        target.extend_from_slice(&base);
        let target = normalize_source_path(&target);

        let active = self.filename.iter().zip(&self.relpath).any(|(name, dir)| {
            if name.ends_with(b":macro") {
                return false;
            }
            let mut path = dir.clone();
            path.extend_from_slice(name);
            normalize_source_path(&path) == target
        });

        active.then(|| String::from_utf8_lossy(&target).into_owned())
    }

    /// `getPreprocValue` (slgh_compile.cc:2597).
    pub fn get_preproc_value(&self, nm: &[u8]) -> Option<Vec<u8>> {
        self.preproc_defines.get(nm).cloned()
    }
    /// `setPreprocValue` (slgh_compile.cc:2609).
    pub fn set_preproc_value(&mut self, nm: &[u8], value: &[u8]) {
        self.preproc_defines.insert(nm.to_vec(), value.to_vec());
    }
    /// `undefinePreprocValue` (slgh_compile.cc:2618).
    pub fn undefine_preproc_value(&mut self, nm: &[u8]) -> bool {
        self.preproc_defines.remove(nm).is_some()
    }
}
