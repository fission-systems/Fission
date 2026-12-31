//! A checked-in table: what it was generated from, and its Rust source.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Write as _;

use anyhow::{anyhow, Result};

use crate::compiler::discovery::sla_identity_for_entry_spec;
use crate::packed_context::CONTEXT_WORD_CAP;
use crate::runtime::{Base, RuntimeSleighFrontend};

use super::{BitRun, Field, InstructionTemplate, Range};

/// What a table was generated from. A table is good only for this spec and
/// this default context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableHeader {
    /// The digest pinned for the entry's compiled spec.
    pub spec_digest: Cow<'static, str>,
    /// The default context register an instruction starts decoding with.
    pub context: [u32; CONTEXT_WORD_CAP],
    /// The bits of it that are set.
    pub context_known: [u32; CONTEXT_WORD_CAP],
}

impl TableHeader {
    /// What `frontend` decodes with.
    pub fn current(frontend: &RuntimeSleighFrontend) -> Result<Self> {
        let entry = frontend.entry();
        let identity = sla_identity_for_entry_spec(&entry.path)?
            .ok_or_else(|| anyhow!("no compiled spec for {}", entry.entry_id))?;
        let compiled = frontend
            .compiled_frontend()
            .ok_or_else(|| anyhow!("missing compiled frontend for {}", entry.entry_id))?;
        Ok(Self {
            spec_digest: identity.digest.into(),
            context: *compiled.default_context.words(),
            context_known: *compiled.default_context_known_mask.words(),
        })
    }
}

/// The arrays a table's templates point at, each written once.
#[derive(Default)]
struct Constants {
    /// Name by declaration, so equal arrays share a constant.
    named: BTreeMap<String, String>,
    declarations: String,
}

impl Constants {
    /// The name of a constant of type `&[element]` holding `items`.
    fn name(&mut self, prefix: &str, element: &str, items: Vec<String>) -> String {
        let value = format!("&[{}]", items.join(", "));
        let next = self.named.len();
        let declarations = &mut self.declarations;
        self.named
            .entry(format!("{element} {value}"))
            .or_insert_with(|| {
                let name = format!("{prefix}{next}");
                // Writing to a string cannot fail.
                let _ = writeln!(declarations, "const {name}: &[{element}] = {value};");
                name
            })
            .clone()
    }

    fn runs(&mut self, runs: &[BitRun]) -> String {
        let items = runs
            .iter()
            .map(|r| {
                format!(
                    "BitRun {{ from: {}, to: {}, len: {} }}",
                    r.from, r.to, r.len
                )
            })
            .collect();
        format!("Cow::Borrowed({})", self.name("R", "BitRun", items))
    }

    fn domain(&mut self, ranges: &[Range]) -> String {
        let items = ranges
            .iter()
            .map(|r| {
                format!(
                    "Range {{ min: {}, max: {}, stride: {} }}",
                    r.min, r.max, r.stride
                )
            })
            .collect();
        format!("Cow::Borrowed({})", self.name("D", "Range", items))
    }

    fn field(&mut self, field: &Field) -> String {
        match field {
            Field::Register { names, runs } => {
                let items = names
                    .iter()
                    .map(|(name, number)| format!("({name:?}, {number})"))
                    .collect();
                format!(
                    "Field::Register {{ names: Cow::Borrowed({}), runs: {} }}",
                    self.name("N", "(&str, u32)", items),
                    self.runs(runs)
                )
            }
            Field::Integer {
                domain,
                bias,
                signed,
                invert,
                runs,
            } => format!(
                "Field::Integer {{ domain: {}, bias: {bias}, signed: {signed}, \
                 invert: {invert}, runs: {} }}",
                self.domain(domain),
                self.runs(runs)
            ),
            Field::Address { base, domain, runs } => format!(
                "Field::Address {{ base: Base::{}, domain: {}, runs: {} }}",
                match base {
                    Base::Instruction => "Instruction",
                    Base::Page => "Page",
                },
                self.domain(domain),
                self.runs(runs)
            ),
        }
    }
}

fn words(context: &[u32; CONTEXT_WORD_CAP]) -> String {
    let words: Vec<String> = context.iter().map(|w| format!("{w:#010x}")).collect();
    format!("[{}]", words.join(", "))
}

/// The source of a table: `HEADER` and `TEMPLATES`, each template under the
/// name of its form, with the imports they need. It is meant to be
/// `include!`d into a module of its own.
pub fn render_table(header: &TableHeader, templates: &[(&str, InstructionTemplate)]) -> String {
    let mut constants = Constants::default();
    let mut list = String::new();
    for (name, template) in templates {
        let fields = template
            .fields
            .iter()
            .map(|field| constants.field(field))
            .collect();
        let fields = constants.name("F", "Field", fields);
        let _ = writeln!(
            list,
            "    // {name}\n    InstructionTemplate {{ word: {:#010x}, fields: Cow::Borrowed({fields}) }},",
            template.word
        );
    }

    let uses = |what: &str| constants.declarations.contains(what);
    let imports: Vec<&str> = [
        ("BitRun", uses("BitRun {")),
        ("Field", !templates.is_empty()),
        ("InstructionTemplate", true),
        ("Range", uses("Range {")),
        ("TableHeader", true),
    ]
    .into_iter()
    .filter_map(|(name, used)| used.then_some(name))
    .collect();

    let mut source =
        String::from("// Generated from the SLEIGH spec named below. Do not edit.\n\n");
    source.push_str("use std::borrow::Cow;\n\n");
    let _ = writeln!(
        source,
        "use fission_sleigh::instruction_form::{{{}}};",
        imports.join(", ")
    );
    if uses("Base::") {
        source.push_str("use fission_sleigh::runtime::Base;\n");
    }
    let _ = write!(
        source,
        "\n#[cfg_attr(not(test), allow(dead_code))] // only tests read the header\n\
         pub const HEADER: TableHeader = TableHeader {{\n    \
         spec_digest: Cow::Borrowed({:?}),\n    context: {},\n    context_known: {},\n}};\n\n",
        header.spec_digest,
        words(&header.context),
        words(&header.context_known)
    );
    source.push_str(&constants.declarations);
    let _ = write!(
        source,
        "\npub const TEMPLATES: &[InstructionTemplate] = &[\n{list}];\n"
    );
    source
}
