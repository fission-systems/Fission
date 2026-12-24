//! Where the top-level statements of one body jump and what they name.
//!
//! A guarded-tail trial asks two questions of the whole body, once per label
//! window it tries: which statements jump to this label, and which statements
//! name this binding. Each was answered by walking every statement, nested
//! bodies included, and a pass over a long body makes a trial for every `if`
//! it holds. The index answers both from one walk of the body.
//!
//! What it lists is where to look, never the answer: a caller reads the listed
//! statements with the predicate it always used, so a statement listed without
//! need costs a look and nothing else, and the only thing the index must not
//! do is leave a statement out.
//!
//! An index borrows the body it describes, so the body cannot be rewritten
//! while the index is in use, and it answers `None` when asked about any other
//! slice.

use crate::guarded_tail_pure::for_each_expr_var_name;
use crate::{HashMap, HashSet};
use fission_midend_prehir::stmt_dag::shared_body_key;
use fission_midend_prehir::{PreHirExpr, PreHirLValue, PreHirStmt};
use std::cell::OnceCell;
use std::ops::Range;
use std::rc::Rc;

/// The jump and name tables of one body, built when first asked for.
pub struct GuardedTailBodyIndex<'a> {
    body: &'a [PreHirStmt],
    tables: OnceCell<Tables<'a>>,
}

#[derive(Default)]
struct Tables<'a> {
    /// For each label, the top-level statements that hold a `goto` to it at
    /// any depth, ascending.
    jumps: HashMap<&'a str, Vec<usize>>,
    /// For each name, the top-level statements that read or assign it at any
    /// depth, ascending.
    mentions: HashMap<&'a str, Vec<usize>>,
}

impl<'a> GuardedTailBodyIndex<'a> {
    /// An index of `body`. Nothing is read until the first question.
    pub fn new(body: &'a [PreHirStmt]) -> Self {
        Self {
            body,
            tables: OnceCell::new(),
        }
    }

    /// The top-level statements of `body` that may hold a jump to `label`,
    /// ascending: every statement for which `stmt_contains_goto_label` is not
    /// zero is among them. `None` when this index is of another body.
    pub fn jump_sites(&self, body: &[PreHirStmt], label: &str) -> Option<&[usize]> {
        self.is_of(body)
            .then(|| sites_of(&self.tables().jumps, label))
    }

    /// The top-level statements of `body` that may read or assign `name`,
    /// ascending: every statement that `stmt_defines_var` or `stmt_reads_var`
    /// accepts, and every one `stmt_reads_binding_only_in_owned_safe_context`
    /// refuses, is among them. `None` when this index is of another body.
    pub fn mention_sites(&self, body: &[PreHirStmt], name: &str) -> Option<&[usize]> {
        self.is_of(body)
            .then(|| sites_of(&self.tables().mentions, name))
    }

    /// Whether `body` is the slice this index was made for. The index holds
    /// that slice borrowed, so the same start and length is the same content.
    fn is_of(&self, body: &[PreHirStmt]) -> bool {
        std::ptr::eq(self.body, body)
    }

    fn tables(&self) -> &Tables<'a> {
        self.tables.get_or_init(|| Tables::build(self.body))
    }

    /// Whether a question has made this index read its body.
    #[cfg(test)]
    fn is_built(&self) -> bool {
        self.tables.get().is_some()
    }
}

fn sites_of<'t>(table: &'t HashMap<&str, Vec<usize>>, key: &str) -> &'t [usize] {
    table.get(key).map(Vec::as_slice).unwrap_or_default()
}

impl<'a> Tables<'a> {
    fn build(body: &'a [PreHirStmt]) -> Self {
        let mut tables = Self::default();
        // Shared bodies already read for the statement at hand: structuring
        // shares a tail by cloning the `Rc` that owns it, and reading it once
        // per path would repeat the walk without listing anything new.
        let mut read_shared: HashSet<usize> = HashSet::default();
        for (site, stmt) in body.iter().enumerate() {
            if !read_shared.is_empty() {
                read_shared.clear();
            }
            tables.read_stmt(site, stmt, &mut read_shared);
        }
        tables
    }

    fn read_stmt(&mut self, site: usize, stmt: &'a PreHirStmt, read_shared: &mut HashSet<usize>) {
        match stmt {
            PreHirStmt::Assign {
                lhs,
                rhs,
                origin: _,
            } => {
                self.read_lvalue(site, lhs);
                self.read_expr(site, rhs);
            }
            PreHirStmt::Expr(expr, _) => self.read_expr(site, expr),
            PreHirStmt::VaStart {
                va_list,
                last_named_param,
            } => {
                self.read_expr(site, va_list);
                list(&mut self.mentions, last_named_param, site);
            }
            PreHirStmt::Block(body) => self.read_body(site, body, read_shared),
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                origin: _,
            } => {
                self.read_expr(site, expr);
                for case in cases {
                    self.read_body(site, &case.body, read_shared);
                }
                self.read_body(site, default, read_shared);
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                origin: _,
            } => {
                self.read_expr(site, cond);
                self.read_body(site, then_body, read_shared);
                self.read_body(site, else_body, read_shared);
            }
            PreHirStmt::While {
                cond,
                body,
                origin: _,
            }
            | PreHirStmt::DoWhile {
                body,
                cond,
                origin: _,
            } => {
                self.read_expr(site, cond);
                self.read_body(site, body, read_shared);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                origin: _,
            } => {
                if let Some(init) = init {
                    self.read_stmt(site, init, read_shared);
                }
                if let Some(cond) = cond {
                    self.read_expr(site, cond);
                }
                if let Some(update) = update {
                    self.read_stmt(site, update, read_shared);
                }
                self.read_body(site, body, read_shared);
            }
            PreHirStmt::Goto(target) => list(&mut self.jumps, target, site),
            PreHirStmt::Return(value, _) => {
                if let Some(value) = value {
                    self.read_expr(site, value);
                }
            }
            PreHirStmt::Label(_) | PreHirStmt::Break | PreHirStmt::Continue => {}
        }
    }

    fn read_body(
        &mut self,
        site: usize,
        body: &'a Rc<Vec<PreHirStmt>>,
        read_shared: &mut HashSet<usize>,
    ) {
        if let Some(key) = shared_body_key(body)
            && !read_shared.insert(key)
        {
            return;
        }
        for stmt in body.iter() {
            self.read_stmt(site, stmt, read_shared);
        }
    }

    fn read_lvalue(&mut self, site: usize, lhs: &'a PreHirLValue) {
        match lhs {
            PreHirLValue::Var(name) => list(&mut self.mentions, name, site),
            PreHirLValue::Deref { ptr, ty: _ } => self.read_expr(site, ptr),
            PreHirLValue::Index {
                base,
                index,
                elem_ty: _,
            } => {
                self.read_expr(site, base);
                self.read_expr(site, index);
            }
            PreHirLValue::FieldAccess {
                base,
                field_name: _,
                offset: _,
                ty: _,
            } => self.read_expr(site, base),
        }
    }

    fn read_expr(&mut self, site: usize, expr: &'a PreHirExpr) {
        let mentions = &mut self.mentions;
        for_each_expr_var_name(expr, &mut |name| list(mentions, name, site));
    }
}

/// Lists `site` under `key`. Sites arrive in ascending order, so one that is
/// already listed is the last one.
fn list<'a>(table: &mut HashMap<&'a str, Vec<usize>>, key: &'a str, site: usize) {
    let sites = table.entry(key).or_default();
    if sites.last() != Some(&site) {
        sites.push(site);
    }
}

/// The positions inside `range` that a scan has to read: the ones `sites`
/// lists, or every one of them when there is no list.
pub fn sites_within(sites: Option<&[usize]>, range: Range<usize>) -> SitesWithin<'_> {
    match sites {
        None => SitesWithin::Every(range),
        Some(sites) => {
            let from = sites.partition_point(|&site| site < range.start);
            let to = sites.partition_point(|&site| site < range.end).max(from);
            SitesWithin::Listed(sites[from..to].iter())
        }
    }
}

/// See [`sites_within`].
pub enum SitesWithin<'s> {
    Every(Range<usize>),
    Listed(std::slice::Iter<'s, usize>),
}

impl Iterator for SitesWithin<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        match self {
            Self::Every(range) => range.next(),
            Self::Listed(sites) => sites.next().copied(),
        }
    }
}

#[cfg(test)]
#[path = "body_index_tests.rs"]
pub(super) mod body_index_tests;
