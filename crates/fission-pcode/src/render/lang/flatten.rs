//! Goto shape analysis and the state-machine fallback.
//!
//! A `goto` that the target language cannot spell where it stands (Go cannot
//! jump into a block; Rust has no `goto` at all) is lowered here. The
//! fallback is total: the whole body becomes basic blocks dispatched by a
//! state variable, each block holding its statements in their original order,
//! each condition evaluated exactly where the structured form evaluated it.
//! Nothing is duplicated, so call, load and store counts are unchanged.

use super::super::HirExpr;
use super::walk::{LoopKind, ScopeId, Stmt, for_each_stmt};
use std::collections::{HashMap, HashSet};

/// Where every `goto` in a body sits relative to its label.
pub(crate) struct GotoShape {
    /// Label -> the chain of block ids enclosing it, outermost first.
    labels: HashMap<String, Vec<usize>>,
    /// For each `goto`: its label and its enclosing block chain.
    gotos: Vec<(String, Vec<usize>)>,
}

impl GotoShape {
    pub(crate) fn of(body: &[Stmt]) -> Self {
        let mut shape = GotoShape {
            labels: HashMap::new(),
            gotos: Vec::new(),
        };
        let mut next_block = 1;
        shape.scan(body, &mut vec![0], &mut next_block);
        shape
    }

    pub(crate) fn has_gotos(&self) -> bool {
        !self.gotos.is_empty()
    }

    /// Whether every `goto` jumps to a label in its own block or an enclosing
    /// one -- the only jumps Go accepts (with every declaration hoisted to
    /// the top of the function, which the Go emitter does).
    pub(crate) fn all_jumps_stay_out_of_blocks(&self) -> bool {
        self.gotos.iter().all(|(label, chain)| {
            self.labels
                .get(label)
                .is_some_and(|label_chain| chain.starts_with(label_chain))
        })
    }

    fn scan(&mut self, body: &[Stmt], chain: &mut Vec<usize>, next: &mut usize) {
        for stmt in body {
            match stmt {
                Stmt::Label(label) => {
                    self.labels.insert(label.clone(), chain.clone());
                }
                Stmt::Goto(label) => self.gotos.push((label.clone(), chain.clone())),
                Stmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    self.nested(then_body, chain, next);
                    self.nested(else_body, chain, next);
                }
                Stmt::Loop { kind, body, .. } => {
                    if let LoopKind::For { init, update, .. } = kind {
                        // Emitted around the loop, in its enclosing block.
                        self.scan(init, chain, next);
                        self.nested(update, chain, next);
                    }
                    self.nested(body, chain, next);
                }
                Stmt::Switch { cases, default, .. } => {
                    for case in cases {
                        self.nested(&case.body, chain, next);
                    }
                    if let Some(default) = default {
                        self.nested(default, chain, next);
                    }
                }
                Stmt::Block(body) => self.nested(body, chain, next),
                _ => {}
            }
        }
    }

    fn nested(&mut self, body: &[Stmt], chain: &mut Vec<usize>, next: &mut usize) {
        chain.push(*next);
        *next += 1;
        self.scan(body, chain, next);
        chain.pop();
    }
}

/// Whether any statement in `body` is a `goto`.
pub(crate) fn has_goto(body: &[Stmt]) -> bool {
    let mut found = false;
    for_each_stmt(body, &mut |stmt| found |= matches!(stmt, Stmt::Goto(_)));
    found
}

/// How a basic block hands over control.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Exit {
    Jump(usize),
    Branch {
        cond: HirExpr,
        then_block: usize,
        else_block: usize,
    },
    Switch {
        expr: HirExpr,
        cases: Vec<(Vec<i64>, usize)>,
        default: usize,
    },
    Return(Option<HirExpr>),
    /// Control reaches the end of the C function body.
    FallOff,
}

/// A straight-line run of leaf statements (assignments, expression
/// statements, `va_start`, stray jumps) and its exit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Block {
    pub stmts: Vec<Stmt>,
    pub exit: Exit,
}

/// A function body as blocks; block 0 is the entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Machine {
    pub blocks: Vec<Block>,
}

/// Flatten a lowered body into a state machine.
pub(crate) fn flatten(body: &[Stmt]) -> Machine {
    let mut labels = HashSet::new();
    for_each_stmt(body, &mut |stmt| {
        if let Stmt::Label(label) = stmt {
            labels.insert(label.clone());
        }
    });
    let mut builder = Builder {
        blocks: vec![open_block()],
        current: 0,
        label_blocks: HashMap::new(),
        breaks: HashMap::new(),
        continues: HashMap::new(),
    };
    let mut sorted: Vec<_> = labels.into_iter().collect();
    sorted.sort();
    for label in sorted {
        let block = builder.new_block();
        builder.label_blocks.insert(label, block);
    }
    builder.body(body);
    builder.finish(Exit::FallOff);
    let mut machine = Machine {
        blocks: builder.blocks,
    };
    prune_and_renumber(&mut machine);
    machine
}

fn open_block() -> Block {
    Block {
        stmts: Vec::new(),
        exit: Exit::FallOff,
    }
}

struct Builder {
    blocks: Vec<Block>,
    current: usize,
    label_blocks: HashMap<String, usize>,
    breaks: HashMap<ScopeId, usize>,
    continues: HashMap<ScopeId, usize>,
}

impl Builder {
    fn new_block(&mut self) -> usize {
        self.blocks.push(open_block());
        self.blocks.len() - 1
    }

    /// End the current block with `exit` and continue in a fresh one, which
    /// is unreachable unless something jumps to it.
    fn finish(&mut self, exit: Exit) {
        self.blocks[self.current].exit = exit;
        self.current = self.new_block();
    }

    /// End the current block with a jump to `target` and continue there.
    fn continue_in(&mut self, target: usize) {
        self.blocks[self.current].exit = Exit::Jump(target);
        self.current = target;
    }

    fn body(&mut self, body: &[Stmt]) {
        for stmt in body {
            self.stmt(stmt);
        }
    }

    fn stmt(&mut self, stmt: &Stmt) {
        match stmt {
            Stmt::Assign { .. } | Stmt::Expr(_) | Stmt::VaStart { .. } | Stmt::StrayJump(_) => {
                self.blocks[self.current].stmts.push(stmt.clone())
            }
            Stmt::Return(value) => self.finish(Exit::Return(value.clone())),
            Stmt::Block(body) => self.body(body),
            Stmt::If {
                cond,
                then_body,
                else_body,
            } => {
                let then_block = self.new_block();
                let else_block = (!else_body.is_empty()).then(|| self.new_block());
                let join = self.new_block();
                self.blocks[self.current].exit = Exit::Branch {
                    cond: cond.clone(),
                    then_block,
                    else_block: else_block.unwrap_or(join),
                };
                self.current = then_block;
                self.body(then_body);
                self.blocks[self.current].exit = Exit::Jump(join);
                if let Some(else_block) = else_block {
                    self.current = else_block;
                    self.body(else_body);
                    self.blocks[self.current].exit = Exit::Jump(join);
                }
                self.current = join;
            }
            Stmt::Loop { id, kind, body } => self.loop_(*id, kind, body),
            Stmt::Switch {
                id,
                expr,
                cases,
                default,
            } => {
                let case_blocks: Vec<usize> = cases.iter().map(|_| self.new_block()).collect();
                let default_block = default.as_ref().map(|_| self.new_block());
                let exit = self.new_block();
                self.blocks[self.current].exit = Exit::Switch {
                    expr: expr.clone(),
                    cases: cases
                        .iter()
                        .zip(&case_blocks)
                        .map(|(case, block)| (case.values.clone(), *block))
                        .collect(),
                    default: default_block.unwrap_or(exit),
                };
                self.breaks.insert(*id, exit);
                for (index, case) in cases.iter().enumerate() {
                    self.current = case_blocks[index];
                    self.body(&case.body);
                    let next = if case.falls_through {
                        case_blocks
                            .get(index + 1)
                            .copied()
                            .or(default_block)
                            .unwrap_or(exit)
                    } else {
                        exit
                    };
                    self.blocks[self.current].exit = Exit::Jump(next);
                }
                if let (Some(default), Some(block)) = (default, default_block) {
                    self.current = block;
                    self.body(default);
                    self.blocks[self.current].exit = Exit::Jump(exit);
                }
                self.current = exit;
            }
            Stmt::Break(id) => {
                let target = self.breaks.get(id).copied();
                self.jump_or_keep(target, stmt);
            }
            Stmt::Continue(id) => {
                let target = self.continues.get(id).copied();
                self.jump_or_keep(target, stmt);
            }
            Stmt::Goto(label) => {
                let target = self.label_blocks.get(label).copied();
                self.jump_or_keep(target, stmt);
            }
            Stmt::Label(label) => {
                if let Some(target) = self.label_blocks.get(label).copied() {
                    self.continue_in(target);
                }
            }
        }
    }

    fn jump_or_keep(&mut self, target: Option<usize>, stmt: &Stmt) {
        match target {
            Some(target) => self.finish(Exit::Jump(target)),
            // A jump to nothing the body defines is invalid in C too; keep
            // it visible rather than inventing a target.
            None => self.blocks[self.current]
                .stmts
                .push(Stmt::StrayJump(match stmt {
                    Stmt::Goto(_) => "goto to an undefined label",
                    Stmt::Continue(_) => "continue",
                    _ => "break",
                })),
        }
    }

    fn loop_(&mut self, id: ScopeId, kind: &LoopKind, body: &[Stmt]) {
        let exit = self.new_block();
        match kind {
            LoopKind::While(cond) => {
                let header = self.new_block();
                let body_block = self.new_block();
                self.continue_in(header);
                self.blocks[header].exit = Exit::Branch {
                    cond: cond.clone(),
                    then_block: body_block,
                    else_block: exit,
                };
                self.breaks.insert(id, exit);
                self.continues.insert(id, header);
                self.current = body_block;
                self.body(body);
                self.blocks[self.current].exit = Exit::Jump(header);
            }
            LoopKind::DoWhile(cond) => {
                let body_block = self.new_block();
                let test = self.new_block();
                self.continue_in(body_block);
                self.breaks.insert(id, exit);
                self.continues.insert(id, test);
                self.body(body);
                self.continue_in(test);
                self.blocks[test].exit = Exit::Branch {
                    cond: cond.clone(),
                    then_block: body_block,
                    else_block: exit,
                };
            }
            LoopKind::For { init, cond, update } => {
                self.body(init);
                let header = self.new_block();
                let body_block = self.new_block();
                let step = self.new_block();
                self.continue_in(header);
                self.blocks[header].exit = match cond {
                    Some(cond) => Exit::Branch {
                        cond: cond.clone(),
                        then_block: body_block,
                        else_block: exit,
                    },
                    None => Exit::Jump(body_block),
                };
                self.breaks.insert(id, exit);
                self.continues.insert(id, step);
                self.current = body_block;
                self.body(body);
                self.continue_in(step);
                self.body(update);
                self.blocks[self.current].exit = Exit::Jump(header);
            }
        }
        self.current = exit;
    }
}

fn exit_targets(exit: &Exit) -> Vec<usize> {
    match exit {
        Exit::Jump(target) => vec![*target],
        Exit::Branch {
            then_block,
            else_block,
            ..
        } => vec![*then_block, *else_block],
        Exit::Switch { cases, default, .. } => cases
            .iter()
            .map(|(_, block)| *block)
            .chain(std::iter::once(*default))
            .collect(),
        Exit::Return(_) | Exit::FallOff => Vec::new(),
    }
}

/// Drop blocks that nothing reaches and that hold nothing, thread jumps
/// through empty forwarding blocks, and number what is left in order.
///
/// A block that nothing reaches but that holds statements is kept: it is code
/// the C print shows too (after a `return`, say), and dropping it would make
/// the two texts disagree about what the function contains.
fn prune_and_renumber(machine: &mut Machine) {
    let blocks = &mut machine.blocks;
    // Thread jumps through blocks that only forward.
    let forward = |blocks: &[Block], mut target: usize| {
        let mut seen = HashSet::new();
        while let Block {
            stmts,
            exit: Exit::Jump(next),
        } = &blocks[target]
        {
            if !stmts.is_empty() || !seen.insert(target) {
                break;
            }
            target = *next;
        }
        target
    };
    let snapshot = blocks.clone();
    for block in blocks.iter_mut() {
        match &mut block.exit {
            Exit::Jump(target) => *target = forward(&snapshot, *target),
            Exit::Branch {
                then_block,
                else_block,
                ..
            } => {
                *then_block = forward(&snapshot, *then_block);
                *else_block = forward(&snapshot, *else_block);
            }
            Exit::Switch { cases, default, .. } => {
                for (_, block) in cases {
                    *block = forward(&snapshot, *block);
                }
                *default = forward(&snapshot, *default);
            }
            _ => {}
        }
    }
    let mut reachable = vec![false; blocks.len()];
    let mut stack = vec![0];
    while let Some(block) = stack.pop() {
        if std::mem::replace(&mut reachable[block], true) {
            continue;
        }
        stack.extend(exit_targets(&blocks[block].exit));
    }
    // Kept: reachable blocks, unreachable ones that still hold code, and
    // whatever a kept block jumps to.
    let mut keep: Vec<bool> = blocks
        .iter()
        .enumerate()
        .map(|(index, block)| reachable[index] || !block.stmts.is_empty())
        .collect();
    let mut stack: Vec<usize> = (0..blocks.len()).filter(|index| keep[*index]).collect();
    while let Some(block) = stack.pop() {
        for target in exit_targets(&blocks[block].exit) {
            if !std::mem::replace(&mut keep[target], true) {
                stack.push(target);
            }
        }
    }
    let mut renumber = vec![usize::MAX; blocks.len()];
    let mut next = 0;
    for (index, kept) in keep.iter().enumerate() {
        if *kept {
            renumber[index] = next;
            next += 1;
        }
    }
    let old = std::mem::take(blocks);
    for (index, mut block) in old.into_iter().enumerate() {
        if !keep[index] {
            continue;
        }
        let map = |target: &mut usize| *target = renumber[*target];
        match &mut block.exit {
            Exit::Jump(target) => map(target),
            Exit::Branch {
                then_block,
                else_block,
                ..
            } => {
                map(then_block);
                map(else_block);
            }
            Exit::Switch { cases, default, .. } => {
                for (_, block) in cases {
                    map(block);
                }
                map(default);
            }
            _ => {}
        }
        blocks.push(block);
    }
}
