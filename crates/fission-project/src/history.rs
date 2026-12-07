//! Decision history, independent of CLI parsing and derived analysis facts.
use super::*;
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
/// A single edit recorded in the project history.
pub enum DecisionChange {
    /// A function name change at an address.
    Name {
        #[serde(with = "hex_scalar")]
        /// Address the change applies to.
        address: u64,
        /// Name before the change, if any.
        before: Option<String>,
        /// Name after the change, if any.
        after: Option<String>,
    },
    /// A comment change at an address.
    Comment {
        #[serde(with = "hex_scalar")]
        /// Address the change applies to.
        address: u64,
        /// Comment before the change, if any.
        before: Option<Comment>,
        /// Comment after the change, if any.
        after: Option<Comment>,
    },
    /// A signature change at an address.
    Signature {
        #[serde(with = "hex_scalar")]
        /// Address the change applies to.
        address: u64,
        /// Signature before the change, if any.
        before: Option<Signature>,
        /// Signature after the change, if any.
        after: Option<Signature>,
    },
    /// A breakpoint set change.
    Breakpoints {
        #[serde(with = "hex_list")]
        /// Breakpoints before the change.
        before: Vec<u64>,
        /// Breakpoint addresses after the change.
        #[serde(with = "hex_list")]
        after: Vec<u64>,
    },
    /// Watchpoints before and after the change.
    Watchpoints {
        /// Watchpoints before the change.
        before: Vec<Watch>,
        /// Watchpoints after the change.
        after: Vec<Watch>,
    },
}

/// One recorded edit and the changes it applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Revision {
    /// Identifier assigned to this revision when it was recorded.
    pub id: u64,
    /// The decision changes applied by this revision.
    pub changes: Vec<DecisionChange>,
}

/// Undo/redo history for a project's decisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditHistory {
    pub(crate) revisions: Vec<Revision>,
    pub(crate) cursor: usize,
    pub(crate) next_id: u64,
}

impl Default for EditHistory {
    fn default() -> Self {
        Self {
            revisions: Vec::new(),
            cursor: 0,
            next_id: 1,
        }
    }
}

impl EditHistory {
    /// Returns true when no revisions are stored.
    pub fn is_empty(&self) -> bool {
        self.revisions.is_empty()
    }
    /// Returns all stored revisions in recorded order.
    pub fn revisions(&self) -> &[Revision] {
        &self.revisions
    }
    /// Number of currently applied revisions; the remainder can be redone.
    pub fn cursor(&self) -> usize {
        self.cursor
    }
    /// Bound the stored revisions to `max` without breaking undo/redo.
    ///
    /// The oldest applied revisions are forgotten first (undo depth shrinks,
    /// ids and `next_id` are untouched so ids are never reused); only if that
    /// is not enough is the redo tail furthest from the cursor dropped.
    pub(crate) fn trim_to(&mut self, max: usize) {
        let excess = self.revisions.len().saturating_sub(max);
        if excess == 0 {
            return;
        }
        let from_front = excess.min(self.cursor);
        self.revisions.drain(..from_front);
        self.cursor -= from_front;
        self.revisions.truncate(max);
    }

    pub(crate) fn validate(&self) -> Result<(), ProjectError> {
        if self.cursor > self.revisions.len()
            || self.next_id == 0
            || self
                .revisions
                .iter()
                .any(|r| r.id == 0 || r.id >= self.next_id || r.changes.is_empty())
            || self
                .revisions
                .windows(2)
                .any(|pair| pair[0].id >= pair[1].id)
        {
            return Err(ProjectError::History(
                "invalid revision order or cursor".into(),
            ));
        }
        Ok(())
    }
}

impl Project {
    /// Compare decisions only, from `self` to `other`. Paths and history are
    /// provenance, not decisions. Different binary identities cannot compare.
    pub fn diff(&self, other: &Self) -> Result<Vec<DecisionChange>, ProjectError> {
        if self.binary_hash != other.binary_hash {
            return Err(ProjectError::WrongBinary {
                expected: self.binary_hash.clone(),
                actual: other.binary_hash.clone(),
            });
        }
        let mut changes = Vec::new();
        macro_rules! map_changes {
            ($field:ident, $variant:ident) => {
                for address in self
                    .$field
                    .keys()
                    .chain(other.$field.keys())
                    .copied()
                    .collect::<BTreeSet<_>>()
                {
                    let before = self.$field.get(&address).cloned();
                    let after = other.$field.get(&address).cloned();
                    if before != after {
                        changes.push(DecisionChange::$variant {
                            address,
                            before,
                            after,
                        });
                    }
                }
            };
        }
        map_changes!(names, Name);
        map_changes!(comments, Comment);
        map_changes!(signatures, Signature);
        if self.breakpoints != other.breakpoints {
            changes.push(DecisionChange::Breakpoints {
                before: self.breakpoints.clone(),
                after: other.breakpoints.clone(),
            });
        }
        if self.watchpoints != other.watchpoints {
            changes.push(DecisionChange::Watchpoints {
                before: self.watchpoints.clone(),
                after: other.watchpoints.clone(),
            });
        }
        Ok(changes)
    }

    /// Record one completed edit. An unchanged edit preserves the redo branch.
    /// The caller holds ProjectLock across read/edit/record/write.
    pub fn record_edit(&mut self, before: &Self) -> Result<Option<u64>, ProjectError> {
        self.history.validate()?;
        if self.history != before.history {
            return Err(ProjectError::History(
                "history changed during an edit".into(),
            ));
        }
        let changes = before.diff(self)?;
        if changes.is_empty() {
            return Ok(None);
        }
        let id = self.history.next_id;
        let next_id = id
            .checked_add(1)
            .ok_or_else(|| ProjectError::History("revision id exhausted".into()))?;
        self.history.revisions.truncate(self.history.cursor);
        self.history.revisions.push(Revision { id, changes });
        self.history.cursor += 1;
        self.history.next_id = next_id;
        // Keep what the writer can produce within what the reader accepts:
        // history is bounded, with the oldest undo steps forgotten first.
        self.history
            .trim_to(ProjectLimits::default().max_history_revisions);
        self.schema_version = SCHEMA_VERSION;
        Ok(Some(id))
    }

    /// Reverts the most recent applied revision and returns its id.
    pub fn undo(&mut self) -> Result<u64, ProjectError> {
        self.move_history(false)
    }
    /// Reapplies the next reverted revision and returns its id.
    pub fn redo(&mut self) -> Result<u64, ProjectError> {
        self.move_history(true)
    }

    fn move_history(&mut self, forward: bool) -> Result<u64, ProjectError> {
        self.history.validate()?;
        let index = if forward {
            self.history.cursor
        } else {
            self.history
                .cursor
                .checked_sub(1)
                .ok_or_else(|| ProjectError::History("nothing to undo".into()))?
        };
        let revision = self
            .history
            .revisions
            .get(index)
            .ok_or_else(|| ProjectError::History("nothing to redo".into()))?
            .clone();
        // Preflight the entire revision on a copy. A manual edit must never
        // cause an undo to overwrite it, nor leave a partially applied batch.
        let mut trial = self.clone();
        for change in &revision.changes {
            trial.apply_change(change, forward)?;
        }
        trial.history.cursor = if forward { index + 1 } else { index };
        trial.schema_version = SCHEMA_VERSION;
        *self = trial;
        Ok(revision.id)
    }

    fn apply_change(&mut self, change: &DecisionChange, forward: bool) -> Result<(), ProjectError> {
        fn sides<'a, T>(before: &'a T, after: &'a T, forward: bool) -> (&'a T, &'a T) {
            if forward {
                (before, after)
            } else {
                (after, before)
            }
        }
        fn replace<T: Clone + PartialEq>(
            current: &mut T,
            expected: &T,
            next: &T,
        ) -> Result<(), ProjectError> {
            if current != expected {
                return Err(ProjectError::History(
                    "decision was edited outside this revision; undo/redo refused".into(),
                ));
            }
            *current = next.clone();
            Ok(())
        }
        macro_rules! map_change {
            ($field:ident, $addr:expr, $before:expr, $after:expr) => {{
                let (expected, next) = sides($before, $after, forward);
                let mut current = self.$field.get($addr).cloned();
                replace(&mut current, expected, next)?;
                if let Some(value) = current {
                    self.$field.insert(*$addr, value);
                } else {
                    self.$field.remove($addr);
                }
            }};
        }
        match change {
            DecisionChange::Name {
                address,
                before,
                after,
            } => map_change!(names, address, before, after),
            DecisionChange::Comment {
                address,
                before,
                after,
            } => map_change!(comments, address, before, after),
            DecisionChange::Signature {
                address,
                before,
                after,
            } => map_change!(signatures, address, before, after),
            DecisionChange::Breakpoints { before, after } => {
                let (expected, next) = sides(before, after, forward);
                replace(&mut self.breakpoints, expected, next)?;
            }
            DecisionChange::Watchpoints { before, after } => {
                let (expected, next) = sides(before, after, forward);
                replace(&mut self.watchpoints, expected, next)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty() -> Project {
        serde_json::from_str(r#"{"schema_version":1,"binary_hash":"fixture"}"#).unwrap()
    }

    #[test]
    fn history_roundtrip_undo_redo_preserves_all_decisions() {
        let original = empty();
        let mut project = original.clone();
        project.set_name(0x401000, "parse");
        project.set_comment(0x401008, "bounds check");
        project.set_signature(
            0x401000,
            signature_syntax::parse("int (char *buf)").unwrap(),
        );
        project.add_breakpoint(0x401008);
        project.add_watchpoint(Watch {
            address: 0x500000,
            size: 8,
            on_read: true,
            on_write: false,
        });
        assert_eq!(project.record_edit(&original).unwrap(), Some(1));
        assert_eq!(project.schema_version, 2);
        assert_eq!(project.history.revisions()[0].changes.len(), 5);
        let saved = project.clone();
        let dir = fission_util::tempdir::tempdir().unwrap();
        let path = dir.path().join("project.json");
        let rev0 = project.create_if_absent(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"address\": \"0x401000\""));
        let (loaded, rev1) = Project::read_with_revision(&path).unwrap();
        assert_eq!(rev0, rev1);
        project = loaded.unwrap();
        assert_eq!(project, saved);
        assert_eq!(project.undo().unwrap(), 1);
        assert!(project.diff(&original).unwrap().is_empty());
        project.write_if_revision(&path, &rev1).unwrap();
        project = Project::read(&path).unwrap().unwrap();
        assert_eq!(project.redo().unwrap(), 1);
        assert_eq!(project, saved);
    }

    #[test]
    fn no_op_keeps_redo_and_a_new_edit_discards_it_without_reusing_ids() {
        let mut project = empty();
        for name in ["first", "second"] {
            let before = project.clone();
            project.set_name(0x401000, name);
            project.record_edit(&before).unwrap();
        }
        assert_eq!(project.undo().unwrap(), 2);
        let before = project.clone();
        assert_eq!(project.record_edit(&before).unwrap(), None);
        assert_eq!(project.redo().unwrap(), 2);
        assert_eq!(project.undo().unwrap(), 2);
        let before = project.clone();
        project.set_comment(0x401008, "new branch");
        assert_eq!(project.record_edit(&before).unwrap(), Some(3));
        assert_eq!(
            project
                .history
                .revisions()
                .iter()
                .map(|r| r.id)
                .collect::<Vec<_>>(),
            vec![1, 3]
        );
        assert!(project.redo().is_err());
        assert_eq!(project.undo().unwrap(), 3);
        assert_eq!(project.undo().unwrap(), 1);
        assert!(project.undo().is_err());
        assert!(project.names.is_empty());
    }

    #[test]
    fn a_conflict_in_a_later_change_does_not_partially_undo() {
        let mut project = empty();
        let before = project.clone();
        project.set_name(0x401000, "parse");
        project.set_comment(0x401008, "recorded");
        project.record_edit(&before).unwrap();
        project.set_comment(0x401008, "manual edit");
        let conflicted = project.clone();
        assert!(project.undo().is_err());
        assert_eq!(project, conflicted);
    }

    #[test]
    fn redo_conflicts_and_history_changes_during_edit_are_refused() {
        let mut project = empty();
        let original = project.clone();
        project.set_name(0x401000, "parse");
        project.record_edit(&original).unwrap();
        project.undo().unwrap();
        project.set_name(0x401000, "manual");
        let before = project.clone();
        assert!(project.redo().is_err());
        assert_eq!(project, before);
        project.history.cursor = 1;
        assert!(project.record_edit(&before).is_err());
    }

    #[test]
    fn removal_and_legacy_stop_order_are_reversible() {
        let mut project = empty();
        project.set_name(0x401000, "legacy");
        project.breakpoints = vec![3, 1, 3];
        let before = project.clone();
        project.clear_name(0x401000);
        project.remove_breakpoint(3);
        project.record_edit(&before).unwrap();
        let after = project.clone();
        project.undo().unwrap();
        assert!(project.diff(&before).unwrap().is_empty());
        project.redo().unwrap();
        assert_eq!(project, after);
    }

    #[test]
    fn diff_is_deterministic_and_requires_the_same_binary() {
        let mut original = empty();
        original.set_name(8, "old");
        let mut changed = original.clone();
        changed.binary_path = "moved.bin".into();
        assert!(original.diff(&changed).unwrap().is_empty());
        changed.set_name(8, "new");
        changed.set_name(4, "added");
        let diff = original.diff(&changed).unwrap();
        assert!(matches!(diff[0], DecisionChange::Name { address: 4, .. }));
        assert!(matches!(diff[1], DecisionChange::Name { address: 8, .. }));
        assert_eq!(original.diff(&changed).unwrap(), diff);
        changed.binary_hash = "other".into();
        assert!(matches!(
            original.diff(&changed),
            Err(ProjectError::WrongBinary { .. })
        ));
    }

    #[test]
    fn malformed_history_is_rejected_on_read_and_write() {
        let mut project = empty();
        let before = project.clone();
        project.set_name(8, "new");
        project.record_edit(&before).unwrap();
        let dir = fission_util::tempdir::tempdir().unwrap();
        let path = dir.path().join("project.json");
        for (cursor, id, next_id) in [(2, 1, 2), (1, 0, 2), (1, 2, 2), (1, 1, 0)] {
            let mut invalid = project.clone();
            invalid.history.cursor = cursor;
            invalid.history.revisions[0].id = id;
            invalid.history.next_id = next_id;
            assert!(invalid.write_unconditional(&path).is_err());
            assert!(!path.exists());
            std::fs::write(&path, serde_json::to_vec(&invalid).unwrap()).unwrap();
            assert!(matches!(
                Project::read(&path),
                Err(ProjectError::History(_))
            ));
            std::fs::remove_file(&path).unwrap();
        }
    }

    #[test]
    fn a_project_with_more_than_the_history_cap_of_edits_stays_readable() {
        let cap = ProjectLimits::default().max_history_revisions;
        let mut project = empty();
        // Seed `cap` revisions directly (cloning the whole project per edit
        // would make the test quadratic), then push past the cap with real edits.
        for id in 1..=cap as u64 {
            project.history.revisions.push(Revision {
                id,
                changes: vec![DecisionChange::Name {
                    address: 8,
                    before: None,
                    after: Some("seed".into()),
                }],
            });
        }
        project.history.cursor = cap;
        project.history.next_id = cap as u64 + 1;
        project.set_name(8, "seed");

        let dir = fission_util::tempdir::tempdir().unwrap();
        let path = dir.path().join("project.json");
        let mut rev = project.create_if_absent(&path).unwrap();
        for i in 0..3 {
            let (loaded, _) = Project::read_with_revision(&path).unwrap();
            let (next, recorded, committed) = loaded
                .unwrap()
                .commit_edit(&path, &rev, |p| {
                    p.set_name(8, &format!("edit{i}"));
                    Ok(())
                })
                .unwrap();
            assert_eq!(recorded, Some(cap as u64 + 1 + i));
            assert_eq!(next.history.revisions().len(), cap, "history is bounded");
            rev = committed;
        }
        let reread = Project::read(&path).unwrap().unwrap();
        assert_eq!(reread.history.revisions().len(), cap);
        assert_eq!(reread.history.cursor(), cap);
        assert_eq!(reread.history.revisions()[0].id, 4, "oldest were forgotten");
        // Undo semantics stay coherent: the newest edit still undoes.
        let mut reread = reread;
        assert_eq!(reread.undo().unwrap(), cap as u64 + 3);
        assert_eq!(reread.names.get(&8).map(String::as_str), Some("edit1"));
    }

    #[test]
    fn an_already_oversized_history_is_trimmed_on_read_not_rejected() {
        let cap = ProjectLimits::default().max_history_revisions;
        let mut project = empty();
        for id in 1..=(cap as u64 + 5) {
            project.history.revisions.push(Revision {
                id,
                changes: vec![DecisionChange::Breakpoints {
                    before: vec![],
                    after: vec![id],
                }],
            });
        }
        project.history.cursor = cap + 5;
        project.history.next_id = cap as u64 + 6;
        let dir = fission_util::tempdir::tempdir().unwrap();
        let path = dir.path().join("old.json");
        std::fs::write(&path, serde_json::to_vec(&project).unwrap()).unwrap();
        let loaded = Project::read(&path).unwrap().unwrap();
        assert_eq!(loaded.history.revisions().len(), cap);
        assert_eq!(loaded.history.cursor(), cap);
        assert_eq!(loaded.history.revisions()[0].id, 6);
    }

    #[test]
    fn legacy_duplicate_breakpoints_in_state_and_history_are_readable() {
        let mut project = empty();
        project.set_name(0x401000, "legacy");
        project.breakpoints = vec![3, 1, 3];
        let before = project.clone();
        project.remove_breakpoint(3);
        project.record_edit(&before).unwrap();
        // The history entry keeps the duplicate; the live list is [1] now.
        assert!(matches!(
            &project.history.revisions()[0].changes[0],
            DecisionChange::Breakpoints { before, .. } if before == &vec![3, 1, 3]
        ));
        let dir = fission_util::tempdir::tempdir().unwrap();
        let path = dir.path().join("legacy.json");
        std::fs::write(&path, serde_json::to_vec(&project).unwrap()).unwrap();
        let mut loaded = Project::read(&path).unwrap().expect("legacy project reads");
        assert_eq!(loaded.breakpoints, vec![1]);
        loaded.undo().unwrap();
        assert_eq!(loaded.breakpoints, vec![3, 1]);

        // And a live duplicate list is deduplicated too.
        let mut live = empty();
        live.breakpoints = vec![3, 1, 3];
        std::fs::write(&path, serde_json::to_vec(&live).unwrap()).unwrap();
        assert_eq!(
            Project::read(&path).unwrap().unwrap().breakpoints,
            vec![3, 1]
        );

        // New duplicates are never written.
        let dir2 = fission_util::tempdir::tempdir().unwrap();
        let out = dir2.path().join("out.json");
        assert!(live.write_unconditional(&out).is_err());
        assert!(!out.exists());
        let mut fresh = empty();
        assert!(fresh.add_breakpoint(3));
        assert!(!fresh.add_breakpoint(3));
    }

    #[test]
    fn a_watchpoint_with_no_trigger_is_never_written() {
        let mut project = empty();
        project.add_watchpoint(Watch {
            address: 0x500000,
            size: 4,
            on_read: false,
            on_write: false,
        });
        let dir = fission_util::tempdir::tempdir().unwrap();
        let path = dir.path().join("project.json");
        assert!(project.create_if_absent(&path).is_err());
        assert!(!path.exists());
    }
}
