//! `fission db` -- read and edit what someone decided about a binary.
//!
//! Everything else this tool prints is derived: run it again and you get it
//! again. What a person or an agent *chose* -- a name for `FUN_00401230`, a
//! note about why a loop matters, a breakpoint that took an hour to find --
//! cannot be re-derived, and this is the only place it goes.
//!
//! Editing loads the binary, because a decision has to be about something
//! that exists: naming an address no function starts at is almost always a
//! typo, and finding that out a week later, from a name that silently never
//! appeared, is worse than being told now.

use anyhow::{Context, Result, bail};
use serde_json::json;

use crate::cli::args::{DbArgs, DbCommand};
use crate::cli::output::escape_for_terminal;
use fission_loader::loader::LoadedBinary;
use fission_project::{Project, ProjectLock};

pub fn run(args: DbArgs) -> Result<()> {
    let path = args
        .project_path
        .clone()
        .unwrap_or_else(|| Project::default_path(&args.binary));

    if let DbCommand::Recover {
        remove_stale_lock,
        dry_run,
    } = args.command
    {
        return recover(&path, remove_stale_lock, dry_run, args.json);
    }

    // The same image every other command analyses (unpacked when packed),
    // so the project is keyed by the hash `list`/`decomp` see.
    let mut binary = crate::cli::unpack::load_analysed(&args.binary)?;
    // The same discovery every other command runs. Without it `db` sees only
    // the functions the container's symbol table names, and refuses to name
    // one that `list` had just printed -- which is how this was found.
    let _ = fission_static::analysis::discover_functions_with_runtime(&mut binary);

    let read_only = matches!(
        &args.command,
        DbCommand::Show | DbCommand::History | DbCommand::Diff { .. } | DbCommand::ApplyReport
    );
    let lock = if read_only {
        None
    } else {
        Some(ProjectLock::acquire(&path)?)
    };
    let (mut project, persisted_revision) =
        match Project::read_with_revision(&path).map_err(|e| anyhow::anyhow!("{e}"))? {
            (Some(existing), revision) => {
                if !existing.matches(&binary) {
                    bail!(
                        "{} was written for a different binary; move it aside or point at the \
                         file it describes",
                        path.display()
                    );
                }
                (existing, revision)
            }
            (None, revision) => (Project::for_binary(&binary), revision),
        };

    let command = match args.command {
        DbCommand::Show => return show(&project, &path, args.json),
        DbCommand::History => {
            if args.json {
                println!("{}", serde_json::to_string_pretty(&project.history)?);
            } else {
                for (index, revision) in project.history.revisions().iter().enumerate() {
                    let status = if index < project.history.cursor() {
                        "applied"
                    } else {
                        "undone"
                    };
                    println!(
                        "revision {} ({status}): {} change(s)",
                        revision.id,
                        revision.changes.len()
                    );
                    println!("{}", serde_json::to_string_pretty(&revision.changes)?);
                }
                if project.history.is_empty() {
                    println!("(no recorded edits)");
                }
            }
            return Ok(());
        }
        DbCommand::Diff { other } => {
            let other_project = Project::read(&other)?
                .with_context(|| format!("no project at {}", other.display()))?;
            let changes = project.diff(&other_project)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({ "changes": changes }))?
            );
            return Ok(());
        }
        DbCommand::ApplyReport => {
            let report = project
                .apply(&mut binary)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            if args.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "project_path": path.display().to_string(),
                        "names_applied": report.names_applied,
                        "signatures_applied": report.signatures_applied,
                        "comments_applied": report.comments_applied,
                        "breakpoints_applied": report.breakpoints_applied,
                        "watchpoints_applied": report.watchpoints_applied,
                        "total_applied": report.total_applied(),
                    }))?
                );
            } else {
                println!(
                    "{}: {} total ({} names, {} signatures, {} comments, {} breakpoints, {} watchpoints)",
                    escape_for_terminal(&path.display().to_string()),
                    report.total_applied(),
                    report.names_applied,
                    report.signatures_applied,
                    report.comments_applied,
                    report.breakpoints_applied,
                    report.watchpoints_applied,
                );
            }
            return Ok(());
        }
        DbCommand::Recover { .. } => unreachable!("handled before lock acquisition"),
        command => command,
    };

    let (value, text) = edit(&mut project, &binary, command)?;
    lock.as_ref()
        .expect("mutating command owns its project lock")
        .write_if_revision(&project, &persisted_revision)
        .with_context(|| format!("failed to save {}", path.display()))?;
    // A success payload describes committed bytes, never a pending edit.
    if args.json {
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        println!("{text}");
    }
    Ok(())
}

/// Make one edit to `project`, or move through its history (`undo`,
/// `redo`), and record the edit as a revision. Returns the `--json` report
/// (with the new `revision` for an edit) and the line printed without
/// `--json`. `binary` is the program the decisions are about: a name or a
/// signature must be for an address a function starts at.
///
/// The one implementation of every `fission_cli db` edit; the browser build
/// (`embed::Workspace`) calls it too. On an error `project` may be part way
/// through the edit, so a caller that keeps its project edits a copy.
/// `show`, `history` and `diff` are reads, not edits, and are refused.
pub(crate) fn edit(
    project: &mut Project,
    binary: &LoadedBinary,
    command: DbCommand,
) -> Result<(serde_json::Value, String)> {
    let before = project.clone();
    let history_move = matches!(&command, DbCommand::Undo | DbCommand::Redo);
    let mut reports = Vec::new();
    match command {
        DbCommand::Show
        | DbCommand::History
        | DbCommand::Diff { .. }
        | DbCommand::ApplyReport
        | DbCommand::Recover { .. } => {
            bail!("`show`, `history`, `diff`, `apply-report` and `recover` do not edit the project")
        }
        command @ (DbCommand::Undo | DbCommand::Redo) => {
            let (action, revision) = if matches!(command, DbCommand::Undo) {
                ("undo", project.undo()?)
            } else {
                ("redo", project.redo()?)
            };
            report(
                &mut reports,
                json!({ "action": action, "revision": revision }),
                || format!("{action} revision {revision}"),
            );
        }

        DbCommand::Name { addr, name } => {
            require_function(&binary, addr)?;
            let previous = project.set_name(addr, &name);
            report(
                &mut reports,
                json!({
                    "action": "name",
                    "address": format!("0x{addr:x}"),
                    "name": name,
                    "previous": previous,
                }),
                || match previous.as_deref() {
                    Some(old) => format!(
                        "0x{addr:012x}  {} -> {}",
                        escape_for_terminal(old),
                        escape_for_terminal(&name)
                    ),
                    None => format!("0x{addr:012x}  {}", escape_for_terminal(&name)),
                },
            );
        }

        DbCommand::RmName { addr } => {
            let Some(previous) = project.clear_name(addr) else {
                bail!("no name recorded at 0x{addr:x}");
            };
            report(
                &mut reports,
                json!({
                    "action": "rm-name",
                    "address": format!("0x{addr:x}"),
                    "previous": previous,
                }),
                || format!("0x{addr:012x}  forgot {}", escape_for_terminal(&previous)),
            );
        }

        DbCommand::Sig { addr, signature } => {
            require_function(&binary, addr)?;
            let parsed = fission_project::signature_syntax::parse(&signature)
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let rendered = fission_project::signature_syntax::render(&parsed);
            let previous = project.set_signature(addr, parsed);
            report(
                &mut reports,
                json!({
                    "action": "sig",
                    "address": format!("0x{addr:x}"),
                    "signature": rendered,
                    "previous": previous
                        .as_ref()
                        .map(fission_project::signature_syntax::render),
                }),
                || format!("0x{addr:012x}  {}", escape_for_terminal(&rendered)),
            );
        }

        DbCommand::RmSig { addr } => {
            if project.clear_signature(addr).is_none() {
                bail!("no signature recorded at 0x{addr:x}");
            }
            report(
                &mut reports,
                json!({ "action": "rm-sig", "address": format!("0x{addr:x}") }),
                || format!("0x{addr:012x}  signature removed"),
            );
        }

        DbCommand::Note { addr, text } => {
            project.set_comment(addr, &text);
            report(
                &mut reports,
                json!({
                    "action": "note",
                    "address": format!("0x{addr:x}"),
                    "text": text,
                }),
                || format!("0x{addr:012x}  {}", escape_for_terminal(&text)),
            );
        }

        DbCommand::RmNote { addr } => {
            if project.clear_comment(addr).is_none() {
                bail!("no note recorded at 0x{addr:x}");
            }
            report(
                &mut reports,
                json!({ "action": "rm-note", "address": format!("0x{addr:x}") }),
                || format!("0x{addr:012x}  note removed"),
            );
        }

        DbCommand::Bp { addr } => {
            let added = project.add_breakpoint(addr);
            report(
                &mut reports,
                json!({
                    "action": "bp",
                    "address": format!("0x{addr:x}"),
                    "added": added,
                }),
                || {
                    if added {
                        format!("0x{addr:012x}  breakpoint")
                    } else {
                        format!("0x{addr:012x}  breakpoint already recorded")
                    }
                },
            );
        }

        DbCommand::RmBp { addr } => {
            if !project.remove_breakpoint(addr) {
                bail!("no breakpoint recorded at 0x{addr:x}");
            }
            report(
                &mut reports,
                json!({ "action": "rm-bp", "address": format!("0x{addr:x}") }),
                || format!("0x{addr:012x}  breakpoint removed"),
            );
        }

        DbCommand::Watch {
            addr,
            size,
            read,
            no_write,
        } => {
            if size == 0 {
                bail!("a watchpoint needs at least one byte (--size)");
            }
            if !read && no_write {
                bail!("a watchpoint must trigger on something: use --read, or drop --no-write");
            }
            let watch = fission_project::Watch {
                address: addr,
                size,
                on_read: read,
                on_write: !no_write,
            };
            project.add_watchpoint(watch);
            report(
                &mut reports,
                json!({
                    "action": "watch",
                    "address": format!("0x{addr:x}"),
                    "size": size,
                    "on_read": read,
                    "on_write": !no_write,
                }),
                || format!("0x{addr:012x}  watchpoint ({size} bytes)"),
            );
        }

        DbCommand::RmWatch { addr } => {
            if !project.remove_watchpoint(addr) {
                bail!("no watchpoint recorded at 0x{addr:x}");
            }
            report(
                &mut reports,
                json!({ "action": "rm-watch", "address": format!("0x{addr:x}") }),
                || format!("0x{addr:012x}  watchpoint removed"),
            );
        }
    }

    let (mut value, text) = reports.pop().expect("every edit above reports what it did");
    if !history_move {
        value["revision"] = json!(project.record_edit(&before)?);
    }
    Ok((value, text))
}

/// A decision has to be about something that exists.
fn require_function(binary: &LoadedBinary, address: u64) -> Result<()> {
    if binary.functions.iter().any(|f| f.address == address) {
        return Ok(());
    }
    let nearest = binary
        .functions
        .iter()
        .filter(|f| f.address <= address)
        .max_by_key(|f| f.address);
    match nearest {
        Some(f)
            if address
                .checked_sub(f.address)
                .is_some_and(|offset| offset < f.size.max(1)) =>
        {
            bail!(
                "0x{address:x} is inside {} but not its entry; name 0x{:x} instead",
                escape_for_terminal(&f.name),
                f.address
            )
        }
        _ => {
            bail!("no function starts at 0x{address:x}; `fission_cli list` shows the ones that do")
        }
    }
}

fn recover(
    path: &std::path::Path,
    remove_stale_lock: bool,
    dry_run: bool,
    json_out: bool,
) -> Result<()> {
    let before = fission_project::inspect_recovery(path)?;
    let mut removed_stale_lock = false;
    let cleanup = if dry_run {
        None
    } else {
        if remove_stale_lock && let Some(lock) = &before.lock {
            let confirmation = fission_project::StaleLockConfirmation {
                expected_content_blake3: lock.content_blake3.clone(),
                operator_confirmed: true,
            };
            removed_stale_lock = fission_project::remove_stale_lock(path, &confirmation)?;
        }
        Some(fission_project::recover_abandoned_temps(path)?)
    };
    let after = if dry_run {
        before.clone()
    } else {
        fission_project::inspect_recovery(path)?
    };
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "action": "recover",
                "dry_run": dry_run,
                "removed_stale_lock": removed_stale_lock,
                "cleanup": cleanup,
                "inspection": after,
            }))?
        );
    } else {
        let removed_temps = cleanup
            .as_ref()
            .map_or(0, |report| report.removed_temp_files.len());
        let skipped_temps = cleanup
            .as_ref()
            .map_or(0, |report| report.skipped_temp_files.len());
        println!(
            "{}  lock_present={}  stale_lock_removed={}  temps_removed={}  temps_skipped={}  remaining_temps={}",
            escape_for_terminal(&path.display().to_string()),
            after.lock.is_some(),
            removed_stale_lock,
            removed_temps,
            skipped_temps,
            after.temp_files.len(),
        );
    }
    Ok(())
}

fn show(project: &Project, path: &std::path::Path, json_out: bool) -> Result<()> {
    if json_out {
        println!("{}", serde_json::to_string_pretty(project)?);
        return Ok(());
    }
    let display_path = path.display().to_string();
    println!("{}", escape_for_terminal(&display_path));
    if project.is_empty() {
        println!("  (nothing recorded yet)");
        return Ok(());
    }
    for (address, name) in &project.names {
        println!("  name  0x{address:012x}  {}", escape_for_terminal(name));
    }
    for (address, signature) in &project.signatures {
        let rendered = fission_project::signature_syntax::render(signature);
        println!(
            "  sig   0x{address:012x}  {}",
            escape_for_terminal(&rendered)
        );
    }
    for (address, comment) in &project.comments {
        println!(
            "  note  0x{address:012x}  {}",
            escape_for_terminal(&comment.text)
        );
    }
    for address in &project.breakpoints {
        println!("  bp    0x{address:012x}");
    }
    for watch in &project.watchpoints {
        println!(
            "  watch 0x{:012x}  {} bytes  {}{}",
            watch.address,
            watch.size,
            if watch.on_read { "r" } else { "" },
            if watch.on_write { "w" } else { "" },
        );
    }
    Ok(())
}

fn report(
    reports: &mut Vec<(serde_json::Value, String)>,
    value: serde_json::Value,
    text: impl FnOnce() -> String,
) {
    reports.push((value, text()));
}

#[cfg(test)]
mod tests {
    use super::require_function;
    use fission_loader::loader::{DataBuffer, FunctionInfo, LoadedBinaryBuilder};

    #[test]
    fn require_function_handles_near_max_address_plus_size_without_overflow() {
        let binary = LoadedBinaryBuilder::new("test.bin".into(), DataBuffer::Heap(vec![0; 16]))
            .format("ELF")
            .add_function(FunctionInfo {
                name: "high_fn".into(),
                address: u64::MAX - 4,
                size: 0x20,
                ..Default::default()
            })
            .build()
            .expect("build binary");

        assert!(require_function(&binary, u64::MAX - 4).is_ok());
        let err = require_function(&binary, u64::MAX).unwrap_err().to_string();
        assert!(err.contains("is inside high_fn"), "{err}");
    }
}
