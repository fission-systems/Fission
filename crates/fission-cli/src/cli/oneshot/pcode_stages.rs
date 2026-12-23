use super::pcode_diagnostics::{json_scalar, run_pcode_diagnostic, write_json};
use fission_loader::loader::LoadedBinary;
use serde_json::Value;
use std::io::{self, Write};

const STAGE_ORDER: &[&str] = &[
    "load",
    "decode",
    "raw_pcode",
    "nir_build",
    "normalize",
    "structuring",
    "render",
];

pub(super) fn emit_pcode_stages(
    binary: &LoadedBinary,
    addr: u64,
    max_bytes: usize,
    instruction_limit: usize,
    strict_indirect_stop: bool,
    json: bool,
) -> io::Result<()> {
    let run = run_pcode_diagnostic(
        binary,
        addr,
        max_bytes,
        instruction_limit,
        strict_indirect_stop,
    )?;
    if json {
        write_json(&run.bundle)?;
    } else {
        let mut stdout = io::stdout().lock();
        write!(stdout, "{}", render_stage_text(&run.bundle))?;
    }
    Ok(())
}

fn render_stage_text(bundle: &Value) -> String {
    let function = &bundle["function"];
    let name = function["name"].as_str().unwrap_or("<unknown>");
    let requested = function["requested_address"]
        .as_str()
        .unwrap_or("<unknown>");
    let resolved = function["resolved_address"].as_str().unwrap_or("<unknown>");

    let mut out = String::new();
    out.push_str(&format!(
        "p-code stages for {name} requested={requested} resolved={resolved}\n"
    ));
    out.push_str("stage status:\n");
    for stage in STAGE_ORDER {
        let status = bundle["stage_status"][stage].as_str().unwrap_or("unknown");
        out.push_str(&format!("  {stage}: {status}\n"));
    }

    if let Some(pipeline) = bundle.get("rust_sleigh_pipeline") {
        out.push_str("rust-sleigh pipeline:\n");
        push_optional_str(&mut out, "decode_stop_reason", pipeline);
        push_optional_usize(&mut out, "decode_attempt_count", pipeline);
        push_optional_usize(&mut out, "raw_pcode_op_count", pipeline);
        push_optional_usize(&mut out, "raw_pcode_block_count", pipeline);
        push_optional_usize(&mut out, "raw_pcode_edge_count", pipeline);
        if let Some(counts) = pipeline["template_source_counts"].as_object() {
            out.push_str("  template_source_counts:");
            if counts.is_empty() {
                out.push_str(" {}\n");
            } else {
                out.push('\n');
                for (source, count) in counts {
                    out.push_str(&format!("    {source}: {}\n", format_json_scalar(count)));
                }
            }
        }
    }

    if let Some(metrics) = bundle.get("stage_metrics") {
        out.push_str("stage metrics:\n");
        for key in [
            "validated_pcode_op_count",
            "invalid_pcode_shape_count",
            "build_duration_ms",
            "normalize_duration_ms",
            "structuring_duration_ms",
            "render_duration_ms",
        ] {
            if !metrics[key].is_null() {
                out.push_str(&format!("  {key}: {}\n", format_json_scalar(&metrics[key])));
            }
        }
    }

    if let Some(report) = bundle.get("pass_report") {
        render_pass_report(&mut out, report);
    }

    if let Some(buckets) = bundle["owner_buckets"].as_array() {
        out.push_str("owner buckets:");
        if buckets.is_empty() {
            out.push_str(" none\n");
        } else {
            out.push(' ');
            out.push_str(
                &buckets
                    .iter()
                    .map(format_json_scalar)
                    .collect::<Vec<_>>()
                    .join(", "),
            );
            out.push('\n');
        }
    }

    out
}

/// Human summary of `pass_report`: the disjoint phases, then the passes that
/// took the most time. The JSON keeps every pass, by name.
fn render_pass_report(out: &mut String, report: &Value) {
    const TOP_PASSES: usize = 15;
    if let Some(phases) = report["phase_ms"].as_object() {
        out.push_str("phase time (ms, disjoint):\n");
        for key in ["build", "structuring", "normalize", "render", "total"] {
            if let Some(v) = phases.get(key) {
                out.push_str(&format!("  {key}: {}\n", format_json_scalar(v)));
            }
        }
    }
    let Some(passes) = report["passes"].as_array() else {
        return;
    };
    let mut rows: Vec<&Value> = passes.iter().collect();
    rows.sort_by(|a, b| {
        let ta = a["total_ms"].as_f64().unwrap_or(0.0);
        let tb = b["total_ms"].as_f64().unwrap_or(0.0);
        tb.total_cmp(&ta)
            .then_with(|| a["pass"].as_str().cmp(&b["pass"].as_str()))
    });
    out.push_str(&format!(
        "passes by time ({} ran; top {}):\n",
        rows.len(),
        TOP_PASSES.min(rows.len())
    ));
    for row in rows.iter().take(TOP_PASSES) {
        out.push_str(&format!(
            "  {:<40} {:>9.3} ms  runs={} changed={}\n",
            row["pass"].as_str().unwrap_or("<unknown>"),
            row["total_ms"].as_f64().unwrap_or(0.0),
            format_json_scalar(&row["invocations"]),
            format_json_scalar(&row["changed"]),
        ));
    }
}

fn push_optional_str(out: &mut String, key: &str, value: &Value) {
    if let Some(s) = value[key].as_str() {
        if !s.is_empty() {
            out.push_str(&format!("  {key}: {s}\n"));
        }
    }
}

fn push_optional_usize(out: &mut String, key: &str, value: &Value) {
    if !value[key].is_null() {
        out.push_str(&format!("  {key}: {}\n", format_json_scalar(&value[key])));
    }
}

fn format_json_scalar(value: &Value) -> String {
    json_scalar(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pass_report_text_lists_phases_and_passes_slowest_first() {
        let report = serde_json::json!({
            "phase_ms": {"build": 5, "structuring": 2, "normalize": 3, "render": 1, "total": 11},
            "passes": [
                {"pass": "fast", "invocations": 1, "changed": 0, "total_ms": 0.25},
                {"pass": "slow", "invocations": 2, "changed": 1, "total_ms": 4.0},
            ],
        });
        let mut out = String::new();
        render_pass_report(&mut out, &report);
        assert!(out.contains("  total: 11\n"), "{out}");
        let slow = out.find("slow").expect("slow listed");
        let fast = out.find("fast").expect("fast listed");
        assert!(slow < fast, "slowest pass first:\n{out}");
        assert!(out.contains("2 ran; top 2"), "{out}");
    }
}
