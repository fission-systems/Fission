//! Microbenchmarks for the workflow reader used by preflight.
//! Run: cargo bench --profile quick-release -p xtask --bench throughput

mod common;

use common::{measure, measure_alloc};
use std::fmt::Write as _;
use std::hint::black_box;
use xtask::workflow;

fn synthetic_workflow(jobs: usize) -> String {
    let mut yaml = String::from(
        "on:\n  workflow_call:\n    inputs:\n      retries:\n        default: 2\nenv:\n  MODE: test\njobs:\n",
    );
    for i in 0..jobs {
        write!(
            yaml,
            "  job_{i}:\n    with:\n      retries: 2\n    steps:\n      - name: Check {i}\n        run: cargo check\n"
        )
        .unwrap();
    }
    yaml
}

fn main() {
    for jobs in [8, 32, 128, 512] {
        let yaml = synthetic_workflow(jobs);
        let job = format!("job_{}", jobs - 1);
        let step = format!("Check {}", jobs - 1);
        assert_eq!(workflow::job_input(&yaml, &job, "retries").unwrap(), "2");
        assert_eq!(workflow::step(&yaml, &step).unwrap().run, ["cargo check"]);
        assert_eq!(workflow::input_default(&yaml, "retries").unwrap(), "2");
        assert_eq!(
            workflow::workflow_env(&yaml).unwrap(),
            [("MODE".to_owned(), "test".to_owned())]
        );
        measure(&format!("scaling_job_input_n{jobs}"), 1_000, || {
            workflow::job_input(black_box(&yaml), black_box(&job), "retries").unwrap()
        });
        measure(&format!("scaling_step_n{jobs}"), 1_000, || {
            workflow::step(black_box(&yaml), black_box(&step)).unwrap()
        });
        measure_alloc(&format!("alloc_job_input_n{jobs}"), 200, || {
            workflow::job_with(black_box(&yaml), black_box(&job)).unwrap()
        });
    }

    let yaml = synthetic_workflow(32);
    measure("workflow_input_default", 5_000, || {
        workflow::input_default(black_box(&yaml), "retries").unwrap()
    });
    measure("workflow_env", 5_000, || {
        workflow::workflow_env(black_box(&yaml)).unwrap()
    });
    measure_alloc("alloc_workflow_env", 1_000, || {
        workflow::workflow_env(black_box(&yaml)).unwrap()
    });
}
