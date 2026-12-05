//! Tests for the in-house benchmark harness in `benches/support/harness.rs`.

#[path = "../../benches/support/harness.rs"]
#[allow(dead_code)]
mod harness;

use harness::{Bencher, BenchmarkId, Criterion, Summary, fmt_ns};

#[test]
fn bencher_runs_the_routine_exactly_iters_times() {
    let mut calls = 0u64;
    let mut b = Bencher::new(7);
    b.iter(|| calls += 1);
    assert_eq!(calls, 7);
}

#[test]
fn summary_takes_min_median_max_for_odd_and_even_counts() {
    let mut odd = [5.0, 1.0, 3.0];
    assert_eq!(
        Summary::of(&mut odd),
        Summary {
            min: 1.0,
            median: 3.0,
            max: 5.0
        }
    );
    let mut even = [4.0, 1.0, 3.0, 2.0];
    assert_eq!(Summary::of(&mut even).median, 2.5);
}

#[test]
fn without_bench_flag_each_routine_runs_once() {
    let mut c = Criterion::from_arg_list(Vec::<String>::new());
    let mut group = c.benchmark_group("g");
    let mut calls = 0u64;
    group.bench_with_input(BenchmarkId::from_parameter(1), &(), |b, _| {
        b.iter(|| calls += 1)
    });
    group.finish();
    assert_eq!(calls, 1);
}

#[test]
fn filter_skips_benchmarks_whose_name_does_not_match() {
    let mut c = Criterion::from_arg_list(["--bench".to_string(), "keep".to_string()]);
    let mut group = c.benchmark_group("g");
    let mut skipped = 0u64;
    group.bench_with_input(BenchmarkId::from_parameter("drop"), &(), |b, _| {
        b.iter(|| skipped += 1)
    });
    group.finish();
    assert_eq!(skipped, 0);
}

#[test]
fn measuring_calibrates_then_samples() {
    let mut c = Criterion::from_arg_list(["--bench".to_string()]);
    let mut group = c.benchmark_group("g");
    group.sample_size(3);
    let mut calls = 0u64;
    group.bench_with_input(BenchmarkId::from_parameter("sleep"), &(), |b, _| {
        b.iter(|| {
            calls += 1;
            std::thread::sleep(std::time::Duration::from_millis(6));
        })
    });
    group.finish();
    // One calibration run of 1 iteration (already >= 5 ms) plus 3 samples of 1.
    assert_eq!(calls, 4);
}

#[test]
fn time_units_scale() {
    assert_eq!(fmt_ns(12.0), "12.0 ns");
    assert_eq!(fmt_ns(1_500.0), "1.500 us");
    assert_eq!(fmt_ns(2_000_000.0), "2.000 ms");
    assert_eq!(fmt_ns(3e9), "3.000 s");
}
