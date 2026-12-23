#![no_main]

use fission_core::work_budget::{StageWorkLimits, WorkMeter, WorkStage};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&limit, charges)) = data.split_first() else {
        return;
    };
    let limit = u64::from(limit);
    let meter = WorkMeter::new(StageWorkLimits {
        nir_build: limit,
        normalize: limit,
        render: limit,
    });
    let mut used = [0u64; 3];
    let mut first = None;
    for pair in charges.chunks_exact(2).take(2048) {
        let index = usize::from(pair[0] % 3);
        let stage = WorkStage::ALL[index];
        let units = u64::from(pair[1]);
        used[index] += units;
        if used[index] > limit && first.is_none() {
            first = Some(stage);
        }
        assert_eq!(meter.charge(stage, units), first.is_some());
        assert_eq!(meter.exhausted().map(|e| e.stage), first);
        let actual = meter.usage();
        assert_eq!([actual.nir_build, actual.normalize, actual.render], used);
    }
});
