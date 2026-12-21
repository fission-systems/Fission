//! `NirRenderOptions` crosses the process boundary to the NIR worker as JSON.
//! Facts the worker cannot re-derive must survive that trip.

use fission_midend_core::{FloatParamReg, NirRenderOptions};

#[test]
fn cspec_float_param_regs_survive_the_worker_json_round_trip() {
    let regs = vec![
        vec![
            FloatParamReg {
                name: "f12".to_string(),
                bits: 64,
            },
            FloatParamReg {
                name: "f12_s".to_string(),
                bits: 32,
            },
        ],
        vec![FloatParamReg {
            name: "f14".to_string(),
            bits: 64,
        }],
    ];
    let options = NirRenderOptions {
        cspec_float_param_offsets: Some(vec![0x1060, 0x1068]),
        cspec_float_param_regs: Some(regs.clone()),
        cspec_float_shares_int_slots: true,
        ..Default::default()
    };

    let json = serde_json::to_string(&options).expect("options serialize");
    let back: NirRenderOptions = serde_json::from_str(&json).expect("options deserialize");

    assert_eq!(back.cspec_float_param_regs, Some(regs));
    assert_eq!(back.cspec_float_param_offsets, Some(vec![0x1060, 0x1068]));
    assert!(back.cspec_float_shares_int_slots);
}
