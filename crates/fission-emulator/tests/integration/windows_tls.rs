//! Windows HLE TLS slot allocation, reuse, per-thread isolation, last-error
//! semantics, and fault atomicity (`os::windows::threads`, `os::windows::hle`).

use std::path::PathBuf;

use anyhow::Result;
use fission_emulator::MachineState;
use fission_emulator::arch::ArchInfo;
use fission_emulator::core::Emulator;
use fission_emulator::os::env::HleResult;
use fission_emulator::os::windows::threads::TLS_OUT_OF_INDEXES;
use fission_emulator::os::{BareMetalEnv, WindowsEnv};
use fission_emulator::pcode::page_map::prot;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;

const INFINITE: u64 = 0xFFFF_FFFF;
const CREATE_SUSPENDED: u64 = 4;
const ERROR_SUCCESS: u64 = 0;
const ERROR_NOT_ENOUGH_MEMORY: u64 = 8;
const ERROR_INVALID_PARAMETER: u64 = 87;

const MAIN_RETURN: u64 = 0x1400_0111;
const THREAD_START: u64 = 0x1400_0222;
const THREAD_TEB_BASE: u64 = 0x7FF0_0000;

fn windows_emulator(testdata_rel: &str) -> Emulator {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(testdata_rel);
    let binary = LoadedBinary::from_file(&path).expect("load PE binary");
    let mut state = MachineState::new();
    let info =
        fission_emulator::os::windows::loader::load_pe(&mut state, &binary).expect("load_pe");
    let load_spec = binary.load_spec().expect("load_spec").clone();
    let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
        .expect("frontend")
        .into_iter()
        .next()
        .expect("sleigh");
    let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
        .expect("arch");
    let mut emu =
        Emulator::new(state, binary, sleigh, arch, Box::new(WindowsEnv::new())).expect("emulator");
    emu.apply_windows_image(info).expect("apply_windows_image");
    emu
}

fn dispatch_result(
    emu: &mut Emulator,
    name: &str,
    args: &[u64],
    return_to: u64,
) -> Result<HleResult> {
    let sp_reg = emu.arch.sp_reg;
    let sp = emu.read_register_u64(sp_reg)? - 0x40;
    emu.write_register_u64(sp_reg, sp)?;
    emu.set_call_frame(args, return_to)?;

    let os = std::mem::replace(&mut emu.os, std::sync::Arc::new(BareMetalEnv::new()));
    let result = os.dispatch_hle(emu, name);
    emu.os = os;
    match result {
        Ok(HleResult::Continue) => {
            emu.simulate_return_for(name)?;
            Ok(HleResult::Continue)
        }
        other => other,
    }
}

fn dispatch(emu: &mut Emulator, name: &str, args: &[u64], return_to: u64) -> HleResult {
    dispatch_result(emu, name, args, return_to).expect("dispatch HLE")
}

fn ret(emu: &mut Emulator) -> u64 {
    emu.read_register_u64(emu.arch.cc.return_reg())
        .expect("return value")
}

fn resumes_at(emu: &mut Emulator) -> u64 {
    let pc = emu
        .pc_override
        .take()
        .expect("thread switch leaves pc_override");
    emu.pc = pc;
    pc
}

fn read_teb_slot(emu: &mut Emulator, teb: u64, index: u64) -> u64 {
    let ptr_size = usize::from(emu.arch.pointer_size);
    let tls_slots = if ptr_size >= 8 { 0x1480 } else { 0xE10 };
    let addr = teb + tls_slots + index * ptr_size as u64;
    let ram = emu.state.ram_space();
    let bytes = emu
        .state
        .read_space(ram, addr, ptr_size)
        .expect("read TEB slot");
    let mut padded = [0u8; 8];
    padded[..ptr_size].copy_from_slice(&bytes);
    u64::from_le_bytes(padded)
}

fn write_teb_slot(emu: &mut Emulator, teb: u64, index: u64, value: u64) {
    let ptr_size = usize::from(emu.arch.pointer_size);
    let tls_slots = if ptr_size >= 8 { 0x1480 } else { 0xE10 };
    let addr = teb + tls_slots + index * ptr_size as u64;
    let ram = emu.state.ram_space();
    emu.state
        .write_space(ram, addr, &value.to_le_bytes()[..ptr_size])
        .expect("write TEB slot");
}

fn current_teb(emu: &Emulator) -> u64 {
    if emu.arch.pointer_size >= 8 {
        emu.gs_base
    } else {
        emu.fs_base
    }
}

fn check_single_thread_tls_reuse(testdata_rel: &str, sentinel: u64) {
    let mut emu = windows_emulator(testdata_rel);
    let teb = current_teb(&emu);

    dispatch(&mut emu, "TlsAlloc", &[], MAIN_RETURN);
    let idx = ret(&mut emu);
    assert_eq!(idx, 0);

    dispatch(&mut emu, "TlsSetValue", &[idx, sentinel], MAIN_RETURN);
    assert_eq!(ret(&mut emu), 1);
    assert_eq!(read_teb_slot(&mut emu, teb, idx), sentinel);
    dispatch(&mut emu, "TlsGetValue", &[idx], MAIN_RETURN);
    assert_eq!(ret(&mut emu), sentinel);

    dispatch(&mut emu, "TlsFree", &[idx], MAIN_RETURN);
    assert_eq!(ret(&mut emu), 1);

    dispatch(&mut emu, "TlsAlloc", &[], MAIN_RETURN);
    let reused = ret(&mut emu);
    assert_eq!(reused, idx, "freed slot index should be reused");

    assert_eq!(
        read_teb_slot(&mut emu, teb, reused),
        0,
        "direct TEB read after TlsAlloc reuse must observe NULL"
    );
    dispatch(&mut emu, "TlsGetValue", &[reused], MAIN_RETURN);
    assert_eq!(
        ret(&mut emu),
        0,
        "TlsGetValue after TlsAlloc reuse must return NULL"
    );
}

#[test]
fn single_thread_tls_index_reuse_clears_slot_and_direct_teb_read() {
    check_single_thread_tls_reuse("testdata/win_x64_exit.exe", 0xDEAD_BEEF_CAFE_BABE);
    check_single_thread_tls_reuse("testdata/x86_control_flow.exe", 0xDEAD_BEEF);
}

#[test]
fn multi_thread_tls_reuse_clears_runnable_suspended_and_waiting_threads_and_starts_new_threads_zeroed()
 {
    let mut emu = windows_emulator("testdata/win_x64_exit.exe");
    let main_teb = emu.gs_base;

    dispatch(&mut emu, "CreateEventA", &[0, 1, 0, 0], MAIN_RETURN);
    let ev = ret(&mut emu);

    dispatch(&mut emu, "TlsAlloc", &[], MAIN_RETURN);
    let idx = ret(&mut emu);
    dispatch(
        &mut emu,
        "TlsSetValue",
        &[idx, 0x1111_2222_3333_4444],
        MAIN_RETURN,
    );

    // Worker 1: exits after dirtying its own slot so exited threads are handled safely.
    dispatch(
        &mut emu,
        "CreateThread",
        &[0, 0, THREAD_START, 1, 0, 0],
        MAIN_RETURN,
    );
    assert!(matches!(
        dispatch(&mut emu, "SwitchToThread", &[], MAIN_RETURN),
        HleResult::Schedule
    ));
    assert_eq!(resumes_at(&mut emu), THREAD_START);
    dispatch(&mut emu, "TlsSetValue", &[idx, 0x2222], 0x1400_0300);
    assert!(matches!(
        dispatch(&mut emu, "ExitThread", &[0], 0),
        HleResult::Schedule
    ));
    assert_eq!(resumes_at(&mut emu), MAIN_RETURN);

    // Worker 2: blocks on `ev` (`Status::Waiting`), keeping a sentinel in `idx`.
    dispatch(
        &mut emu,
        "CreateThread",
        &[0, 0, THREAD_START, 2, 0, 0],
        MAIN_RETURN,
    );
    assert!(matches!(
        dispatch(&mut emu, "SwitchToThread", &[], MAIN_RETURN),
        HleResult::Schedule
    ));
    assert_eq!(resumes_at(&mut emu), THREAD_START);
    let waiting_teb = emu.gs_base;
    dispatch(&mut emu, "TlsSetValue", &[idx, 0x3333_4444], 0x1400_0301);
    assert!(matches!(
        dispatch(
            &mut emu,
            "WaitForSingleObject",
            &[ev, INFINITE],
            0x1400_0302
        ),
        HleResult::Schedule
    ));
    assert_eq!(resumes_at(&mut emu), MAIN_RETURN);

    // Worker 3: dirties `idx`, then yields back so it sits as `Status::Runnable`.
    dispatch(
        &mut emu,
        "CreateThread",
        &[0, 0, THREAD_START, 3, 0, 0],
        MAIN_RETURN,
    );
    assert!(matches!(
        dispatch(&mut emu, "SwitchToThread", &[], MAIN_RETURN),
        HleResult::Schedule
    ));
    assert_eq!(resumes_at(&mut emu), THREAD_START);
    let runnable_teb = emu.gs_base;
    dispatch(&mut emu, "TlsSetValue", &[idx, 0x5555_6666], 0x1400_0303);
    assert!(matches!(
        dispatch(&mut emu, "SwitchToThread", &[], 0x1400_0304),
        HleResult::Schedule
    ));
    assert_eq!(resumes_at(&mut emu), MAIN_RETURN);

    // Worker 4: created `CREATE_SUSPENDED` (`Status::Suspended`), pre-seeded with a stale value.
    dispatch(
        &mut emu,
        "CreateThread",
        &[0, 0, THREAD_START, 4, CREATE_SUSPENDED, 0],
        MAIN_RETURN,
    );
    let h_susp = ret(&mut emu);
    let suspended_teb = THREAD_TEB_BASE + 3 * 0x2000;
    assert_eq!(
        fission_emulator::os::windows::threads::read_pointer(&mut emu, suspended_teb + 0x30)
            .unwrap(),
        suspended_teb,
        "TEB self pointer identifies the suspended thread's TEB"
    );
    write_teb_slot(&mut emu, suspended_teb, idx, 0x7777_8888);

    // Free and reallocate `idx` on the main thread.
    dispatch(&mut emu, "TlsFree", &[idx], MAIN_RETURN);
    assert_eq!(ret(&mut emu), 1);
    dispatch(&mut emu, "TlsAlloc", &[], MAIN_RETURN);
    let reused = ret(&mut emu);
    assert_eq!(reused, idx);

    // All live threads must observe NULL immediately via direct TEB reads and HLE.
    assert_eq!(read_teb_slot(&mut emu, main_teb, reused), 0);
    assert_eq!(read_teb_slot(&mut emu, waiting_teb, reused), 0);
    assert_eq!(read_teb_slot(&mut emu, runnable_teb, reused), 0);
    assert_eq!(read_teb_slot(&mut emu, suspended_teb, reused), 0);

    dispatch(&mut emu, "TlsGetValue", &[reused], MAIN_RETURN);
    assert_eq!(ret(&mut emu), 0);
    dispatch(&mut emu, "TlsSetValue", &[reused, 0xAAAA], MAIN_RETURN);

    // Wake waiting thread and resume suspended thread, verifying every live
    // worker runs cleanly with a zeroed slot and stays isolated from main.
    dispatch(&mut emu, "SetEvent", &[ev], MAIN_RETURN);
    dispatch(&mut emu, "ResumeThread", &[h_susp], MAIN_RETURN);

    let mut verified_workers = std::collections::BTreeSet::new();
    while verified_workers.len() < 3 {
        let res = dispatch(&mut emu, "SwitchToThread", &[], MAIN_RETURN);
        assert!(matches!(res, HleResult::Schedule));
        let _ = resumes_at(&mut emu);
        let cur = emu.gs_base;
        if cur != main_teb {
            dispatch(&mut emu, "TlsGetValue", &[reused], 0x1400_0310);
            assert_eq!(
                ret(&mut emu),
                0,
                "resumed worker teb=0x{cur:x} must see NULL on reused slot"
            );
            verified_workers.insert(cur);
            assert!(matches!(
                dispatch(&mut emu, "ExitThread", &[0], 0),
                HleResult::Schedule
            ));
            let _ = resumes_at(&mut emu);
        }
    }
    assert!(verified_workers.contains(&waiting_teb));
    assert!(verified_workers.contains(&runnable_teb));
    assert!(verified_workers.contains(&suspended_teb));
    assert_eq!(emu.gs_base, main_teb);
    dispatch(&mut emu, "TlsGetValue", &[reused], MAIN_RETURN);
    assert_eq!(ret(&mut emu), 0xAAAA);

    // A brand-new thread created after reallocation also starts with zeroed slots.
    dispatch(
        &mut emu,
        "CreateThread",
        &[0, 0, THREAD_START, 5, 0, 0],
        MAIN_RETURN,
    );
    assert!(matches!(
        dispatch(&mut emu, "SwitchToThread", &[], MAIN_RETURN),
        HleResult::Schedule
    ));
    assert_eq!(resumes_at(&mut emu), THREAD_START);
    let new_teb = emu.gs_base;
    assert_eq!(read_teb_slot(&mut emu, new_teb, reused), 0);
    dispatch(&mut emu, "TlsGetValue", &[reused], 0x1400_0320);
    assert_eq!(ret(&mut emu), 0);
}

#[test]
fn tls_get_value_clears_last_error_on_success_and_reports_invalid_indices() {
    let mut emu = windows_emulator("testdata/win_x64_exit.exe");

    dispatch(&mut emu, "TlsAlloc", &[], MAIN_RETURN);
    let idx = ret(&mut emu);

    // Valid zero-valued TLS read clears last error to ERROR_SUCCESS.
    dispatch(&mut emu, "SetLastError", &[0x1234], MAIN_RETURN);
    dispatch(&mut emu, "TlsGetValue", &[idx], MAIN_RETURN);
    assert_eq!(ret(&mut emu), 0);
    dispatch(&mut emu, "GetLastError", &[], MAIN_RETURN);
    assert_eq!(ret(&mut emu), ERROR_SUCCESS);

    // Valid non-zero TLS read also clears last error.
    dispatch(&mut emu, "TlsSetValue", &[idx, 0xCAFE], MAIN_RETURN);
    assert_eq!(ret(&mut emu), 1);
    dispatch(&mut emu, "SetLastError", &[0x5678], MAIN_RETURN);
    dispatch(&mut emu, "TlsGetValue", &[idx], MAIN_RETURN);
    assert_eq!(ret(&mut emu), 0xCAFE);
    dispatch(&mut emu, "GetLastError", &[], MAIN_RETURN);
    assert_eq!(ret(&mut emu), ERROR_SUCCESS);

    // Out-of-range indices set ERROR_INVALID_PARAMETER.
    for bad in [64u64, 0xFFFF_FFFF] {
        dispatch(&mut emu, "SetLastError", &[0], MAIN_RETURN);
        dispatch(&mut emu, "TlsGetValue", &[bad], MAIN_RETURN);
        assert_eq!(ret(&mut emu), 0);
        dispatch(&mut emu, "GetLastError", &[], MAIN_RETURN);
        assert_eq!(ret(&mut emu), ERROR_INVALID_PARAMETER);

        dispatch(&mut emu, "SetLastError", &[0], MAIN_RETURN);
        dispatch(&mut emu, "TlsSetValue", &[bad, 1], MAIN_RETURN);
        assert_eq!(ret(&mut emu), 0);
        dispatch(&mut emu, "GetLastError", &[], MAIN_RETURN);
        assert_eq!(ret(&mut emu), ERROR_INVALID_PARAMETER);

        dispatch(&mut emu, "SetLastError", &[0], MAIN_RETURN);
        dispatch(&mut emu, "TlsFree", &[bad], MAIN_RETURN);
        assert_eq!(ret(&mut emu), 0);
        dispatch(&mut emu, "GetLastError", &[], MAIN_RETURN);
        assert_eq!(ret(&mut emu), ERROR_INVALID_PARAMETER);
    }

    // Freeing an already-free slot sets ERROR_INVALID_PARAMETER.
    dispatch(&mut emu, "TlsFree", &[idx], MAIN_RETURN);
    assert_eq!(ret(&mut emu), 1);
    dispatch(&mut emu, "SetLastError", &[0], MAIN_RETURN);
    dispatch(&mut emu, "TlsFree", &[idx], MAIN_RETURN);
    assert_eq!(ret(&mut emu), 0);
    dispatch(&mut emu, "GetLastError", &[], MAIN_RETURN);
    assert_eq!(ret(&mut emu), ERROR_INVALID_PARAMETER);

    // Exhaust all 64 slots -> 65th TlsAlloc returns TLS_OUT_OF_INDEXES.
    for expected in 0..64u64 {
        dispatch(&mut emu, "TlsAlloc", &[], MAIN_RETURN);
        assert_eq!(ret(&mut emu), expected);
    }
    dispatch(&mut emu, "SetLastError", &[0], MAIN_RETURN);
    dispatch(&mut emu, "TlsAlloc", &[], MAIN_RETURN);
    assert_eq!(ret(&mut emu), TLS_OUT_OF_INDEXES);
    dispatch(&mut emu, "GetLastError", &[], MAIN_RETURN);
    assert_eq!(ret(&mut emu), ERROR_NOT_ENOUGH_MEMORY);
}

#[test]
fn successful_tls_get_clears_only_the_calling_threads_last_error() {
    const MAIN_ERROR: u64 = 0x1234;
    const WORKER_ERROR: u64 = 0x5678;
    const WORKER_RETURN: u64 = 0x1400_0400;

    for fixture in ["testdata/win_x64_exit.exe", "testdata/x86_control_flow.exe"] {
        let mut emu = windows_emulator(fixture);
        let main_teb = current_teb(&emu);
        dispatch(&mut emu, "TlsAlloc", &[], MAIN_RETURN);
        let index = ret(&mut emu);
        assert_eq!(index, 0);

        dispatch(&mut emu, "SetLastError", &[MAIN_ERROR], MAIN_RETURN);
        dispatch(
            &mut emu,
            "CreateThread",
            &[0, 0, THREAD_START, 0, 0, 0],
            MAIN_RETURN,
        );
        assert!(matches!(
            dispatch(&mut emu, "SwitchToThread", &[], MAIN_RETURN),
            HleResult::Schedule
        ));
        assert_eq!(resumes_at(&mut emu), THREAD_START);
        let worker_teb = current_teb(&emu);
        assert_ne!(worker_teb, main_teb);
        dispatch(&mut emu, "GetLastError", &[], WORKER_RETURN);
        let initial_worker_error = ret(&mut emu);
        dispatch(&mut emu, "SetLastError", &[WORKER_ERROR], WORKER_RETURN);
        dispatch(&mut emu, "TlsGetValue", &[index], WORKER_RETURN);
        assert_eq!(ret(&mut emu), 0, "{fixture}");

        assert!(matches!(
            dispatch(&mut emu, "SwitchToThread", &[], WORKER_RETURN),
            HleResult::Schedule
        ));
        assert_eq!(resumes_at(&mut emu), MAIN_RETURN);
        assert_eq!(current_teb(&emu), main_teb);
        dispatch(&mut emu, "GetLastError", &[], MAIN_RETURN);
        assert_eq!(ret(&mut emu), MAIN_ERROR, "{fixture}");
        assert_eq!(initial_worker_error, ERROR_SUCCESS, "{fixture}");

        assert!(matches!(
            dispatch(&mut emu, "SwitchToThread", &[], MAIN_RETURN),
            HleResult::Schedule
        ));
        assert_eq!(resumes_at(&mut emu), WORKER_RETURN);
        assert_eq!(current_teb(&emu), worker_teb);
        dispatch(&mut emu, "GetLastError", &[], WORKER_RETURN);
        assert_eq!(ret(&mut emu), ERROR_SUCCESS, "{fixture}");
    }
}

#[test]
fn tls_alloc_memory_fault_does_not_publish_index_with_stale_slots() {
    let mut emu = windows_emulator("testdata/win_x64_exit.exe");
    emu.state.enforce_page_faults = true;
    let main_teb = emu.gs_base;

    dispatch(&mut emu, "TlsAlloc", &[], MAIN_RETURN);
    let idx = ret(&mut emu);
    dispatch(&mut emu, "TlsSetValue", &[idx, 0xDEAD], MAIN_RETURN);

    dispatch(
        &mut emu,
        "CreateThread",
        &[0, 0, THREAD_START, 0, 0, 0],
        MAIN_RETURN,
    );
    assert!(matches!(
        dispatch(&mut emu, "SwitchToThread", &[], MAIN_RETURN),
        HleResult::Schedule
    ));
    let _ = resumes_at(&mut emu);
    let worker_teb = emu.gs_base;
    dispatch(&mut emu, "TlsSetValue", &[idx, 0xBEEF], 0x1400_0400);
    assert!(matches!(
        dispatch(&mut emu, "SwitchToThread", &[], 0x1400_0401),
        HleResult::Schedule
    ));
    let _ = resumes_at(&mut emu);
    assert_eq!(emu.gs_base, main_teb);

    dispatch(&mut emu, "TlsFree", &[idx], MAIN_RETURN);
    assert_eq!(ret(&mut emu), 1);

    // Make the worker's TLS slot page read-only so slot initialization fails.
    emu.state
        .page_map
        .mprotect(worker_teb + 0x1000, 0x1000, prot::READ);
    let err = dispatch_result(&mut emu, "TlsAlloc", &[], MAIN_RETURN);
    assert!(err.is_err(), "unwritable TEB slot must abort TlsAlloc");

    // Restore SP left by the faulted call frame, then check atomicity.
    let sp = emu.read_register_u64(emu.arch.sp_reg).unwrap() + 0x40;
    emu.write_register_u64(emu.arch.sp_reg, sp).unwrap();

    // Neither partial slot zeroing on main nor index publication may occur.
    assert_eq!(read_teb_slot(&mut emu, main_teb, idx), 0xDEAD);
    assert_eq!(read_teb_slot(&mut emu, worker_teb, idx), 0xBEEF);
    dispatch(&mut emu, "TlsFree", &[idx], MAIN_RETURN);
    assert_eq!(ret(&mut emu), 0, "failed TlsAlloc must not publish index");

    // Once the TEB page is writable again, TlsAlloc reuses `idx` cleanly.
    emu.state
        .page_map
        .mprotect(worker_teb + 0x1000, 0x1000, prot::RW);
    dispatch(&mut emu, "TlsAlloc", &[], MAIN_RETURN);
    assert_eq!(ret(&mut emu), idx);
    assert_eq!(read_teb_slot(&mut emu, main_teb, idx), 0);
    assert_eq!(read_teb_slot(&mut emu, worker_teb, idx), 0);
}
