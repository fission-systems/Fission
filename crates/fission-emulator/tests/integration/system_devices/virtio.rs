//! VirtIO-MMIO block and network devices.

use super::{init_pic, machine, pattern, take_irq};
use fission_emulator::system::bus::DeviceId;
use fission_emulator::system::devices::{MemoryDisk, VirtioNet};
use fission_emulator::system::machine::PcMachine;

const BASE: u64 = 0xFEB2_0000;
const IRQ: u8 = 12;
const SIZE: u16 = 8;
const BUF: u64 = 0x20_0000;
/// Descriptor flags.
const NEXT: u16 = 1;
const WRITE: u16 = 2;

const NEEDS_RESET: u32 = 0x40;
const USED: u32 = 1;
const CONFIG_CHANGE: u32 = 2;

fn desc(queue: u64) -> u64 {
    0x10_0000 + queue * 0x3000
}

fn avail(queue: u64) -> u64 {
    desc(queue) + 0x1000
}

fn used(queue: u64) -> u64 {
    desc(queue) + 0x2000
}

/// Reset the device, negotiate `features` and set up `queues` queues.
fn start(m: &mut PcMachine, features: u32, queues: u64) {
    let write = |m: &mut PcMachine, reg: u64, value: u32| m.bus.write_phys_u32(BASE + reg, value);
    assert_eq!(m.bus.read_phys_u32(BASE), 0x7472_6976);
    write(m, 0x70, 0);
    write(m, 0x70, 3);
    write(m, 0x24, 0);
    write(m, 0x20, features);
    write(m, 0x24, 1);
    write(m, 0x20, 1); // VERSION_1
    write(m, 0x70, 0xB);
    assert_eq!(m.bus.read_phys_u32(BASE + 0x70), 0xB, "FEATURES_OK");
    for queue in 0..queues {
        m.bus
            .write_phys_bytes(avail(queue), &[0; 4 + 2 * SIZE as usize])
            .expect("RAM");
        m.bus.write_phys_u32(used(queue), 0);
        write(m, 0x30, queue as u32);
        write(m, 0x38, u32::from(SIZE));
        for (reg, addr) in [
            (0x80, desc(queue)),
            (0x90, avail(queue)),
            (0xA0, used(queue)),
        ] {
            m.bus.write_phys_u64(BASE + reg, addr);
        }
        write(m, 0x44, 1);
        assert_eq!(m.bus.read_phys_u32(BASE + 0x44), 1);
    }
    write(m, 0x70, 0xF);
}

fn set_desc(m: &mut PcMachine, queue: u64, index: u16, addr: u64, len: u32, flags: u16, next: u16) {
    let at = desc(queue) + u64::from(index) * 16;
    m.bus.write_phys_u64(at, addr);
    m.bus.write_phys_u32(at + 8, len);
    m.bus.write_phys_u16(at + 12, flags);
    m.bus.write_phys_u16(at + 14, next);
}

/// Make the chain at `head` available and notify.
fn submit(m: &mut PcMachine, queue: u64, head: u16) {
    let index = m.bus.read_phys_u16(avail(queue) + 2);
    let slot = avail(queue) + 4 + u64::from(index % SIZE) * 2;
    m.bus.write_phys_u16(slot, head);
    m.bus
        .write_phys_u16(avail(queue) + 2, index.wrapping_add(1));
    m.bus.write_phys_u32(BASE + 0x50, queue as u32);
}

fn used_index(m: &mut PcMachine, queue: u64) -> u16 {
    m.bus.read_phys_u16(used(queue) + 2)
}

fn used_length(m: &mut PcMachine, queue: u64) -> u32 {
    let slot = used_index(m, queue).wrapping_sub(1) % SIZE;
    m.bus.read_phys_u32(used(queue) + 8 + u64::from(slot) * 8)
}

/// Take the device's interrupt and return the InterruptStatus it acknowledged.
fn irq(m: &mut PcMachine) -> Option<u32> {
    m.tick_and_route(1);
    let mut status = 0;
    let line = take_irq(m, |m| {
        status = m.bus.read_phys_u32(BASE + 0x60);
        m.bus.write_phys_u32(BASE + 0x64, status);
    })?;
    assert_eq!(line, IRQ);
    Some(status)
}

fn assert_needs_reset(m: &mut PcMachine, why: &str) {
    assert_eq!(irq(m), Some(CONFIG_CHANGE), "{why}");
    let status = m.bus.read_phys_u32(BASE + 0x70);
    assert_eq!(status, 0xF | NEEDS_RESET, "{why}");
}

fn blk() -> PcMachine {
    let mut m = machine();
    let disk = Box::new(MemoryDisk::from_bytes(pattern(64 * 512)));
    m.attach_virtio_blk(BASE, disk, IRQ).expect("attach");
    init_pic(&mut m, &[IRQ]);
    start(&mut m, 1 << 9, 1);
    m
}

const HEADER: u64 = 0x18_0000;
const STATUS: u64 = HEADER + 0x10;

/// Issue a request and return its status byte.
fn blk_request(m: &mut PcMachine, kind: u32, sector: u64, data: &[(u64, u32)]) -> u8 {
    m.bus.write_phys_u32(HEADER, kind);
    m.bus.write_phys_u64(HEADER + 8, sector);
    m.bus.write_phys_u8(STATUS, 0xEE);
    set_desc(m, 0, 0, HEADER, 16, NEXT, 1);
    let mut next = 1;
    for &(addr, len) in data {
        let flags = if kind == 0 { NEXT | WRITE } else { NEXT };
        set_desc(m, 0, next, addr, len, flags, next + 1);
        next += 1;
    }
    set_desc(m, 0, next, STATUS, 1, WRITE, 0);
    let before = used_index(m, 0);
    submit(m, 0, 0);
    assert_eq!(irq(m), Some(USED));
    assert_eq!(used_index(m, 0), before.wrapping_add(1));
    m.bus.read_phys_u8(STATUS)
}

#[test]
fn virtio_blk_driver_reads_writes_and_flushes() {
    let mut m = blk();
    assert_eq!(m.bus.read_phys_u64(BASE + 0x100), 64);
    let expected = pattern(64 * 512);
    let mut data = vec![0; 3 * 512];
    assert_eq!(
        blk_request(&mut m, 0, 5, &[(BUF, 700), (BUF + 0x1000, 836)]),
        0
    );
    assert_eq!(used_length(&mut m, 0), 3 * 512 + 1);
    m.bus.read_phys_bytes(BUF, &mut data[..700]).unwrap();
    m.bus
        .read_phys_bytes(BUF + 0x1000, &mut data[700..])
        .unwrap();
    assert!(data == expected[5 * 512..8 * 512]);

    let regions = [(BUF, 700), (BUF + 0x1000, 836)];
    assert_eq!(blk_request(&mut m, 1, 61, &regions), 0);
    assert_eq!(used_length(&mut m, 0), 1);
    assert_eq!(blk_request(&mut m, 4, 0, &[]), 0);
    assert_eq!(blk_request(&mut m, 0, 61, &[(BUF + 0x2000, 1536)]), 0);
    m.bus.read_phys_bytes(BUF + 0x2000, &mut data).unwrap();
    assert!(data == expected[5 * 512..8 * 512]);
    m.tick_and_route(1);
    assert_eq!(take_irq(&mut m, |_| {}), None);
}

#[test]
fn virtio_blk_bad_requests_fail_without_moving_data() {
    let mut m = blk();
    for (kind, sector, data, status) in [
        (0, 64, vec![(BUF, 512)], 1),
        (0, u64::MAX, vec![(BUF, 512)], 1),
        (1, u64::MAX, vec![(BUF, 512)], 1),
        // The last sector and one more.
        (0, 63, vec![(BUF, 1024)], 1),
        (1, 63, vec![(BUF, 1024)], 1),
        (0, 0, vec![(BUF, 100)], 1),
        // 20 GiB in descriptors: the size check precedes any work.
        (0, 0, vec![(BUF, u32::MAX - 511); 5], 1),
        (1, 0, vec![(BUF, u32::MAX - 511); 5], 1),
        (0, 0, vec![(0xF000_0000, 512)], 1),
        (0, 0, vec![(u64::MAX - 100, 512)], 1),
        (1, 0, vec![(BASE, 512)], 1),
        (8, 0, vec![(BUF, 512)], 2),
    ] {
        assert_eq!(
            blk_request(&mut m, kind, sector, &data),
            status,
            "{data:x?}"
        );
    }
    assert_eq!(blk_request(&mut m, 0, 63, &[(BUF, 512)]), 0);
}

/// The end of the range is checked before the part that is on the disk moves.
#[test]
fn virtio_blk_writes_nothing_of_a_request_that_ends_past_the_disk() {
    let mut m = machine();
    // Larger than one service call moves.
    let disk = Box::new(MemoryDisk::new(4096));
    m.attach_virtio_blk(BASE, disk, IRQ).expect("attach");
    init_pic(&mut m, &[IRQ]);
    start(&mut m, 0, 1);
    m.bus.write_phys_bytes(BUF, &[0x5A; 512]).unwrap();
    let whole_disk_and_a_sector = [(BUF, 0x10_0000), (BUF, 0x10_0000), (BUF, 512)];
    assert_eq!(blk_request(&mut m, 1, 0, &whole_disk_and_a_sector), 1);
    assert_eq!(blk_request(&mut m, 0, 0, &[(BUF, 512)]), 0);
    let mut sector = [0xEE; 512];
    m.bus.read_phys_bytes(BUF, &mut sector).unwrap();
    assert_eq!(sector, [0; 512]);
}

#[test]
fn virtqueue_protocol_errors_stop_the_device_until_it_is_reset() {
    let mut m = blk();
    // Every slot holds a valid flush, but the index is further ahead than the
    // queue is long.
    m.bus.write_phys_u32(HEADER, 4);
    set_desc(&mut m, 0, 0, HEADER, 16, NEXT, 1);
    set_desc(&mut m, 0, 1, STATUS, 1, WRITE, 0);
    m.bus.write_phys_u16(avail(0) + 2, SIZE + 1);
    m.bus.write_phys_u32(BASE + 0x50, 0);
    assert_needs_reset(&mut m, "available index");
    assert_eq!(used_index(&mut m, 0), 0);
    m.bus.write_phys_u32(BASE + 0x50, 0);
    assert_eq!(irq(&mut m), None, "stopped");
    start(&mut m, 0, 1);
    assert_eq!(blk_request(&mut m, 0, 0, &[(BUF, 512)]), 0);

    set_desc(&mut m, 0, 0, HEADER, 16, NEXT, 1);
    set_desc(&mut m, 0, 1, BUF, 512, NEXT, 0);
    submit(&mut m, 0, 0);
    assert_needs_reset(&mut m, "descriptor loop");

    start(&mut m, 0, 1);
    submit(&mut m, 0, SIZE);
    assert_needs_reset(&mut m, "descriptor index");

    // The status byte has nowhere to go.
    start(&mut m, 0, 1);
    set_desc(&mut m, 0, 0, HEADER, 16, NEXT, 1);
    set_desc(&mut m, 0, 1, u64::MAX, 2, WRITE, 0);
    submit(&mut m, 0, 0);
    assert_needs_reset(&mut m, "status address");

    for (reg, why) in [(0x80, "table"), (0x90, "driver"), (0xA0, "device")] {
        start(&mut m, 0, 1);
        m.bus.write_phys_u32(BASE + 0x44, 0);
        m.bus.write_phys_u64(BASE + reg, u64::MAX - 0xF);
        m.bus.write_phys_u32(BASE + 0x44, 1);
        set_desc(&mut m, 0, 0, HEADER, 16, NEXT, 1);
        set_desc(&mut m, 0, 1, STATUS, 1, WRITE, 0);
        submit(&mut m, 0, 0);
        assert_needs_reset(&mut m, why);
    }

    // A queue size that is not a power of two never becomes ready.
    start(&mut m, 0, 1);
    m.bus.write_phys_u32(BASE + 0x44, 0);
    m.bus.write_phys_u32(BASE + 0x38, 6);
    m.bus.write_phys_u32(BASE + 0x44, 1);
    assert_eq!(m.bus.read_phys_u32(BASE + 0x44), 0);
    assert_needs_reset(&mut m, "queue size");
}

#[test]
fn a_queue_taken_back_during_a_transfer_gets_no_completion() {
    let mut m = machine();
    // Larger than one service call moves.
    let disk = Box::new(MemoryDisk::new(4096));
    m.attach_virtio_blk(BASE, disk, IRQ).expect("attach");
    init_pic(&mut m, &[IRQ]);
    start(&mut m, 0, 1);
    set_desc(&mut m, 0, 0, HEADER, 16, NEXT, 1);
    m.bus.write_phys_bytes(HEADER, &[0; 16]).unwrap();
    set_desc(&mut m, 0, 1, BUF, 0x18_0000, NEXT | WRITE, 2);
    set_desc(&mut m, 0, 2, STATUS, 1, WRITE, 0);
    submit(&mut m, 0, 0);
    assert_eq!(irq(&mut m), None, "still moving");
    m.bus.write_phys_u32(BASE + 0x44, 0);
    m.bus.write_phys_u32(BASE + 0x38, 0);
    for _ in 0..4 {
        assert_eq!(irq(&mut m), None);
    }
    assert_eq!(used_index(&mut m, 0), 0);
}

fn net() -> (PcMachine, DeviceId) {
    let mut m = machine();
    let id = m
        .attach_virtio_net(BASE, [2, 0, 0, 0, 0, 1], IRQ)
        .expect("attach");
    init_pic(&mut m, &[IRQ]);
    start(&mut m, 1 << 5, 2);
    (m, id)
}

#[test]
fn virtio_net_driver_sends_and_receives() {
    let (mut m, id) = net();
    assert_eq!(m.bus.read_phys_u32(BASE + 0x100), 2);
    // A receive buffer, then a frame in two pieces after its header.
    set_desc(&mut m, 0, 0, BUF, 0x1000, WRITE, 0);
    submit(&mut m, 0, 0);
    assert_eq!(irq(&mut m), None);
    let frame = pattern(100);
    m.bus.write_phys_bytes(BUF + 0x2000, &[0; 12]).unwrap();
    m.bus.write_phys_bytes(BUF + 0x200C, &frame).unwrap();
    set_desc(&mut m, 1, 0, BUF + 0x2000, 50, NEXT, 1);
    set_desc(&mut m, 1, 1, BUF + 0x2032, 62, 0, 0);
    submit(&mut m, 1, 0);
    assert_eq!(irq(&mut m), Some(USED));
    assert_eq!((used_index(&mut m, 1), used_index(&mut m, 0)), (1, 1));
    assert_eq!(used_length(&mut m, 0), 112);
    let mut received = vec![0; 112];
    m.bus.read_phys_bytes(BUF, &mut received).unwrap();
    assert_eq!(received[..12], [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0]);
    assert_eq!(received[12..], frame);
    let device = m.bus.device_mut::<VirtioNet>(id).expect("net");
    assert_eq!(device.pop_tx_frame(), Some(frame));
    assert_eq!(device.pop_tx_frame(), None);

    // A frame that does not fit comes back empty.
    device.push_rx_frame(vec![0xAB; 100]);
    set_desc(&mut m, 0, 0, BUF, 64, WRITE, 0);
    submit(&mut m, 0, 0);
    assert_eq!(irq(&mut m), Some(USED));
    assert_eq!(used_length(&mut m, 0), 0);
}

#[test]
fn virtio_net_keeps_a_bounded_number_of_bounded_frames() {
    let (mut m, id) = net();
    // One 64 KiB frame per descriptor, 1024 times.
    for index in 0..SIZE {
        set_desc(&mut m, 1, index, BUF, 0x1_000C, 0, 0);
    }
    for round in 0..128u16 {
        for index in 0..SIZE {
            submit(&mut m, 1, index);
        }
        assert_eq!(irq(&mut m), Some(USED));
        assert_eq!(used_index(&mut m, 1), (round + 1) * SIZE);
    }
    // Longer frames are consumed but not kept.
    set_desc(&mut m, 1, 0, 0, u32::MAX, NEXT, 1);
    set_desc(&mut m, 1, 1, 0, u32::MAX, 0, 0);
    submit(&mut m, 1, 0);
    assert_eq!(irq(&mut m), Some(USED));

    let device = m.bus.device_mut::<VirtioNet>(id).expect("net");
    let frames = std::iter::from_fn(|| device.pop_tx_frame());
    assert_eq!(
        frames.map(|frame| frame.len()).collect::<Vec<_>>(),
        [0x1_0000; 256]
    );
}

#[test]
fn virtio_net_receives_only_through_descriptors_of_the_queue() {
    let (mut m, id) = net();
    // A complete descriptor lies behind the end of the table.
    let outside = SIZE + 2;
    set_desc(&mut m, 0, outside, BUF, 64, WRITE, 0);
    let device = m.bus.device_mut::<VirtioNet>(id).expect("net");
    device.push_rx_frame(vec![0xAB; 20]);
    submit(&mut m, 0, outside);
    assert_needs_reset(&mut m, "head of a chain");
    assert_eq!(used_index(&mut m, 0), 0);
    assert_eq!(m.bus.read_phys_u64(BUF), 0, "nothing stored");
}

#[test]
fn virtio_net_buffers_outside_ram_stop_the_device() {
    for (addr, len) in [(u64::MAX - 4, 50), (u64::MAX - 100, 50), (BASE, 50)] {
        let (mut m, _) = net();
        set_desc(&mut m, 1, 0, addr, len, 0, 0);
        submit(&mut m, 1, 0);
        assert_needs_reset(&mut m, "transmit");

        let (mut m, id) = net();
        let device = m.bus.device_mut::<VirtioNet>(id).expect("net");
        device.push_rx_frame(vec![0xAB; 20]);
        set_desc(&mut m, 0, 0, addr, len, WRITE, 0);
        submit(&mut m, 0, 0);
        assert_needs_reset(&mut m, "receive");
    }
}
