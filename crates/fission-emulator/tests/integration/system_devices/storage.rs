//! ATA PIO, AHCI and NVMe disks.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{init_pic, machine, pattern, take_irq};
use fission_emulator::system::bus::IoDevice;
use fission_emulator::system::devices::{
    AHCI_DEFAULT_BASE, AtaController, BlockBackend, MemoryDisk, NVME_DEFAULT_BASE, NvmeController,
};
use fission_emulator::system::machine::PcMachine;

fn disk(sectors: usize) -> Box<MemoryDisk> {
    Box::new(MemoryDisk::from_bytes(pattern(sectors * 512)))
}

fn read_ram(m: &PcMachine, addr: u64, len: usize) -> Vec<u8> {
    let mut data = vec![0; len];
    m.bus.read_phys_bytes(addr, &mut data).expect("RAM");
    data
}

// ------------------------------------------------------------------ ATA PIO

const DATA: u16 = 0x1F0;
const STATUS: u16 = 0x1F7;

fn ata_machine() -> PcMachine {
    let mut m = machine();
    let ata = m.ata;
    *m.bus.device_mut::<AtaController>(ata).expect("ATA") = AtaController::primary(disk(16));
    init_pic(&mut m, &[14]);
    m
}

fn ata_command(m: &mut PcMachine, device: u8, lba: u8, count: u8, command: u8) {
    for (reg, value) in [
        (6, 0xE0 | (device << 4)),
        (2, count),
        (3, lba),
        (4, 0),
        (5, 0),
        (7, command),
    ] {
        m.bus.write_pio(DATA + reg, 1, u64::from(value));
    }
    m.tick_and_route(1);
}

/// Take IRQ14 and return the Status register the handler reads.
fn ata_irq(m: &mut PcMachine) -> Option<u64> {
    let mut status = 0;
    let irq = take_irq(m, |m| status = m.bus.read_pio(STATUS, 1))?;
    assert_eq!(irq, 14);
    m.tick_and_route(1);
    Some(status)
}

#[test]
fn ata_pio_moves_sectors_with_one_interrupt_each_at_any_port_width() {
    for width in [2u8, 4] {
        let mut m = ata_machine();
        let expected = pattern(16 * 512);
        ata_command(&mut m, 0, 3, 3, 0x20);
        for sector in 3..6 {
            assert_eq!(ata_irq(&mut m), Some(0x58), "DRQ for sector {sector}");
            let mut data = Vec::new();
            while data.len() < 512 {
                let word = m.bus.read_pio(DATA, width).to_le_bytes();
                data.extend_from_slice(&word[..usize::from(width)]);
            }
            assert_eq!(data, expected[sector * 512..][..512], "sector {sector}");
            m.tick_and_route(1);
        }
        assert_eq!(ata_irq(&mut m), None);
        assert_eq!(m.bus.read_pio(STATUS, 1), 0x50);

        // Write two sectors: an interrupt after each, none before the first.
        ata_command(&mut m, 0, 8, 2, 0x30);
        for sector in 0..2u8 {
            assert_eq!(ata_irq(&mut m).is_some(), sector > 0);
            for _ in 0..512 / u32::from(width) {
                m.bus
                    .write_pio(DATA, width, 0x0101_0101 * u64::from(sector + 1));
            }
            m.tick_and_route(1);
        }
        assert_eq!(ata_irq(&mut m), Some(0x50));
        ata_command(&mut m, 0, 9, 1, 0x20);
        assert_eq!(m.bus.read_pio(DATA, 4), 0x0202_0202);
    }
}

#[test]
fn ata_errors_interrupt_and_device_one_is_absent() {
    let mut m = ata_machine();
    // An unknown command aborts; a sector past the end is not found.
    for (lba, command, error) in [(0, 0xB0, 0x04), (15, 0x20, 0x10)] {
        ata_command(&mut m, 0, lba, 2, command);
        assert_eq!(ata_irq(&mut m), Some(0x51));
        assert_eq!(m.bus.read_pio(DATA + 1, 1), error);
    }
    // READ and WRITE SECTORS EXT of 65,536 sectors, which a count of 0 means.
    for command in [0x24, 0x34] {
        ata_command(&mut m, 0, 0, 0, command);
        assert_eq!(ata_irq(&mut m), Some(0x51), "no data request");
        assert_eq!(m.bus.read_pio(DATA + 1, 1), 0x10);
    }
    // CHS addressing is not implemented.
    m.bus.write_pio(DATA + 6, 1, 0xA0);
    m.bus.write_pio(STATUS, 1, 0x20);
    m.tick_and_route(1);
    assert_eq!(ata_irq(&mut m), Some(0x51));

    ata_command(&mut m, 1, 0, 1, 0xEC);
    assert_eq!(m.bus.read_pio(STATUS, 1), 0);
    assert_eq!(ata_irq(&mut m), None);

    ata_command(&mut m, 0, 0, 1, 0xEC);
    assert_eq!(ata_irq(&mut m), Some(0x58));
    let words: Vec<u64> = (0..256).map(|_| m.bus.read_pio(DATA, 2)).collect();
    assert_eq!(words[49] & 0x300, 0x200, "LBA without DMA");
    assert_eq!((words[60], words[61], words[100]), (16, 0, 16));
    assert_eq!(words[83] & 0xC400, 0x4400, "valid word with LBA48");
}

// --------------------------------------------------------------------- AHCI

const AHCI: u64 = AHCI_DEFAULT_BASE;
const CLB: u64 = 0x12_0000;
const FB: u64 = 0x12_1000;
const TABLE: u64 = 0x12_2000;
const BUF: u64 = 0x20_0000;
const PXIS: u64 = AHCI + 0x110;
const PXCMD: u64 = AHCI + 0x118;
const PXTFD: u64 = AHCI + 0x120;
const PXCI: u64 = AHCI + 0x138;
const DHRS: u32 = 1 << 0;
const PSS: u32 = 1 << 1;
const OFS: u32 = 1 << 24;
const HBFS: u32 = 1 << 29;
const TFES: u32 = 1 << 30;

fn ahci_machine() -> PcMachine {
    let mut m = machine();
    m.attach_ahci(disk(256), 10).expect("attach");
    init_pic(&mut m, &[10]);
    for (reg, value) in [
        (0x004, 1 << 31 | 1 << 1), // GHC.AE, GHC.IE
        (0x100, CLB as u32),
        (0x104, 0),
        (0x108, FB as u32),
        (0x10C, 0),
        (0x114, DHRS | PSS | OFS | HBFS | TFES),
        (0x118, 1 << 4 | 1), // FRE, ST
    ] {
        m.bus.write_phys_u32(AHCI + reg, value);
    }
    m
}

/// Build a command in `slot` and issue it.
fn ahci_issue(
    m: &mut PcMachine,
    slot: u64,
    command: u8,
    lba: u64,
    count: u16,
    prds: &[(u64, u32)],
) {
    let table = TABLE + slot * 0x200;
    let header = CLB + slot * 32;
    m.bus.write_phys_u32(header, 5 | (prds.len() as u32) << 16);
    m.bus.write_phys_u32(header + 4, 0);
    m.bus.write_phys_u64(header + 8, table);
    let lba = lba.to_le_bytes();
    let count = count.to_le_bytes();
    let fis = [
        0x27, 0x80, command, 0, lba[0], lba[1], lba[2], 0x40, lba[3], lba[4], lba[5], 0, count[0],
        count[1], 0, 0, 0, 0, 0, 0,
    ];
    m.bus.write_phys_bytes(table, &fis).expect("RAM");
    for (entry, &(addr, len)) in (0u64..).zip(prds) {
        let entry = table + 0x80 + entry * 16;
        m.bus.write_phys_u64(entry, addr);
        m.bus.write_phys_u32(entry + 12, len - 1);
    }
    m.bus.write_phys_u32(PXCI, 1 << slot);
}

/// Run the port until it interrupts and return `PxIS` as the handler clears it.
fn ahci_irq(m: &mut PcMachine) -> Option<u32> {
    let mut is = 0;
    for _ in 0..64 {
        m.tick_and_route(1);
        let irq = take_irq(m, |m| {
            is = m.bus.read_phys_u32(PXIS);
            m.bus.write_phys_u32(PXIS, is);
            m.bus.write_phys_u32(AHCI + 0x08, 1);
        });
        if irq.is_some() {
            return Some(is);
        }
    }
    None
}

#[test]
fn ahci_driver_identifies_reads_and_writes() {
    let mut m = ahci_machine();
    ahci_issue(&mut m, 0, 0xEC, 0, 0, &[(BUF, 512)]);
    assert_eq!(ahci_irq(&mut m), Some(PSS));
    assert_eq!(m.bus.read_phys_u32(PXCI), 0);
    let mut word = |index: u64| m.bus.read_phys_u16(BUF + index * 2);
    assert_eq!(word(49) & 0x300, 0x300, "LBA and DMA");
    assert_eq!((word(60), word(61), word(100)), (256, 0, 256));
    assert_eq!(word(83) & 0xC400, 0x4400);
    assert_eq!(word(87) & 0xC000, 0x4000);
    assert_ne!(word(88) & 0x3F, 0, "Ultra DMA modes");

    // 20 sectors scattered over three regions, one of them odd-sized.
    let expected = pattern(256 * 512);
    let regions = [(BUF, 1000), (BUF + 0x3000, 9000), (BUF + 0x8002, 8192)];
    ahci_issue(&mut m, 3, 0x25, 100, 20, &regions);
    assert_eq!(ahci_irq(&mut m), Some(DHRS));
    let mut data = Vec::new();
    for (addr, len) in regions {
        data.extend(read_ram(&m, addr, len as usize));
    }
    assert!(data[..20 * 512] == expected[100 * 512..120 * 512]);
    assert_eq!(m.bus.read_phys_u32(CLB + 3 * 32 + 4), 20 * 512, "PRDBC");
    assert_eq!(m.bus.read_phys_u32(FB + 0x40) & 0xFF_00FF, 0x50_0034);

    // Two slots issued together both finish; the write is read back.
    ahci_issue(&mut m, 1, 0x35, 40, 20, &regions);
    ahci_issue(&mut m, 2, 0x25, 40, 1, &[(BUF + 0x1_0000, 512)]);
    assert_eq!(ahci_irq(&mut m), Some(DHRS));
    assert_eq!(ahci_irq(&mut m), Some(DHRS));
    assert_eq!(m.bus.read_phys_u32(PXCI), 0);
    let sector = read_ram(&m, BUF + 0x1_0000, 512);
    assert!(sector == expected[100 * 512..101 * 512]);
    assert_eq!(ahci_irq(&mut m), None);
}

#[test]
fn ahci_failures_are_fatal_until_the_port_restarts() {
    let mut m = ahci_machine();
    let top = 0u64.wrapping_sub(0x80);
    for (lba, count, prd, is) in [
        (250, 7, (BUF, 7 * 512), TFES | DHRS),
        (u64::MAX >> 16, 1, (BUF, 512), TFES | DHRS),
        (0, 2, (BUF, 512), OFS),
        (0, 1, (0xF000_0000, 512), HBFS),
        (0, 1, (u64::MAX - 100, 512), HBFS),
        (0, 1, (AHCI, 512), HBFS),
    ] {
        ahci_issue(&mut m, 5, 0x25, lba, count, &[prd]);
        assert_eq!(ahci_irq(&mut m), Some(is), "lba {lba:#x} prd {prd:x?}");
        // The failed command stays issued, and nothing else runs.
        ahci_issue(&mut m, 6, 0x25, 0, 1, &[(BUF, 512)]);
        assert_eq!(ahci_irq(&mut m), None);
        assert_eq!(m.bus.read_phys_u32(PXCI), 1 << 5 | 1 << 6);
        let error = m.bus.read_phys_u32(PXTFD);
        assert_eq!(error & 1, u32::from(is & TFES != 0), "PxTFD {error:#x}");
        // Restart the port as AHCI 6.2.2.1 says.
        m.bus.write_phys_u32(PXCMD, 1 << 4);
        assert_eq!(m.bus.read_phys_u32(PXCI), 0);
        ahci_issue(&mut m, 0, 0x25, 0, 1, &[(BUF, 512)]);
        assert_eq!(m.bus.read_phys_u32(PXCI), 0, "ST is clear");
        m.bus.write_phys_u32(PXCMD, 1 << 4 | 1);
    }
    // Structures at the top of the address space.
    ahci_issue(&mut m, 31, 0x25, 0, 1, &[(BUF, 512)]);
    m.bus.write_phys_u64(CLB + 31 * 32 + 8, top);
    assert_eq!(ahci_irq(&mut m), Some(HBFS));
    m.bus.write_phys_u32(PXCMD, 1 << 4);
    m.bus.write_phys_u64(AHCI + 0x100, u64::MAX);
    m.bus.write_phys_u32(PXCMD, 1 << 4 | 1);
    m.bus.write_phys_u32(PXCI, 1 << 31);
    assert_eq!(ahci_irq(&mut m), Some(HBFS));
}

/// The sector count is checked against the disk before anything is moved,
/// however much the PRD table describes.
#[test]
fn ahci_refuses_transfers_past_the_end_of_the_disk() {
    for (command, lba, prd) in [
        // A count of 0 asks for 65,536 sectors; the disk has 6 left.
        (0x25, 250, (BUF, 0x40_0000)),
        (0x35, 250, (BUF, 0x40_0000)),
        (0x35, u64::MAX >> 16, (BUF, 512)),
    ] {
        let mut m = ahci_machine();
        let count = u16::from(prd.1 == 512);
        m.bus.write_phys_u32(BUF, 0x5A5A_5A5A);
        ahci_issue(&mut m, 0, command, lba, count, &[prd]);
        assert_eq!(ahci_irq(&mut m), Some(TFES | DHRS), "{command:#x} {lba:#x}");
        // DRDY, DSC and ERR, with IDNF in the Error register.
        assert_eq!(m.bus.read_phys_u32(PXTFD), 0x1051);
        assert_eq!(m.bus.read_phys_u32(CLB + 4), 0, "PRDBC");
        assert_eq!(m.bus.read_phys_u32(BUF), 0x5A5A_5A5A);
        // The sectors the command could have reached are as they were.
        m.bus.write_phys_u32(PXCMD, 1 << 4);
        m.bus.write_phys_u32(PXCMD, 1 << 4 | 1);
        ahci_issue(&mut m, 0, 0x25, 250, 6, &[(BUF, 6 * 512)]);
        assert_eq!(ahci_irq(&mut m), Some(DHRS));
        assert!(read_ram(&m, BUF, 6 * 512) == pattern(256 * 512)[250 * 512..]);
    }
}

// --------------------------------------------------------------------- NVMe

const NVME: u64 = NVME_DEFAULT_BASE;
const CSTS: u64 = NVME + 0x1C;
/// Admin queues, then I/O queues, of 16 entries.
const SQ: [u64; 2] = [0x10_0000, 0x10_2000];
const CQ: [u64; 2] = [0x10_1000, 0x10_3000];
const LIST: u64 = 0x10_4000;
const ENTRIES: u32 = 16;

pub(super) struct Nvme {
    pub(super) m: PcMachine,
    tail: [u32; 2],
    head: [u32; 2],
    phase: [bool; 2],
}

#[derive(Default)]
pub(super) struct Command {
    pub(super) opcode: u8,
    pub(super) nsid: u32,
    pub(super) prp: [u64; 2],
    pub(super) cdw: [u32; 3],
}

impl Nvme {
    pub(super) fn new() -> Self {
        let mut m = machine();
        m.attach_nvme(disk(1024), 11).expect("attach");
        init_pic(&mut m, &[11]);
        let mut driver = Self {
            m,
            tail: [0; 2],
            head: [0; 2],
            phase: [true; 2],
        };
        driver.enable(ENTRIES);
        driver
    }

    fn enable(&mut self, entries: u32) {
        let bus = &mut self.m.bus;
        bus.write_phys_u32(NVME + 0x24, (entries - 1) << 16 | (entries - 1));
        bus.write_phys_u64(NVME + 0x28, SQ[0]);
        bus.write_phys_u64(NVME + 0x30, CQ[0]);
        bus.write_phys_u32(NVME + 0x14, 0x0046_0001);
        assert_eq!(bus.read_phys_u32(CSTS), 1);
    }

    pub(super) fn create_io_queues(&mut self) {
        let size = (ENTRIES - 1) << 16 | 1;
        assert_eq!(self.admin(0x05, 0, CQ[1], [size, 0b11, 0]), 0);
        assert_eq!(self.admin(0x01, 0, SQ[1], [size, 1 << 16 | 1, 0]), 0);
    }

    /// Queue a command without ringing the doorbell.
    pub(super) fn queue(&mut self, queue: usize, cid: u16, command: &Command) {
        let mut entry = [0u32; 16];
        entry[0] = u32::from(command.opcode) | u32::from(cid) << 16;
        entry[1] = command.nsid;
        for (i, prp) in command.prp.iter().enumerate() {
            entry[6 + 2 * i] = *prp as u32;
            entry[7 + 2 * i] = (prp >> 32) as u32;
        }
        entry[10..13].copy_from_slice(&command.cdw);
        let raw: Vec<u8> = entry.iter().flat_map(|word| word.to_le_bytes()).collect();
        let at = SQ[queue] + u64::from(self.tail[queue]) * 64;
        self.m.bus.write_phys_bytes(at, &raw).expect("RAM");
        self.tail[queue] = (self.tail[queue] + 1) % ENTRIES;
    }

    fn ring(&mut self, queue: usize) {
        let doorbell = NVME + 0x1000 + queue as u64 * 8;
        self.m.bus.write_phys_u32(doorbell, self.tail[queue]);
    }

    /// Consume one completion without ringing the doorbell.
    fn poll(&mut self, queue: usize) -> Option<(u16, u16)> {
        let at = CQ[queue] + u64::from(self.head[queue]) * 16;
        let last = self.m.bus.read_phys_u32(at + 12);
        if (last >> 16 & 1 != 0) != self.phase[queue] {
            return None;
        }
        self.head[queue] = (self.head[queue] + 1) % ENTRIES;
        self.phase[queue] ^= self.head[queue] == 0;
        Some((last as u16, (last >> 17) as u16))
    }

    fn acknowledge(&mut self, queue: usize) {
        let doorbell = NVME + 0x1004 + queue as u64 * 8;
        self.m.bus.write_phys_u32(doorbell, self.head[queue]);
    }

    /// Run one command to its completion and return its status.
    fn run(&mut self, queue: usize, command: &Command) -> u16 {
        self.queue(queue, 0x77, command);
        self.ring(queue);
        self.m.tick_and_route(1);
        let (cid, status) = self.poll(queue).expect("completion");
        assert_eq!(cid, 0x77);
        self.acknowledge(queue);
        status
    }

    fn admin(&mut self, opcode: u8, nsid: u32, prp1: u64, cdw: [u32; 3]) -> u16 {
        let prp = [prp1, 0];
        self.run(
            0,
            &Command {
                opcode,
                nsid,
                prp,
                cdw,
            },
        )
    }

    pub(super) fn io(&mut self, opcode: u8, lba: u64, sectors: u32, prp: [u64; 2]) -> u16 {
        self.run(1, &io(opcode, lba, sectors, prp))
    }
}

pub(super) fn io(opcode: u8, lba: u64, sectors: u32, prp: [u64; 2]) -> Command {
    Command {
        opcode,
        nsid: 1,
        prp,
        cdw: [lba as u32, (lba >> 32) as u32, sectors - 1],
    }
}

#[test]
fn nvme_driver_identifies_reads_and_writes() {
    let mut nvme = Nvme::new();
    assert_eq!(nvme.admin(0x06, 0, BUF, [1, 0, 0]), 0);
    let controller = read_ram(&nvme.m, BUF, 4096);
    assert_eq!(controller[77], 5, "MDTS");
    assert_eq!((controller[512], controller[513]), (0x66, 0x44));
    assert_eq!(nvme.admin(0x06, 1, BUF, [0, 0, 0]), 0);
    assert_eq!(nvme.m.bus.read_phys_u64(BUF), 1024);
    // Namespace descriptor list: one EUI-64 equal to Identify Namespace's.
    let eui = read_ram(&nvme.m, BUF + 120, 8);
    assert_eq!(nvme.admin(0x06, 1, BUF, [3, 0, 0]), 0);
    assert_eq!(read_ram(&nvme.m, BUF, 4), [1, 8, 0, 0]);
    assert_eq!(read_ram(&nvme.m, BUF + 4, 8), eui);
    assert_eq!(nvme.admin(0x06, 2, BUF, [0, 0, 0]), 0x00B);
    assert_eq!(nvme.admin(0x7F, 0, 0, [0; 3]), 0x001);

    nvme.create_io_queues();
    // 128 KiB, the transfer limit, through a PRP list that starts two entries
    // before the end of its page and chains to the next one.
    let expected = pattern(1024 * 512);
    let (first, second) = (LIST + 0xFF0, LIST + 0x1000);
    let data = BUF + 0x200;
    let page = |i: u64| BUF + i * 0x1000;
    nvme.m.bus.write_phys_u64(first, page(1));
    nvme.m.bus.write_phys_u64(first + 8, second);
    for i in 0..31 {
        nvme.m.bus.write_phys_u64(second + i * 8, page(i + 2));
    }
    assert_eq!(nvme.io(0x02, 300, 256, [data, first]), 0);
    assert!(read_ram(&nvme.m, data, 256 * 512) == expected[300 * 512..556 * 512]);
    assert_eq!(nvme.io(0x01, 0, 9, [data, page(1)]), 0);
    assert_eq!(nvme.io(0x00, 0, 1, [0, 0]), 0);
    assert_eq!(nvme.io(0x02, 0, 9, [BUF + 0x4_0000, BUF + 0x4_1000]), 0);
    assert!(read_ram(&nvme.m, BUF + 0x4_0000, 9 * 512) == expected[300 * 512..309 * 512]);
}

#[test]
fn nvme_interrupts_until_every_completion_is_consumed() {
    let mut nvme = Nvme::new();
    nvme.create_io_queues();
    nvme.m.tick_and_route(1);
    assert_eq!(take_irq(&mut nvme.m, |_| {}), None);

    let read = |cid| (cid, io(0x02, u64::from(cid), 1, [BUF, 0]));
    for (cid, command) in [read(1), read(2)] {
        nvme.queue(1, cid, &command);
    }
    nvme.ring(1);
    for cid in [1, 2] {
        nvme.m.tick_and_route(1);
        assert_eq!(take_irq(&mut nvme.m, |_| {}), Some(11), "completion {cid}");
        assert_eq!(nvme.poll(1), Some((cid, 0)));
        // An admin doorbell does not acknowledge the I/O queue.
        nvme.acknowledge(0);
        nvme.m.tick_and_route(1);
        assert!(nvme.m.bus.is_irq_asserted(11));
        nvme.acknowledge(1);
    }
    nvme.m.tick_and_route(1);
    assert_eq!(take_irq(&mut nvme.m, |_| {}), None);

    // A completion that arrives while masked interrupts on unmasking.
    nvme.m.bus.write_phys_u32(NVME + 0x0C, 1);
    let (cid, command) = read(3);
    nvme.queue(1, cid, &command);
    nvme.ring(1);
    nvme.m.tick_and_route(1);
    assert_eq!(take_irq(&mut nvme.m, |_| {}), None);
    nvme.m.bus.write_phys_u32(NVME + 0x10, 1);
    nvme.m.tick_and_route(1);
    assert_eq!(take_irq(&mut nvme.m, |_| {}), Some(11));
}

#[test]
fn nvme_stale_doorbell_does_not_survive_a_smaller_queue() {
    let mut nvme = Nvme::new();
    nvme.m.bus.write_phys_u32(NVME + 0x14, 0x0046_0000);
    assert_eq!(nvme.m.bus.read_phys_u32(CSTS), 0);
    nvme.m.bus.write_phys_u32(NVME + 0x1000, 10);
    nvme.enable(8);
    nvme.m.tick_and_route(1);
    assert_eq!(nvme.poll(0), None);
    // A tail outside the ring is ignored too.
    nvme.m.bus.write_phys_u32(NVME + 0x1000, 8);
    nvme.m.tick_and_route(1);
    assert_eq!(nvme.poll(0), None);
    assert_eq!(nvme.admin(0x06, 0, BUF, [1, 0, 0]), 0);
}

#[test]
fn nvme_rejects_bad_commands_with_a_status() {
    let mut nvme = Nvme::new();
    let size = (ENTRIES - 1) << 16 | 1;
    assert_eq!(
        nvme.admin(0x05, 0, 0xF000_0000, [size, 0b11, 0]),
        0x004,
        "completion queue outside RAM"
    );
    assert_eq!(
        nvme.admin(0x01, 0, SQ[1], [size, 1 << 16 | 1, 0]),
        0x100,
        "no completion queue"
    );
    nvme.create_io_queues();
    let last_page = u64::MAX - 0xFFF;
    for (command, status) in [
        (io(0x02, 1023, 2, [BUF, 0]), 0x080),
        (io(0x02, u64::MAX, 1, [BUF, 0]), 0x080),
        // One sector more than MDTS allows.
        (io(0x02, 0, 257, [BUF, LIST]), 0x002),
        (io(0x02, 0, 1, [BUF + 1, 0]), 0x013),
        (io(0x02, 0, 16, [BUF, BUF + 0x1008]), 0x013),
        (io(0x02, 0, 1, [0xF000_0000, 0]), 0x004),
        (io(0x02, 0, 16, [BUF, last_page]), 0x004),
        (io(0x02, 0, 64, [BUF, u64::MAX - 7]), 0x004),
        (io(0x09, 0, 1, [BUF, 0]), 0x001),
    ] {
        assert_eq!(nvme.run(1, &command), status, "cdw {:x?}", command.cdw);
    }
    for opcode in [0x00, 0x01, 0x02] {
        let mut command = io(opcode, 0, 1, [BUF, 0]);
        command.nsid = 2;
        assert_eq!(nvme.run(1, &command), 0x00B, "no namespace 2");
    }
    assert_eq!(nvme.io(0x02, 1023, 1, [BUF, 0]), 0);
}

#[test]
fn nvme_shutdown_and_fatal_status_are_reported() {
    let mut nvme = Nvme::new();
    nvme.m.bus.write_phys_u32(NVME + 0x14, 0x0046_4001);
    assert_eq!(nvme.m.bus.read_phys_u32(CSTS), 2 << 2 | 1);

    // An admin queue at the top of the address space.
    nvme.m.bus.write_phys_u32(NVME + 0x14, 0);
    nvme.m.bus.write_phys_u64(NVME + 0x28, u64::MAX);
    nvme.m.bus.write_phys_u64(NVME + 0x30, u64::MAX);
    nvme.m.bus.write_phys_u32(NVME + 0x14, 0x0046_0001);
    nvme.m.bus.write_phys_u32(NVME + 0x1000, 3);
    nvme.m.tick_and_route(1);
    assert_eq!(nvme.m.bus.read_phys_u32(CSTS), 0b11);

    // An unsupported page size never becomes ready.
    nvme.m.bus.write_phys_u32(NVME + 0x14, 0);
    nvme.m.bus.write_phys_u32(NVME + 0x14, 0x0046_0081);
    assert_eq!(nvme.m.bus.read_phys_u32(CSTS), 0b10);
}

/// Counts how often the controller asks for its data to be made durable.
struct CountsFlushes(MemoryDisk, Arc<AtomicUsize>);

impl BlockBackend for CountsFlushes {
    fn sector_count(&self) -> u64 {
        self.0.sector_count()
    }

    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), &'static str> {
        self.0.read_sectors(lba, buf)
    }

    fn write_sectors(&mut self, lba: u64, data: &[u8]) -> Result<(), &'static str> {
        self.0.write_sectors(lba, data)
    }

    fn flush(&mut self) -> Result<(), &'static str> {
        self.1.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

#[test]
fn nvme_cc_shn_flushes_and_sets_csts_shst_complete() {
    const CC: u64 = 0x14;
    const STATUS: u64 = 0x1C;
    let flushes = Arc::new(AtomicUsize::new(0));
    let disk = CountsFlushes(MemoryDisk::new(32), flushes.clone());
    let mut nvme = NvmeController::new(Box::new(disk), 11);
    nvme.mmio_write(0x24, 4, 0x0007_0007);
    nvme.mmio_write(CC, 4, 1);
    assert_eq!(nvme.mmio_read(STATUS, 4), 1);
    assert_eq!(flushes.load(Ordering::Relaxed), 0);

    // Normal shutdown notification (SHN = 0b01).
    nvme.mmio_write(CC, 4, 1 | (1 << 14));
    assert_eq!((nvme.mmio_read(STATUS, 4) >> 2) & 0x03, 0x02);
    assert_eq!(flushes.load(Ordering::Relaxed), 1);

    // Disabling and then enabling again clears SHST.
    nvme.mmio_write(CC, 4, 0);
    assert_eq!(nvme.mmio_read(STATUS, 4), 0);
    nvme.mmio_write(CC, 4, 1);
    assert_eq!(nvme.mmio_read(STATUS, 4), 1);

    // Abrupt shutdown notification (SHN = 0b10) also completes.
    nvme.mmio_write(CC, 4, 1 | (2 << 14));
    assert_eq!((nvme.mmio_read(STATUS, 4) >> 2) & 0x03, 0x02);
    assert_eq!(flushes.load(Ordering::Relaxed), 2);
}

#[test]
fn a_machine_reset_stops_the_storage_controllers() {
    let mut nvme = Nvme::new();
    nvme.create_io_queues();
    nvme.queue(1, 9, &io(0x02, 0, 1, [BUF, 0]));
    nvme.ring(1);
    nvme.m.tick_and_route(1);
    assert!(nvme.m.bus.is_irq_asserted(11));
    nvme.queue(1, 10, &io(0x02, 1, 1, [BUF + 0x1000, 0]));
    nvme.ring(1);
    nvme.m.bus.reset_devices();
    assert!(!nvme.m.bus.is_irq_asserted(11));
    nvme.m.tick_and_route(1);
    assert_eq!(nvme.m.bus.read_phys_u32(CSTS), 0);
    assert_eq!(read_ram(&nvme.m, BUF + 0x1000, 512), [0; 512]);

    let mut m = ahci_machine();
    ahci_issue(&mut m, 0, 0x25, 1, 1, &[(BUF, 512)]);
    m.bus.reset_devices();
    m.tick_and_route(1);
    assert_eq!(m.bus.read_phys_u32(AHCI + 0x100), 0);
    assert_eq!(m.bus.read_phys_u32(PXCMD) & 1, 0);
    assert_eq!(read_ram(&m, BUF, 512), [0; 512]);
}
