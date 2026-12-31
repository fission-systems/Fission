//! Multi-vCPU SMP coordinator (`INIT`/`SIPI`/`SIPI` AP startup, IPI routing, TLB shootdown).

use crate::system::devices::lapic::{IpiCommand, LocalApic};
use crate::system::x86::{SegmentCache, X86Mmu, X86SystemState};

/// Architectural AP activity state (Intel SDM Vol. 3A 8.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VcpuActivity {
    Active,
    Halted,
    WaitForSipi,
}

/// Per-vCPU state tracked by [`SmpCluster`].
pub struct VcpuState {
    pub apic_id: u8,
    pub is_bsp: bool,
    pub cpu: X86SystemState,
    pub mmu: X86Mmu,
    pub lapic: LocalApic,
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
    pub activity: VcpuActivity,
    pub tlb_epoch: u64,
}

impl VcpuState {
    pub fn bsp(apic_id: u8) -> Self {
        Self {
            apic_id,
            is_bsp: true,
            cpu: X86SystemState::reset_real_mode(),
            mmu: X86Mmu::new(),
            lapic: LocalApic::new(apic_id),
            rip: 0xFFF0,
            rsp: 0,
            rflags: 0x0002,
            activity: VcpuActivity::Active,
            tlb_epoch: 0,
        }
    }

    pub fn ap(apic_id: u8) -> Self {
        Self {
            apic_id,
            is_bsp: false,
            cpu: X86SystemState::reset_real_mode(),
            mmu: X86Mmu::new(),
            lapic: LocalApic::new(apic_id),
            rip: 0xFFF0,
            rsp: 0,
            rflags: 0x0002,
            activity: VcpuActivity::WaitForSipi,
            tlb_epoch: 0,
        }
    }

    /// Synchronize this vCPU's TLB with the cluster-wide shootdown epoch.
    pub fn sync_tlb(&mut self, cluster_epoch: u64) {
        if self.tlb_epoch < cluster_epoch {
            self.mmu.flush_tlb(true);
            self.tlb_epoch = cluster_epoch;
        }
    }
}

/// Multi-vCPU cluster handling `INIT`, `SIPI`, `Fixed` IPIs, and TLB shootdowns.
pub struct SmpCluster {
    pub vcpus: Vec<VcpuState>,
    tlb_epoch: u64,
}

impl SmpCluster {
    pub fn new(cpu_count: u8) -> Self {
        let count = cpu_count.max(1);
        let mut vcpus = Vec::with_capacity(usize::from(count));
        vcpus.push(VcpuState::bsp(0));
        for id in 1..count {
            vcpus.push(VcpuState::ap(id));
        }
        Self {
            vcpus,
            tlb_epoch: 0,
        }
    }

    pub fn cpu_count(&self) -> usize {
        self.vcpus.len()
    }

    pub fn tlb_epoch(&self) -> u64 {
        self.tlb_epoch
    }

    /// Broadcast a cluster-wide TLB shootdown; every AP flushes lazily on `sync_tlb`.
    pub fn broadcast_tlb_flush(&mut self) -> u64 {
        self.tlb_epoch = self.tlb_epoch.saturating_add(1);
        self.tlb_epoch
    }

    /// Deliver an [`IpiCommand`] issued by `sender_apic_id`.
    /// Delivery modes (Intel SDM Vol. 3A §10.6.1): `0` = Fixed, `4` = NMI, `5` = INIT, `6` = SIPI.
    pub fn deliver_ipi(&mut self, sender_apic_id: u8, cmd: IpiCommand) -> usize {
        let targets: Vec<usize> = self
            .vcpus
            .iter()
            .enumerate()
            .filter(|(_, v)| match cmd.shorthand {
                1 => v.apic_id == sender_apic_id,
                2 => true,
                3 => v.apic_id != sender_apic_id,
                _ => u32::from(v.apic_id) == cmd.dest,
            })
            .map(|(i, _)| i)
            .collect();

        for &idx in &targets {
            let v = &mut self.vcpus[idx];
            match cmd.delivery_mode {
                0 => {
                    // Fixed interrupt vector.
                    v.lapic.raise_vector(cmd.vector);
                    if v.activity == VcpuActivity::Halted {
                        v.activity = VcpuActivity::Active;
                    }
                }
                4 => {
                    // NMI IPI (vector 2, non-maskable, wakes HLT).
                    v.lapic.raise_nmi();
                    if v.activity == VcpuActivity::Halted {
                        v.activity = VcpuActivity::Active;
                    }
                }
                5 => {
                    // INIT IPI: reset AP and wait for SIPI.
                    v.cpu = X86SystemState::reset_real_mode();
                    v.mmu.flush_tlb(true);
                    v.activity = VcpuActivity::WaitForSipi;
                }
                6 => {
                    // SIPI (Startup IPI): start Real Mode at CS = vector << 8, IP = 0.
                    if v.activity == VcpuActivity::WaitForSipi {
                        v.cpu = X86SystemState::reset_real_mode();
                        let cs_sel = u16::from(cmd.vector) << 8;
                        v.cpu.cs = SegmentCache::real_mode_cs(cs_sel);
                        v.rip = 0;
                        v.activity = VcpuActivity::Active;
                    }
                }
                _ => {}
            }
        }
        targets.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::bus::IoDevice;

    #[test]
    fn bsp_boots_ap_via_init_sipi_and_broadcasts_tlb_shootdown() {
        let mut cluster = SmpCluster::new(4);
        assert_eq!(cluster.cpu_count(), 4);
        assert_eq!(cluster.vcpus[0].activity, VcpuActivity::Active);
        assert_eq!(cluster.vcpus[1].activity, VcpuActivity::WaitForSipi);

        // INIT AP1, then SIPI to physical 0x8000 (vector 0x08 -> CS=0x0800, IP=0).
        let init = IpiCommand {
            dest: 1,
            vector: 0,
            delivery_mode: 5,
            shorthand: 0,
        };
        assert_eq!(cluster.deliver_ipi(0, init), 1);
        assert_eq!(cluster.vcpus[1].activity, VcpuActivity::WaitForSipi);

        let sipi = IpiCommand {
            dest: 1,
            vector: 0x08,
            delivery_mode: 6,
            shorthand: 0,
        };
        assert_eq!(cluster.deliver_ipi(0, sipi), 1);
        assert_eq!(cluster.vcpus[1].activity, VcpuActivity::Active);
        assert_eq!(cluster.vcpus[1].cpu.cs.selector, 0x0800);
        assert_eq!(cluster.vcpus[1].cpu.cs.base, 0x8000);
        assert_eq!(cluster.vcpus[1].rip, 0);

        // Broadcast TLB shootdown across cluster.
        let epoch = cluster.broadcast_tlb_flush();
        assert_eq!(epoch, 1);
        cluster.vcpus[1].sync_tlb(epoch);
        assert_eq!(cluster.vcpus[1].tlb_epoch, 1);

        // Wake halted AP via Fixed IPI.
        cluster.vcpus[1].activity = VcpuActivity::Halted;
        cluster.vcpus[1].lapic.mmio_write(0x0F0, 4, 0x1FF);
        let fixed = IpiCommand {
            dest: 1,
            vector: 0xFD,
            delivery_mode: 0,
            shorthand: 0,
        };
        cluster.deliver_ipi(0, fixed);
        assert_eq!(cluster.vcpus[1].activity, VcpuActivity::Active);
        assert_eq!(cluster.vcpus[1].lapic.highest_pending_vector(), Some(0xFD));

        // NMI IPI (delivery_mode = 4) wakes halted AP even when LAPIC SVR is disabled.
        cluster.vcpus[2].activity = VcpuActivity::Halted;
        assert!(!cluster.vcpus[2].lapic.enabled());
        let nmi = IpiCommand {
            dest: 2,
            vector: 0,
            delivery_mode: 4,
            shorthand: 0,
        };
        assert_eq!(cluster.deliver_ipi(0, nmi), 1);
        assert_eq!(cluster.vcpus[2].activity, VcpuActivity::Active);
        assert!(cluster.vcpus[2].lapic.take_nmi());
        assert!(!cluster.vcpus[2].lapic.take_nmi());
    }
}
