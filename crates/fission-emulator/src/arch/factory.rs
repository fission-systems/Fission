use super::{ArchInfo, MipsNanMode, NanPolicy};
use anyhow::{Result, bail};
use fission_loader::loader::LoadedBinary;

/// `e_flags` bit of a MIPS image built for `FCSR.NAN2008 = 1`.
const EF_MIPS_NAN2008: u32 = 0x400;

impl ArchInfo {
    /// The float rules of the image's `FCSR.NAN2008`, which the loader sets
    /// from `e_flags` and Release 6 fixes to 1 (MD00083, FCSR).
    fn with_mips_nan_mode(self, lang_id: &str, binary: Option<&LoadedBinary>) -> Self {
        let flagged = binary
            .and_then(|b| b.elf_header_flags())
            .is_some_and(|flags| flags & EF_MIPS_NAN2008 != 0);
        if !(flagged || lang_id.contains("R6")) {
            return self;
        }
        let mode = MipsNanMode::Nan2008;
        Self {
            nan_policy: NanPolicy::SignalingFirstAddendLeads,
            default_nan: mode.default_nan(),
            trunc_overflow: mode.trunc_overflow(),
            ..self
        }
    }

    // ── Factory ──────────────────────────────────────────────────────────────

    /// Derive `ArchInfo` from a Sleigh Language ID and (optionally) a binary.
    ///
    /// The OS is detected from the binary format + machine type to pick the
    /// correct calling convention variant (Win64 vs. SysV for x86-64).
    pub fn from_language_id(lang_id: &str, binary: Option<&LoadedBinary>) -> Result<ArchInfo> {
        let is_pe = binary
            .map(|b| b.format.to_ascii_uppercase().starts_with("PE"))
            .unwrap_or(false);
        let arch = match lang_id {
            s if s.contains("x86:LE:64") => {
                // Use Win64 CC for PE files, SysV for ELF/Mach-O
                if is_pe {
                    ArchInfo::x86_64_win()
                } else {
                    ArchInfo::x86_64_sysv()
                }
            }
            s if s.contains("x86:LE:32") => {
                if is_pe {
                    ArchInfo::x86_32_win()
                } else {
                    ArchInfo::x86_32()
                }
            }
            s if s.contains("x86:LE:16") => ArchInfo::x86_16_real_mode(),
            s if s.contains("AARCH64:BE") || s.contains("AArch64:BE") => ArchInfo::aarch64_be(),
            s if s.contains("AARCH64") || s.contains("AArch64") => ArchInfo::aarch64(),
            s if s.contains("ARM:LE:32") => ArchInfo::arm32(),
            s if s.contains("ARM:BE:32") => ArchInfo::arm32be(),
            s if s.starts_with("MIPS:BE:32") => ArchInfo::mips32be().with_mips_nan_mode(s, binary),
            s if s.starts_with("MIPS:LE:32") => ArchInfo::mips32le().with_mips_nan_mode(s, binary),
            s if s.starts_with("MIPS:BE:64") => ArchInfo::mips64be().with_mips_nan_mode(s, binary),
            s if s.starts_with("MIPS:LE:64") => ArchInfo::mips64le().with_mips_nan_mode(s, binary),
            s if s.starts_with("Loongarch:LE:64") || s.starts_with("LoongArch:LE:64") => {
                ArchInfo::loongarch64()
            }
            s if s.starts_with("Loongarch:LE:32") || s.starts_with("LoongArch:LE:32") => {
                ArchInfo::loongarch32()
            }
            s if s.contains("PowerPC:BE:32") => ArchInfo::ppc32(),
            s if s.contains("PowerPC:BE:64") => ArchInfo::ppc64(),
            s if s.contains("PowerPC:LE:32") => ArchInfo::ppc32le(),
            s if s.contains("PowerPC:LE:64") => ArchInfo::ppc64le(),
            s if s.starts_with("68000:BE:32") => ArchInfo::m68k(),
            s if s.contains("sparc:BE:64") => ArchInfo::sparc64(),
            s if s.contains("sparc:BE:32") => ArchInfo::sparc32(),
            s if s.starts_with("Hexagon:LE:32") => ArchInfo::hexagon(),
            s if s.starts_with("s390x:BE:64") => ArchInfo::s390x(),
            s if s.starts_with("pa-risc:BE:32") => ArchInfo::parisc32(),
            s if (s.starts_with("21064:LE:64")
                || s.starts_with("21164:LE:64")
                || s.starts_with("21264:LE:64")
                || s.starts_with("21364:LE:64")
                || s.starts_with("21464:LE:64"))
                && s.ends_with(":unix") =>
            {
                ArchInfo::alpha_unix()
            }
            s if (s.starts_with("21064:LE:64")
                || s.starts_with("21164:LE:64")
                || s.starts_with("21264:LE:64")
                || s.starts_with("21364:LE:64")
                || s.starts_with("21464:LE:64"))
                && s.ends_with(":nt") =>
            {
                ArchInfo::alpha_nt()
            }
            s if (s.starts_with("21064:LE:64")
                || s.starts_with("21164:LE:64")
                || s.starts_with("21264:LE:64")
                || s.starts_with("21364:LE:64")
                || s.starts_with("21464:LE:64"))
                && s.ends_with(":vms") =>
            {
                ArchInfo::alpha_vms()
            }
            s if s.starts_with("MicroBlaze:BE:32") => ArchInfo::microblaze32(true),
            s if s.starts_with("MicroBlaze:LE:32") => ArchInfo::microblaze32(false),
            s if s.starts_with("MicroBlaze:BE:64") => ArchInfo::microblaze64(true),
            s if s.starts_with("MicroBlaze:LE:64") => ArchInfo::microblaze64(false),
            s if s.starts_with("lm32:BE:32") => ArchInfo::lm32(true),
            s if s.starts_with("lm32:LE:32") => ArchInfo::lm32(false),
            s if s.starts_with("EVM:BE:32") => ArchInfo::evm(),
            "JVM:BE:32:default" => ArchInfo::jvm(),
            s if ArchInfo::dalvik_language_id(s).is_some() => {
                ArchInfo::dalvik(ArchInfo::dalvik_language_id(s).expect("checked"))
            }
            s if s.starts_with("65816:LE:16") => ArchInfo::w65816(),
            s if s.starts_with("6502:LE:16") => ArchInfo::mos6502("6502:LE:16:default"),
            s if s.starts_with("65C02:LE:16") => ArchInfo::mos6502("65C02:LE:16:default"),
            s if s.starts_with("HD6301:BE:16") => ArchInfo::m6800("HD6301:BE:16:default"),
            s if s.starts_with("MC6800:BE:16") => ArchInfo::m6800("MC6800:BE:16:default"),
            s if s.starts_with("MC6801:BE:16") => ArchInfo::m6800("MC6801:BE:16:default"),
            s if s.starts_with("MC68HC11:BE:16") => ArchInfo::m6800("MC68HC11:BE:16:default"),
            s if s.starts_with("mn10300:LE:32:am33") => ArchInfo::mn103("mn10300:LE:32:am33"),
            s if s.starts_with("mn10300:LE:32:mn10300") => ArchInfo::mn103("mn10300:LE:32:mn10300"),
            s if s.starts_with("mn10300:LE:32") => ArchInfo::mn103("mn10300:LE:32:default"),
            s if s.starts_with("TC32:LE:32") => ArchInfo::tc32(),
            s if s.starts_with("vc4:LE:32") => ArchInfo::videocore4(),
            s if s.starts_with("i860:LE:32:XR") => ArchInfo::i860("i860:LE:32:XR"),
            s if s.starts_with("i860:LE:32") => ArchInfo::i860("i860:LE:32:XP"),
            s if s.starts_with("Rabbit2000:LE:16") => ArchInfo::rabbit("Rabbit2000:LE:16:default"),
            s if s.starts_with("Rabbit3000:LE:16") => ArchInfo::rabbit("Rabbit3000:LE:16:default"),
            s if s.starts_with("Rabbit4000:LE:16") => ArchInfo::rabbit("Rabbit4000:LE:16:default"),
            s if s.starts_with("Rabbit6000:LE:16") => ArchInfo::rabbit("Rabbit6000:LE:16:default"),
            s if s.starts_with("pmc884:LE:16") => ArchInfo::pdk("pmc884:LE:16:default"),
            s if s.starts_with("pms132:LE:16") => ArchInfo::pdk("pms132:LE:16:default"),
            s if s.starts_with("pms134:LE:16") => ArchInfo::pdk("pms134:LE:16:default"),
            s if s.starts_with("pms152:LE:16") => ArchInfo::pdk("pms152:LE:16:default"),
            s if s.starts_with("pdk13:LE:16") => ArchInfo::pdk("pdk13:LE:16:default"),
            s if s.starts_with("CPython:LE:32:3.12") => ArchInfo::cpython312(),
            s if s.starts_with("Lua:LE:32:5.1") => ArchInfo::lua("Lua:LE:32:5.1"),
            s if s.starts_with("Lua:LE:32:5.2") => ArchInfo::lua("Lua:LE:32:5.2"),
            s if s.starts_with("Lua:LE:32:5.3") => ArchInfo::lua("Lua:LE:32:5.3"),
            s if s.starts_with("Lua:LE:32:5.4") => ArchInfo::lua("Lua:LE:32:5.4"),
            s if s.starts_with("V30MZ:LE:16") => ArchInfo::v30mz(),
            s if s.starts_with("RSP:BE:32") => ArchInfo::n64rsp(),
            s if s.starts_with("CHIP8:BE:16:VIP") => ArchInfo::chip8("CHIP8:BE:16:VIP"),
            s if s.starts_with("CHIP8:BE:16:SCHIP") => ArchInfo::chip8("CHIP8:BE:16:SCHIP"),
            s if s.starts_with("SM83:LE:16") => ArchInfo::sm83(),
            s if s.starts_with("z80:LE:16") => ArchInfo::z80("z80:LE:16:default"),
            s if s.starts_with("z180:LE:16") => ArchInfo::z80("z180:LE:16:default"),
            s if s.starts_with("z182:LE:16") => ArchInfo::z80("z182:LE:16:default"),
            s if s.starts_with("z8401x:LE:16") => ArchInfo::z80("z8401x:LE:16:default"),
            s if s == "8085:LE:16:default" => ArchInfo::i8085(),
            s if s.starts_with("V810:LE:32") => ArchInfo::v810(),
            s if s.starts_with("CDP1802:BE:16:SCRT") => ArchInfo::cdp1802("CDP1802:BE:16:SCRT"),
            s if s.starts_with("CDP1802:BE:16") => ArchInfo::cdp1802("CDP1802:BE:16:default"),
            s if s.starts_with("8008:LE:16") => ArchInfo::intel8008(),
            s if s.starts_with("4004:LE:16") => ArchInfo::intel4004(),
            s if s.starts_with("Uxn:BE:16") => ArchInfo::uxn(),
            s if s.starts_with("eZ80:LE:24:ADL") => ArchInfo::ez80_adl(),
            s if s.starts_with("eZ80:LE:24:Z80") => ArchInfo::ez80_z80(),
            s if s.starts_with("Z8:BE:16:extstack") => ArchInfo::z8("Z8:BE:16:extstack", true),
            s if s.starts_with("Z8:BE:16") => ArchInfo::z8("Z8:BE:16:default", false),
            s if s.starts_with("spc700:LE:16:65816") => ArchInfo::spc700("spc700:LE:16:65816"),
            s if s.starts_with("spc700:LE:16") => ArchInfo::spc700("spc700:LE:16:default"),
            s if s.starts_with("S1C88:LE:16") => ArchInfo::s1c88(),
            s if s.starts_with("2650:BE:16") => ArchInfo::s2650(),
            s if s.starts_with("TMS9900:BE:16") => ArchInfo::tms9900(),
            s if s.starts_with("moxie:BE:32") => ArchInfo::moxie(true),
            s if s.starts_with("moxie:LE:32") => ArchInfo::moxie(false),
            s if s.starts_with("SAM8:BE:16") => ArchInfo::sam8("SAM8:BE:16:default"),
            s if s.starts_with("SAM88RCRI:BE:16") => ArchInfo::sam8("SAM88RCRI:BE:16:default"),
            s if s.starts_with("SCMP:LE:16") => ArchInfo::scmp(),
            s if s.starts_with("KCPSM3:BE:24") => ArchInfo::picoblaze("KCPSM3:BE:24:default"),
            s if s.starts_with("KCPSM6:BE:24") => ArchInfo::picoblaze("KCPSM6:BE:24:default"),
            s if s.starts_with("LC8670:LE:8:VMU-dynamic") => {
                ArchInfo::vmu("LC8670:LE:8:VMU-dynamic")
            }
            s if s.starts_with("LC8670:LE:8") => ArchInfo::vmu("LC8670:LE:8:VMU"),
            s if s.starts_with("Z8001:BE:32") => ArchInfo::z8000("Z8001:BE:32:segmented", true),
            s if s.starts_with("Z8002:BE:16") => ArchInfo::z8000("Z8002:BE:16:default", false),
            s if s.starts_with("78K0S:LE:16") => ArchInfo::nec78k0("78K0S:LE:16:default"),
            s if s.starts_with("78K0:LE:16") => ArchInfo::nec78k0("78K0:LE:16:default"),
            s if s.starts_with("HuC6280:LE:16") => ArchInfo::huc6280(),
            s if s.starts_with("ST72:BE:16") => ArchInfo::st7("ST72:BE:16:default"),
            s if s.starts_with("ST7:BE:16") => ArchInfo::st7("ST7:BE:16:default"),
            s if s.starts_with("MELPS740:LE:16:muldiv") => {
                ArchInfo::melps740("MELPS740:LE:16:muldiv")
            }
            s if s.starts_with("MELPS740:LE:16:wit") => ArchInfo::melps740("MELPS740:LE:16:wit"),
            s if s.starts_with("MELPS740:LE:16") => ArchInfo::melps740("MELPS740:LE:16:default"),
            s if s.starts_with("STM8:BE:24") => ArchInfo::stm8("STM8:BE:24:default", 3),
            s if s.starts_with("STM8:BE:16") => ArchInfo::stm8("STM8:BE:16:default", 2),
            s if s.starts_with("KONAMI:BE:16") => ArchInfo::konami(),
            s if s.starts_with("Z380:LE:32") => ArchInfo::z380(),
            s if s.starts_with("S1C6200:BE:16") => ArchInfo::s1c6200(),
            s if s.starts_with("XaviX:LE:24") => ArchInfo::xavix(),
            s if s.starts_with("TLCS90:LE:16") => ArchInfo::tlcs90(),
            s if s.starts_with("F2MC:LE:24") => ArchInfo::f2mc16(),
            s if s.starts_with("M7700:LE:24") => ArchInfo::m7700("M7700:LE:24:default"),
            s if s.starts_with("M7900:LE:24:DPR4") => ArchInfo::m7900("M7900:LE:24:DPR4"),
            s if s.starts_with("M7900:LE:24") => ArchInfo::m7900("M7900:LE:24:default"),
            s if s.starts_with("ST9:BE:24") => ArchInfo::st9("ST9:BE:24:ST9+"),
            s if s.starts_with("ST9:BE:16") => ArchInfo::st9("ST9:BE:16:default"),
            s if s.starts_with("F8:BE:16:F3850") => ArchInfo::f8("F8:BE:16:F3850"),
            s if s.starts_with("F8:BE:16:MK3870") => ArchInfo::f8("F8:BE:16:MK3870"),
            s if s.starts_with("F8:BE:16:F3870") => ArchInfo::f8("F8:BE:16:F3870"),
            s if s.starts_with("F8:BE:16:MK3873") => ArchInfo::f8("F8:BE:16:MK3873"),
            s if s.starts_with("F8:BE:16") => ArchInfo::f8("F8:BE:16:default"),
            s if s.starts_with("TLCS900H:LE:32") => ArchInfo::tlcs900h(),
            s if s.starts_with("upd78:LE:16") => ArchInfo::upd78(),
            s if s.starts_with("uPD7810:LE:16") => ArchInfo::upd7810(),
            s if s.starts_with("TMS320C1x:BE:16") => {
                ArchInfo::tms320c1x("TMS320C1x:BE:16:default", true)
            }
            s if s.starts_with("TMS320C1x:LE:16") => {
                ArchInfo::tms320c1x("TMS320C1x:LE:16:default", false)
            }
            s if s.starts_with("TLCS870C:LE:16") => ArchInfo::tlcs870("TLCS870C:LE:16:default"),
            s if s.starts_with("TLCS870:LE:16") => ArchInfo::tlcs870("TLCS870:LE:16:default"),
            s if s == "propeller2:LE:32:default" => ArchInfo::propeller2(),
            s if s.starts_with("propeller:LE:16") => ArchInfo::propeller(),
            s if s.starts_with("H8500:BE:24") => ArchInfo::h8500("H8500:BE:24:maximum", 4),
            s if s.starts_with("H8500:BE:16") => ArchInfo::h8500("H8500:BE:16:minimum", 2),
            s if s.starts_with("XA:LE:24:page0") => ArchInfo::xa("XA:LE:24:page0"),
            s if s.starts_with("XA:LE:24") => ArchInfo::xa("XA:LE:24:default"),
            s if s.starts_with("SuperFX:LE:24") => ArchInfo::superfx(),
            s if s.starts_with("S12Z:BE:24") => ArchInfo::s12z(),
            s if s.starts_with("Cortus:LE:32") => ArchInfo::cortus(),
            s if s.starts_with("epiphany:LE:32") => ArchInfo::epiphany(),
            s if s.starts_with("ft32:LE:32") => ArchInfo::ft32(),
            s if s.starts_with("FR:BE:32") => ArchInfo::fr(),
            s if s.starts_with("a29k:BE:32") => ArchInfo::a29k(true),
            s if s.starts_with("a29k:LE:32") => ArchInfo::a29k(false),
            s if s.starts_with("Nova:BE:16") => ArchInfo::nova(),
            s if s.starts_with("topsm:LE:16") => ArchInfo::topsm(),
            s if s.starts_with("MeP:BE:32") => ArchInfo::mep(true),
            s if s.starts_with("MeP:LE:32") => ArchInfo::mep(false),
            s if s.starts_with("iq2000:BE:32") => ArchInfo::iq2000(),
            s if s.starts_with("88000:BE:32") => ArchInfo::m88k(),
            s if s.starts_with("ST20:LE:32") => ArchInfo::st20(),
            s if s.starts_with("visium:BE:32") => ArchInfo::visium(),
            s if s.starts_with("PDP-11:LE:16") => ArchInfo::pdp11(),
            s if s.starts_with("uPD7725:LE:16") => ArchInfo::upd7725("uPD7725:LE:16:default"),
            s if s.starts_with("uPD96050:LE:16") => ArchInfo::upd7725("uPD96050:LE:16:default"),
            s if s.starts_with("clipper:LE:32") => ArchInfo::clipper(),
            s if s.starts_with("ROMP:BE:32") => ArchInfo::romp(),
            s if s.starts_with("MN102:BE:24") => ArchInfo::mn102(),
            s if s.starts_with("KR1878:LE:16") => ArchInfo::kr1878(),
            s if s.starts_with("nios2:BE:32") => ArchInfo::nios2(true),
            s if s.starts_with("nios2:LE:32") => ArchInfo::nios2(false),
            s if s.starts_with("SuperH4:LE:32") => ArchInfo::superh4("SuperH4:LE:32:default"),
            s if s.starts_with("SuperH4:BE:32") => ArchInfo::superh4("SuperH4:BE:32:default"),
            s if s.starts_with("sh2e:BE:32") => ArchInfo::superh32("sh2e:BE:32:default"),
            // SH-2 and SH-2A share the register names and calling convention.
            s if s.starts_with("SuperH:BE:32:SH-2A") => ArchInfo::superh32("SuperH:BE:32:SH-2A"),
            s if s.starts_with("SuperH:BE:32:SH-2") => ArchInfo::superh32("SuperH:BE:32:SH-2"),
            s if s.starts_with("sh3:BE:32") => ArchInfo::superh32("sh3:BE:32:default"),
            s if s.starts_with("sh3:LE:32") => ArchInfo::superh32("sh3:LE:32:default"),
            s if s.starts_with("sh3e:BE:32") => ArchInfo::superh32("sh3e:BE:32:default"),
            s if s.starts_with("sh3e:LE:32") => ArchInfo::superh32("sh3e:LE:32:default"),
            s if s.starts_with("SH4ALDSP:BE:32") => ArchInfo::superh32("SH4ALDSP:BE:32:default"),
            s if s.starts_with("SH4ALDSP:LE:32") => ArchInfo::superh32("SH4ALDSP:LE:32:default"),
            s if s.starts_with("RX:LE:32:RXv1") => ArchInfo::rx32_variant("RX:LE:32:RXv1"),
            s if s.starts_with("RX:LE:32:RXv2") => ArchInfo::rx32_variant("RX:LE:32:RXv2"),
            s if s.starts_with("RX:LE:32") => ArchInfo::rx32(),
            s if s.starts_with("RISCV:LE:64") => ArchInfo::riscv64(),
            s if s.starts_with("RISCV:LE:32") => ArchInfo::riscv32(),
            s if s.starts_with("MMIX:BE:64") => ArchInfo::mmix(),
            s if s.starts_with("Allegrex:LE:32") => ArchInfo::allegrex(),
            s if s.starts_with("r5900:LE:32") => ArchInfo::r5900(),
            s if s.starts_with("VAX:LE:32") => ArchInfo::vax32(),
            s if s.starts_with("lanai:BE:32") => ArchInfo::lanai32(),
            s if s.starts_with("eBPF:LE:64") => ArchInfo::ebpf64(false),
            s if s.starts_with("eBPF:BE:64") => ArchInfo::ebpf64(true),
            s if s.starts_with("xCORE:LE:32:XS1") => ArchInfo::xcore32("XS1"),
            s if s.starts_with("xCORE:LE:32:XS2") => ArchInfo::xcore32("XS2"),
            s if s.starts_with("xCORE:LE:32") => ArchInfo::xcore32("XS3"),
            s if s.starts_with("sBPF:LE:64:v2") => ArchInfo::sbpf64(true),
            s if s.starts_with("sBPF:LE:64") => ArchInfo::sbpf64(false),
            s if s.starts_with("Wasm:LE:32") => ArchInfo::wasm32(),
            s if s.starts_with("EBC:LE:64") => ArchInfo::ebc(true),
            s if s.starts_with("EBC:LE:32") => ArchInfo::ebc(false),
            s if s.starts_with("AMDGPU:LE:64") => ArchInfo::amdgpu(),
            s if s.starts_with("ARC:BE:32") => ArchInfo::arc32(true),
            s if s.starts_with("ARC:LE:32") => ArchInfo::arc32(false),
            s if s.starts_with("CSKY:LE:32:v1") => ArchInfo::csky32(false, true),
            s if s.starts_with("CSKY:BE:32:v1") => ArchInfo::csky32(true, true),
            s if s.starts_with("CSKY:BE:32") => ArchInfo::csky32(true, false),
            s if s.starts_with("CSKY:LE:32") => ArchInfo::csky32(false, false),
            s if s.starts_with("Blackfin:LE:32") => ArchInfo::blackfin32(),
            s if s.starts_with("RL78:LE:16") => ArchInfo::rl78(),
            s if s.starts_with("PRU:LE:32") => ArchInfo::pru32(),
            s if s.starts_with("M32R:BE:32") => ArchInfo::m32r32(),
            s if s.starts_with("SPU:BE:32") => ArchInfo::cellspu(),
            s if s == "ADSP218x:BE:16:default" => ArchInfo::adsp218x(),
            s if s == "C7x:LE:64:C7100" => ArchInfo::c7x("C7x:LE:64:C7100"),
            s if s == "C7x:LE:64:C7120" => ArchInfo::c7x("C7x:LE:64:C7120"),
            s if s == "C7x:LE:64:C7504" => ArchInfo::c7x("C7x:LE:64:C7504"),
            s if s == "C7x:LE:64:C7524" => ArchInfo::c7x("C7x:LE:64:C7524"),
            s if s == "CIL:LE:64:default" => ArchInfo::cil(),
            s if s == "DSP56000:BE:16:default" => ArchInfo::dsp56000("DSP56000:BE:16:default"),
            s if s == "DSP56000:BE:16:DSP56156" => ArchInfo::dsp56000("DSP56000:BE:16:DSP56156"),
            s if s == "DSP56300:LE:24:default" => ArchInfo::dsp56300("DSP56300:LE:24:default"),
            s if s == "DSP56300:LE:24:modulo" => ArchInfo::dsp56300("DSP56300:LE:24:modulo"),
            s if s == "ESR-L:LE:20:default" => ArchInfo::esrl(),
            s if s == "FRV:BE:32:default" => ArchInfo::frv_arch(),
            s if s == "JavaCard:BE:16:3.1" => ArchInfo::javacard(),
            s if s == "q32s:LE:32:default" => ArchInfo::jieli(),
            s if s == "KVX:LE:64:kv3-1" => ArchInfo::kvx("KVX:LE:64:kv3-1"),
            s if s == "KVX:LE:64:kv3-2" => ArchInfo::kvx("KVX:LE:64:kv3-2"),
            s if s == "68HC16:BE:24:cpu16" => ArchInfo::mc68hc16("68HC16:BE:24:cpu16"),
            s if s == "68HC16:BE:24:default" => ArchInfo::mc68hc16("68HC16:BE:24:default"),
            s if s == "68HC16:BE:24:JTEC" => ArchInfo::mc68hc16("68HC16:BE:24:JTEC"),
            s if s == "META:LE:32:default" => ArchInfo::meta(),
            s if s == "MULTOS:BE:16:MEL" => ArchInfo::multos(),
            s if s == "ND100:BE:16:default" => ArchInfo::nd100(),
            s if s == "NFP:LE:32:ME28" => ArchInfo::nfp(),
            s if s == "NS32016:LE:32:default" => ArchInfo::ns32000("NS32016:LE:32:default"),
            s if s == "NS32016:LE:32:NS32532" => ArchInfo::ns32000("NS32016:LE:32:NS32532"),
            s if s == "PIC-16:LE:16:PIC-16F153xx" => ArchInfo::pic16f153xx(),
            s if s == "PXF:BE:16:NSE-100" => ArchInfo::pxf(),
            s if s == "R32C:LE:32:default" => ArchInfo::r32c(),
            s if s == "F32:BE:64:default" => ArchInfo::radeon_f32(true),
            s if s == "F32:LE:64:default" => ArchInfo::radeon_f32(false),
            s if s == "S1C17:LE:24:default" => ArchInfo::s1c(),
            s if s == "S1C33:LE:32:default" => ArchInfo::s1c33(),
            s if s == "SH5:BE:64:SHmedia" => ArchInfo::sh5(true),
            s if s == "SH5:LE:64:SHmedia" => ArchInfo::sh5(false),
            s if s == "SHARC:BE:32:214xx" => ArchInfo::sharc(),
            s if s == "8051:BE:24:si4440" => ArchInfo::si4440(),
            s if s.starts_with("8051:BE:16") => ArchInfo::mcs51("8051:BE:16:default"),
            s if s == "8051:BE:24:cip-51" => ArchInfo::mcs51("8051:BE:24:cip-51"),
            s if s.starts_with("80390:BE:24") => ArchInfo::mcs51("80390:BE:24:default"),
            s if s.starts_with("HC05:BE:16") => ArchInfo::hc05(),
            s if s.starts_with("HC08:BE:16") => ArchInfo::hcs08("HC08:BE:16:default"),
            s if s.starts_with("HCS08:BE:16") => ArchInfo::hcs08("HCS08:BE:16:default"),
            s if s == "StarCore:LE:32:SC140" => ArchInfo::starcore(),
            s if s == "TILEGX:LE:64:default" => ArchInfo::tilegx(),
            s if s == "TILEPRO:LE:32:default" => ArchInfo::tilepro(),
            s if s == "TMS320c24x:LE:16:default" => ArchInfo::tms320c24x(false),
            s if s == "TMS320c24x:BE:16:default" => ArchInfo::tms320c24x(true),
            s if s == "TMS320C2x:BE:16:default" => ArchInfo::tms320c2x("TMS320C2x:BE:16:default"),
            s if s == "TMS320C2x:LE:16:default" => ArchInfo::tms320c2x("TMS320C2x:LE:16:default"),
            s if s == "TMS320C5x:BE:16:default" => ArchInfo::tms320c2x("TMS320C5x:BE:16:default"),
            s if s == "TMS320C5x:LE:16:default" => ArchInfo::tms320c2x("TMS320C5x:LE:16:default"),
            s if s == "TMS320C3x:LE:32:default" => ArchInfo::tms320c3x(),
            s if s == "TMS320C54x:BE:16:default" => ArchInfo::tms320c54x(),
            s if s == "tms34010:LE:32:default" => ArchInfo::tms34010("tms34010:LE:32:default"),
            s if s == "tms34020:LE:32:default" => ArchInfo::tms34010("tms34020:LE:32:default"),
            s if s == "oakdsp:LE:16:default" => ArchInfo::teaklite("oakdsp:LE:16:default"),
            s if s == "oakdsp:LE:16:modulo" => ArchInfo::teaklite("oakdsp:LE:16:modulo"),
            s if s == "teak:LE:16:default" => ArchInfo::teaklite("teak:LE:16:default"),
            s if s == "teak:LE:16:modulo" => ArchInfo::teaklite("teak:LE:16:modulo"),
            s if s == "V60:LE:32:default" => ArchInfo::v60(),
            s if s == "V8Ignition:LE:32:13.6" => ArchInfo::v8ignition(),
            s if s == "WE32100:BE:32:default" => ArchInfo::we32100(),
            s if s == "unsp:LE:16:default" => ArchInfo::unsp(),
            s if s == "nanoMIPS:BE:32:default" => ArchInfo::nanomips(true),
            s if s == "nanoMIPS:LE:32:default" => ArchInfo::nanomips(false),
            _ => bail!("Unsupported Sleigh Language ID: {}", lang_id),
        };
        tracing::debug!(
            "ArchInfo resolved: {} (ptr={}B, cc={:?})",
            arch.name,
            arch.pointer_size,
            arch.cc.arg_regs()
        );
        Ok(arch)
    }
}
