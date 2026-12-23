import FissionFormal.PCode.Execution

open Fission.PCode.Execution

private def zeroed : State := fun _ _ => 0
private def allow (e : Endian) : Layout := ⟨e, fun _ _ _ => true⟩

-- An unaligned three-byte store crosses a page boundary. Check physical bytes
-- independently of decoding, then reuse the address in different spaces.
private def transfer : List Instr := [
  .scalar 3 (.store 4095 (.imm 0xabcdef)),
  .scalar 3 (.load (.reg 4095) 4095),
  .scalar 3 (.copy (.temp 4095) (.slot (.reg 4095))),
  .scalar 1 (.copy (.reg 4096) (.imm 0x11))]

private def transferred (e : Endian) := run (allow e) zeroed transfer

#guard (transferred .little).2 == none
#guard (transferred .big).2 == none
#guard (transferred .little).1 .ram 4095 == 0xef
#guard (transferred .big).1 .ram 4095 == 0xab
#guard (transferred .big).1 .ram 4097 == 0xef
#guard read .little (transferred .little).1 ⟨.register, 4095⟩ 3 == 0xab11ef
#guard read .big (transferred .big).1 ⟨.register, 4095⟩ 3 == 0xab11ef
#guard read .big (transferred .big).1 ⟨.unique, 4095⟩ 3 == 0xabcdef

-- The second read aliases the destination. All inputs must come from the pre-state.
private def overlap := run (allow .little) zeroed [
  .scalar 2 (.copy (.reg 0) (.imm 0x1234)),
  .scalar 2 (.copy (.reg 1) (.slot (.reg 0))),
  .scalar 2 (.intAdd (.reg 1) (.imm 0xedcc) (.slot (.reg 1)))]
#guard overlap.2 == none
#guard read .little overlap.1 ⟨.register, 0⟩ 3 == 0x34

private def protectedLayout : Layout :=
  ⟨.little, fun a sp i => !(sp == .ram && i == 2) && !(a == .write && sp == .unique)⟩

-- Denial in the middle of a range prevents both a partial write and the next step.
private def failed := run protectedLayout zeroed [
  .scalar 1 (.store 1 (.imm 0x55)),
  .scalar 3 (.store 1 (.imm 0x123456)),
  .scalar 1 (.copy (.reg 0) (.imm 0xff))]
#guard failed.2 == some (.fault (.denied .write (ram 1)))
#guard read .little failed.1 (ram 1) 3 == 0x55
#guard failed.1 .register 0 == 0

private def stopAt (i : Instr) := (run protectedLayout zeroed [i]).2

-- Read faults precede destination faults. Unsupported and invalid widths are distinct.
#guard stopAt (.scalar 2 (.load (.temp 0) 1)) == some (.fault (.denied .read (ram 1)))
#guard stopAt (.scalar 1 (.load (.temp 0) 1)) ==
  some (.fault (.denied .write ⟨.unique, 0⟩))
#guard stopAt (.scalar 0 (.load (.reg 0) 0)) == some (.fault (.invalidWidth 0))
#guard stopAt (.scalar 9 (.store 1 (.imm 0))) == some (.fault (.invalidWidth 9))
#guard stopAt (.scalar 8 (.store 0xfffffffffffffff8 (.imm 0xffffffffffffffff))) == none
#guard stopAt (.scalar 8 (.store 0xfffffffffffffff9 (.imm 1))) ==
  some (.fault (.overflow (ram 0xfffffffffffffff9)))
#guard stopAt .unsupported == some .unsupported
#guard (run protectedLayout zeroed [.unsupported, .scalar 1 (.store 1 (.imm 7))]).1 .ram 1 == 0
