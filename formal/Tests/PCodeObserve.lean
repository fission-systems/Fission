import FissionFormal.PCode.Observe

open Fission.PCode.Execution

private def zeroed : State := fun _ _ => 0

-- Bytes 6 and 9 of RAM refuse writes. Byte 3 refuses reads.
private def holes : Layout := ⟨.big, fun a sp i =>
  !(sp == .ram && ((a == .write && (i == 6 || i == 9)) || (a == .read && i == 3)))⟩

#guard refused holes .write (ram 4) 8 == some 6
#guard refused holes .write (ram 7) 8 == some 9
#guard refused holes .write (ram 6) 1 == some 6
#guard refused holes .write (ram 7) 2 == none
#guard refused holes .write (ram 6) 0 == none
#guard refused holes .read (ram 4) 8 == none

private def partway := observe holes zeroed [
  .scalar 2 (.store 4 (.imm 0x1234)),
  .scalar 4 (.store 4 (.imm 0xaabbccdd)),
  .scalar 1 (.copy (.reg 0) (.imm 0xff))]

-- The base of the refused store is 4, its first refused byte is 6. Bytes 4
-- and 5 keep the first store and the third instruction never runs.
#guard partway.completed == 1
#guard partway.stop == some (.fault (.denied .write (ram 4)))
#guard partway.refused == some 6
#guard read .big partway.state (ram 4) 4 == 0x12340000
#guard partway.state .register 0 == 0

private def clean := observe holes zeroed [.scalar 1 (.store 4 (.imm 7)), .scalar 1 (.load (.reg 0) 4)]
#guard clean.stop == none && clean.completed == 2 && clean.refused == none

-- Only a denial has a refused byte.
private def past := observe holes zeroed [.scalar 8 (.store 0xfffffffffffffff9 (.imm 1))]
#guard past.stop == some (.fault (.overflow (ram 0xfffffffffffffff9)))
#guard past.refused == none
#guard (observe holes zeroed [.unsupported]).refused == none
