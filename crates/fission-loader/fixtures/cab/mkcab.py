"""Write a one-folder MSZIP cabinet whose blocks use the previous 32 KiB as the
DEFLATE dictionary (as makecab does). usage: mkcab.py OUT NAME=FILE..."""
import struct, sys, zlib

def cksum(data, seed=0):
    s = seed
    n = len(data) // 4 * 4
    for i in range(0, n, 4):
        s ^= struct.unpack_from("<I", data, i)[0]
    rest = data[n:]
    w = 0
    for i, b in enumerate(rest):
        w |= b << (8 * (len(rest) - 1 - i))
    return s ^ w

out, *specs = sys.argv[1:]
files = []
for spec in specs:
    name, path = spec.split("=", 1)
    files.append((name, open(path, "rb").read()))
stream = b"".join(d for _, d in files)
blocks = []
for i in range(0, len(stream), 32768):
    chunk = stream[i:i + 32768]
    hist = stream[max(0, i - 32768):i]
    c = zlib.compressobj(9, zlib.DEFLATED, -15, 9, zlib.Z_DEFAULT_STRATEGY, zdict=hist) if hist else zlib.compressobj(9, zlib.DEFLATED, -15)
    body = b"CK" + c.compress(chunk) + c.flush()
    sizes = struct.pack("<HH", len(body), len(chunk))
    blocks.append(struct.pack("<I", cksum(body, cksum(sizes))) + sizes + body)
file_recs = b""
off = 0
for name, d in files:
    file_recs += struct.pack("<IIHHHH", len(d), off, 0, 0x5a8f, 0x6000, 0) + name.encode() + b"\0"
    off += len(d)
coff_files = 36 + 8
coff_data = coff_files + len(file_recs)
total = coff_data + sum(len(b) for b in blocks)
hdr = b"MSCF" + struct.pack("<IIIIIBBHHHHH", 0, total, 0, coff_files, 0, 3, 1, 1, len(files), 0, 1234, 0)
folder = struct.pack("<IHH", coff_data, len(blocks), 1)
open(out, "wb").write(hdr + folder + file_recs + b"".join(blocks))
