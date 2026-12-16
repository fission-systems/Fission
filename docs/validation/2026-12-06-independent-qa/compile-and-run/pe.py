import struct
"""Minimal PE32/PE32+ section reader for pescalar.py (headers, ImageBase, section VA/size/bytes)."""
def parse(path):
    b = open(path, 'rb').read()
    pe = struct.unpack_from('<I', b, 0x3c)[0]
    assert b[pe:pe+4] == b'PE\0\0'
    nsec, = struct.unpack_from('<H', b, pe+6); optsz, = struct.unpack_from('<H', b, pe+20)
    opt = pe + 24; magic, = struct.unpack_from('<H', b, opt)
    base = struct.unpack_from('<Q', b, opt+24)[0] if magic == 0x20b else struct.unpack_from('<I', b, opt+28)[0]
    secs = []
    for i in range(nsec):
        o = opt + optsz + 40*i
        name = b[o:o+8].rstrip(b'\0').decode()
        vsz, va, rsz, rptr = struct.unpack_from('<IIII', b, o+8)
        ch, = struct.unpack_from('<I', b, o+36)
        secs.append(dict(name=name, va=va, vsz=vsz, data=b[rptr:rptr+min(rsz, vsz) if vsz else rsz], ch=ch))
    return dict(base=base, pe64=(magic == 0x20b), secs=secs)
