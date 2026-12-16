/* low 32 bits are the int value; upper bits deliberately dirty */
long g(long x) { return ((long)0x5a5a5a5a << 32) | (unsigned)(x & 0xff ? (int)x : 0); }
