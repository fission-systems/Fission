#include "rt.h"
#define NI __attribute__((noinline,noclone))
#define N 24
static const u32 edge[N] = {0,1,2,3,0x7f,0x80,0xff,0x100,0x7fff,0x8000,0xffff,0x10000,
  0x7fffffff,0x80000000u,0x80000001u,0xffffffffu,0xfffffffeu,0x12345678,0x9abcdef0u,0xdeadbeefu,31,32,33,0x55aa55aau};
typedef u64 (*fn)(u32,u32);
#define T(name) NI static u64 name(u32 a, u32 b)

T(sext8)  { return (u64)(s64)(s8)a + (u64)(u8)b * 3; }
T(sext16) { return (u64)(s64)(s16)a ^ ((u64)(u16)b << 32); }
T(sext32) { return (u64)(s64)(s32)a + (u64)b; }
T(shifts) { u32 s=b&31; return ((u64)(u32)((s32)a >> s) << 32) | ((a >> s) ^ (a << s)); }
T(shift64){ u64 x=((u64)a<<32)|b; u32 s=(a^b)&63; return (x<<s) ^ (x>>s) ^ (u64)((s64)x>>s); }
T(shimm64){ u64 x=((u64)a<<32)|b; return (x<<1)^(x>>31)^(x<<32)^(u64)((s64)x>>33)^(x<<63); }
T(add64)  { u64 x=((u64)a<<32)|b, y=((u64)b<<32)|(u32)~a; return (x+y) ^ ((x-y)*3) ^ (u64)-(s64)x; }
T(cmp64)  { u64 x=((u64)a<<32)|b, y=((u64)b<<32)|a; return (x<y) | (x<=y)<<1 | ((s64)x<(s64)y)<<2 | ((s64)x>(s64)y)<<3 | (x==y)<<4 | ((s64)x>=0)<<5; }
T(cmp32)  { return (a<b) | (a<=b)<<1 | ((s32)a<(s32)b)<<2 | ((s32)a>(s32)b)<<3 | (a==b)<<4 | ((s32)(a-b)<0)<<5 | ((s8)a<(s8)b)<<6 | ((u16)a>(u16)b)<<7; }
T(ovf)    { s32 r; u32 q; u32 f = __builtin_add_overflow((s32)a,(s32)b,&r); f|=__builtin_sub_overflow((s32)a,(s32)b,&r)<<1; f|=__builtin_mul_overflow((s32)a,(s32)b,&r)<<2; f|=__builtin_add_overflow(a,b,&q)<<3; f|=__builtin_sub_overflow(a,b,&q)<<4; f|=__builtin_mul_overflow(a,b,&q)<<5; return ((u64)f<<32)|(u32)r; }
T(mul32)  { return (u64)a*b ^ (u64)((s64)(s32)a*(s32)b); }
T(mul64)  { u64 x=((u64)a<<32)|b, y=((u64)b<<32)|a; return x*y; }
T(mul16)  { return (u64)(s64)((s16)a*(s16)b) ^ ((u64)((u16)a*(u32)(u16)b)<<32); }
T(div32)  { u32 d=b?b:1; s32 sa=(s32)a, sd=(s32)d; if (sa==(s32)0x80000000u && sd==-1) sd=1; return ((u64)(a/d + a%d*7)<<32) | (u32)(sa/sd + sa%sd*5); }
T(divc)   { return (u64)(a/7 + a/10 + a%13) ^ ((u64)(u32)((s32)a/3 + (s32)a/-9 + (s32)a%16) << 32); }
T(div64)  { u64 x=((u64)a<<32)|b, d=((u64)(b&0xff)<<((a>>3)&31)) | 1; return x/d ^ (x%d) ^ (u64)((s64)x/(s64)(d>>1|1)); }
T(rot)    { u32 s=b&31; return ((u64)((a<<s)|(a>>((32-s)&31)))<<32) | ((a>>7)|(a<<25)); }
T(bits)   { return __builtin_bswap32(a) ^ ((u64)__builtin_clz(a|1)<<40) ^ ((u64)__builtin_ctz(b|0x80000000u)<<48) ^ ((u64)__builtin_popcount(a^b)<<56) ^ ((u64)__builtin_bswap16(b)<<32); }
struct bf { u32 x:3; s32 y:7; u32 z:13; s32 w:9; };
T(bitfld) { volatile struct bf v; v.x=a; v.y=b; v.z=a>>5; v.w=b>>11; struct bf c=v; return (u64)(u32)c.x ^ (u64)(u32)c.y<<8 ^ (u64)c.z<<24 ^ (u64)(s64)c.w<<40; }
T(mem)    { volatile u8 buf[16]; volatile u16 *h=(u16*)buf; volatile u32 *w=(u32*)buf; for(int i=0;i<16;i++) buf[i]=(u8)(a>>(i&3)*8)+i; w[1]=b; h[1]=(u16)(a>>16); u64 r=((u64)w[0]<<32)|w[1]; return r ^ (u64)(s64)*(volatile s16*)(buf+2) ^ (u64)*(volatile u16*)(buf+6)<<16 ^ (u64)(s64)*(volatile s8*)(buf+9)<<8; }
struct __attribute__((packed)) pk { u8 c; u32 w; s16 h; u64 q; };
T(packed) { volatile struct pk p; p.c=a; p.w=b; p.h=a>>3; p.q=((u64)a<<32)|b; return p.w ^ (u64)(s64)p.h<<20 ^ p.q ^ p.c; }
T(loop)   { u32 n=(a&63)+1; u64 s=0; for(u32 i=0;i<n;i++) s = s*31 + (i ^ b); return s; }
T(loopdn) { s32 n=(a&31); u32 s=b; while(--n >= 0) s = (s<<3) + s + n; u16 k=(u8)b; do { s^=k*2654435761u; } while(k--); return s; }
T(swtch)  { switch(a%11){case 0:return b+1;case 1:return b*3;case 2:return b>>4;case 3:return (u64)b<<33;case 4:return -(s64)b;case 5:return b^0x1234;case 6:return b|0x80000000u;case 7:return b&0xf0f0;case 8:return b%97;case 9:return b+b;default:return ~(u64)b;} }
struct big { u32 a; s16 b; u8 c; u64 d; };
NI static struct big mk(u32 a,u32 b){ struct big r={a,(s16)b,(u8)(a>>24),((u64)b<<32)|a}; return r; }
NI static u64 take(struct big x, struct big y){ return x.a + (u64)(s64)x.b + x.c + x.d + y.d*3 + (u64)(s64)y.b; }
T(structs){ return take(mk(a,b), mk(b,a)); }
NI static u64 many(s8 a,u16 b,u32 c,u64 d,s16 e,u8 f,u32 g,u64 h,u32 i,s32 j){ return (u64)(s64)a + b*3 + c*5 + d*7 + (u64)(s64)e*11 + f*13 + (u64)g*17 + h*19 + (u64)i*23 + (u64)(s64)j*29; }
T(args)   { return many(a,b,a^b,((u64)a<<32)|b,b,a,b+1,((u64)b<<32)|a,a-b,(s32)(a*3)); }
NI static u64 vsum(int n, ...){ __builtin_va_list ap; __builtin_va_start(ap,n); u64 s=0; for(int i=0;i<n;i++){ s=s*3+__builtin_va_arg(ap,u32); s^=__builtin_va_arg(ap,u64); } __builtin_va_end(ap); return s; }
T(vararg) { return vsum(3, a, (u64)b<<13, b, ((u64)a<<32)|b, a+b, (u64)a*b); }
NI static u64 ind1(u32 x){ return x*5u; }
NI static u64 ind2(u32 x){ return (u64)x<<9; }
static u64 (*volatile table[2])(u32) = { ind1, ind2 };
T(indir)  { return table[a&1](b) + table[b&1](a); }
static u32 bits32(float f){ u32 r; __builtin_memcpy(&r,&f,4); return r; }
static u64 bits64(double f){ u64 r; __builtin_memcpy(&r,&f,8); return r; }
T(farith) { volatile float x=(s32)a, y=(s32)b|1; float p=x/y, q=x*y - x; return ((u64)bits32(p)<<32) | bits32(q + __builtin_fabsf(y)); }
T(darith) { volatile double x=(s32)a, y=(s32)b|1; double p=x/y, q=x*y + p; return bits64(q - x/3.0); }
T(fconv)  { volatile float x=a; volatile double y=b; volatile u64 w=((u64)a<<32)|b; volatile float z=(float)(s64)w; return bits32(x) ^ bits64(y) ^ ((u64)bits32(z)<<20) ^ bits64((double)w) ^ bits64((double)(s32)a); }
T(f2i)    { volatile float x=(s32)(a>>2); volatile double y=(s32)b; x=x*0.75f; y=y/7.0; return (u64)(u32)(s32)x ^ (u64)(s64)(y*100000.0)<<16 ^ (u64)(u32)(y<0?-y:y)<<32 ^ (u64)(s64)x; }
T(fcmp)   { volatile float x=(s32)a, y=(s32)b; volatile double n=0.0, z=n/n, p=(s32)a; return (x<y)|(x<=y)<<1|(x==y)<<2|(x>y)<<3|(x>=y)<<4|(x!=y)<<5|(z<p)<<6|(z==z)<<7|(z>=p)<<8|__builtin_isgreater(z,p)<<9|__builtin_isunordered(z,p)<<10|(p<0.5)<<11; }
T(select) { s32 x=a,y=b; u32 mn=x<y?x:y, mx=a>b?a:b, ab=x<0?-(u32)x:x; return ((u64)(mn^ab)<<32) | (mx + (x>0) - (x<0) + (a?b:7)); }

#define E(f) {#f, f},
static const struct { const char *n; fn f; } tests[] = {
 E(sext8)E(sext16)E(sext32)E(shifts)E(shift64)E(shimm64)E(add64)E(cmp64)E(cmp32)E(ovf)E(mul32)E(mul64)E(mul16)
 E(div32)E(divc)E(div64)E(rot)E(bits)E(bitfld)E(mem)E(packed)E(loop)E(loopdn)E(swtch)E(structs)E(args)E(vararg)E(indir)
 E(farith)E(darith)E(fconv)E(f2i)E(fcmp)E(select)
};
void run(void) {
  for (unsigned t=0;t<sizeof tests/sizeof *tests;t++)
    for (int i=0;i<N;i++) {
      u32 a=edge[i], b=edge[(i*7+t+5)%N];
      emit(tests[t].n, i, tests[t].f(a,b));
    }
}
