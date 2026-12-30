/* freestanding runtime: raw write/exit syscalls per architecture */
typedef unsigned char u8; typedef signed char s8;
typedef unsigned short u16; typedef short s16;
typedef unsigned int u32; typedef int s32;
typedef unsigned long long u64; typedef long long s64;

#if defined(__arm__)
#define SYS3(nr,a,b,c) do { register long r7 __asm__("r7")=(nr); register long r0 __asm__("r0")=(long)(a); \
  register long r1 __asm__("r1")=(long)(b); register long r2 __asm__("r2")=(long)(c); \
  __asm__ volatile("svc 0":"+r"(r0):"r"(r7),"r"(r1),"r"(r2):"memory"); } while(0)
#define NR_WRITE 4
#define NR_EXIT 1
#elif defined(__aarch64__)
#define SYS3(nr,a,b,c) do { register long x8 __asm__("x8")=(nr); register long x0 __asm__("x0")=(long)(a); \
  register long x1 __asm__("x1")=(long)(b); register long x2 __asm__("x2")=(long)(c); \
  __asm__ volatile("svc 0":"+r"(x0):"r"(x8),"r"(x1),"r"(x2):"memory"); } while(0)
#define NR_WRITE 64
#define NR_EXIT 93
#elif defined(__i386__)
#define SYS3(nr,a,b,c) do { long r_=(nr); __asm__ volatile("int $0x80":"+a"(r_):"b"((long)(a)),"c"((long)(b)),"d"((long)(c)):"memory"); } while(0)
#define NR_WRITE 4
#define NR_EXIT 1
#elif defined(__x86_64__)
#define SYS3(nr,a,b,c) do { long r_=(nr); __asm__ volatile("syscall":"+a"(r_):"D"((long)(a)),"S"((long)(b)),"d"((long)(c)):"rcx","r11","memory"); } while(0)
#define NR_WRITE 1
#define NR_EXIT 60
#elif defined(__loongarch__)
#define SYS3(nr,a,b,c) do { register long a7 __asm__("$a7")=(nr); register long a0 __asm__("$a0")=(long)(a); \
  register long a1 __asm__("$a1")=(long)(b); register long a2 __asm__("$a2")=(long)(c); \
  __asm__ volatile("syscall 0":"+r"(a0):"r"(a7),"r"(a1),"r"(a2):"$t0","$t1","$t2","$t3","$t4","$t5","$t6","$t7","$t8","memory"); } while(0)
#define NR_WRITE 64
#define NR_EXIT 93
#elif defined(__m68k__)
#define SYS3(nr,a,b,c) do { register long d0 __asm__("d0")=(nr); register long d1 __asm__("d1")=(long)(a); \
  register long d2 __asm__("d2")=(long)(b); register long d3 __asm__("d3")=(long)(c); \
  __asm__ volatile("trap #0":"+d"(d0):"d"(d1),"d"(d2),"d"(d3):"memory"); } while(0)
#define NR_WRITE 4
#define NR_EXIT 1
#elif defined(__sh__)
#define SYS3(nr,a,b,c) do { register long r3 __asm__("r3")=(nr); register long r4 __asm__("r4")=(long)(a); \
  register long r5 __asm__("r5")=(long)(b); register long r6 __asm__("r6")=(long)(c); register long r0 __asm__("r0"); \
  __asm__ volatile("trapa #0x13":"=z"(r0):"r"(r3),"r"(r4),"r"(r5),"r"(r6):"memory"); } while(0)
#define NR_WRITE 4
#define NR_EXIT 1
#elif defined(__alpha__)
#define SYS3(nr,a,b,c) do { register long v0 __asm__("$0")=(nr); register long a0 __asm__("$16")=(long)(a); \
  register long a1 __asm__("$17")=(long)(b); register long a2 __asm__("$18")=(long)(c); register long a3 __asm__("$19"); \
  __asm__ volatile("callsys":"+r"(v0),"=r"(a3),"+r"(a0),"+r"(a1),"+r"(a2)::"$1","$2","$3","$4","$5","$6","$7","$8","$20","$21","$22","$23","$24","$25","$27","$28","memory"); } while(0)
#define NR_WRITE 4
#define NR_EXIT 1
#elif defined(__hppa__)
#define SYS3(nr,a,b,c) do { register long r26 __asm__("r26")=(long)(a); register long r25 __asm__("r25")=(long)(b); \
  register long r24 __asm__("r24")=(long)(c); register long r20 __asm__("r20")=(nr); register long r28 __asm__("r28"); \
  __asm__ volatile("ble 0x100(%%sr2,%%r0)\n\tnop":"=r"(r28),"+r"(r20),"+r"(r26),"+r"(r25),"+r"(r24)::"r1","r2","r31","memory"); } while(0)
#define NR_WRITE 4
#define NR_EXIT 1
#elif defined(__powerpc__)
#define SYS3(nr,a,b,c) do { register long r0 __asm__("r0")=(nr); register long r3 __asm__("r3")=(long)(a); \
  register long r4 __asm__("r4")=(long)(b); register long r5 __asm__("r5")=(long)(c); \
  __asm__ volatile("sc":"+r"(r0),"+r"(r3),"+r"(r4),"+r"(r5)::"r6","r7","r8","r9","r10","r11","r12","cr0","ctr","memory"); } while(0)
#define NR_WRITE 4
#define NR_EXIT 1
#elif defined(__mips__)
#if __mips_isa_rev >= 6
#define MIPS_HILO
#else
#define MIPS_HILO "hi","lo",
#endif
#define SYS3(nr,a,b,c) do { register long v0 __asm__("$2")=(nr); register long a0 __asm__("$4")=(long)(a); \
  register long a1 __asm__("$5")=(long)(b); register long a2 __asm__("$6")=(long)(c); register long a3 __asm__("$7"); \
  __asm__ volatile("syscall":"+r"(v0),"=r"(a3),"+r"(a0),"+r"(a1),"+r"(a2)::"$1","$3","$8","$9","$10","$11","$12","$13","$14","$15","$24","$25",MIPS_HILO "memory"); } while(0)
#if _MIPS_SIM == _ABI64
#define NR_WRITE 5001
#define NR_EXIT 5058
#else
#define NR_WRITE 4004
#define NR_EXIT 4001
#endif
#elif defined(__sparc__)
#define SYS3(nr,a,b,c) do { register long g1 __asm__("g1")=(nr); register long o0 __asm__("o0")=(long)(a); \
  register long o1 __asm__("o1")=(long)(b); register long o2 __asm__("o2")=(long)(c); \
  __asm__ volatile("ta 0x6d":"+r"(g1),"+r"(o0),"+r"(o1),"+r"(o2)::"cc","memory"); } while(0)
#define NR_WRITE 4
#define NR_EXIT 1
#elif defined(__s390x__)
#define SYS3(nr,a,b,c) do { register long r1 __asm__("1")=(nr); register long r2 __asm__("2")=(long)(a); \
  register long r3 __asm__("3")=(long)(b); register long r4 __asm__("4")=(long)(c); \
  __asm__ volatile("svc 0":"+d"(r2):"d"(r1),"d"(r3),"d"(r4):"memory"); } while(0)
#define NR_WRITE 4
#define NR_EXIT 1
#elif defined(__riscv)
#define SYS3(nr,a,b,c) do { register long a7 __asm__("a7")=(nr); register long a0 __asm__("a0")=(long)(a); \
  register long a1 __asm__("a1")=(long)(b); register long a2 __asm__("a2")=(long)(c); \
  __asm__ volatile("ecall":"+r"(a0):"r"(a7),"r"(a1),"r"(a2):"memory"); } while(0)
#define NR_WRITE 64
#define NR_EXIT 93
#else
#error arch
#endif

void *memcpy(void *d, const void *s, __SIZE_TYPE__ n) { u8 *p=d; const u8 *q=s; while(n--) *p++=*q++; return d; }
void *memset(void *d, int c, __SIZE_TYPE__ n) { u8 *p=d; while(n--) *p++=c; return d; }

static void emit(const char *name, u32 i, u64 v) {
    char line[64]; int n=0;
    while (*name) line[n++]=*name++;
    line[n++]=' ';
    for (int s=8;s>=0;s-=4) line[n++]="0123456789abcdef"[(i>>s)&15];
    line[n++]=' ';
    for (int s=60;s>=0;s-=4) line[n++]="0123456789abcdef"[(u32)(v>>s)&15];
    line[n++]='\n';
    SYS3(NR_WRITE,1,line,n);
}

void run(void);
#ifdef __arm__
int raise(int s) { (void)s; return 0; }
#endif
void cstart(void) { run(); SYS3(NR_EXIT,0,0,0); for(;;); }

#if defined(__alpha__)
__asm__(".text\n.globl _start\n.ent _start\n_start:\n br $29,1f\n1: ldgp $29,0($29)\n lda $30,-64($30)\n jsr $26,cstart\n.end _start");
#elif defined(__hppa__)
__asm__(".text\n.align 4\n.globl _start\n.type _start,@function\n_start:\n ldil L'$global$,%r27\n ldo R'$global$(%r27),%r27\n ldo 128(%r30),%r30\n bl cstart,%r2\n nop\n");
#elif defined(__x86_64__) || defined(__i386__)
__attribute__((force_align_arg_pointer)) void _start(void) { cstart(); }
#else
void _start(void) { cstart(); }
#endif
