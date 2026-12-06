#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
typedef unsigned int uint; typedef unsigned char uchar; typedef unsigned short ushort; typedef unsigned long ulong;
typedef unsigned char undefined; typedef unsigned char undefined1; typedef unsigned short undefined2; typedef unsigned int undefined4; typedef unsigned long long undefined8;
static inline bool __sborrow(long long a, long long b) { int x=(int)a, y=(int)b; int r; return __builtin_sub_overflow(x,y,&r); }
static inline bool __scarry(long long a, long long b) { int x=(int)a, y=(int)b; int r; return __builtin_add_overflow(x,y,&r); }
