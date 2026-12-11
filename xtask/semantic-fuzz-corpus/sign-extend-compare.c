#include "csmith.h"
uint8_t a ;
int8_t b = -5L;
int64_t c ;
uint32_t d = 642;
 int8_t  e(uint32_t  );
 uint64_t  f(uint8_t  , int8_t  , uint64_t  , int32_t  );
uint16_t  func_1(void)
{
    uint64_t g = e(a)      ;
    return g;
}
int8_t  e(uint32_t  h)
{
    f(0, c, h, b)
    ;
    return h;
}
uint64_t  f(uint8_t  i, int8_t  l, uint64_t  j, int32_t  k)
{
    b = d > b ;
    return i;
}
int main (void)
{
    func_1();
    printf ("%d\n", b);
}
