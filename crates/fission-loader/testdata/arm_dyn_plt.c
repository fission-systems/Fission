/* ARM dynamic-PLT fixture: every libc call goes through a PLT stub
 * (`add ip, pc, #A; add ip, ip, #B; ldr pc, [ip, #C]!`) whose GOT slot
 * carries an R_ARM_JUMP_SLOT relocation. Stack protection adds a call to
 * the no-return `__stack_chk_fail` through its own stub.
 *
 *   arm-linux-musleabihf-gcc -O1 -marm  -fstack-protector-all -fPIE -pie -s \
 *       arm_dyn_plt.c -o arm_dyn_plt_arm.elf
 *   arm-linux-musleabihf-gcc -O1 -mthumb -march=armv7-a+fp -fstack-protector-all -fPIE -pie -s \
 *       arm_dyn_plt.c -o arm_dyn_plt_thumb.elf
 *
 * Built with Homebrew musl-cross 0.9.11 (GCC). The PLT is ARM code in both;
 * the Thumb build enters it with `blx`, so its stubs only decode in the mode
 * the image itself does not use.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int copy_and_print(const char *s) {
    char buf[64];
    strcpy(buf, s);
    puts(buf);
    return (int)strlen(buf);
}

int main(int argc, char **argv) {
    if (argc > 1)
        return copy_and_print(argv[1]);
    return system("true");
}
