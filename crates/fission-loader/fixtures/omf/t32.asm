bits 32
extern ext_func
global start32
global table
segment _TEXT class=CODE use32
start32:
        push dword table
        call ext_func
        add esp, 4
        mov eax, [table+4]
        ret
segment _DATA class=DATA use32
table:  dd start32, 0x11223344, table
