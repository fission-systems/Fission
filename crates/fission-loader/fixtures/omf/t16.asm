; 16-bit real-mode object: two segments, a public function, an extern, data refs
bits 16
extern ext_func
extern ext_data
global start16
global msg
segment _TEXT class=CODE use16
start16:
        mov ax, seg msg
        mov ds, ax
        mov dx, msg
        call near ext_func
        jmp short done
        mov bx, ext_data
done:   ret
segment _DATA class=DATA use16
msg:    db 'hello', 0
seg_data_ptr: dw 0
