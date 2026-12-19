// PID 1 executes a second ELF after free_initmem and the normal init exec hook.
.global _start
.text
_start:
    mov x0, #1
    adr x1, message
    mov x2, #message_end-message
    mov x8, #64
    svc #0
    adr x0, path
    adr x1, arguments
    mov x2, #0
    mov x8, #221
    svc #0
1:  b 1b
message:
    .ascii "MAPLESU_RAW_INIT_REACHED\n"
message_end:
path:
    .asciz "/probe"
.balign 8
arguments:
    .quad path
    .quad 0
