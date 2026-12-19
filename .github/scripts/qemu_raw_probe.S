.global _start
.text
_start:
    sub sp, sp, #16
    mov x20, #128
1:  mov x0, #17  // SIGCHLD, no shared VM or signal handlers.
    mov x1, #0
    mov x2, #0
    mov x3, #0
    mov x4, #0
    mov x8, #220 // clone
    svc #0
    cbz x0, child
    tbnz x0, #63, failed
    mov x19, x0
    str wzr, [sp]
    mov x1, sp
    mov x2, #0
    mov x3, #0
    mov x8, #260 // wait4
    svc #0
    cmp x0, x19
    b.ne failed
    ldr w9, [sp]
    cbnz w9, failed
    subs x20, x20, #1
    b.ne 1b
    mov x0, #1
    adr x1, message
    mov x2, #message_end-message
    mov x8, #64
    svc #0
2:  wfe
    b 2b
child:
    adr x0, child_path
    adr x1, child_arguments
    mov x2, #0
    mov x8, #221
    svc #0
    mov x0, #1
    mov x8, #93
    svc #0
failed:
    mov x0, #1
    adr x1, error
    mov x2, #error_end-error
    mov x8, #64
    svc #0
3:  b 3b
message:
    .ascii "MAPLESU_RAW_POST_INIT_EXEC_STRESS_OK count=128\n"
message_end:
error:
    .ascii "MAPLESU_RAW_EXEC_STRESS_FAILED\n"
error_end:
child_path:
    .asciz "/child"
.balign 8
child_arguments:
    .quad child_path
    .quad 0
