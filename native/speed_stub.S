// Replacements for clock_gettime and gettimeofday, copied into the game process. Position independent.
// Data block lives SPEED_DATA bytes after speed_stub_begin (SpeedData in speed.h):
//   +0 orig clock_gettime, +8 orig gettimeofday, +16 u32 seq,
//   +24 {i64 realBase, i64 fakeBase, i64 milli, u64 calls}[9]   (index = clock id, 8 = gettimeofday)
#define SPEED_DATA 16384
    .text
    .balign 16
    .global speed_stub_begin
    .global speed_stub_clock
    .global speed_stub_gtod
    .global speed_stub_end
    .hidden speed_stub_begin
    .hidden speed_stub_clock
    .hidden speed_stub_gtod
    .hidden speed_stub_end
speed_stub_begin:
    .quad 0x444545505354454d            // magic just before each entry
speed_stub_clock:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     w19, w0                     // timer index
    mov     x20, x1                     // result
    mov     x21, #1                     // ns per fraction unit
    adr     x9, speed_stub_begin + SPEED_DATA
    ldr     x16, [x9]
    blr     x16
    cbnz    w0, speed_out
    cmp     w19, #7
    b.hi    speed_out
    mov     w9, #0xd3                   // ids 0, 1, 4, 6, 7
    lsr     w9, w9, w19
    tbz     w9, #0, speed_out
    b       speed_scale

    .balign 8
    .quad 0x444545505354454d
speed_stub_gtod:
    stp     x29, x30, [sp, #-48]!
    mov     x29, sp
    stp     x19, x20, [sp, #16]
    str     x21, [sp, #32]
    mov     w19, #8
    mov     x20, x0
    mov     x21, #1000
    adr     x9, speed_stub_begin + SPEED_DATA
    ldr     x16, [x9, #8]
    blr     x16
    cbnz    w0, speed_out
    cbz     x20, speed_out

speed_scale:
    adr     x9, speed_stub_begin + SPEED_DATA
    add     x10, x9, #16                // seq
    add     x11, x9, x19, lsl #5
    add     x11, x11, #24               // this timer's entry
    ldr     x12, [x11, #24]             // call counter (approximate, not atomic)
    add     x12, x12, #1
    str     x12, [x11, #24]
1:
    ldar    w12, [x10]
    tbnz    w12, #0, 1b                 // scanner is updating
    ldp     x14, x15, [x11]
    ldr     x13, [x11, #16]
    dmb     ishld
    ldr     w16, [x10]
    cmp     w12, w16
    b.ne    1b
    ldp     x2, x3, [x20]               // sec, nsec or usec
    movz    x4, #0xca00
    movk    x4, #0x3b9a, lsl #16        // 1e9
    mul     x3, x3, x21
    madd    x2, x2, x4, x3
    sub     x2, x2, x14
    mul     x2, x2, x13
    mov     x5, #1000
    sdiv    x2, x2, x5
    add     x2, x2, x15                 // fakeBase + (real - realBase) * speed
    udiv    x6, x2, x4
    msub    x7, x6, x4, x2
    udiv    x7, x7, x21
    stp     x6, x7, [x20]
    mov     w0, #0
speed_out:
    ldr     x21, [sp, #32]
    ldp     x19, x20, [sp, #16]
    ldp     x29, x30, [sp], #48
    ret
speed_stub_end:
