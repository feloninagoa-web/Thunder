/*
 * Thunder — Direct ARM64 SVC #0 Syscall Engine
 * Bypasses libc.so, PLT/GOT hooks, and inline Dobby/Frida user-space trampolines.
 */
.text
.align 4

// long thunder_svc_faccessat(int dirfd, const char *pathname, int mode, int flags)
// __NR_faccessat = 48
.global thunder_svc_faccessat
.type thunder_svc_faccessat, %function
thunder_svc_faccessat:
    mov     x8, #48
    svc     #0
    ret

// long thunder_svc_openat(int dirfd, const char *pathname, int flags, mode_t mode)
// __NR_openat = 56
.global thunder_svc_openat
.type thunder_svc_openat, %function
thunder_svc_openat:
    mov     x8, #56
    svc     #0
    ret

// long thunder_svc_read(int fd, void *buf, size_t count)
// __NR_read = 63
.global thunder_svc_read
.type thunder_svc_read, %function
thunder_svc_read:
    mov     x8, #63
    svc     #0
    ret

// long thunder_svc_close(int fd)
// __NR_close = 57
.global thunder_svc_close
.type thunder_svc_close, %function
thunder_svc_close:
    mov     x8, #57
    svc     #0
    ret

// long thunder_svc_readlinkat(int dirfd, const char *pathname, char *buf, size_t bufsiz)
// __NR_readlinkat = 78
.global thunder_svc_readlinkat
.type thunder_svc_readlinkat, %function
thunder_svc_readlinkat:
    mov     x8, #78
    svc     #0
    ret

// long thunder_svc_prctl(int option, unsigned long arg2, unsigned long arg3, unsigned long arg4, unsigned long arg5)
// __NR_prctl = 167 (KernelSU 0xDEADBEEF / SusFS 0x55534653 detection)
.global thunder_svc_prctl
.type thunder_svc_prctl, %function
thunder_svc_prctl:
    mov     x8, #167
    svc     #0
    ret

// long thunder_svc_statx(int dirfd, const char *pathname, int flags, unsigned int mask, void *statxbuf)
// __NR_statx = 291
.global thunder_svc_statx
.type thunder_svc_statx, %function
thunder_svc_statx:
    mov     x8, #291
    svc     #0
    ret

// uint64_t thunder_read_cntvct(void)
// Reads hardware virtual timer counter to detect Frida Stalker / single-step overhead
.global thunder_read_cntvct
.type thunder_read_cntvct, %function
thunder_read_cntvct:
    isb
    mrs     x0, cntvct_el0
    ret
