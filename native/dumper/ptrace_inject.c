#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/uio.h>
#include <sys/mman.h>
#include <elf.h>
#include <dlfcn.h>
#include <unistd.h>
#include <errno.h>

static uint64_t get_module_base(int pid, const char *mod) {
    char path[64];
    if (pid <= 0) snprintf(path, sizeof(path), "/proc/self/maps");
    else snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE *fp = fopen(path, "r");
    if (!fp) return 0;
    char line[512];
    uint64_t base = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, mod)) {
            uint64_t s;
            if (sscanf(line, "%llx-", (unsigned long long *)&s) == 1) {
                base = s;
                break;
            }
        }
    }
    fclose(fp);
    return base;
}

static uint64_t get_remote_func(int pid, const char *mod, void *local_addr) {
    uint64_t lbase = get_module_base(0, mod);
    uint64_t rbase = get_module_base(pid, mod);
    if (!lbase || !rbase) return 0;
    return rbase + ((uint64_t)local_addr - lbase);
}

static int ptrace_read(int pid, uint64_t addr, void *buf, size_t len) {
    uint8_t *p = buf;
    for (size_t i = 0; i < len; i += sizeof(long)) {
        errno = 0;
        long v = ptrace(PTRACE_PEEKDATA, pid, (void *)(addr + i), NULL);
        if (v == -1 && errno != 0) return -1;
        size_t cp = (len - i) < sizeof(long) ? (len - i) : sizeof(long);
        memcpy(p + i, &v, cp);
    }
    return 0;
}

static int ptrace_write(int pid, uint64_t addr, const void *buf, size_t len) {
    const uint8_t *p = buf;
    for (size_t i = 0; i < len; i += sizeof(long)) {
        long v = 0;
        size_t cp = (len - i) < sizeof(long) ? (len - i) : sizeof(long);
        if (cp < sizeof(long)) ptrace_read(pid, addr + i, &v, sizeof(long));
        memcpy(&v, p + i, cp);
        if (ptrace(PTRACE_POKEDATA, pid, (void *)(addr + i), (void *)v) == -1) return -1;
    }
    return 0;
}

static int ptrace_call(int pid, uint64_t func, uint64_t *args, int nargs, struct user_pt_regs *regs) {
    struct user_pt_regs r = *regs;
    for (int i = 0; i < nargs && i < 8; i++) r.regs[i] = args[i];
    r.regs[30] = 0; // LR = 0 -> SIGSEGV on return
    r.pc = func;
    if (r.pc & 1) { r.pc &= ~1ULL; }
    struct iovec iov = { &r, sizeof(r) };
    if (ptrace(PTRACE_SETREGSET, pid, (void *)NT_PRSTATUS, &iov) == -1) return -1;
    if (ptrace(PTRACE_CONT, pid, NULL, NULL) == -1) return -1;
    int status = 0;
    waitpid(pid, &status, WUNTRACED);
    while (WIFSTOPPED(status) && WSTOPSIG(status) != SIGSEGV) {
        ptrace(PTRACE_CONT, pid, NULL, (void *)(uintptr_t)WSTOPSIG(status));
        waitpid(pid, &status, WUNTRACED);
    }
    if (ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRSTATUS, &iov) == -1) return -1;
    *regs = r;
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "Usage: %s <pid> <so_path>\n", argv[0]); return 1; }
    int pid = atoi(argv[1]);
    const char *so_path = argv[2];

    if (ptrace(PTRACE_ATTACH, pid, NULL, NULL) == -1) { perror("attach"); return 1; }
    int status = 0;
    waitpid(pid, &status, WUNTRACED);

    struct user_pt_regs orig_regs, regs;
    struct iovec iov = { &orig_regs, sizeof(orig_regs) };
    if (ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRSTATUS, &iov) == -1) { perror("getregs"); return 1; }
    regs = orig_regs;

    uint64_t remote_mmap = get_remote_func(pid, "libc.so", (void *)mmap);
    uint64_t remote_dlopen = get_remote_func(pid, "libdl.so", (void *)dlopen);
    printf("remote_mmap=0x%llx remote_dlopen=0x%llx\n", (unsigned long long)remote_mmap, (unsigned long long)remote_dlopen);

    uint64_t mmap_args[6] = { 0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, (uint64_t)-1, 0 };
    if (ptrace_call(pid, remote_mmap, mmap_args, 6, &regs) != 0 || regs.regs[0] == 0 || regs.regs[0] == (uint64_t)-1) {
        fprintf(stderr, "remote mmap failed\n");
        return 1;
    }
    uint64_t remote_buf = regs.regs[0];
    ptrace_write(pid, remote_buf, so_path, strlen(so_path) + 1);

    uint64_t dl_args[2] = { remote_buf, RTLD_NOW };
    if (ptrace_call(pid, remote_dlopen, dl_args, 2, &regs) != 0) {
        fprintf(stderr, "remote dlopen call failed\n");
        return 1;
    }
    printf("remote dlopen returned 0x%llx\n", (unsigned long long)regs.regs[0]);

    iov.iov_base = &orig_regs;
    iov.iov_len = sizeof(orig_regs);
    ptrace(PTRACE_SETREGSET, pid, (void *)NT_PRSTATUS, &iov);
    ptrace(PTRACE_DETACH, pid, NULL, NULL);
    return 0;
}
