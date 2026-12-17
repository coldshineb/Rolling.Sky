#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <dirent.h>
#include <ctype.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/uio.h>
#include <sys/stat.h>

static int find_pid(const char *pkg) {
    DIR *dir = opendir("/proc");
    if (!dir) return -1;
    struct dirent *ent;
    int found = -1;
    while ((ent = readdir(dir)) != NULL) {
        if (!isdigit((unsigned char)ent->d_name[0])) continue;
        char path[128];
        snprintf(path, sizeof(path), "/proc/%s/cmdline", ent->d_name);
        FILE *f = fopen(path, "rb");
        if (!f) continue;
        char cmd[256] = {0};
        size_t n = fread(cmd, 1, sizeof(cmd) - 1, f);
        fclose(f);
        if (n > 0 && strcmp(cmd, pkg) == 0) {
            found = atoi(ent->d_name);
            break;
        }
    }
    closedir(dir);
    return found;
}

static ssize_t read_remote(int pid, int mem_fd, uint64_t addr, void *buf, size_t len) {
    struct iovec local = { .iov_base = buf, .iov_len = len };
    struct iovec remote = { .iov_base = (void *)(uintptr_t)addr, .iov_len = len };
    ssize_t n = process_vm_readv(pid, &local, 1, &remote, 1, 0);
    if (n > 0) return n;
    if (mem_fd >= 0) {
        n = pread64(mem_fd, buf, len, (off64_t)addr);
        if (n > 0) return n;
    }
    return -1;
}

static int dump_range(int pid, int mem_fd, uint64_t base, uint64_t size, const char *out_path) {
    FILE *out = fopen(out_path, "wb");
    if (!out) {
        fprintf(stderr, "[!] Failed to open %s: %s\n", out_path, strerror(errno));
        return -1;
    }
    const size_t CHUNK = 65536;
    const size_t PAGE = 4096;
    uint8_t *buf = (uint8_t *)malloc(CHUNK);
    uint8_t *zeros = (uint8_t *)calloc(1, CHUNK);
    if (!buf || !zeros) {
        fclose(out);
        free(buf);
        free(zeros);
        return -1;
    }

    uint64_t ok_bytes = 0;
    for (uint64_t off = 0; off < size; off += CHUNK) {
        size_t len = (size - off < CHUNK) ? (size_t)(size - off) : CHUNK;
        ssize_t r = read_remote(pid, mem_fd, base + off, buf, len);
        if (r == (ssize_t)len) {
            fwrite(buf, 1, len, out);
            ok_bytes += len;
        } else {
            for (size_t p = 0; p < len; p += PAGE) {
                size_t plen = (len - p < PAGE) ? (len - p) : PAGE;
                ssize_t pr = read_remote(pid, mem_fd, base + off + p, buf, plen);
                if (pr == (ssize_t)plen) {
                    fwrite(buf, 1, plen, out);
                    ok_bytes += plen;
                } else {
                    fwrite(zeros, 1, plen, out);
                }
            }
        }
    }
    free(buf);
    free(zeros);
    fclose(out);
    chmod(out_path, 0644);
    printf("[+] Dumped %s: total=0x%llx, readable=0x%llx (%.2f MB)\n",
           out_path, (unsigned long long)size, (unsigned long long)ok_bytes,
           (double)size / (1024.0 * 1024.0));
    return 0;
}

typedef struct {
    uint64_t start;
    uint64_t end;
    char perms[8];
    char name[256];
} MapRegion;

static int has_bytes(const uint8_t *hay, size_t hlen, const uint8_t *needle, size_t nlen) {
    if (nlen == 0 || hlen < nlen) return 0;
    for (size_t i = 0; i <= hlen - nlen; i++) {
        if (hay[i] == needle[0] && memcmp(hay + i, needle, nlen) == 0) return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    const char *pkg = (argc > 1) ? argv[1] : "com.turbochilli.rollingsky";
    int pid = find_pid(pkg);
    if (pid < 0) {
        fprintf(stderr, "[!] Process '%s' not found! Please open Rolling Sky to the main menu first.\n", pkg);
        return 1;
    }
    printf("[*] Found %s: pid=%d\n", pkg, pid);

    char maps_path[128], mem_path[128];
    snprintf(maps_path, sizeof(maps_path), "/proc/%d/maps", pid);
    snprintf(mem_path, sizeof(mem_path), "/proc/%d/mem", pid);

    int mem_fd = open(mem_path, O_RDONLY);
    FILE *mf = fopen(maps_path, "r");
    if (!mf) {
        fprintf(stderr, "[!] Cannot open %s: %s\n", maps_path, strerror(errno));
        if (mem_fd >= 0) close(mem_fd);
        return 1;
    }

    FILE *info = fopen("/data/local/tmp/dump_info.txt", "w");
    if (info) fprintf(info, "pkg=%s pid=%d\n", pkg, pid);

    MapRegion *regions = NULL;
    size_t reg_count = 0, reg_cap = 0;

    MapRegion il2cpp_segs[64];
    size_t il2cpp_seg_count = 0;

    char line[512];
    while (fgets(line, sizeof(line), mf)) {
        uint64_t start = 0, end = 0, offset = 0;
        char perms[8] = {0}, dev[16] = {0}, name[256] = {0};
        unsigned long inode = 0;
        int parsed = sscanf(line, "%llx-%llx %7s %llx %15s %lu %255[^\n]",
                            (unsigned long long *)&start,
                            (unsigned long long *)&end,
                            perms,
                            (unsigned long long *)&offset,
                            dev, &inode, name);
        if (parsed < 3) continue;
        char *np = name;
        while (*np == ' ') np++;

        if (strstr(np, "libil2cpp.so") != NULL) {
            if (info) fprintf(info, "IL2CPP_MAP: %s", line);
            if (il2cpp_seg_count < 64) {
                il2cpp_segs[il2cpp_seg_count].start = start;
                il2cpp_segs[il2cpp_seg_count].end = end;
                strncpy(il2cpp_segs[il2cpp_seg_count].perms, perms, 7);
                il2cpp_segs[il2cpp_seg_count].perms[7] = 0;
                strncpy(il2cpp_segs[il2cpp_seg_count].name, np, 255);
                il2cpp_segs[il2cpp_seg_count].name[255] = 0;
                il2cpp_seg_count++;
            }
        }

        if (perms[0] == 'r') {
            uint64_t sz = end - start;
            if (sz >= 4ULL * 1024 * 1024 && sz <= 64ULL * 1024 * 1024) {
                if (strstr(np, "libil2cpp.so") == NULL &&
                    strstr(np, ".dex") == NULL &&
                    strstr(np, ".oat") == NULL &&
                    strstr(np, ".vdex") == NULL &&
                    strstr(np, ".art") == NULL &&
                    strstr(np, ".apk") == NULL &&
                    strstr(np, ".ttf") == NULL &&
                    strstr(np, "/dev/") == NULL) {
                    if (reg_count == reg_cap) {
                        reg_cap = reg_cap ? reg_cap * 2 : 64;
                        regions = (MapRegion *)realloc(regions, reg_cap * sizeof(MapRegion));
                    }
                    regions[reg_count].start = start;
                    regions[reg_count].end = end;
                    strncpy(regions[reg_count].perms, perms, sizeof(regions[reg_count].perms) - 1);
                    strncpy(regions[reg_count].name, np, sizeof(regions[reg_count].name) - 1);
                    regions[reg_count].name[sizeof(regions[reg_count].name) - 1] = 0;
                    reg_count++;
                }
            }
        }
    }
    fclose(mf);

    // Find the executable libil2cpp.so cluster (ignore unrelated r--p mappings far away)
    uint64_t anchor = 0;
    for (size_t i = 0; i < il2cpp_seg_count; i++) {
        if (strchr(il2cpp_segs[i].perms, 'x') != NULL) {
            anchor = il2cpp_segs[i].start;
            break;
        }
    }
    if (anchor == 0 && il2cpp_seg_count > 0) anchor = il2cpp_segs[0].start;

    uint64_t il2cpp_min = UINT64_MAX, il2cpp_max = 0;
    for (size_t i = 0; i < il2cpp_seg_count; i++) {
        uint64_t diff = (il2cpp_segs[i].start > anchor)
                            ? (il2cpp_segs[i].start - anchor)
                            : (anchor - il2cpp_segs[i].start);
        if (diff <= 0x10000000ULL) { // within 256MB of executable segment
            if (il2cpp_segs[i].start < il2cpp_min) il2cpp_min = il2cpp_segs[i].start;
            if (il2cpp_segs[i].end > il2cpp_max) il2cpp_max = il2cpp_segs[i].end;
        }
    }

    if (il2cpp_min == UINT64_MAX || il2cpp_max <= il2cpp_min) {
        fprintf(stderr, "[!] libil2cpp.so not found in /proc/%d/maps!\n", pid);
        if (info) fclose(info);
        if (mem_fd >= 0) close(mem_fd);
        free(regions);
        return 1;
    }

    uint64_t il2cpp_size = il2cpp_max - il2cpp_min;
    printf("[*] libil2cpp.so exec cluster: 0x%llx - 0x%llx (size=0x%llx, %.2f MB)\n",
           (unsigned long long)il2cpp_min, (unsigned long long)il2cpp_max,
           (unsigned long long)il2cpp_size, (double)il2cpp_size / (1024.0 * 1024.0));
    if (info) {
        fprintf(info, "libil2cpp: base=0x%llx size=0x%llx\n",
                (unsigned long long)il2cpp_min, (unsigned long long)il2cpp_size);
    }
    dump_range(pid, mem_fd, il2cpp_min, il2cpp_size, "/data/local/tmp/libil2cpp_dump.so");

    printf("[*] Scanning %zu candidate regions for decrypted global-metadata.dat...\n", reg_count);
    int found_meta = 0;
    const uint8_t magic[4] = { 0xAF, 0x1B, 0xB1, 0xFA };

    for (size_t i = 0; i < reg_count && !found_meta; i++) {
        uint64_t sz = regions[i].end - regions[i].start;
        uint8_t *buf = (uint8_t *)malloc((size_t)sz);
        if (!buf) continue;
        size_t got = 0;
        for (uint64_t off = 0; off < sz; off += 65536) {
            size_t len = (sz - off < 65536) ? (size_t)(sz - off) : 65536;
            ssize_t r = read_remote(pid, mem_fd, regions[i].start + off, buf + off, len);
            if (r > 0) got += (size_t)r;
            else memset(buf + off, 0, len);
        }
        if (got > 0) {
            for (size_t off = 0; off + 8 <= (size_t)sz; off += 4) {
                if (memcmp(buf + off, magic, 4) == 0) {
                    uint32_t ver = 0;
                    memcpy(&ver, buf + off + 4, 4);
                    if (ver >= 20 && ver <= 35) {
                        uint64_t mbase = regions[i].start + off;
                        uint64_t msize = sz - off;
                        printf("[*] Found metadata by magic! addr=0x%llx ver=%u size=0x%llx (%s)\n",
                               (unsigned long long)mbase, ver, (unsigned long long)msize, regions[i].name);
                        if (info) {
                            fprintf(info, "metadata: method=magic base=0x%llx ver=%u size=0x%llx name=%s\n",
                                    (unsigned long long)mbase, ver, (unsigned long long)msize, regions[i].name);
                        }
                        FILE *out = fopen("/data/local/tmp/global-metadata_dump.dat", "wb");
                        if (out) {
                            fwrite(buf + off, 1, (size_t)msize, out);
                            fclose(out);
                            chmod("/data/local/tmp/global-metadata_dump.dat", 0644);
                        }
                        found_meta = 1;
                        break;
                    }
                }
            }
        }
        free(buf);
    }

    if (!found_meta) {
        printf("[*] Magic not found (possibly wiped), searching by strings...\n");
        const uint8_t s1[] = "mscorlib.dll";
        const uint8_t s2[] = "Assembly-CSharp.dll";
        for (size_t i = 0; i < reg_count && !found_meta; i++) {
            uint64_t sz = regions[i].end - regions[i].start;
            if (sz < 6ULL * 1024 * 1024 || sz > 24ULL * 1024 * 1024) continue;
            uint8_t *buf = (uint8_t *)malloc((size_t)sz);
            if (!buf) continue;
            for (uint64_t off = 0; off < sz; off += 65536) {
                size_t len = (sz - off < 65536) ? (size_t)(sz - off) : 65536;
                if (read_remote(pid, mem_fd, regions[i].start + off, buf + off, len) <= 0)
                    memset(buf + off, 0, len);
            }
            if (has_bytes(buf, (size_t)sz, s1, sizeof(s1)) &&
                has_bytes(buf, (size_t)sz, s2, sizeof(s2))) {
                printf("[*] Found metadata by strings! addr=0x%llx size=0x%llx (%s)\n",
                       (unsigned long long)regions[i].start, (unsigned long long)sz, regions[i].name);
                if (info) {
                    fprintf(info, "metadata: method=strings base=0x%llx size=0x%llx name=%s\n",
                            (unsigned long long)regions[i].start, (unsigned long long)sz, regions[i].name);
                }
                FILE *out = fopen("/data/local/tmp/global-metadata_dump.dat", "wb");
                if (out) {
                    fwrite(buf, 1, (size_t)sz, out);
                    fclose(out);
                    chmod("/data/local/tmp/global-metadata_dump.dat", 0644);
                }
                found_meta = 1;
            }
            free(buf);
        }
    }

    if (info) {
        fclose(info);
        chmod("/data/local/tmp/dump_info.txt", 0644);
    }
    if (mem_fd >= 0) close(mem_fd);
    free(regions);
    printf("[*] Done!\n");
    return 0;
}
