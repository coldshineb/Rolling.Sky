#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <pthread.h>
#include <unistd.h>

static void log_msg(const char *s) {
    FILE *f = fopen("/data/data/com.turbochilli.rollingsky/files/preinit.log", "a");
    if (f) { fprintf(f, "%s\n", s); fclose(f); }
}

static uint64_t find_rwx_base(const char *name) {
    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) return 0;
    char line[512];
    uint64_t base = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (strstr(line, name)) {
            uint64_t s; char perms[8];
            if (sscanf(line, "%llx-%*llx %7s", (unsigned long long *)&s, perms) == 2 && (perms[1] == 'w' || perms[2] == 'x')) {
                base = s;
                break;
            }
        }
    }
    fclose(fp);
    return base;
}

static int scan_for_inits(uint64_t ubase) {
    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) return 0;
    char line[512];
    uint64_t t1 = ubase + 0x35fa48, t2 = ubase + 0x3602fc, t3 = ubase + 0x360530;
    int hits = 0;
    while (fgets(line, sizeof(line), fp)) {
        uint64_t s, e; char perms[8];
        if (sscanf(line, "%llx-%llx %7s", (unsigned long long *)&s, (unsigned long long *)&e, perms) != 3) continue;
        if (perms[0] != 'r' || perms[1] != 'w') continue;
        if (s >= ubase && e <= ubase + 0x1300000) continue;
        if (e - s > 32 * 1024 * 1024) continue;
        if (strstr(line, ".vdex") || strstr(line, ".odex") || strstr(line, ".art") || strstr(line, ".oat") || strstr(line, ".apk") || strstr(line, "stack") || strstr(line, "[vvar]")) continue;
        for (uint64_t p = s; p + 8 <= e; p += 4) {
            uint64_t v = *(volatile uint64_t *)p;
            uint32_t v32 = *(volatile uint32_t *)p;
            if (v == t1 || v == t2 || v == t3 || v32 == 0x35fa48 || v32 == 0x3602fc || v32 == 0x360530) {
                char msg[256];
                snprintf(msg, sizeof(msg), "HIT at 0x%llx (v=0x%llx v32=0x%x) in %s",
                         (unsigned long long)p, (unsigned long long)v, v32, line);
                log_msg(msg);
                uint64_t ds = (p > s + 0x400) ? (p - 0x400) : s;
                uint64_t de = (p + 0x1000 < e) ? (p + 0x1000) : e;
                FILE *out = fopen("/data/data/com.turbochilli.rollingsky/files/init_array_cand.bin", "ab");
                if (out) { fwrite((const void *)ds, 1, de - ds, out); fclose(out); }
                hits++;
                break;
            }
        }
    }
    fclose(fp);
    return hits;
}

static void *worker(void *arg) {
    (void)arg;
    log_msg("preinit_dumper worker started");
    uint64_t ubase = 0;
    for (int i = 0; i < 1000000; i++) {
        if (!ubase) {
            ubase = find_rwx_base("libunity.so");
            if (!ubase) { usleep(50); continue; }
        }
        if (*(volatile uint32_t *)(ubase + 0x387AD8) == 0xd10083ff) {
            log_msg("387ad8 decrypted, scanning...");
            for (int k = 0; k < 50; k++) {
                if (scan_for_inits(ubase) > 0) break;
                if (*(volatile uint32_t *)(ubase + 0x287DFC) == 0x58000051) break;
                usleep(5);
            }
            log_msg("Scan finished.");
            break;
        }
        usleep(10);
    }
    return NULL;
}

__attribute__((constructor))
static void on_load(void) {
    pthread_t t;
    pthread_create(&t, NULL, worker, NULL);
    pthread_detach(t);
}
