#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <android/log.h>
#include <unistd.h>
#include <pthread.h>
#include <jni.h>
#include <dlfcn.h>

#include <stdarg.h>
static void flog(const char *fmt, ...) {
    FILE *f = fopen("/data/data/com.turbochilli.rollingsky/files/dump.log", "a");
    if (f) {
        va_list ap; va_start(ap, fmt);
        vfprintf(f, fmt, ap);
        va_end(ap);
        fprintf(f, "\n");
        fclose(f);
    }
}
#define LOGI(...) do { __android_log_print(ANDROID_LOG_INFO, "RS_UNITY_DUMP", __VA_ARGS__); flog(__VA_ARGS__); } while(0)

static uint64_t ubase = 0;
static uint64_t orig_fg_hook = 0;
static volatile int dumped_once = 0;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

typedef struct {
    const char *ptr;
    uint64_t len;
} CoreStringRef;

typedef void (*PFN_FileEntry_ctor)(void *entry, const CoreStringRef *path);
typedef void (*PFN_FileEntry_dtor)(void *entry);
typedef uint8_t (*PFN_FileAccessor_Open)(void *acc, const void *entry, int perm, int flags);
typedef uint64_t (*PFN_FileAccessor_Read)(void *acc, uint64_t *off, void *buf, uint64_t len, int flags);

static void mkdirs(const char *path) {
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') { *p = '\0'; mkdir(tmp, 0777); *p = '/'; }
    }
}

static void do_dump_on_unity_thread(void) {
    PFN_FileEntry_ctor entry_ctor = (PFN_FileEntry_ctor)(ubase + 0x2967FC);
    PFN_FileEntry_dtor entry_dtor = (PFN_FileEntry_dtor)(ubase + 0x297C04);
    PFN_FileAccessor_Open acc_open = (PFN_FileAccessor_Open)(ubase + 0x287B34);
    PFN_FileAccessor_Read acc_read = (PFN_FileAccessor_Read)orig_fg_hook;

    char apk_path[512] = {0};
    FILE *mfp = fopen("/proc/self/maps", "r");
    char mline[512];
    while (fgets(mline, sizeof(mline), mfp)) {
        char *p = strstr(mline, "/data/app/");
        if (p && strstr(p, "com.turbochilli.rollingsky") && strstr(p, "base.apk")) {
            char *end = strstr(p, "base.apk") + 8;
            size_t l = (size_t)(end - p);
            if (l < sizeof(apk_path)) { memcpy(apk_path, p, l); apk_path[l] = '\0'; }
            break;
        }
    }
    fclose(mfp);
    LOGI("Running on Unity thread! ubase=0x%llx apk=%s", (unsigned long long)ubase, apk_path);

    uint8_t accessor[256];
    memset(accessor, 0, sizeof(accessor));
    uint8_t entry[0x460];

    char full_cand[1024];
    snprintf(full_cand, sizeof(full_cand), "%s/assets/bin/Data/level0", apk_path);
    const char *candidates[2] = { "assets/bin/Data/level0", full_cand };

    int mode = -1;
    uint8_t test_buf[64] = {0};
    for (int i = 0; i < 2; i++) {
        memset(entry, 0, sizeof(entry));
        CoreStringRef sr = { candidates[i], strlen(candidates[i]) };
        entry_ctor(entry, &sr);
        uint8_t ok = acc_open(accessor, entry, 0, 0);
        entry_dtor(entry);
        LOGI("Try open '%s' -> ok=%u", candidates[i], ok);
        if (ok) {
            uint64_t off = 0;
            uint64_t r = acc_read(accessor, &off, test_buf, 64, 0);
            LOGI("Read %llu bytes: %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x",
                 (unsigned long long)r,
                 test_buf[0],test_buf[1],test_buf[2],test_buf[3],
                 test_buf[4],test_buf[5],test_buf[6],test_buf[7],
                 test_buf[8],test_buf[9],test_buf[10],test_buf[11]);
            if (r > 0 && test_buf[11] == 0x16 && test_buf[8] == 0) {
                mode = i;
                break;
            }
        }
    }
    if (mode < 0) {
        LOGI("Failed to open decrypted level0");
        return;
    }

    FILE *listFp = fopen("/data/local/tmp/enc_list.txt", "r");
    if (!listFp) { LOGI("No enc_list.txt"); return; }
    char line[512];
    uint8_t *buf = malloc(1024 * 1024);
    int total = 0, dumped = 0;
    while (fgets(line, sizeof(line), listFp)) {
        size_t l = strlen(line);
        while (l > 0 && (line[l-1] == '\n' || line[l-1] == '\r')) line[--l] = '\0';
        if (!l) continue;
        total++;
        char asset_path[1024];
        if (mode == 0) snprintf(asset_path, sizeof(asset_path), "assets/%s", line);
        else snprintf(asset_path, sizeof(asset_path), "%s/assets/%s", apk_path, line);

        memset(entry, 0, sizeof(entry));
        CoreStringRef sr = { asset_path, strlen(asset_path) };
        entry_ctor(entry, &sr);
        uint8_t ok = acc_open(accessor, entry, 0, 0);
        entry_dtor(entry);
        if (!ok) continue;

        char outPath[1024];
        snprintf(outPath, sizeof(outPath), "/data/data/com.turbochilli.rollingsky/files/dec_assets/%s", line);
        mkdirs(outPath);
        FILE *outFp = fopen(outPath, "wb");
        if (outFp) {
            uint64_t off = 0;
            while (1) {
                uint64_t r = acc_read(accessor, &off, buf, 1024 * 1024, 0);
                if (r == 0) break;
                fwrite(buf, 1, (size_t)r, outFp);
                off += r;
            }
            fclose(outFp);
            dumped++;
        }
        if (dumped % 500 == 0) LOGI("Dumped %d / %d...", dumped, total);
    }
    free(buf);
    fclose(listFp);
    FILE *doneFp = fopen("/data/data/com.turbochilli.rollingsky/files/dec_assets/DONE.txt", "w");
    if (doneFp) { fprintf(doneFp, "ok=%d total=%d\n", dumped, total); fclose(doneFp); }
    LOGI("ALL DONE: ok=%d total=%d", dumped, total);
}

static int seen_calls = 0;

static uint64_t my_read_hook(void *acc, uint64_t *off, void *buf, uint64_t len, int flags) {
    uint64_t req_off = off ? *off : 0;
    uint64_t ret = ((PFN_FileAccessor_Read)orig_fg_hook)(acc, off, buf, len, flags);

    pthread_mutex_lock(&g_lock);
    if (seen_calls < 3) {
        seen_calls++;
        uint64_t *q = (uint64_t *)acc;
        uint8_t *fe = *(uint8_t **)acc;
        const char *p0 = fe ? (const char *)fe : "<null>";
        uint8_t *b = (uint8_t *)buf;
        LOGI("UnityRead #%d: acc=[%llx, %llx, %llx] p0='%s' off=%llu len=%llu head=%02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x",
             seen_calls, (unsigned long long)q[0], (unsigned long long)q[1], (unsigned long long)q[2],
             p0, (unsigned long long)req_off, (unsigned long long)len,
             b?b[0]:0,b?b[1]:0,b?b[2]:0,b?b[3]:0, b?b[4]:0,b?b[5]:0,b?b[6]:0,b?b[7]:0, b?b[8]:0,b?b[9]:0,b?b[10]:0,b?b[11]:0);
        if (seen_calls == 1) {
            PFN_FileEntry_ctor entry_ctor = (PFN_FileEntry_ctor)(ubase + 0x2967FC);
            PFN_FileEntry_dtor entry_dtor = (PFN_FileEntry_dtor)(ubase + 0x297C04);
            PFN_FileAccessor_Open acc_open = (PFN_FileAccessor_Open)(ubase + 0x287B34);
            uint8_t my_acc[256]; memset(my_acc, 0, sizeof(my_acc));
            uint8_t my_ent[0x460];
            char prefix[512] = {0};
            const char *as = strstr(p0, "/assets/");
            if (as) {
                size_t pl = (size_t)(as - p0);
                memcpy(prefix, p0, pl); prefix[pl] = '\0';
            }
            FILE *listFp = fopen("/data/local/tmp/enc_list.txt", "r");
            if (!listFp) {
                LOGI("Failed to open /data/local/tmp/enc_list.txt");
            } else {
                char line[512];
                size_t dbuf_cap = 16 * 1024 * 1024;
                uint8_t *dbuf = malloc(dbuf_cap);
                int total = 0, dumped = 0;
                while (fgets(line, sizeof(line), listFp)) {
                    size_t l = strlen(line);
                    while (l > 0 && (line[l-1] == '\n' || line[l-1] == '\r')) line[--l] = '\0';
                    if (!l) continue;
                    uint64_t fsize = 1024 * 1024;
                    char *rel = line;
                    char *sp = strchr(line, ' ');
                    if (sp) {
                        *sp = '\0';
                        fsize = strtoull(line, NULL, 10);
                        rel = sp + 1;
                    }
                    if (fsize > dbuf_cap) {
                        dbuf_cap = (size_t)fsize;
                        dbuf = realloc(dbuf, dbuf_cap);
                    }
                    total++;
                    char full[1024];
                    snprintf(full, sizeof(full), "%s/assets/%s", prefix, rel);
                    memset(my_ent, 0, sizeof(my_ent));
                    CoreStringRef sr = { full, strlen(full) };
                    entry_ctor(my_ent, &sr);
                    uint8_t ok = acc_open(my_acc, my_ent, 0, 0);
                    entry_dtor(my_ent);
                    if (!ok) {
                        if (total <= 5) LOGI("Open failed: %s", full);
                        continue;
                    }
                    char outPath[1024];
                    snprintf(outPath, sizeof(outPath), "/data/data/com.turbochilli.rollingsky/files/dec_assets/%s", rel);
                    mkdirs(outPath);
                    FILE *outFp = fopen(outPath, "wb");
                    if (outFp) {
                        uint64_t o2 = 0;
                        uint64_t r2 = ((PFN_FileAccessor_Read)orig_fg_hook)(my_acc, &o2, dbuf, fsize, 0);
                        if (r2 > 0) fwrite(dbuf, 1, (size_t)r2, outFp);
                        if (strstr(rel, "ad0d2bb5") || strstr(rel, "e270a8f1") || strstr(rel, "cd134e90")) {
                            LOGI("EXACT %s req=%llu got=%llu: 20=%02x%02x%02x%02x 48=%02x%02x%02x%02x %02x%02x%02x%02x",
                                 rel, (unsigned long long)fsize, (unsigned long long)r2,
                                 dbuf[20],dbuf[21],dbuf[22],dbuf[23],
                                 dbuf[48],dbuf[49],dbuf[50],dbuf[51], dbuf[52],dbuf[53],dbuf[54],dbuf[55]);
                        }
                        fclose(outFp);
                        dumped++;
                    }
                    if (dumped % 200 == 0) LOGI("Dumped %d / %d", dumped, total);
                }
                free(dbuf);
                fclose(listFp);
                FILE *doneFp = fopen("/data/data/com.turbochilli.rollingsky/files/dec_assets/DONE.txt", "w");
                if (doneFp) { fprintf(doneFp, "ok=%d total=%d\n", dumped, total); fclose(doneFp); }
                LOGI("BATCH DONE: ok=%d total=%d", dumped, total);
            }
        }
    }
    pthread_mutex_unlock(&g_lock);
    return ret;
}

static void *wait_and_hook(void *arg) {
    (void)arg;
    LOGI("wait_and_hook started");
    for (int iter = 0; iter < 1500; iter++) {
        FILE *fp = fopen("/proc/self/maps", "r");
        if (fp) {
            char line[512];
            while (fgets(line, sizeof(line), fp)) {
                if (strstr(line, "libunity.so")) {
                    uint64_t s; char perms[8];
                    if (sscanf(line, "%llx-%*llx %7s", (unsigned long long *)&s, perms) == 2 && (perms[1] == 'w' || perms[2] == 'x')) {
                        ubase = s;
                        break;
                    }
                }
            }
            fclose(fp);
        }
        if (ubase) {
            uint64_t hook_addr = ubase + 0x287DFC;
            uint32_t insn0 = *(volatile uint32_t *)hook_addr;
            if (insn0 == 0x58000051) {
                mprotect((void *)(hook_addr & ~0xFFFULL), 4096, PROT_READ | PROT_WRITE | PROT_EXEC);
                orig_fg_hook = *(volatile uint64_t *)(hook_addr + 8);
                LOGI("Hook ready! ubase=0x%llx orig_fg_hook=0x%llx", (unsigned long long)ubase, (unsigned long long)orig_fg_hook);
                *(volatile uint64_t *)(hook_addr + 8) = (uint64_t)my_read_hook;
                __builtin___clear_cache((char *)hook_addr, (char *)(hook_addr + 16));
                typedef jint (*PFN_JNI_GetCreatedJavaVMs)(JavaVM **, jsize, jsize *);
                void *art = dlopen("libnativehelper.so", RTLD_NOW);
                PFN_JNI_GetCreatedJavaVMs pGetVMs = (PFN_JNI_GetCreatedJavaVMs)dlsym(art ? art : RTLD_DEFAULT, "JNI_GetCreatedJavaVMs");
                LOGI("art=%p pGetVMs=%p", art, pGetVMs);
                if (pGetVMs) {
                    JavaVM *vm = NULL; jsize n = 0;
                    if (pGetVMs(&vm, 1, &n) == 0 && n > 0 && vm) {
                        JNIEnv *env = NULL;
                        if ((*vm)->AttachCurrentThread(vm, &env, NULL) == 0 && env) {
                            jclass atCls = (*env)->FindClass(env, "android/app/ActivityThread");
                            if (atCls) {
                                jmethodID mCur = (*env)->GetStaticMethodID(env, atCls, "currentActivityThread", "()Landroid/app/ActivityThread;");
                                jobject at = mCur ? (*env)->CallStaticObjectMethod(env, atCls, mCur) : NULL;
                                if (at) {
                                    jfieldID fActs = (*env)->GetFieldID(env, atCls, "mActivities", "Landroid/util/ArrayMap;");
                                    jobject map = fActs ? (*env)->GetObjectField(env, at, fActs) : NULL;
                                    if (map) {
                                        jclass mapCls = (*env)->GetObjectClass(env, map);
                                        jmethodID mSize = (*env)->GetMethodID(env, mapCls, "size", "()I");
                                        jmethodID mValAt = (*env)->GetMethodID(env, mapCls, "valueAt", "(I)Ljava/lang/Object;");
                                        jint sz = (*env)->CallIntMethod(env, map, mSize);
                                        LOGI("mActivities size=%d", (int)sz);
                                        for (jint i = 0; i < sz; i++) {
                                            jobject rec = (*env)->CallObjectMethod(env, map, mValAt, i);
                                            if (!rec) continue;
                                            jclass recCls = (*env)->GetObjectClass(env, rec);
                                            jfieldID fAct = (*env)->GetFieldID(env, recCls, "activity", "Landroid/app/Activity;");
                                            jobject act = fAct ? (*env)->GetObjectField(env, rec, fAct) : NULL;
                                            if (act) {
                                                jclass actCls = (*env)->GetObjectClass(env, act);
                                                jmethodID mid = (*env)->GetMethodID(env, actCls, "onComplianceApproved", "()V");
                                                if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
                                                if (mid) {
                                                    LOGI("Calling AppActivity.onComplianceApproved() via ActivityThread!");
                                                    (*env)->CallVoidMethod(env, act, mid);
                                                    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            (*vm)->DetachCurrentThread(vm);
                        }
                    }
                }
                return NULL;
            }
        }
        usleep(20000);
    }
    LOGI("Timed out waiting for libunity hook");
    return NULL;
}

__attribute__((constructor))
static void on_load(void) {
    LOGI("on_load via System.loadLibrary");
    pthread_t t;
    pthread_create(&t, NULL, wait_and_hook, NULL);
    pthread_detach(t);
}
