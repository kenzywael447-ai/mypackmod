// Step 1: load, find libminecraftpe.so, check its build-id. Changes nothing.
// Build: clang++ -shared -fPIC -O2 -std=c++17 mypackmod.cpp -o libmypackmod.so -llog -static-libstdc++
#include <android/log.h>
#include <link.h>
#include <pthread.h>
#include <unistd.h>
#include <cstdint>
#include <sys/stat.h>
#include <cstdarg>
#include <cstdio>
#include <cstring>

// Writes to logcat and to /sdcard/Android/data/<package>/files/mypackmod.txt
static void LOG(const char *fmt, ...) {
    char msg[256];
    va_list a;
    va_start(a, fmt);
    vsnprintf(msg, sizeof msg, fmt, a);
    va_end(a);
    __android_log_print(ANDROID_LOG_INFO, "MyPackMod", "%s", msg);

    char pkg[128] = {0};
    if (FILE *c = fopen("/proc/self/cmdline", "r")) {
        fread(pkg, 1, sizeof pkg - 1, c);
        fclose(c);
    }
    char path[256];
    snprintf(path, sizeof path, "/sdcard/Android/data/%s", pkg);
    mkdir(path, 0770);
    strncat(path, "/files", sizeof path - strlen(path) - 1);
    mkdir(path, 0770);
    strncat(path, "/mypackmod.txt", sizeof path - strlen(path) - 1);
    if (FILE *f = fopen(path, "a")) {
        fprintf(f, "%s\n", msg);
        fclose(f);
    }
}

static const char *kExpected = "fe42af0577971740c92ff18cd32978ef4287d824";

// Read only: writes code bytes as hex for offline analysis.
static void dumpRange(uintptr_t base, uintptr_t from, uintptr_t to) {
    LOG("RANGE %08zx %08zx", static_cast<size_t>(from), static_cast<size_t>(to));
    for (uintptr_t rva = from; rva < to; rva += 32) {
        char line[80];
        int n = snprintf(line, sizeof line, "%08zx ", static_cast<size_t>(rva));
        const auto *p = reinterpret_cast<const unsigned char *>(base + rva);
        for (uintptr_t i = 0; i < 32 && rva + i < to; ++i)
            n += snprintf(line + n, sizeof line - n, "%02x", p[i]);
        LOG("%s", line);
    }
}

// The four pack refresh queue functions, then the start of everything they call directly.
static void dump(uintptr_t base, uintptr_t codeLo, uintptr_t codeHi) {
    const uintptr_t lo = 0x11b35b48, hi = 0x11b37204;
    dumpRange(base, lo, hi);
    uintptr_t seen[120];
    int count = 0;
    for (uintptr_t rva = lo; rva < hi; rva += 4) {
        uint32_t ins;
        memcpy(&ins, reinterpret_cast<const void *>(base + rva), 4);
        if ((ins & 0xFC000000u) != 0x94000000u) continue;  // not a BL
        int64_t off = ins & 0x03FFFFFFu;
        if (off & 0x02000000) off -= 0x04000000;
        const uintptr_t target = rva + off * 4;
        if (target < codeLo || target + 512 > codeHi || (target >= lo && target < hi)) continue;
        bool dup = false;
        for (int i = 0; i < count; ++i) dup |= seen[i] == target;
        if (dup || count == 120) continue;
        seen[count++] = target;
        dumpRange(base, target, target + 512);
    }
    LOG("DUMP DONE %d", count);
}

static int visit(dl_phdr_info *info, size_t, void *found) {
    if (!info->dlpi_name || !strstr(info->dlpi_name, "libminecraftpe.so")) return 0;
    *static_cast<bool *>(found) = true;
    LOG("libminecraftpe base = %p", reinterpret_cast<void *>(info->dlpi_addr));
    for (int i = 0; i < info->dlpi_phnum; ++i) {
        const auto &ph = info->dlpi_phdr[i];
        if (ph.p_type != PT_NOTE) continue;
        const char *p = reinterpret_cast<const char *>(info->dlpi_addr + ph.p_vaddr);
        const char *end = p + ph.p_memsz;
        while (p + sizeof(ElfW(Nhdr)) <= end) {
            const auto *n = reinterpret_cast<const ElfW(Nhdr) *>(p);
            const char *name = p + sizeof(*n);
            const auto *desc = reinterpret_cast<const unsigned char *>(name + ((n->n_namesz + 3) & ~3u));
            if (n->n_type == 3 && n->n_namesz == 4 && !memcmp(name, "GNU", 4) && n->n_descsz == 20) {
                char hex[41];
                for (int k = 0; k < 20; ++k) snprintf(hex + 2 * k, 3, "%02x", desc[k]);
                LOG("build-id = %s (%s)", hex, strcmp(hex, kExpected) ? "DIFFERENT" : "MATCH");
                if (!strcmp(hex, kExpected)) for (int s = 0; s < info->dlpi_phnum; ++s) {
                    const auto &seg = info->dlpi_phdr[s];
                    if (seg.p_type == PT_LOAD && (seg.p_flags & PF_X) && seg.p_vaddr <= 0x11b35b48 &&
                        0x11b37204 <= seg.p_vaddr + seg.p_memsz)
                        dump(info->dlpi_addr, seg.p_vaddr, seg.p_vaddr + seg.p_memsz);
                }
                return 1;
            }
            p = reinterpret_cast<const char *>(desc) + ((n->n_descsz + 3) & ~3u);
        }
    }
    LOG("build-id not found");
    return 1;
}

static void *worker(void *) {
    for (int i = 0; i < 60; ++i) {
        bool found = false;
        dl_iterate_phdr(visit, &found);
        if (found) return nullptr;
        sleep(1);
    }
    LOG("libminecraftpe.so not loaded after 60s");
    return nullptr;
}

__attribute__((constructor)) static void init() {
    LOG("mod loaded");
    pthread_t t;
    if (pthread_create(&t, nullptr, worker, nullptr) == 0) pthread_detach(t);
}
