// Step 1: load, find libminecraftpe.so, check its build-id. Changes nothing.
// Build: clang++ -shared -fPIC -O2 -std=c++17 mypackmod.cpp -o libmypackmod.so -llog -static-libstdc++
#include <android/log.h>
#include <link.h>
#include <pthread.h>
#include <unistd.h>
#include <cstdio>
#include <cstring>

#define LOG(...) __android_log_print(ANDROID_LOG_INFO, "MyPackMod", __VA_ARGS__)

static const char *kExpected = "fe42af0577971740c92ff18cd32978ef4287d824";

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
