#define _DARWIN_C_SOURCE
#include <CoreFoundation/CoreFoundation.h>
#include <IOSurface/IOSurfaceRef.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <stddef.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define CASE_MAGIC 0x4f445953U
#define CASE_VERSION 2U
#define MAX_CASES 50000
#define MAX_ALLOC (1024U * 1024U)
#define SEEN_SLOTS 131072U
#define RESULT_OBSERVED (1U << 31)
#define RACE_OPERATION 128U
#define RACE_MODE_SHIFT 8U
#define RACE_MODE_MASK (3U << RACE_MODE_SHIFT)
#define RACE_ROUNDS 8U

typedef struct {
    uint32_t magic, version, width, height, bytes_per_element, pixel_format;
    uint32_t optional_mask, bytes_per_row, alloc_size, offset, data_len, operation_mask;
    uint64_t feedback;
    uint8_t data[256];
    uint32_t result_flags, result_alloc_size, result_lock, result_planes;
} surface_case_t;

typedef struct {
    bool created, locked, lookup, port, value_roundtrip;
    bool batch_roundtrip, use_count_roundtrip, purge_roundtrip;
    bool race_completed, race_api_success;
    uint32_t alloc_size, lock_result, plane_count, purge_state;
} result_t;

typedef struct {
    char workdir[1024];
    uint64_t seed, duration, iterations;
    uint32_t checkpoint_every, worker_id, race_percent;
} config_t;

typedef struct {
    IOSurfaceRef surface;
    CFDataRef values[2];
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    unsigned ready, mode;
    bool go;
    uint32_t observations[2];
} race_context_t;

typedef struct { race_context_t *context; unsigned id; } race_worker_t;

static volatile sig_atomic_t stop_requested;
static surface_case_t *corpus[MAX_CASES];
static uint32_t corpus_count;
static uint64_t feedback_seen[SEEN_SLOTS];
static uint64_t rng_state;

static void on_signal(int sig) { (void)sig; stop_requested = 1; }

static uint64_t mix(uint64_t x) {
    x ^= x >> 30; x *= UINT64_C(0xbf58476d1ce4e5b9);
    x ^= x >> 27; x *= UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

static uint64_t rand64(void) {
    rng_state += UINT64_C(0x9e3779b97f4a7c15);
    return mix(rng_state);
}

static uint32_t rnd(uint32_t max) { return max ? (uint32_t)(rand64() % max) : 0; }

static unsigned race_mode(const surface_case_t *tc) {
    return ((tc->operation_mask & RACE_MODE_MASK) >> RACE_MODE_SHIFT) % 3;
}

static bool feedback_present(uint64_t key) {
    if (!key) key = 1;
    size_t slot = (size_t)mix(key) & (SEEN_SLOTS - 1);
    for (size_t i = 0; i < SEEN_SLOTS; i++) {
        if (feedback_seen[slot] == key) return true;
        if (!feedback_seen[slot]) return false;
        slot = (slot + 1) & (SEEN_SLOTS - 1);
    }
    return false;
}

static void feedback_add(uint64_t key) {
    if (!key) key = 1;
    size_t slot = (size_t)mix(key) & (SEEN_SLOTS - 1);
    for (size_t i = 0; i < SEEN_SLOTS; i++) {
        if (!feedback_seen[slot] || feedback_seen[slot] == key) {
            feedback_seen[slot] = key;
            return;
        }
        slot = (slot + 1) & (SEEN_SLOTS - 1);
    }
}

static bool make_dir(const char *path) {
    char tmp[1200];
    if (strlen(path) >= sizeof(tmp)) return false;
    strcpy(tmp, path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p != '/') continue;
        *p = 0;
        if (mkdir(tmp, 0700) && errno != EEXIST) return false;
        *p = '/';
    }
    if (mkdir(tmp, 0700) && errno != EEXIST) return false;
    struct stat st;
    return stat(tmp, &st) == 0 && S_ISDIR(st.st_mode);
}

static bool write_all(int fd, const void *data, size_t size) {
    const uint8_t *p = data;
    while (size) {
        ssize_t n = write(fd, p, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        p += n; size -= (size_t)n;
    }
    return true;
}

static bool duration_fits_ms(uint64_t seconds) {
    return seconds <= UINT64_MAX / UINT64_C(1000);
}

static bool sync_directory(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    bool ok = fsync(fd) == 0;
    if (close(fd)) ok = false;
    return ok;
}

static int open_pending(const char *path, const char *directory) {
    int fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0) return -1;
    if (!sync_directory(directory)) {
        close(fd);
        unlink(path);
        return -1;
    }
    return fd;
}

static bool write_run_end(const config_t *cfg, int status) {
    char path[1200], contents[96];
    int path_len = snprintf(path, sizeof(path), "%s/run-end", cfg->workdir);
    int len = snprintf(contents, sizeof(contents), "ended=%lld\nstatus=%d\n",
        (long long)time(NULL), status);
    if (path_len < 0 || (size_t)path_len >= sizeof(path) ||
        len < 0 || (size_t)len >= sizeof(contents)) return false;
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return false;
    bool ok = write_all(fd, contents, (size_t)len) && fsync(fd) == 0;
    if (close(fd)) ok = false;
    if (ok) {
        int dirfd = open(cfg->workdir, O_RDONLY);
        if (dirfd < 0) ok = false;
        else { ok = fsync(dirfd) == 0; if (close(dirfd)) ok = false; }
    }
    if (!ok) unlink(path);
    return ok;
}

static bool valid_case(const surface_case_t *tc) {
    uint64_t row = (uint64_t)tc->width * tc->bytes_per_element;
    if ((tc->optional_mask & 1) && tc->bytes_per_row > row) row = tc->bytes_per_row;
    bool planar = (tc->operation_mask & 8) != 0;
    uint64_t plane_row = planar ? ((uint64_t)(tc->width + 1) / 2) * 2 : 0;
    uint64_t offset = (tc->optional_mask & 4) ?
        (uint64_t)tc->offset * (planar ? 2 : 1) : 0;
    return tc->magic == CASE_MAGIC && tc->version == CASE_VERSION &&
        tc->width <= 1024 && tc->height <= 1024 &&
        tc->bytes_per_element >= 1 && tc->bytes_per_element <= 16 &&
        tc->bytes_per_row <= MAX_ALLOC && tc->alloc_size <= MAX_ALLOC &&
        tc->offset <= MAX_ALLOC && tc->data_len <= sizeof(tc->data) &&
        offset + (row + plane_row) * tc->height <= MAX_ALLOC;
}

static bool read_exact(int fd, void *data, size_t size) {
    uint8_t *p = data;
    while (size) {
        ssize_t n = read(fd, p, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        p += n;
        size -= (size_t)n;
    }
    return true;
}

static bool read_case(const char *path, surface_case_t *tc) {
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat st;
    const off_t old_size = (off_t)offsetof(surface_case_t, result_flags);
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        (st.st_size == (off_t)sizeof(*tc) || st.st_size == old_size);
    memset(tc, 0, sizeof(*tc));
    if (ok) ok = read_exact(fd, tc, (size_t)st.st_size);
    if (ok) {
        struct stat after;
        ok = fstat(fd, &after) == 0 && S_ISREG(after.st_mode) &&
            after.st_size == st.st_size;
    }
    bool old = ok && st.st_size == old_size && tc->version == 1;
    if (old) tc->version = CASE_VERSION;
    ok = ok && (st.st_size != old_size || old) && valid_case(tc);
    if (close(fd)) ok = false;
    return ok;
}

static uint64_t hash_case(const surface_case_t *tc) {
    uint64_t h = mix(tc->width ^ ((uint64_t)tc->height << 32));
    const uint32_t *fields = &tc->bytes_per_element;
    for (int i = 0; i < 8; i++) h = mix(h ^ fields[i]);
    for (uint32_t i = 0; i < tc->data_len; i++) h = mix(h ^ tc->data[i]);
    return h;
}

typedef enum { SAVE_ERROR = -1, SAVE_EXISTS = 0, SAVE_NEW = 1 } save_status_t;

static save_status_t save_case(const config_t *cfg, const surface_case_t *tc,
                               bool replace) {
    char path[1280], tmp[1280];
    uint64_t hash = replace ? hash_case(tc) : tc->feedback;
    snprintf(path, sizeof(path), "%s/corpus/%016" PRIx64 ".case", cfg->workdir, hash);
    snprintf(tmp, sizeof(tmp), "%s/corpus/.%016" PRIx64 ".%d.tmp", cfg->workdir, hash, getpid());
    int fd = open(tmp, O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd < 0) return SAVE_ERROR;
    bool ok = write_all(fd, tc, sizeof(*tc)) && fsync(fd) == 0;
    if (close(fd)) ok = false;
    if (!ok) { unlink(tmp); return SAVE_ERROR; }
    if (replace) {
        ok = rename(tmp, path) == 0;
        if (!ok) unlink(tmp);
        return ok ? SAVE_NEW : SAVE_ERROR;
    }
    ok = link(tmp, path) == 0;
    int saved_errno = errno;
    unlink(tmp);
    if (ok) return SAVE_NEW;
    if (saved_errno != EEXIST) return SAVE_ERROR;
    surface_case_t existing;
    return read_case(path, &existing) && existing.feedback == tc->feedback ?
        SAVE_EXISTS : SAVE_ERROR;
}

static void load_corpus(const config_t *cfg) {
    char path[1200];
    snprintf(path, sizeof(path), "%s/corpus", cfg->workdir);
    DIR *dir = opendir(path);
    if (!dir) return;
    struct dirent *ent;
    while ((ent = readdir(dir)) && corpus_count < MAX_CASES) {
        size_t len = strlen(ent->d_name);
        if (len < 6 || strcmp(ent->d_name + len - 5, ".case")) continue;
        char file[1400];
        snprintf(file, sizeof(file), "%s/%s", path, ent->d_name);
        surface_case_t *tc = malloc(sizeof(*tc));
        if (!tc) break;
        if (read_case(file, tc)) {
            if (tc->feedback && feedback_present(tc->feedback)) free(tc);
            else {
                corpus[corpus_count++] = tc;
                if (tc->feedback) feedback_add(tc->feedback);
            }
        }
        else free(tc);
    }
    closedir(dir);
}

static const uint32_t dims[] = {0, 1, 2, 3, 7, 8, 15, 16, 31, 32, 63, 64,
    127, 128, 255, 256, 511, 512, 1023, 1024};
static const uint32_t elems[] = {1, 2, 3, 4, 8, 16};
static const uint32_t pixels[] = {0x42475241U, 0x41524742U, 0x3231564eU, 0, UINT32_MAX};

static void normalize(surface_case_t *tc) {
    if (tc->width > 1024) tc->width = 1024;
    if (tc->height > 1024) tc->height = 1024;
    if (!tc->bytes_per_element || tc->bytes_per_element > 16) tc->bytes_per_element = 4;
    if (tc->bytes_per_row > MAX_ALLOC) tc->bytes_per_row = MAX_ALLOC;
    if (tc->alloc_size > MAX_ALLOC) tc->alloc_size = MAX_ALLOC;
    if (tc->offset > MAX_ALLOC) tc->offset = MAX_ALLOC;
    bool planar = (tc->operation_mask & 8) != 0;
    if ((tc->optional_mask & 4) && planar && tc->offset > MAX_ALLOC / 2)
        tc->offset = MAX_ALLOC / 2;
    uint64_t offset = (tc->optional_mask & 4) ?
        (uint64_t)tc->offset * (planar ? 2 : 1) : 0;
    uint64_t row = (uint64_t)tc->width * tc->bytes_per_element;
    if ((tc->optional_mask & 1) && tc->bytes_per_row > row) row = tc->bytes_per_row;
    uint64_t plane_row = planar ? ((uint64_t)(tc->width + 1) / 2) * 2 : 0;
    if (row + plane_row)
        tc->height = (uint32_t)((uint64_t)tc->height <
            (MAX_ALLOC - offset) / (row + plane_row) ? tc->height :
            (MAX_ALLOC - offset) / (row + plane_row));
    if (tc->data_len > sizeof(tc->data)) tc->data_len = sizeof(tc->data);
    tc->magic = CASE_MAGIC; tc->version = CASE_VERSION; tc->feedback = 0;
    tc->result_flags = tc->result_alloc_size = tc->result_lock = tc->result_planes = 0;
}

static void generate(surface_case_t *tc, const config_t *cfg) {
    bool from_corpus = corpus_count && rnd(10) < 7;
    bool seeded_race = false;
    unsigned seeded_mode = 0;
    if (from_corpus) {
        uint32_t chosen = rnd(corpus_count);
        if (rnd(5) != 0) {
            for (unsigned attempt = 0; attempt < 6; attempt++) {
                uint32_t candidate = rnd(corpus_count);
                if (corpus[candidate]->result_flags & 1) { chosen = candidate; break; }
            }
        }
        *tc = *corpus[chosen];
        seeded_race = (tc->operation_mask & RACE_OPERATION) != 0;
        seeded_mode = race_mode(tc);
    } else {
        memset(tc, 0, sizeof(*tc));
        tc->width = dims[rnd(sizeof(dims) / sizeof(dims[0]))];
        tc->height = dims[rnd(sizeof(dims) / sizeof(dims[0]))];
        tc->bytes_per_element = elems[rnd(sizeof(elems) / sizeof(elems[0]))];
        tc->pixel_format = pixels[rnd(sizeof(pixels) / sizeof(pixels[0]))];
        tc->operation_mask = 3 + rnd(4);
        if (rnd(3) == 0) tc->operation_mask |= 8;
        if (rnd(3) == 0) tc->operation_mask |= 16;
        if (rnd(3) == 0) tc->operation_mask |= 32;
        if (rnd(3) == 0) tc->operation_mask |= 64;
        tc->data_len = rnd(33);
    }
    unsigned roll = from_corpus ? rnd(10) : 0;
    unsigned mutations = roll < 6 ? 1 : roll < 9 ? 2 : 4;
    for (unsigned step = 0; step < mutations; step++) {
        switch (rnd(15)) {
        case 0: tc->width = dims[rnd(sizeof(dims) / sizeof(dims[0]))]; break;
        case 1: tc->height = dims[rnd(sizeof(dims) / sizeof(dims[0]))]; break;
        case 2: tc->bytes_per_element = elems[rnd(sizeof(elems) / sizeof(elems[0]))]; break;
        case 3: tc->pixel_format = pixels[rnd(sizeof(pixels) / sizeof(pixels[0]))]; break;
        case 4: tc->optional_mask ^= 1; break;
        case 5: tc->optional_mask ^= 2; break;
        case 6: tc->optional_mask ^= 4; break;
        case 7: tc->bytes_per_row = tc->width * tc->bytes_per_element + rnd(3); break;
        case 8: tc->alloc_size = tc->width * tc->height * tc->bytes_per_element + rnd(3); break;
        case 9: tc->offset = rnd(2) ? 0 : (1U << rnd(16)); break;
        case 10: tc->data_len = rnd(sizeof(tc->data) + 1); break;
        case 11: tc->operation_mask ^= 1U << rnd(4); break;
        case 12: tc->operation_mask ^= 16; break;
        case 13: tc->operation_mask ^= 32; break;
        case 14: tc->operation_mask ^= 64; break;
        }
    }
    if (tc->data_len) tc->data[rnd(tc->data_len)] = (uint8_t)rand64();
    normalize(tc);
    tc->operation_mask &= ~(RACE_OPERATION | RACE_MODE_MASK);
    if (cfg->race_percent && rnd(100) < cfg->race_percent) {
        unsigned mode = seeded_race && rnd(2) == 0 ? seeded_mode : rnd(3);
        tc->operation_mask |= RACE_OPERATION | (mode << RACE_MODE_SHIFT);
    }
}

static void set_number(CFMutableDictionaryRef dict, CFStringRef key, uint64_t value) {
    int64_t signed_value = (int64_t)value;
    CFNumberRef number = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt64Type, &signed_value);
    if (number) { CFDictionarySetValue(dict, key, number); CFRelease(number); }
}

static bool writable_byte(const void *pointer) {
    if (!pointer) return false;
    mach_vm_address_t address = (mach_vm_address_t)(uintptr_t)pointer;
    mach_vm_address_t start = address;
    mach_vm_size_t size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object = MACH_PORT_NULL;
    kern_return_t kr = mach_vm_region(mach_task_self(), &start, &size,
        VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &count, &object);
    if (MACH_PORT_VALID(object)) mach_port_deallocate(mach_task_self(), object);
    return kr == KERN_SUCCESS && start <= address && address - start < size &&
        (info.protection & VM_PROT_WRITE) != 0;
}

static void *race_worker_main(void *arg) {
    race_worker_t *worker = arg;
    race_context_t *ctx = worker->context;
    pthread_mutex_lock(&ctx->mutex);
    ctx->ready++;
    pthread_cond_broadcast(&ctx->cond);
    while (!ctx->go) pthread_cond_wait(&ctx->cond, &ctx->mutex);
    pthread_mutex_unlock(&ctx->mutex);
    for (unsigned i = 0; i < RACE_ROUNDS; i++) {
        if (ctx->mode == 0) {
            IOSurfaceSetValue(ctx->surface, CFSTR("OdysseyRace"), ctx->values[worker->id]);
            CFTypeRef copy = IOSurfaceCopyValue(ctx->surface, CFSTR("OdysseyRace"));
            if (copy) { ctx->observations[worker->id]++; CFRelease(copy); }
            IOSurfaceRemoveValue(ctx->surface, CFSTR("OdysseyRace"));
        } else if (ctx->mode == 1) {
            IOSurfaceIncrementUseCount(ctx->surface);
            if (IOSurfaceIsInUse(ctx->surface)) ctx->observations[worker->id]++;
            IOSurfaceDecrementUseCount(ctx->surface);
        } else {
            mach_port_t port = IOSurfaceCreateMachPort(ctx->surface);
            if (!MACH_PORT_VALID(port)) continue;
            IOSurfaceRef lookup = IOSurfaceLookupFromMachPort(port);
            if (lookup) { ctx->observations[worker->id]++; CFRelease(lookup); }
            mach_port_deallocate(mach_task_self(), port);
        }
    }
    return NULL;
}

static bool race_surface(IOSurfaceRef surface, const surface_case_t *tc, bool *api_success) {
    race_context_t ctx = {.surface=surface, .mode=race_mode(tc)};
    if (ctx.mode == 0) {
        uint8_t second[sizeof(tc->data)] = {0};
        memcpy(second, tc->data, tc->data_len);
        second[0] ^= 1;
        ctx.values[0] = CFDataCreate(kCFAllocatorDefault, tc->data, tc->data_len);
        ctx.values[1] = CFDataCreate(kCFAllocatorDefault, second,
            tc->data_len ? tc->data_len : 1);
        if (!ctx.values[0] || !ctx.values[1]) {
            if (ctx.values[0]) CFRelease(ctx.values[0]);
            if (ctx.values[1]) CFRelease(ctx.values[1]);
            return false;
        }
    }
    if (pthread_mutex_init(&ctx.mutex, NULL)) goto cleanup_values;
    if (pthread_cond_init(&ctx.cond, NULL)) {
        pthread_mutex_destroy(&ctx.mutex);
        goto cleanup_values;
    }
    race_worker_t workers[2] = {{.context=&ctx, .id=0}, {.context=&ctx, .id=1}};
    pthread_t threads[2];
    unsigned started = 0;
    for (; started < 2; started++)
        if (pthread_create(&threads[started], NULL, race_worker_main, &workers[started])) break;
    pthread_mutex_lock(&ctx.mutex);
    while (started == 2 && ctx.ready < 2) pthread_cond_wait(&ctx.cond, &ctx.mutex);
    ctx.go = true;
    pthread_cond_broadcast(&ctx.cond);
    pthread_mutex_unlock(&ctx.mutex);
    for (unsigned i = 0; i < started; i++) pthread_join(threads[i], NULL);
    *api_success = started == 2 && ctx.observations[0] + ctx.observations[1] > 0;
    if (ctx.mode == 0) IOSurfaceRemoveValue(surface, CFSTR("OdysseyRace"));
    pthread_cond_destroy(&ctx.cond);
    pthread_mutex_destroy(&ctx.mutex);
    if (ctx.values[0]) CFRelease(ctx.values[0]);
    if (ctx.values[1]) CFRelease(ctx.values[1]);
    return started == 2;

cleanup_values:
    if (ctx.values[0]) CFRelease(ctx.values[0]);
    if (ctx.values[1]) CFRelease(ctx.values[1]);
    return false;
}

static result_t execute(const surface_case_t *tc) {
    result_t out = {0};
    CFMutableDictionaryRef props = CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (!props) return out;
    set_number(props, kIOSurfaceWidth, tc->width);
    set_number(props, kIOSurfaceHeight, tc->height);
    set_number(props, kIOSurfaceBytesPerElement, tc->bytes_per_element);
    set_number(props, kIOSurfacePixelFormat, tc->pixel_format);
    if (tc->operation_mask & 8) {
        CFMutableArrayRef planes = CFArrayCreateMutable(kCFAllocatorDefault, 0, &kCFTypeArrayCallBacks);
        if (planes) {
            for (uint32_t i = 0; i < 2; i++) {
                CFMutableDictionaryRef plane = CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
                    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
                if (!plane) continue;
                set_number(plane, kIOSurfacePlaneWidth, i ? (tc->width + 1) / 2 : tc->width);
                set_number(plane, kIOSurfacePlaneHeight, i ? (tc->height + 1) / 2 : tc->height);
                set_number(plane, kIOSurfacePlaneBytesPerElement, i ? 2 : 1);
                if (i && (tc->optional_mask & 4))
                    set_number(plane, kIOSurfacePlaneOffset, tc->offset);
                CFArrayAppendValue(planes, plane);
                CFRelease(plane);
            }
            CFDictionarySetValue(props, kIOSurfacePlaneInfo, planes);
            CFRelease(planes);
        }
    }
    if (tc->optional_mask & 1) set_number(props, kIOSurfaceBytesPerRow, tc->bytes_per_row);
    if (tc->optional_mask & 2) set_number(props, kIOSurfaceAllocSize, tc->alloc_size);
    if (tc->optional_mask & 4) set_number(props, kIOSurfaceOffset, tc->offset);
    IOSurfaceRef surface = IOSurfaceCreate(props);
    CFRelease(props);
    if (!surface) return out;
    out.created = true;
    out.alloc_size = (uint32_t)IOSurfaceGetAllocSize(surface);
    out.plane_count = (uint32_t)IOSurfaceGetPlaneCount(surface);
    uint32_t seed = 0;
    out.lock_result = IOSurfaceLock(surface, 0, &seed);
    if (out.lock_result == KERN_SUCCESS) {
        out.locked = true;
        void *base = IOSurfaceGetBaseAddress(surface);
        if (tc->width && tc->height && out.alloc_size && writable_byte(base))
            ((volatile uint8_t *)base)[0] ^= (uint8_t)tc->width;
        for (uint32_t i = 0; i < out.plane_count && i < 2; i++) {
            void *plane_base = IOSurfaceGetBaseAddressOfPlane(surface, i);
            if (tc->width && tc->height &&
                IOSurfaceGetBytesPerRowOfPlane(surface, i) &&
                IOSurfaceGetHeightOfPlane(surface, i) && writable_byte(plane_base))
                ((volatile uint8_t *)plane_base)[0] ^= (uint8_t)(tc->height + i);
        }
        IOSurfaceUnlock(surface, 0, &seed);
    }
    if (tc->operation_mask & 1) {
        IOSurfaceRef lookup = IOSurfaceLookup(IOSurfaceGetID(surface));
        if (lookup) { out.lookup = true; CFRelease(lookup); }
    }
    if (tc->operation_mask & 2) {
        CFDataRef value = CFDataCreate(kCFAllocatorDefault, tc->data, tc->data_len);
        if (value) {
            IOSurfaceSetValue(surface, CFSTR("OdysseyFuzzer"), value);
            CFTypeRef copy = IOSurfaceCopyValue(surface, CFSTR("OdysseyFuzzer"));
            if (copy) { out.value_roundtrip = CFEqual(copy, value); CFRelease(copy); }
            IOSurfaceRemoveValue(surface, CFSTR("OdysseyFuzzer"));
            CFRelease(value);
        }
    }
    if (tc->operation_mask & 4) {
        mach_port_t port = IOSurfaceCreateMachPort(surface);
        if (MACH_PORT_VALID(port)) {
            IOSurfaceRef lookup = IOSurfaceLookupFromMachPort(port);
            if (lookup) { out.port = true; CFRelease(lookup); }
            mach_port_deallocate(mach_task_self(), port);
        }
    }
    if (tc->operation_mask & 16) {
        CFMutableDictionaryRef values = CFDictionaryCreateMutable(kCFAllocatorDefault, 0,
            &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        CFDataRef value = CFDataCreate(kCFAllocatorDefault, tc->data, tc->data_len);
        if (values && value) {
            CFDictionarySetValue(values, CFSTR("OdysseyBatch"), value);
            IOSurfaceSetValues(surface, values);
            CFDictionaryRef copied = IOSurfaceCopyAllValues(surface);
            if (copied) {
                CFTypeRef found = CFDictionaryGetValue(copied, CFSTR("OdysseyBatch"));
                out.batch_roundtrip = found && CFEqual(found, value);
                CFRelease(copied);
            }
            IOSurfaceRemoveAllValues(surface);
        }
        if (value) CFRelease(value);
        if (values) CFRelease(values);
    }
    if (tc->operation_mask & 32) {
        int32_t before = IOSurfaceGetUseCount(surface);
        IOSurfaceIncrementUseCount(surface);
        int32_t during = IOSurfaceGetUseCount(surface);
        Boolean in_use = IOSurfaceIsInUse(surface);
        IOSurfaceDecrementUseCount(surface);
        int32_t after = IOSurfaceGetUseCount(surface);
        out.use_count_roundtrip = before >= 0 && before < INT32_MAX &&
            during == before + 1 && after == before && in_use;
    }
    if (tc->operation_mask & 64) {
        uint32_t previous = 0, current = 0;
        uint32_t state = tc->data_len ? tc->data[0] % 4 : kIOSurfacePurgeableVolatile;
        kern_return_t first = IOSurfaceSetPurgeable(surface, state, &previous);
        kern_return_t queried = IOSurfaceSetPurgeable(surface,
            kIOSurfacePurgeableKeepCurrent, &current);
        kern_return_t restored = IOSurfaceSetPurgeable(surface,
            kIOSurfacePurgeableNonVolatile, NULL);
        out.purge_state = current;
        out.purge_roundtrip = first == KERN_SUCCESS && queried == KERN_SUCCESS &&
            restored == KERN_SUCCESS;
    }
    if (tc->operation_mask & RACE_OPERATION)
        out.race_completed = race_surface(surface, tc, &out.race_api_success);
    CFRelease(surface);
    return out;
}

static void record_result(surface_case_t *tc, const result_t *r) {
    tc->result_flags = RESULT_OBSERVED | (uint32_t)r->created |
        ((uint32_t)r->locked << 1) | ((uint32_t)r->lookup << 2) |
        ((uint32_t)r->port << 3) | ((uint32_t)r->value_roundtrip << 4);
    tc->result_flags |= ((uint32_t)r->batch_roundtrip << 5) |
        ((uint32_t)r->use_count_roundtrip << 6) |
        ((uint32_t)r->purge_roundtrip << 7) |
        ((r->purge_state & 3U) << 8) |
        ((uint32_t)r->race_completed << 10) |
        ((uint32_t)r->race_api_success << 11);
    tc->result_alloc_size = r->alloc_size;
    tc->result_lock = r->lock_result;
    tc->result_planes = r->plane_count;
}

static bool upgrade_corpus(const config_t *cfg, int pending_fd) {
    for (uint32_t i = 0; i < corpus_count; i++) {
        surface_case_t *tc = corpus[i];
        if (tc->result_flags & RESULT_OBSERVED) continue;
        if (pwrite(pending_fd, tc, sizeof(*tc), 0) != sizeof(*tc) || fsync(pending_fd))
            return false;
        result_t r = execute(tc);
        record_result(tc, &r);
        if (save_case(cfg, tc, true) != SAVE_NEW) return false;
    }
    return true;
}

static uint64_t feedback_key(const surface_case_t *tc, const result_t *r) {
    uint64_t bits = (uint64_t)r->created | ((uint64_t)r->locked << 1) |
        ((uint64_t)r->lookup << 2) | ((uint64_t)r->port << 3) |
        ((uint64_t)r->value_roundtrip << 4) |
        ((uint64_t)r->batch_roundtrip << 5) |
        ((uint64_t)r->use_count_roundtrip << 6) |
        ((uint64_t)r->purge_roundtrip << 7);
    uint32_t bucket = 0, size = r->alloc_size;
    while (size >>= 1) bucket++;
    uint64_t key = mix(bits ^ ((uint64_t)bucket << 8) ^
        ((uint64_t)(r->plane_count & 7) << 16) ^
        ((uint64_t)(r->purge_state & 3) << 24) ^
        ((uint64_t)r->lock_result << 32));
    if ((tc->operation_mask & RACE_OPERATION) && r->race_completed)
        key = mix(key ^ UINT64_C(0x5261636500000000) ^
            ((uint64_t)race_mode(tc) << 8) ^
            ((uint64_t)r->race_completed << 16) ^
            ((uint64_t)r->race_api_success << 17));
    return key ? key : 1;
}

static uint64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void usage(void) {
    fprintf(stderr, "Usage: odyssey-surface fuzz [--duration SEC] [--iterations N] [--workdir PATH] "
        "[--checkpoint-every N] [--worker-id N] [--seed N] [--race-percent 0-100]\n"
        "       odyssey-surface replay --case PATH\n"
        "       odyssey-surface selftest\n");
}

static bool number(const char *s, uint64_t *value) {
    if (!s || !*s || *s == '-') return false;
    char *end;
    errno = 0;
    unsigned long long n = strtoull(s, &end, 0);
    if (errno || *end) return false;
    *value = n;
    return true;
}

int main(int argc, char **argv) {
    if (argc < 2) { usage(); return 2; }
    config_t cfg = {.duration=60, .checkpoint_every=1,
        .seed=(uint64_t)time(NULL) ^ (uint64_t)getpid()};
    strcpy(cfg.workdir, "runs/IOSurface-structured");
    const char *case_path = NULL;
    bool duration_set = false, iterations_set = false;
    static struct option options[] = {
        {"duration", required_argument, 0, 'd'}, {"iterations", required_argument, 0, 'i'},
        {"workdir", required_argument, 0, 'w'}, {"checkpoint-every", required_argument, 0, 'c'},
        {"seed", required_argument, 0, 's'}, {"case", required_argument, 0, 'f'},
        {"worker-id", required_argument, 0, 'W'},
        {"race-percent", required_argument, 0, 'R'},
        {0,0,0,0}
    };
    optind = 2;
    int opt;
    while ((opt = getopt_long(argc, argv, "", options, NULL)) != -1) {
        uint64_t n;
        if (opt == 'w') {
            if (strlen(optarg) >= sizeof(cfg.workdir)) return 2;
            strcpy(cfg.workdir, optarg); continue;
        }
        if (opt == 'f') { case_path = optarg; continue; }
        if (!number(optarg, &n)) return 2;
        if (opt == 'd') {
            if (!duration_fits_ms(n)) return 2;
            cfg.duration = n; duration_set = true;
        }
        else if (opt == 'i') { cfg.iterations = n; iterations_set = true; }
        else if (opt == 's') cfg.seed = n;
        else if (opt == 'c') { if (n < 1 || n > 1000000) return 2; cfg.checkpoint_every = (uint32_t)n; }
        else if (opt == 'W') { if (n > 63) return 2; cfg.worker_id = (uint32_t)n; }
        else if (opt == 'R') { if (n > 100) return 2; cfg.race_percent = (uint32_t)n; }
        else return 2;
    }
    rng_state = mix(cfg.seed);
    if (!strcmp(argv[1], "selftest")) {
        if (!duration_fits_ms(UINT64_MAX / UINT64_C(1000)) ||
            duration_fits_ms(UINT64_MAX / UINT64_C(1000) + 1)) return 1;
        uint8_t writable = 0;
        if (!writable_byte(&writable) || writable_byte((void *)(uintptr_t)1)) return 1;
        void *inaccessible = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (inaccessible == MAP_FAILED) return 1;
        bool rejected = !writable_byte(inaccessible);
        munmap(inaccessible, 4096);
        if (!rejected) return 1;
        if (feedback_present(0x1234) || feedback_present(0x5678)) return 1;
        feedback_add(0x1234);
        feedback_add(0x1234);
        if (!feedback_present(0x1234) || feedback_present(0x5678)) return 1;
        for (unsigned i = 0; i < 100000; i++) {
            surface_case_t tc;
            generate(&tc, &cfg);
            if (!valid_case(&tc)) return 1;
        }
        cfg.race_percent = 100;
        bool modes[3] = {0};
        for (unsigned i = 0; i < 100; i++) {
            surface_case_t race_case;
            generate(&race_case, &cfg);
            if (!(race_case.operation_mask & RACE_OPERATION)) return 1;
            modes[race_mode(&race_case)] = true;
        }
        if (!modes[0] || !modes[1] || !modes[2]) return 1;
        surface_case_t race_seed = {
            .magic=CASE_MAGIC, .version=CASE_VERSION, .width=64, .height=64,
            .bytes_per_element=4, .operation_mask=RACE_OPERATION | (2U << RACE_MODE_SHIFT),
            .result_flags=RESULT_OBSERVED | 1U
        };
        corpus[0] = &race_seed;
        corpus_count = 1;
        rng_state = mix(UINT64_C(0x526163654d6f6465));
        cfg.race_percent = 0;
        for (unsigned i = 0; i < 100; i++) {
            surface_case_t generated;
            generate(&generated, &cfg);
            if (!valid_case(&generated) || (generated.operation_mask & RACE_OPERATION)) return 1;
        }
        cfg.race_percent = 100;
        unsigned reused_mode = 0;
        for (unsigned i = 0; i < 1000; i++) {
            surface_case_t generated;
            generate(&generated, &cfg);
            if (!valid_case(&generated) || !(generated.operation_mask & RACE_OPERATION)) return 1;
            reused_mode += race_mode(&generated) == 2;
        }
        corpus_count = 0;
        corpus[0] = NULL;
        if (reused_mode < 400) return 1;
        surface_case_t original = {0}, loaded;
        original.magic = CASE_MAGIC;
        original.version = 1;
        original.width = original.height = 64;
        original.bytes_per_element = 4;
        original.result_flags = 3;
        char test_path[] = "/tmp/odyssey-surface-case-XXXXXX";
        int test_fd = mkstemp(test_path);
        if (test_fd < 0) return 1;
        bool ok = write_all(test_fd, &original, offsetof(surface_case_t, result_flags));
        close(test_fd);
        ok = ok && read_case(test_path, &loaded) && loaded.version == CASE_VERSION &&
            loaded.result_flags == 0;
        test_fd = open(test_path, O_TRUNC | O_WRONLY);
        original.version = CASE_VERSION;
        if (test_fd < 0) ok = false;
        else { ok = ok && write_all(test_fd, &original, sizeof(original)); close(test_fd); }
        ok = ok && read_case(test_path, &loaded) && loaded.result_flags == 3;
        unlink(test_path);
        char save_dir[] = "/tmp/odyssey-surface-save-XXXXXX";
        if (!mkdtemp(save_dir)) return 1;
        snprintf(cfg.workdir, sizeof(cfg.workdir), "%s", save_dir);
        char corpus_dir[1200], saved_path[1280];
        snprintf(corpus_dir, sizeof(corpus_dir), "%s/corpus", save_dir);
        if (!make_dir(corpus_dir)) return 1;
        char nondir_path[1280];
        snprintf(nondir_path, sizeof(nondir_path), "%s/not-a-directory", save_dir);
        int nondir_fd = open(nondir_path, O_CREAT | O_EXCL | O_WRONLY, 0600);
        if (nondir_fd < 0) return 1;
        if (close(nondir_fd)) ok = false;
        if (make_dir(nondir_path)) ok = false;
        if (unlink(nondir_path)) ok = false;
        char pending_path[1280], end_path[1280];
        snprintf(pending_path, sizeof(pending_path), "%s/pending-surface-0.case", save_dir);
        int first_pending = open_pending(pending_path, save_dir);
        if (first_pending < 0) return 1;
        ok = ok && write_all(first_pending, &original, sizeof(original));
        if (close(first_pending)) ok = false;
        int duplicate_pending = open_pending(pending_path, save_dir);
        ok = ok && duplicate_pending < 0 && errno == EEXIST;
        if (duplicate_pending >= 0) close(duplicate_pending);
        ok = ok && read_case(pending_path, &loaded) &&
            memcmp(&loaded, &original, sizeof(original)) == 0;
        char symlink_path[1280], fifo_path[1280];
        snprintf(symlink_path, sizeof(symlink_path), "%s/linked.case", save_dir);
        snprintf(fifo_path, sizeof(fifo_path), "%s/pipe.case", save_dir);
        if (symlink(pending_path, symlink_path)) ok = false;
        else {
            if (read_case(symlink_path, &loaded)) ok = false;
            unlink(symlink_path);
        }
        if (mkfifo(fifo_path, 0600)) ok = false;
        else {
            if (read_case(fifo_path, &loaded)) ok = false;
            unlink(fifo_path);
        }
        int append_fd = open(pending_path, O_WRONLY | O_APPEND);
        if (append_fd < 0) ok = false;
        else {
            const uint8_t extra = 0;
            if (!write_all(append_fd, &extra, sizeof(extra))) ok = false;
            if (close(append_fd)) ok = false;
        }
        if (read_case(pending_path, &loaded)) ok = false;
        ok = ok && write_run_end(&cfg, 0) && !write_run_end(&cfg, 0);
        snprintf(end_path, sizeof(end_path), "%s/run-end", save_dir);
        original.feedback = UINT64_C(0x123456789abcdef0);
        ok = ok && save_case(&cfg, &original, false) == SAVE_NEW;
        original.result_flags = 9;
        ok = ok && save_case(&cfg, &original, false) == SAVE_EXISTS;
        snprintf(saved_path, sizeof(saved_path), "%s/%016" PRIx64 ".case",
            corpus_dir, original.feedback);
        ok = ok && read_case(saved_path, &loaded) && loaded.result_flags == 3;
        unlink(saved_path);
        unlink(pending_path);
        unlink(end_path);
        rmdir(corpus_dir);
        rmdir(save_dir);
        if (!ok) return 1;
        puts("surface selftest passed"); return 0;
    }
    if (!strcmp(argv[1], "replay")) {
        surface_case_t tc;
        if (!case_path || !read_case(case_path, &tc)) return 2;
        result_t r = execute(&tc);
        printf("saved_flags=0x%x created=%u locked=%u lookup=%u port=%u value=%u batch=%u use_count=%u purge=%u race=%u race_mode=%u race_api_success=%u purge_state=%u planes=%u alloc=%u lock_return=0x%x\n",
            tc.result_flags,
            r.created, r.locked, r.lookup, r.port, r.value_roundtrip,
            r.batch_roundtrip, r.use_count_roundtrip, r.purge_roundtrip,
            r.race_completed, race_mode(&tc), r.race_api_success, r.purge_state,
            r.plane_count, r.alloc_size, r.lock_result);
        return 0;
    }
    if (strcmp(argv[1], "fuzz")) { usage(); return 2; }
    if (iterations_set && !duration_set) cfg.duration = 0;
    if (!cfg.duration && !cfg.iterations) return 2;
    char corpus_dir[1200], pending[1200], marker[1200], end_marker[1200];
    snprintf(corpus_dir, sizeof(corpus_dir), "%s/corpus", cfg.workdir);
    snprintf(pending, sizeof(pending), "%s/pending-surface-%u.case", cfg.workdir, cfg.worker_id);
    snprintf(marker, sizeof(marker), "%s/run-start", cfg.workdir);
    snprintf(end_marker, sizeof(end_marker), "%s/run-end", cfg.workdir);
    if (!make_dir(corpus_dir)) { perror(corpus_dir); return 1; }
    struct stat end_stat;
    if (lstat(end_marker, &end_stat) == 0 || errno != ENOENT) {
        fprintf(stderr, "run directory already completed; use a fresh workdir\n");
        return 1;
    }
    int mark_fd = open(marker, O_CREAT | O_EXCL | O_WRONLY, 0600);
    bool owns_marker = mark_fd >= 0;
    if (mark_fd >= 0) {
        char metadata[160];
        int length = snprintf(metadata, sizeof(metadata),
            "class=IOSurfacePublicAPI\nname=IOSurface\ntype=0\nstarted=%lld\n",
            (long long)time(NULL));
        bool ok = length > 0 && (size_t)length < sizeof(metadata) &&
            write_all(mark_fd, metadata, (size_t)length) && fsync(mark_fd) == 0;
        if (close(mark_fd)) ok = false;
        if (!ok || !sync_directory(cfg.workdir)) { unlink(marker); return 1; }
    } else if (errno == EEXIST) {
        struct stat marker_stat;
        if (lstat(marker, &marker_stat) || !S_ISREG(marker_stat.st_mode))
            return 1;
    } else return 1;
    int pending_fd = open_pending(pending, cfg.workdir);
    if (pending_fd < 0) {
        perror("pending case");
        if (owns_marker) write_run_end(&cfg, 1);
        return 1;
    }
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    load_corpus(&cfg);
    if (corpus_count >= MAX_CASES) {
        fprintf(stderr, "corpus limit (%u cases) reached; stopping\n", (unsigned)MAX_CASES);
        int capped_status = close(pending_fd) ? 1 : 2;
        if (owns_marker && !write_run_end(&cfg, capped_status)) capped_status = 1;
        return capped_status;
    }
    if (!upgrade_corpus(&cfg, pending_fd)) {
        close(pending_fd);
        if (owns_marker) write_run_end(&cfg, 1);
        return 1;
    }
    uint64_t started = now_ms(), executions = 0, created = 0, locked = 0;
    uint64_t race_runs = 0, race_completed = 0, new_cases = 0;
    uint64_t race_modes[3] = {0};
    int status = 0;
    while (!stop_requested && (!cfg.duration || now_ms() - started < cfg.duration * 1000) &&
        (!cfg.iterations || executions < cfg.iterations)) {
        if (corpus_count >= MAX_CASES) {
            fprintf(stderr, "corpus limit (%u cases) reached; stopping\n", (unsigned)MAX_CASES);
            status = 2;
            break;
        }
        surface_case_t tc;
        generate(&tc, &cfg);
        if (pwrite(pending_fd, &tc, sizeof(tc), 0) != sizeof(tc)) {
            fprintf(stderr, "failed to write pending case\n");
            status = 1;
            break;
        }
        if (executions % cfg.checkpoint_every == 0 && fsync(pending_fd)) {
            perror("pending case sync");
            status = 1;
            break;
        }
        result_t r = execute(&tc);
        record_result(&tc, &r);
        created += r.created;
        locked += r.locked;
        race_runs += (tc.operation_mask & RACE_OPERATION) != 0;
        race_completed += r.race_completed;
        if (r.race_completed) race_modes[race_mode(&tc)]++;
        uint64_t key = feedback_key(&tc, &r);
        if (!feedback_present(key)) {
            tc.feedback = key;
            surface_case_t *copy = malloc(sizeof(*copy));
            if (!copy) {
                fprintf(stderr, "failed to allocate corpus case\n");
                status = 1;
                executions++;
                break;
            }
            *copy = tc;
            save_status_t saved = save_case(&cfg, copy, false);
            if (saved == SAVE_NEW) {
                corpus[corpus_count++] = copy;
                feedback_add(key);
                new_cases++;
            } else {
                free(copy);
                if (saved == SAVE_EXISTS) feedback_add(key);
                else {
                    fprintf(stderr, "failed to save corpus case\n");
                    status = 1;
                    executions++;
                    break;
                }
            }
        }
        executions++;
    }
    if (stop_requested && !status) status = 130;
    if (fsync(pending_fd)) status = 1;
    if (close(pending_fd)) status = 1;
    uint64_t elapsed = now_ms() - started;
    fprintf(stderr, "executions=%" PRIu64 " rate=%.1f/s created=%" PRIu64
        " locked=%" PRIu64 " race_runs=%" PRIu64 " race_completed=%" PRIu64
        " race_modes=%" PRIu64 ",%" PRIu64 ",%" PRIu64 " corpus=%u new=%" PRIu64 "\n",
        executions, elapsed ? (double)executions * 1000 / elapsed : 0,
        created, locked, race_runs, race_completed, race_modes[0], race_modes[1],
        race_modes[2], corpus_count, new_cases);
    for (uint32_t i = 0; i < corpus_count; i++) free(corpus[i]);
    if (owns_marker && !write_run_end(&cfg, status)) {
        fprintf(stderr, "failed to write run-end marker\n");
        status = 1;
    }
    return status;
}
