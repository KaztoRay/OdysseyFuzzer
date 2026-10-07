#define _DARWIN_C_SOURCE
#include <CoreFoundation/CoreFoundation.h>
#include <IOSurface/IOSurfaceRef.h>
#include <mach/mach.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define CASE_MAGIC 0x4f445953U
#define CASE_VERSION 1U
#define MAX_CASES 10000
#define MAX_ALLOC (1024U * 1024U)

typedef struct {
    uint32_t magic, version, width, height, bytes_per_element, pixel_format;
    uint32_t optional_mask, bytes_per_row, alloc_size, offset, data_len, operation_mask;
    uint64_t feedback;
    uint8_t data[256];
} surface_case_t;

typedef struct {
    bool created, locked, lookup, port, value_roundtrip;
    uint32_t alloc_size, lock_result, plane_count;
} result_t;

typedef struct {
    char workdir[1024];
    uint64_t seed, duration, iterations;
    uint32_t checkpoint_every, worker_id;
} config_t;

static volatile sig_atomic_t stop_requested;
static surface_case_t *corpus[MAX_CASES];
static uint32_t corpus_count;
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
    return mkdir(tmp, 0700) == 0 || errno == EEXIST;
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

static bool valid_case(const surface_case_t *tc) {
    return tc->magic == CASE_MAGIC && tc->version == CASE_VERSION &&
        tc->width <= 1024 && tc->height <= 1024 &&
        tc->bytes_per_element >= 1 && tc->bytes_per_element <= 16 &&
        tc->bytes_per_row <= MAX_ALLOC && tc->alloc_size <= MAX_ALLOC &&
        tc->offset <= MAX_ALLOC && tc->data_len <= sizeof(tc->data);
}

static bool read_case(const char *path, surface_case_t *tc) {
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    bool ok = fread(tc, 1, sizeof(*tc), f) == sizeof(*tc) &&
        fgetc(f) == EOF && valid_case(tc);
    fclose(f);
    return ok;
}

static uint64_t hash_case(const surface_case_t *tc) {
    uint64_t h = mix(tc->width ^ ((uint64_t)tc->height << 32));
    const uint32_t *fields = &tc->bytes_per_element;
    for (int i = 0; i < 8; i++) h = mix(h ^ fields[i]);
    for (uint32_t i = 0; i < tc->data_len; i++) h = mix(h ^ tc->data[i]);
    return h;
}

static bool save_case(const config_t *cfg, const surface_case_t *tc) {
    char path[1280], tmp[1280];
    uint64_t hash = hash_case(tc);
    snprintf(path, sizeof(path), "%s/corpus/%016" PRIx64 ".case", cfg->workdir, hash);
    snprintf(tmp, sizeof(tmp), "%s/corpus/.%016" PRIx64 ".%d.tmp", cfg->workdir, hash, getpid());
    int fd = open(tmp, O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd < 0) return false;
    bool ok = write_all(fd, tc, sizeof(*tc)) && fsync(fd) == 0;
    if (close(fd)) ok = false;
    if (ok) ok = rename(tmp, path) == 0;
    if (!ok) unlink(tmp);
    return ok;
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
        if (read_case(file, tc)) corpus[corpus_count++] = tc;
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
    uint64_t row = (uint64_t)tc->width * tc->bytes_per_element;
    if (row && row * tc->height > MAX_ALLOC)
        tc->height = (uint32_t)(MAX_ALLOC / row);
    if (tc->bytes_per_row > MAX_ALLOC) tc->bytes_per_row = MAX_ALLOC;
    if (tc->alloc_size > MAX_ALLOC) tc->alloc_size = MAX_ALLOC;
    if (tc->offset > MAX_ALLOC) tc->offset = MAX_ALLOC;
    if (tc->data_len > sizeof(tc->data)) tc->data_len = sizeof(tc->data);
    tc->magic = CASE_MAGIC; tc->version = CASE_VERSION; tc->feedback = 0;
}

static void generate(surface_case_t *tc) {
    if (corpus_count && rnd(10) < 7) *tc = *corpus[rnd(corpus_count)];
    else {
        memset(tc, 0, sizeof(*tc));
        tc->width = dims[rnd(sizeof(dims) / sizeof(dims[0]))];
        tc->height = dims[rnd(sizeof(dims) / sizeof(dims[0]))];
        tc->bytes_per_element = elems[rnd(sizeof(elems) / sizeof(elems[0]))];
        tc->pixel_format = pixels[rnd(sizeof(pixels) / sizeof(pixels[0]))];
        tc->operation_mask = 3 + rnd(4);
        if (rnd(3) == 0) tc->operation_mask |= 8;
        tc->data_len = rnd(33);
    }
    switch (rnd(12)) {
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
    }
    if (tc->data_len) tc->data[rnd(tc->data_len)] = (uint8_t)rand64();
    normalize(tc);
}

static void set_number(CFMutableDictionaryRef dict, CFStringRef key, uint64_t value) {
    int64_t signed_value = (int64_t)value;
    CFNumberRef number = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt64Type, &signed_value);
    if (number) { CFDictionarySetValue(dict, key, number); CFRelease(number); }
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
        if (base && out.alloc_size) ((volatile uint8_t *)base)[0] ^= (uint8_t)tc->width;
        for (uint32_t i = 0; i < out.plane_count && i < 2; i++) {
            void *plane_base = IOSurfaceGetBaseAddressOfPlane(surface, i);
            if (plane_base && IOSurfaceGetBytesPerRowOfPlane(surface, i) &&
                IOSurfaceGetHeightOfPlane(surface, i))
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
    CFRelease(surface);
    return out;
}

static uint64_t feedback_key(const result_t *r) {
    uint64_t bits = (uint64_t)r->created | ((uint64_t)r->locked << 1) |
        ((uint64_t)r->lookup << 2) | ((uint64_t)r->port << 3) |
        ((uint64_t)r->value_roundtrip << 4);
    uint32_t bucket = 0, size = r->alloc_size;
    while (size >>= 1) bucket++;
    return mix(bits ^ ((uint64_t)bucket << 8) ^
        ((uint64_t)(r->plane_count & 7) << 16) ^ ((uint64_t)r->lock_result << 32));
}

static bool known_feedback(uint64_t key) {
    for (uint32_t i = 0; i < corpus_count; i++) if (corpus[i]->feedback == key) return true;
    return false;
}

static uint64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void usage(void) {
    fprintf(stderr, "Usage: odyssey-surface fuzz [--duration SEC] [--iterations N] [--workdir PATH] "
        "[--checkpoint-every N] [--worker-id N] [--seed N]\n"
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
        if (opt == 'd') { cfg.duration = n; duration_set = true; }
        else if (opt == 'i') { cfg.iterations = n; iterations_set = true; }
        else if (opt == 's') cfg.seed = n;
        else if (opt == 'c') { if (n < 1 || n > 1000000) return 2; cfg.checkpoint_every = (uint32_t)n; }
        else if (opt == 'W') { if (n > 63) return 2; cfg.worker_id = (uint32_t)n; }
        else return 2;
    }
    rng_state = mix(cfg.seed);
    if (!strcmp(argv[1], "selftest")) {
        for (unsigned i = 0; i < 100000; i++) {
            surface_case_t tc;
            generate(&tc);
            if (!valid_case(&tc)) return 1;
        }
        puts("surface selftest passed"); return 0;
    }
    if (!strcmp(argv[1], "replay")) {
        surface_case_t tc;
        if (!case_path || !read_case(case_path, &tc)) return 2;
        result_t r = execute(&tc);
        printf("created=%u locked=%u lookup=%u port=%u value=%u planes=%u alloc=%u lock_return=0x%x\n",
            r.created, r.locked, r.lookup, r.port, r.value_roundtrip,
            r.plane_count, r.alloc_size, r.lock_result);
        return 0;
    }
    if (strcmp(argv[1], "fuzz")) { usage(); return 2; }
    if (iterations_set && !duration_set) cfg.duration = 0;
    if (!cfg.duration && !cfg.iterations) return 2;
    char corpus_dir[1200], pending[1200], marker[1200];
    snprintf(corpus_dir, sizeof(corpus_dir), "%s/corpus", cfg.workdir);
    snprintf(pending, sizeof(pending), "%s/pending-surface-%u.case", cfg.workdir, cfg.worker_id);
    snprintf(marker, sizeof(marker), "%s/run-start", cfg.workdir);
    if (!make_dir(corpus_dir)) { perror(corpus_dir); return 1; }
    FILE *mark = fopen(marker, "w");
    if (!mark) return 1;
    fprintf(mark, "class=IOSurfacePublicAPI\nname=IOSurface\ntype=0\nstarted=%lld\n", (long long)time(NULL));
    fclose(mark);
    load_corpus(&cfg);
    int pending_fd = open(pending, O_CREAT | O_RDWR, 0600);
    if (pending_fd < 0) return 1;
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    uint64_t started = now_ms(), executions = 0, created = 0, locked = 0, new_cases = 0;
    while (!stop_requested && (!cfg.duration || now_ms() - started < cfg.duration * 1000) &&
        (!cfg.iterations || executions < cfg.iterations)) {
        surface_case_t tc;
        generate(&tc);
        if (pwrite(pending_fd, &tc, sizeof(tc), 0) != sizeof(tc)) break;
        if (executions % cfg.checkpoint_every == 0 && fsync(pending_fd)) break;
        result_t r = execute(&tc);
        created += r.created;
        locked += r.locked;
        uint64_t key = feedback_key(&r);
        if (!known_feedback(key) && corpus_count < MAX_CASES) {
            tc.feedback = key;
            surface_case_t *copy = malloc(sizeof(*copy));
            if (copy) {
                *copy = tc;
                if (save_case(&cfg, copy)) {
                    corpus[corpus_count++] = copy;
                    new_cases++;
                } else free(copy);
            }
        }
        executions++;
    }
    fsync(pending_fd); close(pending_fd);
    uint64_t elapsed = now_ms() - started;
    fprintf(stderr, "executions=%" PRIu64 " rate=%.1f/s created=%" PRIu64
        " locked=%" PRIu64 " corpus=%u new=%" PRIu64 "\n",
        executions, elapsed ? (double)executions * 1000 / elapsed : 0,
        created, locked, corpus_count, new_cases);
    for (uint32_t i = 0; i < corpus_count; i++) free(corpus[i]);
    return 0;
}
