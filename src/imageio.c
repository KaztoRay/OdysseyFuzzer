#define _DARWIN_C_SOURCE
#include <CoreFoundation/CoreFoundation.h>
#include <CoreGraphics/CoreGraphics.h>
#include <ImageIO/ImageIO.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* A case contains the actual image, so replay does not depend on seed files.
   This is a userland ImageIO target. API errors and interesting parser results
   are feedback only; neither is evidence of a security vulnerability. */
#define CASE_VERSION 1U
#define CASE_HEADER 32U
#define IMAGEIO_MAX_INPUT 16384U
#define MAX_CASES 2048U
#define MAX_SEEDS 64U
#define SEEN_SLOTS 8192U
#define DRAW_SIZE 64U
#define MAX_DECLARED_DIM 4096U
#define MAX_DECLARED_PIXELS UINT64_C(16777216)
#define MAX_FULL_DIM 256U
#define MAX_FULL_PIXELS UINT64_C(65536)

typedef struct {
    uint8_t mode, seed;
    uint32_t size;
    uint64_t feedback;
    uint8_t bytes[IMAGEIO_MAX_INPUT];
} image_case_t;

typedef struct {
    char workdir[PATH_MAX];
    uint64_t duration, iterations, seed;
    uint32_t checkpoint_every;
} config_t;

typedef struct {
    uint8_t source, type, count, status, index_status;
    uint8_t width, height, depth, color, alpha, orientation;
    uint8_t thumbnail, full_image, drawn, pixel_bucket;
    uint64_t feedback;
} observation_t;

typedef struct {
    CFDictionaryRef source_options, thumbnail_options;
    CGContextRef context;
    CGColorSpaceRef color_space;
    uint8_t *pixels;
} decoder_t;

static volatile sig_atomic_t stop_requested;
static uint64_t rng_state;
static image_case_t *seeds[MAX_SEEDS], *corpus[MAX_CASES];
static size_t seed_count, corpus_count;
static uint64_t feedback_seen[SEEN_SLOTS], input_seen[SEEN_SLOTS];
static size_t tracked_count, revalidated_count;

static observation_t observe(decoder_t *decoder, const image_case_t *tc);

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

static uint32_t rnd(uint32_t n) { return n ? (uint32_t)(rand64() % n) : 0; }

static bool seen_has(const uint64_t *table, uint64_t key) {
    if (!key) key = 1;
    size_t slot = (size_t)mix(key) & (SEEN_SLOTS - 1);
    for (size_t i = 0; i < SEEN_SLOTS; i++) {
        if (table[slot] == key) return true;
        if (!table[slot]) return false;
        slot = (slot + 1) & (SEEN_SLOTS - 1);
    }
    return false;
}

static bool seen_add(uint64_t *table, uint64_t key) {
    if (!key) key = 1;
    size_t slot = (size_t)mix(key) & (SEEN_SLOTS - 1);
    for (size_t i = 0; i < SEEN_SLOTS; i++) {
        if (table[slot] == key) return false;
        if (!table[slot]) { table[slot] = key; return true; }
        slot = (slot + 1) & (SEEN_SLOTS - 1);
    }
    return false;
}

static uint32_t hash32(const uint8_t *data, size_t n) {
    uint32_t hash = UINT32_C(2166136261);
    for (size_t i = 0; i < n; i++) {
        hash ^= data[i];
        hash *= UINT32_C(16777619);
    }
    return hash;
}

static void put32(uint8_t *p, uint32_t v) {
    for (unsigned i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static void put64(uint8_t *p, uint64_t v) {
    for (unsigned i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static uint32_t get32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
        ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t get64(const uint8_t *p) {
    uint64_t result = 0;
    for (unsigned i = 0; i < 8; i++) result |= (uint64_t)p[i] << (8 * i);
    return result;
}

static uint64_t input_hash(const image_case_t *tc) {
    uint64_t h = mix((uint64_t)tc->mode ^ ((uint64_t)tc->size << 8));
    for (uint32_t i = 0; i < tc->size; i++) h = mix(h ^ tc->bytes[i]);
    return h ? h : 1;
}

static void case_header(const image_case_t *tc, uint8_t out[CASE_HEADER]) {
    memset(out, 0, CASE_HEADER);
    memcpy(out, "OIMG", 4);
    out[4] = CASE_VERSION;
    out[5] = tc->mode;
    out[6] = tc->seed;
    put32(out + 8, tc->size);
    put32(out + 12, hash32(tc->bytes, tc->size));
    put64(out + 16, tc->feedback);
    put32(out + 24, hash32(out, 24));
}

static bool valid_header(const uint8_t header[CASE_HEADER], image_case_t *tc) {
    if (memcmp(header, "OIMG", 4) || header[4] != CASE_VERSION ||
        header[5] > 3 || header[7] || get32(header + 28) ||
        get32(header + 24) != hash32(header, 24)) return false;
    tc->mode = header[5];
    tc->seed = header[6];
    tc->size = get32(header + 8);
    tc->feedback = get64(header + 16);
    return tc->size > 0 && tc->size <= IMAGEIO_MAX_INPUT;
}

static bool read_all(int fd, void *buffer, size_t len) {
    uint8_t *p = buffer;
    while (len) {
        ssize_t n = read(fd, p, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        p += n; len -= (size_t)n;
    }
    return true;
}

static bool write_all(int fd, const void *buffer, size_t len) {
    const uint8_t *p = buffer;
    while (len) {
        ssize_t n = write(fd, p, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        p += n; len -= (size_t)n;
    }
    return true;
}

static bool pwrite_all(int fd, const void *buffer, size_t len, off_t offset) {
    const uint8_t *p = buffer;
    while (len) {
        ssize_t n = pwrite(fd, p, len, offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        p += n; len -= (size_t)n; offset += n;
    }
    return true;
}

static bool read_case(const char *path, image_case_t *tc) {
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat st;
    uint8_t header[CASE_HEADER];
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        st.st_size > (off_t)CASE_HEADER &&
        st.st_size <= (off_t)(CASE_HEADER + IMAGEIO_MAX_INPUT) &&
        read_all(fd, header, sizeof(header)) && valid_header(header, tc) &&
        st.st_size == (off_t)(CASE_HEADER + tc->size) &&
        read_all(fd, tc->bytes, tc->size) &&
        hash32(tc->bytes, tc->size) == get32(header + 12);
    if (close(fd)) ok = false;
    return ok;
}

static bool write_case(int fd, const image_case_t *tc, bool pending,
                       bool durable) {
    uint8_t header[CASE_HEADER];
    case_header(tc, header);
    bool ok;
    if (pending) {
        ok = pwrite_all(fd, tc->bytes, tc->size, CASE_HEADER) &&
            pwrite_all(fd, header, sizeof(header), 0) &&
            ftruncate(fd, (off_t)(CASE_HEADER + tc->size)) == 0;
    } else {
        ok = write_all(fd, header, sizeof(header)) &&
            write_all(fd, tc->bytes, tc->size);
    }
    return ok && (!durable || fsync(fd) == 0);
}

static bool path_join(char *out, size_t cap, const char *dir,
                      const char *name) {
    int n = snprintf(out, cap, "%s/%s", dir, name);
    return n >= 0 && (size_t)n < cap;
}

static bool make_dir(const char *path) {
    char tmp[PATH_MAX];
    size_t len = strlen(path);
    if (!len || len >= sizeof(tmp)) return false;
    memcpy(tmp, path, len + 1);
    for (char *p = tmp + 1; *p; p++) {
        if (*p != '/') continue;
        *p = '\0';
        if (mkdir(tmp, 0700) && errno != EEXIST) return false;
        *p = '/';
    }
    if (mkdir(tmp, 0700) && errno != EEXIST) return false;
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static bool prepare_workdir(const config_t *cfg) {
    char path[PATH_MAX];
    return make_dir(cfg->workdir) &&
        path_join(path, sizeof(path), cfg->workdir, "corpus") &&
        make_dir(path);
}

static bool sync_dir(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    bool ok = fsync(fd) == 0;
    if (close(fd)) ok = false;
    return ok;
}

static bool marker(const config_t *cfg, const char *name, int status) {
    char path[PATH_MAX];
    if (!path_join(path, sizeof(path), cfg->workdir, name)) return false;
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) return false;
    int n = !strcmp(name, "run-start") ?
        dprintf(fd, "class=ImageIOUserland\nname=ImageIO\ntype=0\n"
               "harness=imageio\ncase_version=%u\nstarted=%lld\n"
               "seed=%" PRIu64 "\ncheckpoint_every=%u\n",
               CASE_VERSION, (long long)time(NULL), cfg->seed,
               cfg->checkpoint_every) :
        dprintf(fd, "ended=%lld\nstatus=%d\n", (long long)time(NULL), status);
    bool ok = n > 0 && fsync(fd) == 0;
    if (close(fd)) ok = false;
    if (ok) ok = sync_dir(cfg->workdir);
    if (!ok) unlink(path);
    return ok;
}

static int create_pending(const config_t *cfg, char *path, size_t cap) {
    char name[80];
    int n = snprintf(name, sizeof(name), "pending-imageio-%ld.case",
                     (long)getpid());
    if (n < 0 || (size_t)n >= sizeof(name) ||
        !path_join(path, cap, cfg->workdir, name)) return -1;
    int fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    if (!sync_dir(cfg->workdir)) { close(fd); unlink(path); return -1; }
    return fd;
}

typedef enum { SAVE_ERROR = -1, SAVE_EXISTS = 0, SAVE_NEW = 1 } save_result_t;

static save_result_t save_case(const config_t *cfg, const image_case_t *tc) {
    char dir[PATH_MAX], path[PATH_MAX], temp[PATH_MAX], name[64];
    if (!path_join(dir, sizeof(dir), cfg->workdir, "corpus")) return SAVE_ERROR;
    int n = snprintf(name, sizeof(name), "%016" PRIx64 ".case", input_hash(tc));
    if (n < 0 || (size_t)n >= sizeof(name) ||
        !path_join(path, sizeof(path), dir, name) ||
        !path_join(temp, sizeof(temp), dir, ".imageio-XXXXXX"))
        return SAVE_ERROR;
    int fd = mkstemp(temp);
    if (fd < 0) return SAVE_ERROR;
    bool ok = write_case(fd, tc, false, true);
    if (close(fd)) ok = false;
    if (!ok) { unlink(temp); return SAVE_ERROR; }
    if (link(temp, path) == 0) {
        unlink(temp);
        return sync_dir(dir) ? SAVE_NEW : SAVE_ERROR;
    }
    int saved_errno = errno;
    unlink(temp);
    if (saved_errno != EEXIST) return SAVE_ERROR;
    image_case_t existing;
    return read_case(path, &existing) && existing.mode == tc->mode &&
        existing.size == tc->size &&
        memcmp(existing.bytes, tc->bytes, tc->size) == 0 ?
        SAVE_EXISTS : SAVE_ERROR;
}

static bool append_case(image_case_t **list, size_t *count, size_t limit,
                        const image_case_t *tc) {
    if (*count >= limit) return false;
    image_case_t *copy = malloc(sizeof(*copy));
    if (!copy) return false;
    *copy = *tc;
    list[(*count)++] = copy;
    return true;
}

static bool retain_corpus_case(const image_case_t *tc) {
    if (corpus_count < MAX_CASES)
        return append_case(corpus, &corpus_count, MAX_CASES, tc);
    /* Reservoir sampling bounds memory while retaining a sample of every
       observed outcome, including those loaded from previous runs. */
    if (rnd((uint32_t)(tracked_count + 1)) < MAX_CASES)
        *corpus[rnd(MAX_CASES)] = *tc;
    return true;
}

/* Feedback is an observation of the current decoder, not an immutable
   property of the input. Reobserve saved cases after OS or codec changes.
   The pending case is made durable first so a startup crash is attributable. */
static bool load_corpus(const config_t *cfg, decoder_t *decoder,
                        int pending_fd) {
    char path[PATH_MAX];
    if (!path_join(path, sizeof(path), cfg->workdir, "corpus")) return false;
    DIR *dir = opendir(path);
    if (!dir) return false;
    bool ok = true;
    struct dirent *ent;
    while (tracked_count < SEEN_SLOTS && !stop_requested) {
        errno = 0;
        ent = readdir(dir);
        if (!ent) {
            if (errno) ok = false;
            break;
        }
        size_t len = strlen(ent->d_name);
        if (len < 6 || strcmp(ent->d_name + len - 5, ".case")) continue;
        char file[PATH_MAX];
        if (!path_join(file, sizeof(file), path, ent->d_name)) continue;
        image_case_t tc;
        if (!read_case(file, &tc)) continue;
        uint64_t ih = input_hash(&tc);
        if (seen_has(input_seen, ih)) continue;
        if (!write_case(pending_fd, &tc, true, true)) {
            ok = false;
            break;
        }
        tc.feedback = observe(decoder, &tc).feedback;
        revalidated_count++;
        if (seen_has(feedback_seen, tc.feedback)) continue;
        if (!retain_corpus_case(&tc) || !seen_add(input_seen, ih) ||
            !seen_add(feedback_seen, tc.feedback)) {
            ok = false;
            break;
        }
        tracked_count++;
    }
    if (closedir(dir)) ok = false;
    return ok;
}

static void release_cases(void) {
    for (size_t i = 0; i < corpus_count; i++) free(corpus[i]);
    for (size_t i = 0; i < seed_count; i++) free(seeds[i]);
    corpus_count = seed_count = 0;
}

static uint32_t png_crc(const uint8_t *data, size_t size) {
    uint32_t crc = UINT32_C(0xffffffff);
    for (size_t i = 0; i < size; i++) {
        crc ^= data[i];
        for (unsigned j = 0; j < 8; j++)
            crc = (crc >> 1) ^ ((crc & 1) ? UINT32_C(0xedb88320) : 0);
    }
    return ~crc;
}

static void put_be32(uint8_t *p, uint32_t value) {
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)value;
}

static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
        ((uint32_t)p[2] << 8) | p[3];
}

static bool png_chunk(image_case_t *tc, const char type[4],
                      const uint8_t *body, uint32_t size) {
    if (size > IMAGEIO_MAX_INPUT - tc->size ||
        12 > IMAGEIO_MAX_INPUT - tc->size - size)
        return false;
    uint8_t *p = tc->bytes + tc->size;
    put_be32(p, size);
    memcpy(p + 4, type, 4);
    if (size) memcpy(p + 8, body, size);
    put_be32(p + 8 + size, png_crc(p + 4, (size_t)size + 4));
    tc->size += size + 12;
    return true;
}

static bool builtin_png(image_case_t *tc) {
    static const uint8_t signature[] =
        {0x89, 'P', 'N', 'G', 13, 10, 26, 10};
    static const uint8_t ihdr[] =
        {0,0,0,1, 0,0,0,1, 8,6,0,0,0};
    /* zlib, one stored DEFLATE block, one transparent RGBA scanline. */
    static const uint8_t idat[] =
        {0x78,0x01, 0x01,0x05,0x00,0xfa,0xff,
         0,0,0,0,0xff, 0x01,0x04,0x01,0x00};
    memcpy(tc->bytes, signature, sizeof(signature));
    tc->size = sizeof(signature);
    return png_chunk(tc, "IHDR", ihdr, sizeof(ihdr)) &&
        png_chunk(tc, "IDAT", idat, sizeof(idat)) &&
        png_chunk(tc, "IEND", NULL, 0);
}

static void put16(uint8_t *p, uint16_t value) {
    p[0] = (uint8_t)value; p[1] = (uint8_t)(value >> 8);
}

static void tiff_entry(uint8_t *p, uint16_t tag, uint16_t kind,
                       uint32_t value) {
    put16(p, tag); put16(p + 2, kind); put32(p + 4, 1); put32(p + 8, value);
}

static void builtin_tiff(image_case_t *tc) {
    uint8_t *p = tc->bytes;
    memset(p, 0, 123);
    p[0] = 'I'; p[1] = 'I'; put16(p + 2, 42); put32(p + 4, 8);
    put16(p + 8, 9);
    tiff_entry(p + 10, 256, 4, 1);   /* width */
    tiff_entry(p + 22, 257, 4, 1);   /* height */
    tiff_entry(p + 34, 258, 3, 8);   /* bits per sample */
    tiff_entry(p + 46, 259, 3, 1);   /* uncompressed */
    tiff_entry(p + 58, 262, 3, 1);   /* black is zero */
    tiff_entry(p + 70, 273, 4, 122); /* strip offset */
    tiff_entry(p + 82, 277, 3, 1);   /* samples per pixel */
    tiff_entry(p + 94, 278, 4, 1);   /* rows per strip */
    tiff_entry(p + 106, 279, 4, 1);  /* strip byte count */
    put32(p + 118, 0); p[122] = 0;
    tc->size = 123;
}

static bool encoded_seed(CFStringRef type) {
    uint8_t pixel[4] = {0x40, 0x90, 0xe0, 0xff};
    CGColorSpaceRef color = CGColorSpaceCreateDeviceRGB();
    CGDataProviderRef provider = CGDataProviderCreateWithData(NULL,
        pixel, sizeof(pixel), NULL);
    CGImageRef image = NULL;
    CFMutableDataRef output = CFDataCreateMutable(kCFAllocatorDefault, 0);
    CGImageDestinationRef destination = NULL;
    bool ok = false;
    if (color && provider)
        image = CGImageCreate(1, 1, 8, 32, 4, color,
            kCGImageAlphaNoneSkipLast | kCGBitmapByteOrder32Big,
            provider, NULL, false, kCGRenderingIntentDefault);
    if (output && image)
        destination = CGImageDestinationCreateWithData(output, type, 1, NULL);
    if (destination) {
        CGImageDestinationAddImage(destination, image, NULL);
        if (CGImageDestinationFinalize(destination)) {
            CFIndex size = CFDataGetLength(output);
            if (size > 0 && size <= IMAGEIO_MAX_INPUT && seed_count < MAX_SEEDS) {
                image_case_t tc = {0};
                tc.mode = 2;
                tc.seed = (uint8_t)seed_count;
                tc.size = (uint32_t)size;
                memcpy(tc.bytes, CFDataGetBytePtr(output), tc.size);
                ok = append_case(seeds, &seed_count, MAX_SEEDS, &tc);
            }
        }
    }
    if (destination) CFRelease(destination);
    if (output) CFRelease(output);
    if (image) CGImageRelease(image);
    if (provider) CGDataProviderRelease(provider);
    if (color) CGColorSpaceRelease(color);
    return ok;
}

static bool builtin_seeds(void) {
    image_case_t tc = {0};
    tc.mode = 2; tc.seed = 0;
    if (!builtin_png(&tc) ||
        !append_case(seeds, &seed_count, MAX_SEEDS, &tc)) return false;
    memset(&tc, 0, sizeof(tc));
    tc.mode = 2; tc.seed = 1;
    builtin_tiff(&tc);
    if (!append_case(seeds, &seed_count, MAX_SEEDS, &tc)) return false;
    static const uint8_t gif[] = {
        'G','I','F','8','9','a', 1,0, 1,0, 0x80,0,0,
        0xff,0xff,0xff, 0,0,0, 0x21,0xf9,4,1,0,0,0,0,
        0x2c,0,0,0,0,1,0,1,0,0, 2,2,0x44,1,0,0x3b
    };
    memset(&tc, 0, sizeof(tc));
    tc.mode = 2; tc.seed = 2; tc.size = sizeof(gif);
    memcpy(tc.bytes, gif, sizeof(gif));
    if (!append_case(seeds, &seed_count, MAX_SEEDS, &tc)) return false;
    if (!encoded_seed(CFSTR("public.jpeg"))) return false;
    /* HEIC encoding is not installed on every host. External HEIC seed files
       remain usable where decoding is available without encoding support. */
    (void)encoded_seed(CFSTR("public.heic"));
    /* Exercise full-image decoding for every format without changing the
       existing thumbnail seed cases or their replay feedback. */
    size_t thumbnail_seed_count = seed_count;
    for (size_t i = 0; i < thumbnail_seed_count; i++) {
        image_case_t full = *seeds[i];
        full.mode = 3;
        full.seed = (uint8_t)seed_count;
        if (!append_case(seeds, &seed_count, MAX_SEEDS, &full)) return false;
    }
    return true;
}

static bool add_seed_file(const char *path) {
    if (seed_count > MAX_SEEDS - 2) return false;
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat st;
    image_case_t tc = {0};
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        st.st_size > 0 && st.st_size <= IMAGEIO_MAX_INPUT;
    if (ok) {
        tc.size = (uint32_t)st.st_size;
        tc.seed = (uint8_t)seed_count;
        tc.mode = 2;
        ok = read_all(fd, tc.bytes, tc.size);
    }
    if (close(fd)) ok = false;
    if (!ok || !append_case(seeds, &seed_count, MAX_SEEDS, &tc))
        return false;
    tc.mode = 3;
    tc.seed = (uint8_t)seed_count;
    return append_case(seeds, &seed_count, MAX_SEEDS, &tc);
}

static void repair_png_crc(image_case_t *tc) {
    if (tc->size < 20 || memcmp(tc->bytes, "\x89PNG\r\n\x1a\n", 8))
        return;
    size_t pos = 8;
    while (pos + 12 <= tc->size) {
        uint32_t n = get_be32(tc->bytes + pos);
        if (n > tc->size - pos - 12) return;
        put_be32(tc->bytes + pos + 8 + n,
                 png_crc(tc->bytes + pos + 4, (size_t)n + 4));
        pos += (size_t)n + 12;
    }
}

static void mutate(image_case_t *tc) {
    unsigned changes = 1 + rnd(4);
    for (unsigned i = 0; i < changes; i++) {
        uint32_t at = rnd(tc->size);
        switch (rnd(6)) {
        case 0:
            tc->bytes[at] ^= (uint8_t)(1U << rnd(8));
            break;
        case 1: {
            static const uint8_t edges[] = {0, 1, 2, 0x7f, 0x80, 0xfe, 0xff};
            tc->bytes[at] = edges[rnd(sizeof(edges))];
            break;
        }
        case 2:
            tc->bytes[at] = (uint8_t)rnd(256);
            break;
        case 3:
            if (tc->size < IMAGEIO_MAX_INPUT) {
                uint32_t n = 1 + rnd(16);
                if (n > IMAGEIO_MAX_INPUT - tc->size)
                    n = IMAGEIO_MAX_INPUT - tc->size;
                memmove(tc->bytes + at + n, tc->bytes + at, tc->size - at);
                for (uint32_t j = 0; j < n; j++)
                    tc->bytes[at + j] = (uint8_t)rnd(256);
                tc->size += n;
            }
            break;
        case 4:
            if (tc->size > 16) {
                uint32_t n = 1 + rnd(16);
                if (n > tc->size - at) n = tc->size - at;
                if (n < tc->size) {
                    memmove(tc->bytes + at, tc->bytes + at + n,
                            tc->size - at - n);
                    tc->size -= n;
                }
            }
            break;
        default: {
            uint32_t src = rnd(tc->size);
            uint32_t n = 1 + rnd(16);
            if (n > tc->size - src) n = tc->size - src;
            if (n > tc->size - at) n = tc->size - at;
            memmove(tc->bytes + at, tc->bytes + src, n);
            break;
        }
        }
    }
    if (rnd(8) != 0) repair_png_crc(tc);
    if (rnd(3) == 0) tc->mode = (uint8_t)rnd(4);
    tc->feedback = 0;
}

static void generate_case(image_case_t *tc, uint64_t index) {
    if (index < seed_count) {
        *tc = *seeds[index];
        return;
    }
    const image_case_t *parent;
    if (corpus_count && rnd(4) != 0)
        parent = corpus[rnd((uint32_t)corpus_count)];
    else
        parent = seeds[rnd((uint32_t)seed_count)];
    *tc = *parent;
    mutate(tc);
}

static uint8_t bucket(uint64_t value) {
    if (!value) return 0;
    uint8_t b = 1;
    while (value > 1 && b < 16) { value >>= 1; b++; }
    return b;
}

static uint8_t type_code(CFStringRef type) {
    if (!type) return 0;
    if (CFEqual(type, CFSTR("public.png"))) return 1;
    if (CFEqual(type, CFSTR("public.jpeg"))) return 2;
    if (CFEqual(type, CFSTR("public.tiff"))) return 3;
    if (CFEqual(type, CFSTR("com.compuserve.gif"))) return 4;
    if (CFEqual(type, CFSTR("public.heic")) ||
        CFEqual(type, CFSTR("public.heif"))) return 5;
    if (CFEqual(type, CFSTR("public.jpeg-2000"))) return 6;
    if (CFEqual(type, CFSTR("com.microsoft.bmp"))) return 7;
    if (CFEqual(type, CFSTR("com.adobe.pdf"))) return 8;
    return 15;
}

static uint64_t property_number(CFDictionaryRef properties, CFStringRef key) {
    if (!properties) return 0;
    CFTypeRef value = CFDictionaryGetValue(properties, key);
    if (!value || CFGetTypeID(value) != CFNumberGetTypeID()) return 0;
    int64_t number = 0;
    return CFNumberGetValue((CFNumberRef)value, kCFNumberSInt64Type, &number) &&
        number > 0 ? (uint64_t)number : 0;
}

static uint8_t color_code(CFDictionaryRef properties) {
    if (!properties) return 0;
    CFTypeRef value = CFDictionaryGetValue(properties, kCGImagePropertyColorModel);
    if (!value || CFGetTypeID(value) != CFStringGetTypeID()) return 0;
    if (CFEqual(value, CFSTR("RGB"))) return 1;
    if (CFEqual(value, CFSTR("Gray"))) return 2;
    if (CFEqual(value, CFSTR("CMYK"))) return 3;
    if (CFEqual(value, CFSTR("Lab"))) return 4;
    return 15;
}

static uint64_t observation_hash(const observation_t *obs,
                                 const image_case_t *tc) {
    const uint8_t fields[] = {
        tc->mode, obs->source, obs->type, obs->count, obs->status,
        obs->index_status, obs->width, obs->height, obs->depth, obs->color,
        obs->alpha, obs->orientation, obs->thumbnail, obs->drawn,
        obs->pixel_bucket
    };
    uint64_t h = UINT64_C(0x29481523560a7e1d);
    for (size_t i = 0; i < sizeof(fields); i++)
        h = mix(h ^ ((uint64_t)fields[i] << ((i % 8) * 8)));
    /* Keep modes 0..2 byte-for-byte compatible with saved feedback. */
    if (tc->mode == 3) h = mix(h ^ obs->full_image);
    return h ? h : 1;
}

static void draw_image(decoder_t *decoder, CGImageRef image,
                       observation_t *obs) {
    CGContextClearRect(decoder->context,
        CGRectMake(0, 0, DRAW_SIZE, DRAW_SIZE));
    CGContextDrawImage(decoder->context,
        CGRectMake(0, 0, DRAW_SIZE, DRAW_SIZE), image);
    obs->drawn = 1;
    uint32_t fingerprint = UINT32_C(2166136261);
    for (size_t i = 0; i < DRAW_SIZE * DRAW_SIZE * 4; i += 257)
        fingerprint = (fingerprint ^ decoder->pixels[i]) *
            UINT32_C(16777619);
    obs->pixel_bucket = (uint8_t)fingerprint;
}

static bool decoder_init(decoder_t *decoder) {
    memset(decoder, 0, sizeof(*decoder));
    const void *source_keys[] = {kCGImageSourceShouldCache};
    const void *source_values[] = {kCFBooleanFalse};
    decoder->source_options = CFDictionaryCreate(kCFAllocatorDefault,
        source_keys, source_values, 1, &kCFTypeDictionaryKeyCallBacks,
        &kCFTypeDictionaryValueCallBacks);
    int max_size = DRAW_SIZE;
    CFNumberRef maximum = CFNumberCreate(kCFAllocatorDefault,
        kCFNumberIntType, &max_size);
    const void *thumb_keys[] = {
        kCGImageSourceCreateThumbnailFromImageAlways,
        kCGImageSourceThumbnailMaxPixelSize,
        kCGImageSourceShouldCacheImmediately
    };
    const void *thumb_values[] = {kCFBooleanTrue, maximum, kCFBooleanTrue};
    if (maximum) decoder->thumbnail_options = CFDictionaryCreate(
        kCFAllocatorDefault, thumb_keys, thumb_values, 3,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (maximum) CFRelease(maximum);
    decoder->color_space = CGColorSpaceCreateDeviceRGB();
    decoder->pixels = calloc(DRAW_SIZE * DRAW_SIZE, 4);
    if (decoder->pixels && decoder->color_space)
        decoder->context = CGBitmapContextCreate(decoder->pixels, DRAW_SIZE,
            DRAW_SIZE, 8, DRAW_SIZE * 4, decoder->color_space,
            kCGImageAlphaPremultipliedLast | kCGBitmapByteOrder32Big);
    return decoder->source_options && decoder->thumbnail_options &&
        decoder->context;
}

static void decoder_release(decoder_t *decoder) {
    if (decoder->context) CGContextRelease(decoder->context);
    if (decoder->color_space) CGColorSpaceRelease(decoder->color_space);
    if (decoder->source_options) CFRelease(decoder->source_options);
    if (decoder->thumbnail_options) CFRelease(decoder->thumbnail_options);
    free(decoder->pixels);
}

static observation_t observe(decoder_t *decoder, const image_case_t *tc) {
    observation_t obs = {0};
    CFDataRef data = CFDataCreateWithBytesNoCopy(kCFAllocatorDefault,
        tc->bytes, tc->size, kCFAllocatorNull);
    if (!data) { obs.feedback = observation_hash(&obs, tc); return obs; }
    CGImageSourceRef source = CGImageSourceCreateWithData(data,
        decoder->source_options);
    CFRelease(data);
    if (!source) { obs.feedback = observation_hash(&obs, tc); return obs; }
    obs.source = 1;
    obs.type = type_code(CGImageSourceGetType(source));
    size_t count = CGImageSourceGetCount(source);
    obs.count = bucket(count);
    obs.status = (uint8_t)((int)CGImageSourceGetStatus(source) & 0xff);
    uint64_t width = 0, height = 0;
    if (count) {
        obs.index_status = (uint8_t)((int)CGImageSourceGetStatusAtIndex(
            source, 0) & 0xff);
        CFDictionaryRef properties = CGImageSourceCopyPropertiesAtIndex(
            source, 0, NULL);
        if (properties) {
            width = property_number(properties, kCGImagePropertyPixelWidth);
            height = property_number(properties, kCGImagePropertyPixelHeight);
            obs.depth = bucket(property_number(properties, kCGImagePropertyDepth));
            obs.color = color_code(properties);
            obs.orientation = (uint8_t)property_number(
                properties, kCGImagePropertyOrientation);
            CFTypeRef alpha = CFDictionaryGetValue(properties,
                kCGImagePropertyHasAlpha);
            obs.alpha = alpha == kCFBooleanTrue ? 2 :
                alpha == kCFBooleanFalse ? 1 : 0;
            CFRelease(properties);
        }
        obs.width = bucket(width);
        obs.height = bucket(height);
    }
    if (tc->mode >= 1 && tc->mode <= 2 && count && width && height &&
        width <= MAX_DECLARED_DIM && height <= MAX_DECLARED_DIM &&
        width * height <= MAX_DECLARED_PIXELS) {
        CGImageRef image = CGImageSourceCreateThumbnailAtIndex(source, 0,
            decoder->thumbnail_options);
        if (image) {
            size_t tw = CGImageGetWidth(image), th = CGImageGetHeight(image);
            if (tw > 0 && th > 0 && tw <= DRAW_SIZE && th <= DRAW_SIZE) {
                obs.thumbnail = 1;
                if (tc->mode == 2) {
                    draw_image(decoder, image, &obs);
                }
            }
            CGImageRelease(image);
        }
    }
    if (tc->mode == 3 && count && width && height &&
        width <= MAX_FULL_DIM && height <= MAX_FULL_DIM &&
        width * height <= MAX_FULL_PIXELS) {
        CGImageRef image = CGImageSourceCreateImageAtIndex(source, 0,
            decoder->source_options);
        if (image) {
            /* Creation and bounded drawing are separate feedback signals. */
            obs.full_image = 1;
            size_t iw = CGImageGetWidth(image), ih = CGImageGetHeight(image);
            if (iw && ih && iw <= MAX_FULL_DIM && ih <= MAX_FULL_DIM &&
                iw * ih <= MAX_FULL_PIXELS)
                draw_image(decoder, image, &obs);
            CGImageRelease(image);
        }
    }
    CFRelease(source);
    obs.feedback = observation_hash(&obs, tc);
    return obs;
}

static bool parse_u64(const char *text, uint64_t *value) {
    if (!text || !*text || *text == '-') return false;
    char *end;
    errno = 0;
    unsigned long long n = strtoull(text, &end, 10);
    if (errno || *end) return false;
    *value = (uint64_t)n;
    return true;
}

static uint64_t elapsed_ms(const struct timespec *start) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    time_t sec = now.tv_sec - start->tv_sec;
    long ns = now.tv_nsec - start->tv_nsec;
    if (ns < 0) { sec--; ns += 1000000000L; }
    return sec > 0 ? (uint64_t)sec * 1000 + (uint64_t)ns / 1000000 :
        (uint64_t)ns / 1000000;
}

static void usage(FILE *stream) {
    fputs("Usage:\n"
          "  odyssey-imageio fuzz [--duration SEC] [--iterations N] [--workdir DIR]\n"
          "      [--seed N] [--seed-file FILE ...] [--checkpoint-every N]\n"
          "  odyssey-imageio replay --case FILE [--workdir DIR]\n"
          "  odyssey-imageio selftest\n"
          "PNG, TIFF, GIF and JPEG seeds are included; HEIC is attempted.\n"
          "Mode 3 performs bounded full-image decoding and drawing.\n"
          "Seed files\n"
          "must be regular files of 1..16384 bytes. A pending image case is\n"
          "written before every decode; fsync occurs every N cases (default 1).\n"
          "Replay gets a unique default workdir. Explicit workdirs must be fresh.\n"
          "Copy a prior corpus into a fresh fuzz workdir to continue it.\n",
          stream);
}

static int selftest(void) {
    if (!builtin_seeds()) { release_cases(); return 1; }
    decoder_t decoder;
    if (!decoder_init(&decoder)) {
        decoder_release(&decoder); release_cases(); return 1;
    }
    int status = 0;
    for (size_t i = 0; i < seed_count; i++) {
        observation_t obs = observe(&decoder, seeds[i]);
        printf("seed=%zu mode=%u type=%u source=%u thumbnail=%u "
               "full_image=%u drawn=%u\n", i, seeds[i]->mode, obs.type,
               obs.source, obs.thumbnail, obs.full_image, obs.drawn);
        if (!obs.source || !obs.type ||
            (seeds[i]->mode == 3 ? !obs.full_image : !obs.thumbnail) ||
            !obs.drawn)
            status = 1;
    }
    char scratch[] = "/tmp/odyssey-imageio-selftest.XXXXXX";
    if (!mkdtemp(scratch)) status = 1;
    else {
        char fifo[PATH_MAX];
        if (!path_join(fifo, sizeof(fifo), scratch, "blocked.case") ||
            mkfifo(fifo, 0600)) status = 1;
        else {
            image_case_t candidate;
            if (read_case(fifo, &candidate)) status = 1;
            size_t saved_seed_count = seed_count;
            if (add_seed_file(fifo) || seed_count != saved_seed_count) status = 1;
            if (unlink(fifo)) status = 1;
        }
        if (rmdir(scratch)) status = 1;
    }
    decoder_release(&decoder);
    release_cases();
    return status;
}

int main(int argc, char **argv) {
    if (argc < 2) { usage(stderr); return 2; }
    if (!strcmp(argv[1], "selftest")) return argc == 2 ? selftest() : 2;
    bool fuzz = !strcmp(argv[1], "fuzz");
    if (!fuzz && strcmp(argv[1], "replay")) { usage(stderr); return 2; }
    config_t cfg = {0};
    snprintf(cfg.workdir, sizeof(cfg.workdir), "%s",
             fuzz ? "runs/imageio" : "runs/imageio-replay");
    cfg.duration = fuzz ? 60 : 0;
    cfg.seed = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32);
    cfg.checkpoint_every = 1;
    const char *case_path = NULL;
    const char *seed_files[MAX_SEEDS] = {0};
    size_t seed_file_count = 0;
    bool duration_set = false, iterations_set = false, workdir_set = false;
    static const struct option options[] = {
        {"duration", required_argument, NULL, 'd'},
        {"iterations", required_argument, NULL, 'i'},
        {"workdir", required_argument, NULL, 'w'},
        {"seed", required_argument, NULL, 's'},
        {"seed-file", required_argument, NULL, 'f'},
        {"checkpoint-every", required_argument, NULL, 'p'},
        {"case", required_argument, NULL, 'c'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0}
    };
    optind = 2;
    int opt;
    while ((opt = getopt_long(argc, argv, "", options, NULL)) != -1) {
        uint64_t value;
        switch (opt) {
        case 'd':
            if (!fuzz || !parse_u64(optarg, &value) || value > 3600) {
                usage(stderr); return 2;
            }
            cfg.duration = value; duration_set = true; break;
        case 'i':
            if (!fuzz || !parse_u64(optarg, &value) || value > 100000000) {
                usage(stderr); return 2;
            }
            cfg.iterations = value; iterations_set = true; break;
        case 's':
            if (!fuzz || !parse_u64(optarg, &value)) { usage(stderr); return 2; }
            cfg.seed = value; break;
        case 'w':
            if (strlen(optarg) >= sizeof(cfg.workdir) - 128) {
                fprintf(stderr, "workdir path is too long\n"); return 2;
            }
            snprintf(cfg.workdir, sizeof(cfg.workdir), "%s", optarg);
            workdir_set = true; break;
        case 'f':
            /* Up to five built-in formats occupy two modes each; each
               external file also contributes two intact seeds. */
            if (!fuzz || seed_file_count >= (MAX_SEEDS - 10) / 2) {
                usage(stderr); return 2;
            }
            seed_files[seed_file_count++] = optarg; break;
        case 'p':
            if (!fuzz || !parse_u64(optarg, &value) ||
                value < 1 || value > 4096) { usage(stderr); return 2; }
            cfg.checkpoint_every = (uint32_t)value; break;
        case 'c': case_path = optarg; break;
        case 'h': usage(stdout); return 0;
        default: usage(stderr); return 2;
        }
    }
    if (optind != argc || (fuzz && case_path) ||
        (!fuzz && !case_path)) { usage(stderr); return 2; }
    if (!fuzz && !workdir_set) {
        if (!make_dir("runs") ||
            snprintf(cfg.workdir, sizeof(cfg.workdir),
                     "runs/imageio-replay-XXXXXX") >=
                (int)sizeof(cfg.workdir) ||
            !mkdtemp(cfg.workdir)) {
            perror("replay workdir"); return 1;
        }
    }
    if (fuzz && iterations_set && !duration_set) cfg.duration = 0;
    if (fuzz && !cfg.duration && !cfg.iterations) {
        fprintf(stderr, "provide a positive duration or iteration limit\n");
        return 2;
    }
    if (fuzz && !builtin_seeds()) {
        fprintf(stderr, "could not initialize built-in seeds\n");
        release_cases(); return 1;
    }
    for (size_t i = 0; i < seed_file_count; i++) {
        if (!add_seed_file(seed_files[i])) {
            fprintf(stderr, "invalid seed file: %s\n", seed_files[i]);
            release_cases(); return 1;
        }
    }
    if (!prepare_workdir(&cfg)) {
        perror("workdir"); release_cases(); return 1;
    }
    decoder_t decoder;
    if (!decoder_init(&decoder)) {
        fprintf(stderr, "could not initialize ImageIO decoder\n");
        decoder_release(&decoder); release_cases(); return 1;
    }
    if (!marker(&cfg, "run-start", 0)) {
        fprintf(stderr, "cannot create run-start; use a fresh workdir\n");
        decoder_release(&decoder); release_cases(); return 1;
    }
    char pending[PATH_MAX];
    int pending_fd = create_pending(&cfg, pending, sizeof(pending));
    if (pending_fd < 0) {
        perror("pending case");
        (void)marker(&cfg, "run-end", 1);
        decoder_release(&decoder); release_cases(); return 1;
    }
    if (!fuzz) {
        fprintf(stderr, "replay_workdir=%s\n", cfg.workdir);
        image_case_t tc;
        int status = 0;
        if (!read_case(case_path, &tc) ||
            !write_case(pending_fd, &tc, true, true)) {
            fprintf(stderr, "invalid case or pending write failed: %s\n", case_path);
            status = 1;
        } else {
            observation_t obs = observe(&decoder, &tc);
            printf("feedback=%016" PRIx64 " mode=%u type=%u source=%u "
                   "count_bucket=%u status=%u index_status=%u "
                   "width_bucket=%u height_bucket=%u depth_bucket=%u "
                   "color=%u alpha=%u orientation=%u thumbnail=%u full_image=%u "
                   "drawn=%u pixel_bucket=%u expected_feedback=%016" PRIx64
                   " match=%s\n",
                   obs.feedback, tc.mode, obs.type, obs.source, obs.count,
                   obs.status, obs.index_status, obs.width, obs.height,
                   obs.depth, obs.color, obs.alpha, obs.orientation,
                   obs.thumbnail, obs.full_image, obs.drawn, obs.pixel_bucket,
                   tc.feedback,
                   tc.feedback ? (tc.feedback == obs.feedback ? "yes" : "no") :
                                 "not_recorded");
        }
        if (close(pending_fd)) status = 1;
        decoder_release(&decoder); release_cases();
        if (!marker(&cfg, "run-end", status)) {
            fprintf(stderr, "could not create run-end\n");
            status = 1;
        }
        return status;
    }
    struct sigaction sa = {0};
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    rng_state = cfg.seed;
    if (!load_corpus(&cfg, &decoder, pending_fd)) {
        fprintf(stderr, "could not load and revalidate image corpus\n");
        (void)close(pending_fd);
        decoder_release(&decoder); release_cases();
        (void)marker(&cfg, "run-end", 1);
        return 1;
    }
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    uint64_t executions = 0, discoveries = 0, recognized = 0;
    uint64_t thumbnails = 0, rendered = 0, sources = 0;
    int status = 0;
    while (!stop_requested &&
           (!cfg.iterations || executions < cfg.iterations) &&
           (!cfg.duration || elapsed_ms(&start) < cfg.duration * 1000)) {
        image_case_t tc;
        generate_case(&tc, executions);
        bool durable = (executions % cfg.checkpoint_every) == 0;
        if (!write_case(pending_fd, &tc, true, durable)) {
            perror("pending case"); status = 1; break;
        }
        observation_t obs = observe(&decoder, &tc);
        tc.feedback = obs.feedback;
        executions++;
        sources += obs.source;
        recognized += obs.type != 0;
        thumbnails += obs.thumbnail;
        rendered += obs.drawn;
        /* A full open-addressed table has no empty slot; probing for every
           subsequent miss would otherwise cost SEEN_SLOTS operations. */
        if (tracked_count == SEEN_SLOTS) continue;
        if (seen_has(feedback_seen, tc.feedback)) continue;
        uint64_t ih = input_hash(&tc);
        if (seen_has(input_seen, ih)) continue;
        save_result_t saved = save_case(&cfg, &tc);
        if (saved == SAVE_ERROR) {
            fprintf(stderr, "could not save image corpus case\n");
            status = 1; break;
        }
        if (!seen_add(feedback_seen, tc.feedback) ||
            !seen_add(input_seen, ih)) {
            fprintf(stderr, "image feedback table is inconsistent\n");
            status = 1; break;
        }
        if (!retain_corpus_case(&tc)) {
            fprintf(stderr, "could not retain image corpus case\n");
            status = 1; break;
        }
        tracked_count++;
        if (saved == SAVE_NEW) {
            discoveries++;
        }
    }
    uint64_t ms = elapsed_ms(&start);
    printf("executions=%" PRIu64 " discoveries=%" PRIu64
           " sources=%" PRIu64 " recognized=%" PRIu64
           " thumbnails=%" PRIu64 " rendered=%" PRIu64
           " corpus=%zu tracked_feedback=%zu revalidated=%zu"
           " feedback_table_full=%u elapsed_ms=%" PRIu64
           " calls_per_second=%.1f seed=%" PRIu64
           " checkpoint_every=%u\n",
           executions, discoveries, sources, recognized, thumbnails,
           rendered, corpus_count, tracked_count, revalidated_count,
           tracked_count == SEEN_SLOTS ? 1U : 0U, ms,
           ms ? (double)executions * 1000.0 / (double)ms : 0.0,
           cfg.seed, cfg.checkpoint_every);
    if (fsync(pending_fd)) status = 1;
    if (close(pending_fd)) status = 1;
    decoder_release(&decoder);
    release_cases();
    if (!marker(&cfg, "run-end", status)) {
        fprintf(stderr, "could not create run-end\n"); status = 1;
    }
    return status;
}
