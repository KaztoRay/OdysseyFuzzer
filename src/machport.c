#define _DARWIN_C_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <limits.h>
#include <mach/mach.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Every destination is a receive right allocated in this process. */
#define CASE_MAGIC UINT32_C(0x4f445950)
#define CASE_VERSION_V1 1U
#define CASE_VERSION_V2 2U
#define CASE_VERSION CASE_VERSION_V2
#define V2_HASH_DOMAIN UINT64_C(0x6d616368706f7274)
#define MAX_STEPS 24U
#define MAX_SLOTS 8U
#define MAX_CASES 32768U
#define SEEN_SLOTS 262144U
/* Ten zero-state features, 134 individual result bits, and bounded pairs:
   sent x received, message traits x received, and lifecycle x refs. */
#define MAX_FEEDBACK_FEATURES (10U + 134U + 12U * 12U + 19U * 12U + 6U * 16U)
#define MAX_INLINE 96U
#define MAX_OOL 64U
#define RECEIVE_BYTES 512U
#define MAX_CHECKPOINT_EVERY 1024U

_Static_assert(MAX_FEEDBACK_FEATURES < SEEN_SLOTS,
               "bounded features must fit the seen table");

/* v2 SEND option bits. No receive right leaves this task. */
#define SEND_MODE_MASK 3U
#define SEND_MODE_INLINE 0U
#define SEND_MODE_OOL 1U
#define SEND_MODE_PORT 2U
#define SEND_MODE_OOL_PORTS 3U
#define SEND_DEST_MAKE_SEND 4U
#define SEND_DESC_COPY_SEND 8U
#define SEND_TWO_OOL_PORTS 16U
#define SEND_OPTION_MASK 31U

#define TRAIT_SEND_PORT (1U << 11)
#define TRAIT_SEND_OOL_PORTS (1U << 12)
#define TRAIT_SEND_TWO_PORTS (1U << 13)
#define TRAIT_DESC_MAKE_SEND (1U << 14)
#define TRAIT_DESC_COPY_SEND (1U << 15)
#define TRAIT_RECEIVE_PORT (1U << 16)
#define TRAIT_RECEIVE_OOL_PORTS (1U << 17)
#define TRAIT_RECEIVE_TWO_PORTS (1U << 18)

enum {
    ACT_ALLOCATE, ACT_INSERT_SEND, ACT_SEND, ACT_RECEIVE,
    ACT_SET_QLIMIT, ACT_GET_REFS, ACT_DEALLOCATE_SEND,
    ACT_DESTROY, ACT_RECREATE, ACT_COUNT
};

enum {
    ERR_INVALID_NAME = 1U << 0, ERR_INVALID_RIGHT = 1U << 1,
    ERR_SEND_DEST = 1U << 2, ERR_SEND_RIGHT = 1U << 3,
    ERR_SEND_FORMAT = 1U << 4, ERR_SEND_TIMEOUT = 1U << 5,
    ERR_RCV_TIMEOUT = 1U << 6, ERR_RCV_LARGE = 1U << 7,
    ERR_RESOURCE = 1U << 8, ERR_OTHER = 1U << 9
};

enum {
    LIFE_DEALLOCATED_SEND = 1U << 0,
    LIFE_DESTROYED = 1U << 1,
    LIFE_RECREATED = 1U << 2,
    LIFE_SKIPPED_OCCUPIED = 1U << 3,
    LIFE_SKIPPED_EMPTY = 1U << 4,
    LIFE_REFS_ZERO = 1U << 5
};

typedef struct {
    uint8_t action, target, other, option;
    uint32_t value;
} step_t;

typedef struct {
    uint32_t allocated, inserted, sent, received, qlimit;
    uint32_t refs, lifecycle, errors, errors_by_action, message_traits;
} result_t;

typedef struct {
    uint32_t magic, version, step_count, reserved;
    uint64_t feedback;
    step_t steps[MAX_STEPS];
    result_t result;
} machport_case_t;

_Static_assert(sizeof(step_t) == 8, "step format changed");
_Static_assert(offsetof(machport_case_t, result) == 216, "result offset changed");
_Static_assert(sizeof(machport_case_t) == 256, "case format changed");

typedef struct {
    char workdir[PATH_MAX];
    char seed_corpus[PATH_MAX];
    uint64_t duration, iterations, seed;
    uint32_t checkpoint_every;
    bool ool_ports;
} config_t;

typedef struct {
    mach_port_t name;
    uint8_t send_refs;
    bool live;
} port_slot_t;

typedef struct {
    mach_port_t task;
    port_slot_t slots[MAX_SLOTS];
} port_state_t;

typedef struct {
    mach_msg_header_t header;
    uint8_t bytes[MAX_INLINE];
} inline_message_t;

typedef struct {
    mach_msg_header_t header;
    mach_msg_body_t body;
    mach_msg_ool_descriptor_t ool;
    uint8_t bytes[MAX_INLINE];
} complex_message_t;

/* The descriptor in this message is 12 or 16 bytes on LP64. Keep the
   serialized descriptor and inline bytes adjacent, without union padding. */
typedef struct {
    mach_msg_header_t header;
    mach_msg_body_t body;
    uint8_t bytes[sizeof(mach_msg_ool_ports_descriptor_t) + MAX_INLINE];
} v2_complex_message_t;

typedef union {
    mach_msg_header_t header;
    uint8_t bytes[RECEIVE_BYTES];
} receive_message_t;

_Static_assert(offsetof(inline_message_t, bytes) == sizeof(mach_msg_header_t),
               "inline message has unexpected padding");
_Static_assert(offsetof(complex_message_t, body) == sizeof(mach_msg_header_t),
               "complex message body is not adjacent to its header");
_Static_assert(offsetof(complex_message_t, ool) ==
               sizeof(mach_msg_header_t) + sizeof(mach_msg_body_t),
               "OOL descriptor has unexpected padding");
_Static_assert(offsetof(complex_message_t, bytes) ==
               sizeof(mach_msg_header_t) + sizeof(mach_msg_body_t) +
               sizeof(mach_msg_ool_descriptor_t),
               "complex message payload has unexpected padding");
_Static_assert(offsetof(v2_complex_message_t, bytes) ==
               sizeof(mach_msg_header_t) + sizeof(mach_msg_body_t),
               "v2 descriptor is not adjacent to message body");
_Static_assert(sizeof(mach_msg_port_descriptor_t) <=
               sizeof(mach_msg_ool_ports_descriptor_t),
               "port descriptor exceeds v2 descriptor capacity");
_Static_assert(sizeof(mach_msg_port_descriptor_t) == 12,
               "unexpected user port descriptor size");
#if defined(__LP64__)
_Static_assert(sizeof(mach_msg_ool_ports_descriptor_t) == 16,
               "unexpected LP64 OOL ports descriptor size");
#else
_Static_assert(sizeof(mach_msg_ool_ports_descriptor_t) == 12,
               "unexpected ILP32 OOL ports descriptor size");
#endif

static volatile sig_atomic_t stop_requested;
static uint64_t rng_state;
static machport_case_t *corpus[MAX_CASES];
static size_t corpus_count;
static uint64_t input_seen[SEEN_SLOTS];
static uint64_t feedback_seen[SEEN_SLOTS];
static uint64_t feature_seen[SEEN_SLOTS];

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

static uint64_t input_hash(const machport_case_t *tc) {
    uint64_t h = mix(tc->step_count);
    if (tc->version == CASE_VERSION_V2) h = mix(h ^ V2_HASH_DOMAIN);
    for (uint32_t i = 0; i < tc->step_count; i++) {
        const step_t *s = &tc->steps[i];
        uint64_t packed = (uint64_t)s->action | ((uint64_t)s->target << 8) |
            ((uint64_t)s->other << 16) | ((uint64_t)s->option << 24) |
            ((uint64_t)s->value << 32);
        h = mix(h ^ packed);
    }
    return h ? h : 1;
}

static bool same_input(const machport_case_t *a, const machport_case_t *b) {
    return a->version == b->version && a->step_count == b->step_count &&
        memcmp(a->steps, b->steps, a->step_count * sizeof(step_t)) == 0;
}

static uint64_t feedback_hash(const machport_case_t *tc) {
    const result_t *r = &tc->result;
    uint64_t h = UINT64_C(0x9ac5a52ed52b2471);
    if (tc->version == CASE_VERSION_V2) h = mix(h ^ V2_HASH_DOMAIN);
    const uint32_t fields[] = {
        r->allocated, r->inserted, r->sent, r->received, r->qlimit,
        r->refs, r->lifecycle, r->errors, r->errors_by_action,
        r->message_traits
    };
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
        h = mix(h ^ fields[i]);
    return h ? h : 1;
}

static uint64_t feedback_feature_key(const machport_case_t *tc, uint64_t id) {
    uint64_t domain = tc->version == CASE_VERSION_V2 ? V2_HASH_DOMAIN : 0;
    return mix(UINT64_C(0x8ea046c2d91b753f) ^ domain ^ id);
}

static size_t append_bit_pairs(const machport_case_t *tc,
                               uint64_t out[MAX_FEEDBACK_FEATURES], size_t n,
                               uint64_t base, uint32_t left, unsigned left_bits,
                               uint32_t right, unsigned right_bits) {
    for (unsigned i = 0; i < left_bits; i++) {
        if (!(left & (UINT32_C(1) << i))) continue;
        for (unsigned j = 0; j < right_bits; j++) {
            if (right & (UINT32_C(1) << j))
                out[n++] = feedback_feature_key(tc,
                    base + (uint64_t)i * right_bits + j);
        }
    }
    return n;
}

static size_t feedback_features(const machport_case_t *tc,
                                uint64_t out[MAX_FEEDBACK_FEATURES]) {
    const result_t *r = &tc->result;
    const uint32_t fields[] = {
        r->allocated, r->inserted, r->sent, r->received, r->qlimit,
        r->refs, r->lifecycle, r->errors, r->errors_by_action,
        r->message_traits
    };
    const unsigned widths[] = {8, 8, 12, 12, 16, 16, 6, 10, 27, 19};
    _Static_assert(sizeof(fields) / sizeof(fields[0]) ==
                   sizeof(widths) / sizeof(widths[0]),
                   "feedback field widths must stay aligned");
    size_t n = 0;
    uint64_t id = 1;
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        if (!fields[i]) out[n++] = feedback_feature_key(tc, id);
        id++;
        for (unsigned bit = 0; bit < widths[i]; bit++, id++) {
            if (fields[i] & (UINT32_C(1) << bit))
                out[n++] = feedback_feature_key(tc, id);
        }
    }
    n = append_bit_pairs(tc, out, n, id, r->sent, 12,
                         r->received, 12);
    id += 12U * 12U;
    n = append_bit_pairs(tc, out, n, id, r->message_traits, 19,
                         r->received, 12);
    id += 19U * 12U;
    n = append_bit_pairs(tc, out, n, id, r->lifecycle, 6,
                         r->refs, 16);
    return n;
}

static bool has_new_feature(const machport_case_t *tc) {
    uint64_t features[MAX_FEEDBACK_FEATURES];
    size_t n = feedback_features(tc, features);
    for (size_t i = 0; i < n; i++)
        if (!seen_has(feature_seen, features[i])) return true;
    return false;
}

static bool mark_features(const machport_case_t *tc) {
    uint64_t features[MAX_FEEDBACK_FEATURES];
    size_t n = feedback_features(tc, features);
    for (size_t i = 0; i < n; i++) {
        if (!seen_add(feature_seen, features[i]) &&
            !seen_has(feature_seen, features[i])) return false;
    }
    return true;
}

static bool path_join(char *out, size_t cap, const char *dir, const char *name) {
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
        path_join(path, sizeof(path), cfg->workdir, "corpus") && make_dir(path);
}

static bool valid_case(const machport_case_t *tc) {
    if (tc->magic != CASE_MAGIC ||
        (tc->version != CASE_VERSION_V1 && tc->version != CASE_VERSION_V2) ||
        tc->reserved != 0 || !tc->step_count || tc->step_count > MAX_STEPS)
        return false;
    for (uint32_t i = 0; i < tc->step_count; i++) {
        if (tc->steps[i].action >= ACT_COUNT) return false;
        if (tc->version == CASE_VERSION_V2 &&
            tc->steps[i].action == ACT_SEND &&
            (tc->steps[i].option & ~SEND_OPTION_MASK)) return false;
    }
    for (uint32_t i = tc->step_count; i < MAX_STEPS; i++) {
        static const step_t zero = {0};
        if (memcmp(&tc->steps[i], &zero, sizeof(zero))) return false;
    }
    return true;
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

static bool read_case(const char *path, machport_case_t *tc) {
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat st;
    bool ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
        st.st_size == (off_t)sizeof(*tc);
    if (ok) ok = read_exact(fd, tc, sizeof(*tc));
    if (ok) {
        struct stat after;
        ok = fstat(fd, &after) == 0 && S_ISREG(after.st_mode) &&
            after.st_size == st.st_size;
    }
    if (close(fd)) ok = false;
    return ok && valid_case(tc);
}

static bool valid_saved_result(const machport_case_t *tc) {
    const result_t *r = &tc->result;
    const uint32_t fields[] = {
        r->allocated, r->inserted, r->sent, r->received, r->qlimit,
        r->refs, r->lifecycle, r->errors, r->errors_by_action,
        r->message_traits
    };
    const uint32_t masks[] = {
        0xffU, 0xffU, 0xfffU, 0xfffU, 0xffffU,
        0xffffU, 0x3fU, 0x3ffU, 0x7ffffffU,
        tc->version == CASE_VERSION_V2 ? 0x7ffffU : 0x7ffU
    };
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
        if (fields[i] & ~masks[i]) return false;
    return tc->feedback == feedback_hash(tc);
}

static bool write_all(int fd, const void *data, size_t len) {
    const uint8_t *p = data;
    while (len) {
        ssize_t n = write(fd, p, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        p += n; len -= (size_t)n;
    }
    return true;
}

static int create_pending(const config_t *cfg, char *path, size_t cap) {
    char name[80];
    int n = snprintf(name, sizeof(name), "pending-machport-%ld.case", (long)getpid());
    if (n < 0 || (size_t)n >= sizeof(name) ||
        !path_join(path, cap, cfg->workdir, name)) return -1;
    int fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return -1;
    int dirfd = open(cfg->workdir, O_RDONLY);
    bool ok = dirfd >= 0 && fsync(dirfd) == 0;
    if (dirfd >= 0 && close(dirfd)) ok = false;
    if (!ok) { close(fd); unlink(path); return -1; }
    return fd;
}

static bool write_pending(int fd, const machport_case_t *tc, bool sync) {
    const uint8_t *p = (const uint8_t *)tc;
    size_t left = sizeof(*tc);
    off_t off = 0;
    while (left) {
        ssize_t n = pwrite(fd, p, left, off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        p += n; left -= (size_t)n; off += n;
    }
    return !sync || fsync(fd) == 0;
}

static bool write_run_marker(const config_t *cfg, const char *name, int status) {
    char path[PATH_MAX];
    if (!path_join(path, sizeof(path), cfg->workdir, name)) return false;
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return false;
    int n = !strcmp(name, "run-start") ?
        dprintf(fd, "class=MachPortUserAPI\nname=machport\ntype=0\n"
                "started=%lld\nseed=%" PRIu64 "\ncheckpoint_every=%u\n"
                "ool_ports=%s\n",
                (long long)time(NULL), cfg->seed, cfg->checkpoint_every,
                cfg->ool_ports ? "on" : "off") :
        dprintf(fd, "ended=%lld\nstatus=%d\n", (long long)time(NULL), status);
    bool ok = n > 0 && fsync(fd) == 0;
    if (close(fd)) ok = false;
    if (ok) {
        int dirfd = open(cfg->workdir, O_RDONLY);
        if (dirfd < 0) ok = false;
        else { ok = fsync(dirfd) == 0; if (close(dirfd)) ok = false; }
    }
    if (!ok) unlink(path);
    return ok;
}

typedef enum { SAVE_ERROR = -1, SAVE_EXISTS = 0, SAVE_NEW = 1 } save_status_t;

static save_status_t save_case(const config_t *cfg, const machport_case_t *tc) {
    char dir[PATH_MAX], path[PATH_MAX], temporary[PATH_MAX], name[64];
    if (!path_join(dir, sizeof(dir), cfg->workdir, "corpus")) return SAVE_ERROR;
    int n = snprintf(name, sizeof(name), "%016" PRIx64 ".case", input_hash(tc));
    if (n < 0 || (size_t)n >= sizeof(name) ||
        !path_join(path, sizeof(path), dir, name) ||
        !path_join(temporary, sizeof(temporary), dir, ".machport-XXXXXX"))
        return SAVE_ERROR;
    int fd = mkstemp(temporary);
    if (fd < 0) return SAVE_ERROR;
    bool ok = write_all(fd, tc, sizeof(*tc)) && fsync(fd) == 0;
    if (close(fd)) ok = false;
    if (!ok) { unlink(temporary); return SAVE_ERROR; }
    if (link(temporary, path) == 0) {
        if (unlink(temporary)) return SAVE_ERROR;
        int dirfd = open(dir, O_RDONLY);
        if (dirfd < 0) return SAVE_ERROR;
        ok = fsync(dirfd) == 0;
        if (close(dirfd)) ok = false;
        return ok ? SAVE_NEW : SAVE_ERROR;
    }
    int link_error = errno;
    unlink(temporary);
    if (link_error != EEXIST) return SAVE_ERROR;
    struct stat st;
    machport_case_t old;
    return lstat(path, &st) == 0 && S_ISREG(st.st_mode) &&
        read_case(path, &old) && valid_saved_result(&old) &&
        same_input(&old, tc) && old.feedback == tc->feedback &&
        memcmp(&old.result, &tc->result, sizeof(tc->result)) == 0 ?
        SAVE_EXISTS : SAVE_ERROR;
}

static bool append_case(const machport_case_t *tc) {
    if (corpus_count >= MAX_CASES) return false;
    machport_case_t *copy = malloc(sizeof(*copy));
    if (!copy) return false;
    *copy = *tc;
    corpus[corpus_count++] = copy;
    return true;
}

static int compare_dirent_names(const void *left, const void *right) {
    const struct dirent *a = *(const struct dirent *const *)left;
    const struct dirent *b = *(const struct dirent *const *)right;
    return strcmp(a->d_name, b->d_name);
}

static bool load_corpus_directory(const char *directory) {
    struct dirent **entries = NULL;
    int count = scandir(directory, &entries, NULL, NULL);
    if (count < 0) return false;
    bool ok = true;
    if (count > 1)
        qsort(entries, (size_t)count, sizeof(*entries), compare_dirent_names);
    for (int i = 0; i < count && corpus_count < MAX_CASES; i++) {
        const char *name = entries[i]->d_name;
        size_t len = strlen(name);
        if (len != 21 || strcmp(name + 16, ".case")) continue;
        char path[PATH_MAX];
        if (!path_join(path, sizeof(path), directory, name)) continue;
        struct stat st;
        if (lstat(path, &st) || !S_ISREG(st.st_mode)) continue;
        machport_case_t tc;
        if (!read_case(path, &tc) || !valid_saved_result(&tc))
            continue;
        char expected[64];
        snprintf(expected, sizeof(expected), "%016" PRIx64 ".case", input_hash(&tc));
        if (strcmp(name, expected)) continue;
        uint64_t ih = input_hash(&tc);
        if (seen_has(input_seen, ih)) continue;
        if (seen_has(feedback_seen, tc.feedback) ||
            !has_new_feature(&tc)) {
            if (!seen_add(input_seen, ih) ||
                (!seen_has(feedback_seen, tc.feedback) &&
                 !seen_add(feedback_seen, tc.feedback))) {
                ok = false;
                break;
            }
            continue;
        }
        if (!append_case(&tc) || !seen_add(input_seen, ih) ||
            !seen_add(feedback_seen, tc.feedback) || !mark_features(&tc)) {
            ok = false;
            break;
        }
    }
    for (int i = 0; i < count; i++) free(entries[i]);
    free(entries);
    return ok;
}

static bool load_corpus(const config_t *cfg) {
    if (cfg->seed_corpus[0] &&
        !load_corpus_directory(cfg->seed_corpus)) return false;
    char dir[PATH_MAX];
    return path_join(dir, sizeof(dir), cfg->workdir, "corpus") &&
        load_corpus_directory(dir);
}

static void release_corpus(void) {
    for (size_t i = 0; i < corpus_count; i++) free(corpus[i]);
    corpus_count = 0;
}

static uint32_t error_bit(kern_return_t kr) {
    switch (kr) {
    case KERN_INVALID_NAME: return ERR_INVALID_NAME;
    case KERN_INVALID_RIGHT: return ERR_INVALID_RIGHT;
    case MACH_SEND_INVALID_DEST: return ERR_SEND_DEST;
    case MACH_SEND_INVALID_RIGHT: return ERR_SEND_RIGHT;
    case MACH_SEND_INVALID_DATA: case MACH_SEND_MSG_TOO_SMALL:
    case MACH_SEND_INVALID_MEMORY: case MACH_SEND_INVALID_TYPE:
    case MACH_SEND_INVALID_HEADER: case MACH_SEND_TOO_LARGE:
        return ERR_SEND_FORMAT;
    case MACH_SEND_TIMED_OUT: return ERR_SEND_TIMEOUT;
    case MACH_RCV_TIMED_OUT: return ERR_RCV_TIMEOUT;
    case MACH_RCV_TOO_LARGE: return ERR_RCV_LARGE;
    case KERN_RESOURCE_SHORTAGE: case KERN_NO_SPACE:
    case MACH_SEND_NO_BUFFER: return ERR_RESOURCE;
    default: return ERR_OTHER;
    }
}

static void record_error(result_t *r, unsigned action, kern_return_t kr) {
    uint32_t bit = error_bit(kr);
    r->errors |= bit;
    unsigned category = bit == ERR_INVALID_NAME || bit == ERR_INVALID_RIGHT ||
        bit == ERR_SEND_DEST || bit == ERR_SEND_RIGHT ? 0 :
        bit == ERR_SEND_TIMEOUT || bit == ERR_RCV_TIMEOUT ||
        bit == ERR_RCV_LARGE ? 1 : 2;
    r->errors_by_action |= 1U << (action * 3 + category);
}

static void allocate_slot(port_state_t *state, result_t *r, unsigned index,
                          unsigned action) {
    port_slot_t *slot = &state->slots[index];
    if (slot->live) {
        r->lifecycle |= LIFE_SKIPPED_OCCUPIED;
        return;
    }
    mach_port_t name = MACH_PORT_NULL;
    kern_return_t kr = mach_port_allocate(state->task,
                                           MACH_PORT_RIGHT_RECEIVE, &name);
    if (kr != KERN_SUCCESS) { record_error(r, action, kr); return; }
    *slot = (port_slot_t){.name=name, .live=true};
    r->allocated |= 1U << index;
}

static void insert_send(port_state_t *state, result_t *r, unsigned index,
                        unsigned action) {
    port_slot_t *slot = &state->slots[index];
    if (!slot->live) { r->lifecycle |= LIFE_SKIPPED_EMPTY; return; }
    if (slot->send_refs >= 4) {
        r->lifecycle |= LIFE_SKIPPED_OCCUPIED; return;
    }
    kern_return_t kr = mach_port_insert_right(state->task, slot->name,
        slot->name, MACH_MSG_TYPE_MAKE_SEND);
    if (kr != KERN_SUCCESS) { record_error(r, action, kr); return; }
    slot->send_refs++;
    r->inserted |= 1U << index;
}

static kern_return_t destruct_slot(const port_state_t *state,
                                   const port_slot_t *slot) {
    /* These receive rights are unguarded. Remove exactly the send user
       references created by this slot as the receive right is destroyed. */
    return mach_port_destruct(state->task, slot->name,
                             -(mach_port_delta_t)slot->send_refs, 0);
}

static bool prepare_resources(port_state_t *state, result_t *r) {
    state->task = mach_task_self();
    port_slot_t *slot = &state->slots[0];
    kern_return_t kr = mach_port_allocate(state->task,
                                          MACH_PORT_RIGHT_RECEIVE,
                                          &slot->name);
    if (kr != KERN_SUCCESS) { record_error(r, ACT_ALLOCATE, kr); return false; }
    slot->live = true;
    r->allocated |= 1U;
    kr = mach_port_insert_right(state->task, slot->name, slot->name,
                                MACH_MSG_TYPE_MAKE_SEND);
    if (kr != KERN_SUCCESS) {
        record_error(r, ACT_INSERT_SEND, kr);
        (void)destruct_slot(state, slot);
        slot->name = MACH_PORT_NULL; slot->live = false;
        return false;
    }
    slot->send_refs = 1;
    r->inserted |= 1U;
    return true;
}

static bool release_resources(port_state_t *state, result_t *r) {
    bool ok = true;
    for (unsigned i = 0; i < MAX_SLOTS; i++) {
        port_slot_t *slot = &state->slots[i];
        if (!slot->live) continue;
        /* Destruction releases queued OOL data and local send references. */
        kern_return_t kr = destruct_slot(state, slot);
        if (kr != KERN_SUCCESS) {
            record_error(r, ACT_DESTROY, kr);
            ok = false;
        }
        *slot = (port_slot_t){0};
    }
    return ok;
}

static mach_msg_size_t inline_length(const step_t *s) {
    unsigned requested = s->other % (MAX_INLINE + 1U);
    return (mach_msg_size_t)((requested + 3U) & ~3U);
}

static void fill_payload(uint8_t *out, size_t len, uint32_t seed) {
    for (size_t i = 0; i < len; i++)
        out[i] = (uint8_t)(seed + i * 29U + (i >> 2));
}

static void do_send(port_state_t *state, const step_t *s, result_t *r) {
    unsigned index = s->target % MAX_SLOTS;
    port_slot_t *slot = &state->slots[index];
    mach_port_t dest = slot->live ? slot->name : MACH_PORT_NULL;
    mach_msg_type_name_t disposition = (s->option & 2U) ?
        MACH_MSG_TYPE_MAKE_SEND : MACH_MSG_TYPE_COPY_SEND;
    mach_msg_size_t inline_size = inline_length(s);
    bool complex = (s->option & 1U) != 0;
    mach_msg_return_t kr;
    if (complex) {
        uint8_t ool[MAX_OOL] = {0};
        mach_msg_size_t ool_size = 1U + (s->value >> 8) % MAX_OOL;
        fill_payload(ool, ool_size, s->value ^ UINT32_C(0x52b6e11d));
        complex_message_t msg = {0};
        msg.header.msgh_bits = MACH_MSGH_BITS(disposition, 0) |
                                MACH_MSGH_BITS_COMPLEX;
        msg.header.msgh_size = (mach_msg_size_t)
            (offsetof(complex_message_t, bytes) + inline_size);
        msg.header.msgh_remote_port = dest;
        msg.header.msgh_local_port = MACH_PORT_NULL;
        msg.header.msgh_voucher_port = MACH_PORT_NULL;
        msg.header.msgh_id = (mach_msg_id_t)(s->value & 0x7fffU);
        msg.body.msgh_descriptor_count = 1;
        msg.ool.address = ool;
        msg.ool.size = ool_size;
        msg.ool.deallocate = FALSE;
        msg.ool.copy = MACH_MSG_PHYSICAL_COPY;
        msg.ool.type = MACH_MSG_OOL_DESCRIPTOR;
        fill_payload(msg.bytes, inline_size, s->value);
        kr = mach_msg(&msg.header, MACH_SEND_MSG | MACH_SEND_TIMEOUT,
                      msg.header.msgh_size, 0, MACH_PORT_NULL, 0,
                      MACH_PORT_NULL);
    } else {
        inline_message_t msg = {0};
        msg.header.msgh_bits = MACH_MSGH_BITS(disposition, 0);
        msg.header.msgh_size = (mach_msg_size_t)
            (offsetof(inline_message_t, bytes) + inline_size);
        msg.header.msgh_remote_port = dest;
        msg.header.msgh_local_port = MACH_PORT_NULL;
        msg.header.msgh_voucher_port = MACH_PORT_NULL;
        msg.header.msgh_id = (mach_msg_id_t)(s->value & 0x7fffU);
        fill_payload(msg.bytes, inline_size, s->value);
        kr = mach_msg(&msg.header, MACH_SEND_MSG | MACH_SEND_TIMEOUT,
                      msg.header.msgh_size, 0, MACH_PORT_NULL, 0,
                      MACH_PORT_NULL);
    }
    if (kr != MACH_MSG_SUCCESS) { record_error(r, ACT_SEND, kr); return; }
    r->sent |= 1U << index;
    r->sent |= 1U << (8 + (complex ? 1 : 0) +
                      ((s->option & 2U) ? 2 : 0));
    r->message_traits |= 1U << (complex ? 1 : 0);
    r->message_traits |= 1U << ((s->option & 2U) ? 2 : 3);
    r->message_traits |= 1U << (4 + (inline_size == 0 ? 0 :
        inline_size <= 16 ? 1 : inline_size <= 64 ? 2 : 3));
}

static void do_send_v2(port_state_t *state, const step_t *s, result_t *r) {
    unsigned mode = s->option & SEND_MODE_MASK;
    if (mode <= SEND_MODE_OOL) {
        /* The v1 sender remains byte-for-byte equivalent for both of its
           descriptor layouts; only the v2 option encoding is translated. */
        step_t legacy = *s;
        legacy.option = (uint8_t)(mode |
            ((s->option & SEND_DEST_MAKE_SEND) ? 2U : 0U));
        do_send(state, &legacy, r);
        return;
    }

    unsigned destination_index = s->target % MAX_SLOTS;
    port_slot_t *destination = &state->slots[destination_index];
    if (!destination->live ||
        (!(s->option & SEND_DEST_MAKE_SEND) && !destination->send_refs)) {
        r->lifecycle |= LIFE_SKIPPED_EMPTY;
        return;
    }
    mach_port_t dest = destination->name;
    unsigned first_index = (s->value >> 16) & (MAX_SLOTS - 1U);
    unsigned second_index = (s->value >> 19) & (MAX_SLOTS - 1U);
    bool two_ports = mode == SEND_MODE_OOL_PORTS &&
        (s->option & SEND_TWO_OOL_PORTS);
    port_slot_t *first = &state->slots[first_index];
    port_slot_t *second = &state->slots[second_index];
    if (!first->live || (two_ports && !second->live)) {
        r->lifecycle |= LIFE_SKIPPED_EMPTY;
        return;
    }
    bool copy = (s->option & SEND_DESC_COPY_SEND) != 0;
    if (copy && (!first->send_refs || (two_ports && !second->send_refs))) {
        r->lifecycle |= LIFE_SKIPPED_EMPTY;
        return;
    }
    mach_msg_type_name_t descriptor_disposition = copy ?
        MACH_MSG_TYPE_COPY_SEND : MACH_MSG_TYPE_MAKE_SEND;
    mach_msg_type_name_t destination_disposition =
        (s->option & SEND_DEST_MAKE_SEND) ?
        MACH_MSG_TYPE_MAKE_SEND : MACH_MSG_TYPE_COPY_SEND;
    mach_msg_size_t inline_size = inline_length(s);
    v2_complex_message_t msg = {0};
    msg.header.msgh_bits = MACH_MSGH_BITS(destination_disposition, 0) |
                           MACH_MSGH_BITS_COMPLEX;
    msg.header.msgh_remote_port = dest;
    msg.header.msgh_local_port = MACH_PORT_NULL;
    msg.header.msgh_voucher_port = MACH_PORT_NULL;
    msg.header.msgh_id = (mach_msg_id_t)(s->value & 0x7fffU);
    msg.body.msgh_descriptor_count = 1;

    mach_port_t names[2] = {first->name, two_ports ? second->name : MACH_PORT_NULL};
    size_t descriptor_size;
    if (mode == SEND_MODE_PORT) {
        mach_msg_port_descriptor_t descriptor = {0};
        descriptor.name = first->name;
        descriptor.disposition = descriptor_disposition;
        descriptor.type = MACH_MSG_PORT_DESCRIPTOR;
        descriptor_size = sizeof(descriptor);
        memcpy(msg.bytes, &descriptor, descriptor_size);
    } else {
        mach_msg_ool_ports_descriptor_t descriptor = {0};
        descriptor.address = names;
        descriptor.count = two_ports ? 2U : 1U;
        descriptor.deallocate = FALSE;
        descriptor.copy = MACH_MSG_PHYSICAL_COPY;
        descriptor.disposition = descriptor_disposition;
        descriptor.type = MACH_MSG_OOL_PORTS_DESCRIPTOR;
        descriptor_size = sizeof(descriptor);
        memcpy(msg.bytes, &descriptor, descriptor_size);
    }
    fill_payload(msg.bytes + descriptor_size, inline_size, s->value);
    msg.header.msgh_size = (mach_msg_size_t)
        (offsetof(v2_complex_message_t, bytes) + descriptor_size + inline_size);
    mach_msg_return_t kr = mach_msg(&msg.header, MACH_SEND_MSG | MACH_SEND_TIMEOUT,
        msg.header.msgh_size, 0, MACH_PORT_NULL, 0, MACH_PORT_NULL);
    if (kr != MACH_MSG_SUCCESS) { record_error(r, ACT_SEND, kr); return; }
    r->sent |= 1U << destination_index;
    r->sent |= 1U << (9 + ((s->option & SEND_DEST_MAKE_SEND) ? 2 : 0));
    r->message_traits |= 1U << 1;
    r->message_traits |= 1U <<
        ((s->option & SEND_DEST_MAKE_SEND) ? 2 : 3);
    r->message_traits |= 1U << (4 + (inline_size == 0 ? 0 :
        inline_size <= 16 ? 1 : inline_size <= 64 ? 2 : 3));
    r->message_traits |= mode == SEND_MODE_PORT ?
        TRAIT_SEND_PORT : TRAIT_SEND_OOL_PORTS;
    if (two_ports) r->message_traits |= TRAIT_SEND_TWO_PORTS;
    r->message_traits |= copy ? TRAIT_DESC_COPY_SEND : TRAIT_DESC_MAKE_SEND;
}

static void do_receive(port_state_t *state, const step_t *s, result_t *r,
                       bool v2) {
    static const mach_msg_size_t capacities[] = {48, 80, 160, RECEIVE_BYTES};
    unsigned index = s->target % MAX_SLOTS;
    unsigned cap_index = s->other % 4U;
    mach_port_t name = state->slots[index].live ?
        state->slots[index].name : MACH_PORT_NULL;
    receive_message_t msg = {0};
    mach_msg_option_t options = MACH_RCV_MSG | MACH_RCV_TIMEOUT | MACH_RCV_LARGE;
    if (s->option & 1U)
        options |= MACH_RCV_TRAILER_ELEMENTS(MACH_RCV_TRAILER_AUDIT);
    mach_msg_return_t kr = mach_msg(&msg.header, options, 0,
        capacities[cap_index], name, 0, MACH_PORT_NULL);
    if (kr != MACH_MSG_SUCCESS) { record_error(r, ACT_RECEIVE, kr); return; }
    if (msg.header.msgh_size > capacities[cap_index] ||
        msg.header.msgh_size > sizeof(msg.bytes)) {
        record_error(r, ACT_RECEIVE, KERN_FAILURE);
        mach_msg_destroy(&msg.header);
        return;
    }
    r->received |= 1U << index;
    r->received |= 1U << (8 + cap_index);
    bool complex = MACH_MSGH_BITS_IS_COMPLEX(msg.header.msgh_bits);
    r->message_traits |= 1U << (complex ? 9 : 8);
    if (complex && msg.header.msgh_size >= sizeof(mach_msg_header_t) +
        sizeof(mach_msg_body_t) + sizeof(mach_msg_ool_descriptor_t)) {
        mach_msg_body_t body;
        mach_msg_ool_descriptor_t desc;
        memcpy(&body, msg.bytes + sizeof(mach_msg_header_t), sizeof(body));
        memcpy(&desc, msg.bytes + sizeof(mach_msg_header_t) + sizeof(body),
               sizeof(desc));
        if (body.msgh_descriptor_count == 1 &&
            desc.type == MACH_MSG_OOL_DESCRIPTOR && desc.size <= MAX_OOL)
            r->message_traits |= 1U << 10;
    }
    if (v2 && complex && msg.header.msgh_size >=
        sizeof(mach_msg_header_t) + sizeof(mach_msg_body_t) +
        sizeof(mach_msg_type_descriptor_t)) {
        mach_msg_body_t body;
        mach_msg_type_descriptor_t type;
        size_t offset = sizeof(mach_msg_header_t) + sizeof(body);
        memcpy(&body, msg.bytes + sizeof(mach_msg_header_t), sizeof(body));
        memcpy(&type, msg.bytes + offset, sizeof(type));
        if (body.msgh_descriptor_count == 1 &&
            type.type == MACH_MSG_PORT_DESCRIPTOR &&
            msg.header.msgh_size >= offset + sizeof(mach_msg_port_descriptor_t)) {
            mach_msg_port_descriptor_t descriptor;
            memcpy(&descriptor, msg.bytes + offset, sizeof(descriptor));
            if (MACH_PORT_VALID(descriptor.name))
                r->message_traits |= TRAIT_RECEIVE_PORT;
        } else if (body.msgh_descriptor_count == 1 &&
                   type.type == MACH_MSG_OOL_PORTS_DESCRIPTOR &&
                   msg.header.msgh_size >= offset +
                       sizeof(mach_msg_ool_ports_descriptor_t)) {
            mach_msg_ool_ports_descriptor_t descriptor;
            memcpy(&descriptor, msg.bytes + offset, sizeof(descriptor));
            if (descriptor.address && descriptor.count >= 1 &&
                descriptor.count <= 2) {
                r->message_traits |= TRAIT_RECEIVE_OOL_PORTS;
                if (descriptor.count == 2)
                    r->message_traits |= TRAIT_RECEIVE_TWO_PORTS;
            }
        }
    }
    /* This releases any OOL mapping delivered by the kernel. */
    mach_msg_destroy(&msg.header);
}

static void do_set_qlimit(port_state_t *state, const step_t *s, result_t *r) {
    unsigned index = s->target % MAX_SLOTS;
    port_slot_t *slot = &state->slots[index];
    if (!slot->live) { r->lifecycle |= LIFE_SKIPPED_EMPTY; return; }
    unsigned limit = 1U + s->other % 8U;
    mach_port_limits_t info = {.mpl_qlimit=(mach_port_msgcount_t)limit};
    kern_return_t kr = mach_port_set_attributes(state->task, slot->name,
        MACH_PORT_LIMITS_INFO, (mach_port_info_t)&info,
        MACH_PORT_LIMITS_INFO_COUNT);
    if (kr != KERN_SUCCESS) { record_error(r, ACT_SET_QLIMIT, kr); return; }
    r->qlimit |= 1U << (limit - 1);
    r->qlimit |= 1U << (8 + index);
}

static void do_get_refs(port_state_t *state, const step_t *s, result_t *r) {
    unsigned index = s->target % MAX_SLOTS;
    port_slot_t *slot = &state->slots[index];
    if (!slot->live) { r->lifecycle |= LIFE_SKIPPED_EMPTY; return; }
    bool send = (s->option & 1U) != 0;
    mach_port_urefs_t refs = 0;
    kern_return_t kr = mach_port_get_refs(state->task, slot->name,
        send ? MACH_PORT_RIGHT_SEND : MACH_PORT_RIGHT_RECEIVE, &refs);
    if (kr != KERN_SUCCESS) { record_error(r, ACT_GET_REFS, kr); return; }
    unsigned bucket = refs > 7 ? 7 : (unsigned)refs;
    r->refs |= 1U << (bucket + (send ? 8 : 0));
    if (!refs) r->lifecycle |= LIFE_REFS_ZERO;
}

static void do_deallocate_send(port_state_t *state, const step_t *s,
                               result_t *r) {
    unsigned index = s->target % MAX_SLOTS;
    port_slot_t *slot = &state->slots[index];
    if (!slot->live || !slot->send_refs) {
        r->lifecycle |= LIFE_SKIPPED_EMPTY; return;
    }
    kern_return_t kr = mach_port_deallocate(state->task, slot->name);
    if (kr != KERN_SUCCESS) {
        record_error(r, ACT_DEALLOCATE_SEND, kr); return;
    }
    slot->send_refs--;
    r->lifecycle |= LIFE_DEALLOCATED_SEND;
}

static void do_destroy(port_state_t *state, const step_t *s, result_t *r,
                       unsigned action) {
    unsigned index = s->target % MAX_SLOTS;
    port_slot_t *slot = &state->slots[index];
    if (!slot->live) { r->lifecycle |= LIFE_SKIPPED_EMPTY; return; }
    kern_return_t kr = destruct_slot(state, slot);
    if (kr != KERN_SUCCESS) { record_error(r, action, kr); return; }
    *slot = (port_slot_t){0};
    r->lifecycle |= LIFE_DESTROYED;
}

static bool execute_case(machport_case_t *tc) {
    if (!valid_case(tc)) return false;
    port_state_t state = {0};
    result_t result = {0};
    if (!prepare_resources(&state, &result)) return false;
    for (uint32_t i = 0; i < tc->step_count; i++) {
        const step_t *s = &tc->steps[i];
        unsigned index = s->target % MAX_SLOTS;
        switch (s->action) {
        case ACT_ALLOCATE:
            allocate_slot(&state, &result, index, ACT_ALLOCATE); break;
        case ACT_INSERT_SEND:
            insert_send(&state, &result, index, ACT_INSERT_SEND); break;
        case ACT_SEND:
            if (tc->version == CASE_VERSION_V2)
                do_send_v2(&state, s, &result);
            else do_send(&state, s, &result);
            break;
        case ACT_RECEIVE:
            do_receive(&state, s, &result,
                       tc->version == CASE_VERSION_V2);
            break;
        case ACT_SET_QLIMIT: do_set_qlimit(&state, s, &result); break;
        case ACT_GET_REFS: do_get_refs(&state, s, &result); break;
        case ACT_DEALLOCATE_SEND: do_deallocate_send(&state, s, &result); break;
        case ACT_DESTROY: do_destroy(&state, s, &result, ACT_DESTROY); break;
        case ACT_RECREATE:
            if (state.slots[index].live) {
                do_destroy(&state, s, &result, ACT_RECREATE);
                if (state.slots[index].live) break;
            }
            allocate_slot(&state, &result, index, ACT_RECREATE);
            if (state.slots[index].live) {
                result.lifecycle |= LIFE_RECREATED;
                if (s->option & 1U)
                    insert_send(&state, &result, index, ACT_RECREATE);
            }
            break;
        default: break;
        }
    }
    bool cleaned = release_resources(&state, &result);
    tc->result = result;
    tc->feedback = feedback_hash(tc);
    return cleaned;
}

static void add_step(machport_case_t *tc, unsigned action, unsigned target,
                     unsigned other, unsigned option, uint32_t value) {
    if (tc->step_count >= MAX_STEPS) return;
    tc->steps[tc->step_count++] = (step_t){(uint8_t)action, (uint8_t)target,
        (uint8_t)other, (uint8_t)option, value};
}

static step_t random_step(bool allow_ool_ports) {
    static const uint8_t weighted[] = {
        ACT_ALLOCATE, ACT_INSERT_SEND,
        ACT_SEND, ACT_SEND, ACT_SEND, ACT_SEND,
        ACT_RECEIVE, ACT_RECEIVE, ACT_RECEIVE, ACT_RECEIVE,
        ACT_SET_QLIMIT, ACT_GET_REFS, ACT_DEALLOCATE_SEND,
        ACT_DESTROY, ACT_RECREATE
    };
    step_t s = {
        .action=weighted[rnd(sizeof(weighted))],
        .target=(uint8_t)(rnd(10) < 7 ? 0 : rnd(MAX_SLOTS)),
        .other=(uint8_t)rnd(MAX_INLINE + 1U),
        .option=(uint8_t)rnd(4),
        .value=(uint32_t)rand64()
    };
    if (s.action == ACT_SEND) {
        unsigned mode = rnd(allow_ool_ports ? 4 : 3);
        unsigned option = mode | (rnd(2) ? SEND_DEST_MAKE_SEND : 0);
        if (mode >= SEND_MODE_PORT && rnd(2))
            option |= SEND_DESC_COPY_SEND;
        if (mode == SEND_MODE_OOL_PORTS && rnd(2))
            option |= SEND_TWO_OOL_PORTS;
        s.option = (uint8_t)option;
        unsigned first = rnd(10) < 7 ? 0 : rnd(MAX_SLOTS);
        unsigned second = rnd(10) < 5 ? 0 : rnd(MAX_SLOTS);
        s.value = (s.value & ~UINT32_C(0x003f0000)) |
            (first << 16) | (second << 19);
    }
    if (s.action == ACT_RECEIVE) s.other = (uint8_t)rnd(4);
    if (s.action == ACT_SET_QLIMIT) s.other = (uint8_t)rnd(8);
    return s;
}

static void fresh_case(machport_case_t *tc, bool allow_ool_ports) {
    memset(tc, 0, sizeof(*tc));
    tc->magic = CASE_MAGIC; tc->version = CASE_VERSION;
    switch (rnd(allow_ool_ports ? 9 : 8)) {
    case 0:
        add_step(tc, ACT_SEND, 0, 16, 0, (uint32_t)rand64());
        add_step(tc, ACT_RECEIVE, 0, 3, 0, 0);
        add_step(tc, ACT_GET_REFS, 0, 0, 1, 0);
        break;
    case 1:
        add_step(tc, ACT_ALLOCATE, 1, 0, 0, 0);
        add_step(tc, ACT_INSERT_SEND, 1, 0, 0, 0);
        add_step(tc, ACT_SEND, 1, 32, 0, (uint32_t)rand64());
        add_step(tc, ACT_RECEIVE, 1, 3, 1, 0);
        add_step(tc, ACT_DESTROY, 1, 0, 0, 0);
        break;
    case 2:
        add_step(tc, ACT_SEND, 0, 16, 1, (uint32_t)rand64());
        add_step(tc, ACT_RECEIVE, 0, 3, 0, 0);
        break;
    case 3:
        add_step(tc, ACT_SET_QLIMIT, 0, 0, 0, 0);
        add_step(tc, ACT_SEND, 0, 12, 0, (uint32_t)rand64());
        add_step(tc, ACT_SEND, 0, 40, 1, (uint32_t)rand64());
        add_step(tc, ACT_RECEIVE, 0, 1, 0, 0);
        add_step(tc, ACT_RECEIVE, 0, 3, 0, 0);
        break;
    case 4:
        add_step(tc, ACT_DEALLOCATE_SEND, 0, 0, 0, 0);
        add_step(tc, ACT_SEND, 0, 20, 0, (uint32_t)rand64());
        add_step(tc, ACT_SEND, 0, 20, SEND_DEST_MAKE_SEND,
                 (uint32_t)rand64());
        add_step(tc, ACT_RECEIVE, 0, 3, 0, 0);
        add_step(tc, ACT_INSERT_SEND, 0, 0, 0, 0);
        break;
    case 5:
        add_step(tc, ACT_DESTROY, 0, 0, 0, 0);
        add_step(tc, ACT_RECREATE, 0, 0, 1, 0);
        add_step(tc, ACT_SEND, 0, 8, 0, (uint32_t)rand64());
        add_step(tc, ACT_RECEIVE, 0, 3, 0, 0);
        break;
    case 6:
        add_step(tc, ACT_SEND, 0, 24, SEND_MODE_PORT, 0);
        add_step(tc, ACT_RECEIVE, 0, 3, 0, 0);
        break;
    case 7:
        add_step(tc, ACT_SEND, 0, 32,
                 SEND_MODE_PORT | SEND_DESC_COPY_SEND, 0);
        add_step(tc, ACT_RECEIVE, 0, 3, 0, 0);
        break;
    default:
        add_step(tc, ACT_ALLOCATE, 1, 0, 0, 0);
        add_step(tc, ACT_SEND, 0, 40,
                 SEND_MODE_OOL_PORTS | SEND_TWO_OOL_PORTS,
                 1U << 19);
        add_step(tc, ACT_RECEIVE, 0, 3, 0, 0);
        break;
    }
    unsigned extra = rnd(9);
    for (unsigned i = 0; i < extra; i++) {
        step_t s = random_step(allow_ool_ports);
        add_step(tc, s.action, s.target, s.other, s.option, s.value);
    }
}

static void mutate_case(machport_case_t *tc, bool allow_ool_ports) {
    if (tc->version == CASE_VERSION_V1) {
        for (uint32_t i = 0; i < tc->step_count; i++) {
            step_t *s = &tc->steps[i];
            if (s->action == ACT_SEND)
                s->option = (uint8_t)((s->option & 1U) |
                    ((s->option & 2U) ? SEND_DEST_MAKE_SEND : 0U));
        }
    }
    tc->version = CASE_VERSION_V2;
    unsigned changes = 1 + rnd(4);
    while (changes--) {
        unsigned edit = rnd(7);
        unsigned index = rnd(tc->step_count);
        if (edit == 0 && tc->step_count < MAX_STEPS) {
            index = rnd(tc->step_count + 1U);
            memmove(&tc->steps[index + 1], &tc->steps[index],
                    (tc->step_count - index) * sizeof(step_t));
            tc->steps[index] = random_step(allow_ool_ports);
            tc->step_count++;
        } else if (edit == 1 && tc->step_count > 1) {
            memmove(&tc->steps[index], &tc->steps[index + 1],
                    (tc->step_count - index - 1) * sizeof(step_t));
            tc->step_count--;
            memset(&tc->steps[tc->step_count], 0, sizeof(step_t));
        } else if (edit == 2)
            tc->steps[index] = random_step(allow_ool_ports);
        else if (edit == 3) tc->steps[index].action = (uint8_t)rnd(ACT_COUNT);
        else if (edit == 4) tc->steps[index].target = (uint8_t)rnd(MAX_SLOTS);
        else if (edit == 5) {
            tc->steps[index].other ^= (uint8_t)(1U << rnd(7));
            tc->steps[index].option ^= (uint8_t)(1U << rnd(5));
        } else tc->steps[index].value ^= (uint32_t)rand64();
    }
    for (uint32_t i = 0; i < tc->step_count; i++) {
        step_t *s = &tc->steps[i];
        if (s->action != ACT_SEND) continue;
        unsigned mode = s->option & SEND_MODE_MASK;
        if (!allow_ool_ports && mode == SEND_MODE_OOL_PORTS) {
            mode = SEND_MODE_PORT;
            s->option = (uint8_t)((s->option & ~SEND_MODE_MASK) | mode);
        }
        unsigned mask = SEND_MODE_MASK | SEND_DEST_MAKE_SEND;
        if (mode >= SEND_MODE_PORT) mask |= SEND_DESC_COPY_SEND;
        if (mode == SEND_MODE_OOL_PORTS) mask |= SEND_TWO_OOL_PORTS;
        s->option &= (uint8_t)mask;
    }
    tc->reserved = 0;
    tc->feedback = 0;
    memset(&tc->result, 0, sizeof(tc->result));
}

static void generate_case(machport_case_t *tc, bool allow_ool_ports) {
    if (corpus_count && rnd(10) < 7) {
        *tc = *corpus[rnd((uint32_t)corpus_count)];
        mutate_case(tc, allow_ool_ports);
    } else fresh_case(tc, allow_ool_ports);
}

static uint64_t elapsed_ms(const struct timespec *start) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    int64_t ns = (int64_t)(now.tv_sec - start->tv_sec) *
        INT64_C(1000000000) + (int64_t)now.tv_nsec - start->tv_nsec;
    return ns > 0 ? (uint64_t)(ns / INT64_C(1000000)) : 0;
}

static bool parse_u64(const char *text, uint64_t *out) {
    if (!text || !*text || *text == '-') return false;
    errno = 0;
    char *end;
    unsigned long long n = strtoull(text, &end, 0);
    if (errno || *end) return false;
    *out = (uint64_t)n;
    return true;
}

static void print_result(const machport_case_t *tc) {
    const result_t *r = &tc->result;
    printf("feedback=%016" PRIx64 " allocated=%08x inserted=%08x "
           "sent=%08x received=%08x qlimit=%08x refs=%08x "
           "lifecycle=%08x errors=%08x errors_by_action=%08x "
           "message_traits=%08x\n",
           tc->feedback, r->allocated, r->inserted, r->sent, r->received,
           r->qlimit, r->refs, r->lifecycle, r->errors,
           r->errors_by_action, r->message_traits);
}

static void usage(FILE *out) {
    fprintf(out, "Usage:\n"
        "  odyssey-machport fuzz [--duration SEC] [--iterations N] "
        "[--workdir DIR] [--seed N] [--seed-corpus DIR] "
        "[--checkpoint-every N] [--ool-ports]\n"
        "  odyssey-machport replay --case FILE [--workdir DIR]\n"
        "  odyssey-machport selftest [--ool-ports]\n\n"
        "Defaults: duration 60 seconds, iterations unlimited, "
        "fresh workdir runs/machport-<time>-<pid>, checkpoint every case.\n"
        "Every input is written to pending-machport-PID.case before execution.\n"
        "OOL port arrays are generated only with --ool-ports; explicit replay\n"
        "of a saved case always follows that case's descriptor mode.\n");
}

static bool selftest_destruct_slot(void) {
    port_state_t state = {.task=mach_task_self()};
    port_slot_t *slot = &state.slots[0];
    if (mach_port_allocate(state.task, MACH_PORT_RIGHT_RECEIVE,
                           &slot->name) != KERN_SUCCESS) return false;
    slot->live = true;
    bool ok = true;
    for (unsigned i = 0; i < 2; i++) {
        if (mach_port_insert_right(state.task, slot->name, slot->name,
                                   MACH_MSG_TYPE_MAKE_SEND) != KERN_SUCCESS) {
            ok = false;
            break;
        }
        slot->send_refs++;
    }
    mach_port_urefs_t refs = 0;
    if (ok) ok = mach_port_get_refs(state.task, slot->name,
        MACH_PORT_RIGHT_SEND, &refs) == KERN_SUCCESS && refs == 2;
    mach_port_t name = slot->name;
    if (destruct_slot(&state, slot) != KERN_SUCCESS) return false;
    if (ok) ok = mach_port_get_refs(state.task, name,
        MACH_PORT_RIGHT_RECEIVE, &refs) == KERN_INVALID_NAME;
    return ok;
}

/* Check that combining already observed bits does not create a corpus case,
   while a new bit or a new successful-send/receive pair still does. */
static bool selftest_feedback_features(void) {
    memset(feature_seen, 0, sizeof(feature_seen));
    machport_case_t first = {.version=CASE_VERSION_V2};
    first.result.qlimit = 1U;
    bool ok = has_new_feature(&first) && mark_features(&first) &&
              !has_new_feature(&first);
    machport_case_t second = first;
    second.result.qlimit = 2U;
    if (ok) ok = has_new_feature(&second) && mark_features(&second);
    machport_case_t combined = first;
    combined.result.qlimit = 3U;
    if (ok) ok = !has_new_feature(&combined);

    machport_case_t send_only = {.version=CASE_VERSION_V2};
    send_only.result.sent = 1U;
    machport_case_t receive_only = {.version=CASE_VERSION_V2};
    receive_only.result.received = 1U;
    machport_case_t send_and_receive = send_only;
    send_and_receive.result.received = 1U;
    if (ok) ok = mark_features(&send_only) &&
                 mark_features(&receive_only) &&
                 has_new_feature(&send_and_receive) &&
                 mark_features(&send_and_receive) &&
                 !has_new_feature(&send_and_receive);
    machport_case_t legacy = send_and_receive;
    legacy.version = CASE_VERSION_V1;
    if (ok) ok = has_new_feature(&legacy);

    machport_case_t all_bits = {.version=CASE_VERSION_V2};
    all_bits.result = (result_t){.allocated=0xffU, .inserted=0xffU,
        .sent=0xfffU, .received=0xfffU, .qlimit=0xffffU,
        .refs=0xffffU, .lifecycle=0x3fU, .errors=0x3ffU,
        .errors_by_action=0x7ffffffU, .message_traits=0x7ffffU};
    uint64_t features[MAX_FEEDBACK_FEATURES];
    if (ok) ok = feedback_features(&all_bits, features) ==
                 MAX_FEEDBACK_FEATURES - 10U;

    if (ok) {
        for (size_t i = 0; i < SEEN_SLOTS; i++)
            feature_seen[i] = UINT64_MAX;
        ok = !mark_features(&first); /* A full table must be reported. */
    }
    memset(feature_seen, 0, sizeof(feature_seen));
    return ok;
}

static int selftest(bool allow_ool_ports) {
    char path[] = "/tmp/odyssey-machport-selftest.XXXXXX";
    if (!mkdtemp(path)) { perror("mkdtemp"); return 1; }
    config_t cfg = {.checkpoint_every=1};
    snprintf(cfg.workdir, sizeof(cfg.workdir), "%s", path);
    bool ok = prepare_workdir(&cfg) && selftest_feedback_features();
    machport_case_t tc = {.magic=CASE_MAGIC, .version=CASE_VERSION_V1}, loaded;
    add_step(&tc, ACT_SEND, 0, 16, 0, 47);
    add_step(&tc, ACT_RECEIVE, 0, 3, 0, 0);
    add_step(&tc, ACT_GET_REFS, 0, 0, 1, 0);
    char pending[PATH_MAX] = {0};
    int pending_fd = ok ? create_pending(&cfg, pending, sizeof(pending)) : -1;
    if (ok) ok = pending_fd >= 0 && valid_case(&tc) &&
        write_pending(pending_fd, &tc, true);
    if (pending_fd >= 0 && close(pending_fd)) ok = false;
    if (ok) ok = read_case(pending, &loaded) &&
        memcmp(&tc, &loaded, sizeof(tc)) == 0;
    if (ok) ok = selftest_destruct_slot();
    if (ok) {
        char symlink_path[PATH_MAX], fifo_path[PATH_MAX];
        ok = path_join(symlink_path, sizeof(symlink_path), path, "linked.case") &&
            path_join(fifo_path, sizeof(fifo_path), path, "pipe.case");
        if (ok) {
            if (symlink(pending, symlink_path)) ok = false;
            else {
                if (read_case(symlink_path, &loaded)) ok = false;
                unlink(symlink_path);
            }
            if (mkfifo(fifo_path, 0600)) ok = false;
            else {
                if (read_case(fifo_path, &loaded)) ok = false;
                unlink(fifo_path);
            }
            int append_fd = open(pending, O_WRONLY | O_APPEND);
            if (append_fd < 0) ok = false;
            else {
                const uint8_t extra = 0;
                if (!write_all(append_fd, &extra, sizeof(extra))) ok = false;
                if (close(append_fd)) ok = false;
            }
            if (read_case(pending, &loaded)) ok = false;
        }
    }
    if (ok) ok = execute_case(&tc) && (tc.result.sent & 1U) &&
        (tc.result.received & 1U) && tc.feedback == feedback_hash(&tc);
    if (ok) ok = save_case(&cfg, &tc) == SAVE_NEW &&
        save_case(&cfg, &tc) == SAVE_EXISTS;
    if (ok) {
        ok = load_corpus(&cfg) && corpus_count == 1 &&
            seen_has(feedback_seen, tc.feedback) &&
            seen_has(input_seen, input_hash(&tc)) &&
            !has_new_feature(&tc);
    }
    if (ok) {
        machport_case_t complex = {.magic=CASE_MAGIC,
                                   .version=CASE_VERSION_V1};
        add_step(&complex, ACT_SEND, 0, 16, 1, 59);
        add_step(&complex, ACT_RECEIVE, 0, 3, 0, 0);
        ok = execute_case(&complex) && (complex.result.sent & 1U) &&
            (complex.result.received & 1U) &&
            (complex.result.message_traits & (1U << 10));
    }
    machport_case_t port_case = {.magic=CASE_MAGIC,
                                 .version=CASE_VERSION_V2};
    add_step(&port_case, ACT_SEND, 0, 16, SEND_MODE_PORT, 0);
    add_step(&port_case, ACT_RECEIVE, 0, 3, 0, 0);
    if (ok) ok = execute_case(&port_case) && (port_case.result.sent & 1U) &&
        (port_case.result.received & 1U) &&
        (port_case.result.message_traits & TRAIT_SEND_PORT) &&
        (port_case.result.message_traits & TRAIT_RECEIVE_PORT) &&
        port_case.feedback == feedback_hash(&port_case) &&
        save_case(&cfg, &port_case) == SAVE_NEW &&
        save_case(&cfg, &port_case) == SAVE_EXISTS;
    machport_case_t copied_port = {.magic=CASE_MAGIC,
                                   .version=CASE_VERSION_V2};
    add_step(&copied_port, ACT_SEND, 0, 16,
             SEND_MODE_PORT | SEND_DESC_COPY_SEND, 0);
    add_step(&copied_port, ACT_RECEIVE, 0, 3, 0, 0);
    if (ok) ok = execute_case(&copied_port) &&
        (copied_port.result.sent & 1U) &&
        (copied_port.result.received & 1U) &&
        (copied_port.result.message_traits & TRAIT_DESC_COPY_SEND) &&
        (copied_port.result.message_traits & TRAIT_RECEIVE_PORT);
    machport_case_t ool_ports_case = {.magic=CASE_MAGIC,
                                     .version=CASE_VERSION_V2};
    add_step(&ool_ports_case, ACT_ALLOCATE, 1, 0, 0, 0);
    add_step(&ool_ports_case, ACT_SEND, 0, 32,
             SEND_MODE_OOL_PORTS | SEND_TWO_OOL_PORTS, 1U << 19);
    add_step(&ool_ports_case, ACT_RECEIVE, 0, 3, 0, 0);
    bool ool_ports_rejected = false;
    if (ok && allow_ool_ports) {
        ok = execute_case(&ool_ports_case);
        if (ok && !(ool_ports_case.result.sent & 1U) &&
            !(ool_ports_case.result.received & 1U) &&
            (ool_ports_case.result.errors_by_action & (7U << (ACT_SEND * 3)))) {
            /* Ordinary receive rights may reject OOL port arrays. Record
               that the path was attempted, without claiming it was tested. */
            ool_ports_rejected = true;
        } else if (ok) {
            ok = (ool_ports_case.result.sent & 1U) &&
                (ool_ports_case.result.received & 1U) &&
                (ool_ports_case.result.message_traits & TRAIT_SEND_OOL_PORTS) &&
                (ool_ports_case.result.message_traits & TRAIT_SEND_TWO_PORTS) &&
                (ool_ports_case.result.message_traits & TRAIT_RECEIVE_OOL_PORTS) &&
                (ool_ports_case.result.message_traits & TRAIT_RECEIVE_TWO_PORTS) &&
                ool_ports_case.feedback == feedback_hash(&ool_ports_case) &&
                save_case(&cfg, &ool_ports_case) == SAVE_NEW &&
                save_case(&cfg, &ool_ports_case) == SAVE_EXISTS;
        }
        if (ool_ports_rejected)
            fprintf(stderr, "machport OOL port array: rejected by target; "
                "send and receive path not validated (errors=%08x)\n",
                ool_ports_case.result.errors);
    }
    print_result(&tc);
    release_corpus();
    char corpus_dir[PATH_MAX], case_path[PATH_MAX], name[64];
    snprintf(name, sizeof(name), "%016" PRIx64 ".case", input_hash(&tc));
    path_join(corpus_dir, sizeof(corpus_dir), path, "corpus");
    path_join(case_path, sizeof(case_path), corpus_dir, name);
    unlink(case_path);
    snprintf(name, sizeof(name), "%016" PRIx64 ".case", input_hash(&port_case));
    path_join(case_path, sizeof(case_path), corpus_dir, name);
    unlink(case_path);
    snprintf(name, sizeof(name), "%016" PRIx64 ".case",
             input_hash(&ool_ports_case));
    path_join(case_path, sizeof(case_path), corpus_dir, name);
    unlink(case_path); unlink(pending); rmdir(corpus_dir); rmdir(path);
    fprintf(stderr, "machport selftest: %s%s\n", ok ? "ok" : "failed",
        ool_ports_rejected ? " (OOL port array rejected)" : "");
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 2) { usage(stderr); return 2; }
    if (!strcmp(argv[1], "selftest")) {
        if (argc == 2) return selftest(false);
        if (argc == 3 && !strcmp(argv[2], "--ool-ports"))
            return selftest(true);
        usage(stderr); return 2;
    }
    bool fuzz = !strcmp(argv[1], "fuzz");
    if (!fuzz && strcmp(argv[1], "replay")) { usage(stderr); return 2; }
    config_t cfg = {.checkpoint_every=1};
    snprintf(cfg.workdir, sizeof(cfg.workdir), "runs/machport-%lld-%ld",
             (long long)time(NULL), (long)getpid());
    cfg.duration = fuzz ? 60 : 0;
    cfg.seed = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32);
    const char *case_path = NULL;
    bool duration_set = false, iterations_set = false;
    static const struct option options[] = {
        {"duration", required_argument, NULL, 'd'},
        {"iterations", required_argument, NULL, 'i'},
        {"workdir", required_argument, NULL, 'w'},
        {"seed", required_argument, NULL, 's'},
        {"seed-corpus", required_argument, NULL, 'p'},
        {"checkpoint-every", required_argument, NULL, 'k'},
        {"ool-ports", no_argument, NULL, 'o'},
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
            if (!fuzz || !parse_u64(optarg, &value) ||
                value > UINT64_MAX / UINT64_C(1000)) {
                usage(stderr); return 2;
            }
            cfg.duration = value; duration_set = true; break;
        case 'i':
            if (!fuzz || !parse_u64(optarg, &value)) { usage(stderr); return 2; }
            cfg.iterations = value; iterations_set = true; break;
        case 's':
            if (!fuzz || !parse_u64(optarg, &value)) { usage(stderr); return 2; }
            cfg.seed = value; break;
        case 'w':
            if (strlen(optarg) >= sizeof(cfg.workdir) - 128) {
                fprintf(stderr, "workdir path is too long\n"); return 2;
            }
            snprintf(cfg.workdir, sizeof(cfg.workdir), "%s", optarg); break;
        case 'p':
            if (!fuzz || strlen(optarg) >= sizeof(cfg.seed_corpus)) {
                usage(stderr); return 2;
            }
            snprintf(cfg.seed_corpus, sizeof(cfg.seed_corpus), "%s", optarg);
            break;
        case 'k':
            if (!fuzz || !parse_u64(optarg, &value) || !value ||
                value > MAX_CHECKPOINT_EVERY) {
                usage(stderr); return 2;
            }
            cfg.checkpoint_every = (uint32_t)value;
            break;
        case 'o':
            if (!fuzz) { usage(stderr); return 2; }
            cfg.ool_ports = true;
            break;
        case 'c': case_path = optarg; break;
        case 'h': usage(stdout); return 0;
        default: usage(stderr); return 2;
        }
    }
    if (optind != argc || (fuzz && case_path) || (!fuzz && !case_path)) {
        usage(stderr); return 2;
    }
    if (fuzz && iterations_set && !duration_set) cfg.duration = 0;
    if (fuzz && !cfg.duration && !cfg.iterations) {
        fprintf(stderr, "provide a positive duration or iteration limit\n");
        return 2;
    }
    if (cfg.seed_corpus[0]) {
        struct stat st;
        if (lstat(cfg.seed_corpus, &st) || !S_ISDIR(st.st_mode)) {
            fprintf(stderr, "seed corpus must be a regular directory\n");
            return 2;
        }
    }
    if (!fuzz) {
        machport_case_t tc;
        if (!read_case(case_path, &tc)) {
            fprintf(stderr, "invalid case: %s\n", case_path); return 1;
        }
        uint64_t saved_feedback = tc.feedback;
        result_t saved_result = tc.result;
        if (!execute_case(&tc)) {
            fprintf(stderr, "port cleanup failed\n"); return 1;
        }
        bool matched = saved_feedback != 0 && saved_feedback == tc.feedback &&
            memcmp(&saved_result, &tc.result, sizeof(saved_result)) == 0;
        printf("saved_feedback=%016" PRIx64 " replay_feedback=%016" PRIx64
               " match=%s ", saved_feedback, tc.feedback,
               !saved_feedback ? "unavailable" : matched ? "yes" : "no");
        print_result(&tc);
        return !saved_feedback || matched ? 0 : 3;
    }
    if (!prepare_workdir(&cfg)) { perror("workdir"); return 1; }
    if (!write_run_marker(&cfg, "run-start", 0)) {
        fprintf(stderr, "cannot create run-start; use a fresh workdir\n");
        return 1;
    }
    struct sigaction sa = {0};
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    rng_state = cfg.seed;
    char pending[PATH_MAX];
    int pending_fd = create_pending(&cfg, pending, sizeof(pending));
    if (pending_fd < 0) {
        perror("pending case");
        write_run_marker(&cfg, "run-end", 1);
        return 1;
    }
    if (!load_corpus(&cfg)) {
        fprintf(stderr, "could not load Mach port seed corpus\n");
        close(pending_fd);
        release_corpus();
        write_run_marker(&cfg, "run-end", 1);
        return 1;
    }
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    uint64_t executions = 0, discoveries = 0, skipped_non_novel = 0;
    int status = 0;
    while (!stop_requested && (!cfg.iterations || executions < cfg.iterations) &&
           (!cfg.duration || elapsed_ms(&start) < cfg.duration * UINT64_C(1000))) {
        if (corpus_count >= MAX_CASES) {
            fprintf(stderr, "corpus limit (%u cases) reached; stopping\n", MAX_CASES);
            status = 2; break;
        }
        machport_case_t tc;
        generate_case(&tc, cfg.ool_ports);
        bool sync = executions % cfg.checkpoint_every == 0;
        if (!write_pending(pending_fd, &tc, sync)) {
            perror("pending case"); status = 1; break;
        }
        if (!execute_case(&tc)) {
            fprintf(stderr, "port cleanup failed; pending input retained\n");
            status = 1; break;
        }
        executions++;
        if (seen_has(feedback_seen, tc.feedback) ||
            !has_new_feature(&tc)) {
            skipped_non_novel++; continue;
        }
        uint64_t ih = input_hash(&tc);
        if (seen_has(input_seen, ih)) { skipped_non_novel++; continue; }
        save_status_t saved = save_case(&cfg, &tc);
        if (saved == SAVE_ERROR) {
            fprintf(stderr, "could not save corpus case\n"); status = 1; break;
        }
        if (!seen_add(input_seen, ih) ||
            !seen_add(feedback_seen, tc.feedback) || !mark_features(&tc)) {
            fprintf(stderr, "Mach port feature table could not retain case\n");
            status = 1; break;
        }
        if (saved == SAVE_NEW) {
            discoveries++;
            if (!append_case(&tc)) {
                fprintf(stderr, "could not retain new corpus case in memory\n");
                status = 1; break;
            }
        }
    }
    uint64_t ms = elapsed_ms(&start);
    printf("executions=%" PRIu64 " discoveries=%" PRIu64
           " skipped_non_novel=%" PRIu64 " corpus=%zu elapsed_ms=%" PRIu64
           " calls_per_second=%.1f seed=%" PRIu64 " checkpoint_every=%u\n",
           executions, discoveries, skipped_non_novel, corpus_count, ms,
           ms ? (double)executions * 1000.0 / (double)ms : 0.0,
           cfg.seed, cfg.checkpoint_every);
    if (fsync(pending_fd)) status = 1;
    if (close(pending_fd)) status = 1;
    release_corpus();
    if (!write_run_marker(&cfg, "run-end", status)) {
        fprintf(stderr, "could not create run-end\n"); status = 1;
    }
    return status;
}
