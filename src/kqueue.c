#define _DARWIN_C_SOURCE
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
#include <sys/event.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define CASE_MAGIC UINT32_C(0x4f44594b)
#define CASE_VERSION 1U
#define MAX_STEPS 24U
#define MAX_CASES 65536U
#define SEEN_SLOTS 262144U
#define MAX_EVENTS 8
#define USER_IDENT_0 ((uintptr_t)0x100)
#define USER_IDENT_1 ((uintptr_t)0x101)

enum {
    ACT_REGISTER, ACT_MODIFY, ACT_TRIGGER_USER, ACT_SOCKET_SEND,
    ACT_SOCKET_RECV, ACT_FILE_WRITE, ACT_FILE_TRUNCATE, ACT_FILE_CHMOD,
    ACT_FILE_UNLINK, ACT_CLOSE, ACT_POLL, ACT_COUNT
};

enum {
    SLOT_READ_0, SLOT_WRITE_0, SLOT_READ_1, SLOT_WRITE_1,
    SLOT_VNODE, SLOT_USER_0, SLOT_USER_1, SLOT_COUNT
};

enum {
    ERR_BADF = 1U << 0, ERR_NOENT = 1U << 1, ERR_INVAL = 1U << 2,
    ERR_AGAIN = 1U << 3, ERR_PIPE = 1U << 4, ERR_ACCESS = 1U << 5,
    ERR_OTHER = 1U << 6, ERR_UNEXPECTED_RECEIPT = 1U << 7
};

enum {
    IO_SEND = 1U << 0, IO_RECV = 1U << 1, IO_FILE_WRITE = 1U << 2,
    IO_TRUNCATE = 1U << 3, IO_CHMOD = 1U << 4, IO_UNLINK = 1U << 5,
    IO_CLOSE = 1U << 6
};

typedef struct {
    uint8_t action, target, option, length;
    uint32_t value;
} step_t;

typedef struct {
    uint32_t register_ok, modify_ok, trigger_ok, io_ok;
    uint32_t event_slots, event_flags, event_fflags, error_bits;
    uint32_t event_data_classes, max_batch;
} result_t;

typedef struct {
    uint32_t magic, version, step_count, reserved;
    uint64_t feedback;
    step_t steps[MAX_STEPS];
    result_t result;
} kqueue_case_t;

_Static_assert(sizeof(step_t) == 8, "step format changed");
_Static_assert(sizeof(kqueue_case_t) == 256, "case format changed");

typedef struct {
    char workdir[PATH_MAX];
    uint64_t duration, iterations, seed;
} config_t;

typedef struct {
    int kq, sock[2], file;
    int original_sock[2], original_file;
    char file_path[PATH_MAX];
    bool file_present;
} resources_t;

static volatile sig_atomic_t stop_requested;
static uint64_t rng_state;
static uint64_t feedback_seen[SEEN_SLOTS];
static uint64_t feature_seen[SEEN_SLOTS];
static uint64_t input_seen[SEEN_SLOTS];
static kqueue_case_t *corpus[MAX_CASES];
static size_t corpus_count;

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

static uint64_t input_hash(const kqueue_case_t *tc) {
    uint64_t h = mix(tc->step_count);
    for (uint32_t i = 0; i < tc->step_count; i++) {
        const step_t *s = &tc->steps[i];
        uint64_t a = (uint64_t)s->action | ((uint64_t)s->target << 8) |
            ((uint64_t)s->option << 16) | ((uint64_t)s->length << 24) |
            ((uint64_t)s->value << 32);
        h = mix(h ^ a);
    }
    return h ? h : 1;
}

static uint64_t feedback_hash(const result_t *r) {
    uint64_t h = UINT64_C(0x2d31c5885ce661ab);
    /* Common bad-descriptor and absent-registration errors are saved in the
       case, but do not create a new corpus entry for every error combination. */
    const uint32_t features[] = {
        r->register_ok, r->modify_ok, r->trigger_ok, r->io_ok, r->event_slots,
        r->event_flags, r->event_fflags, r->event_data_classes,
        r->max_batch, r->error_bits &
            (ERR_ACCESS | ERR_OTHER | ERR_UNEXPECTED_RECEIPT)
    };
    for (size_t i = 0; i < sizeof(features) / sizeof(features[0]); i++)
        h = mix(h ^ features[i]);
    return h ? h : 1;
}

static size_t feedback_features(const result_t *r, uint64_t out[13]) {
    const uint64_t values[] = {
        r->register_ok, r->modify_ok, r->trigger_ok, r->io_ok,
        r->event_slots, r->event_flags, r->event_fflags,
        r->event_data_classes, r->max_batch,
        r->error_bits & (ERR_ACCESS | ERR_OTHER | ERR_UNEXPECTED_RECEIPT),
        ((uint64_t)r->event_slots << 32) | r->event_flags,
        ((uint64_t)r->event_slots << 32) | r->event_fflags,
        ((uint64_t)r->register_ok << 32) | r->event_slots
    };
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++)
        out[i] = mix(mix((uint64_t)i + 1) ^ values[i]);
    return sizeof(values) / sizeof(values[0]);
}

static bool has_new_feature(const result_t *r) {
    uint64_t features[13];
    size_t count = feedback_features(r, features);
    for (size_t i = 0; i < count; i++)
        if (!seen_has(feature_seen, features[i])) return true;
    return false;
}

static void mark_features(const result_t *r) {
    uint64_t features[13];
    size_t count = feedback_features(r, features);
    for (size_t i = 0; i < count; i++) seen_add(feature_seen, features[i]);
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
    if (!make_dir(cfg->workdir) ||
        !path_join(path, sizeof(path), cfg->workdir, "corpus") || !make_dir(path) ||
        !path_join(path, sizeof(path), cfg->workdir, "tmp") || !make_dir(path))
        return false;
    return true;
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

static bool valid_case(const kqueue_case_t *tc) {
    if (tc->magic != CASE_MAGIC || tc->version != CASE_VERSION ||
        tc->step_count == 0 || tc->step_count > MAX_STEPS) return false;
    for (uint32_t i = 0; i < tc->step_count; i++)
        if (tc->steps[i].action >= ACT_COUNT) return false;
    return true;
}

static bool read_case(const char *path, kqueue_case_t *tc) {
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size != (off_t)sizeof(*tc)) {
        close(fd);
        return false;
    }
    FILE *f = fdopen(fd, "rb");
    if (!f) { close(fd); return false; }
    bool ok = fread(tc, 1, sizeof(*tc), f) == sizeof(*tc) && fgetc(f) == EOF;
    if (fclose(f)) ok = false;
    return ok && valid_case(tc);
}

static int create_pending(const config_t *cfg, char *pending, size_t pending_cap) {
    char name[80];
    int n = snprintf(name, sizeof(name), "pending-kqueue-%ld.case", (long)getpid());
    if (n < 0 || (size_t)n >= sizeof(name) ||
        !path_join(pending, pending_cap, cfg->workdir, name)) return -1;
    int fd = open(pending, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return -1;
    int dirfd = open(cfg->workdir, O_RDONLY);
    bool ok = dirfd >= 0 && fsync(dirfd) == 0;
    if (dirfd >= 0 && close(dirfd)) ok = false;
    if (!ok) { close(fd); unlink(pending); return -1; }
    return fd;
}

static bool write_pending(int fd, const kqueue_case_t *tc) {
    const uint8_t *bytes = (const uint8_t *)tc;
    size_t remaining = sizeof(*tc);
    off_t offset = 0;
    while (remaining) {
        ssize_t n = pwrite(fd, bytes, remaining, offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        bytes += n;
        remaining -= (size_t)n;
        offset += n;
    }
    return fsync(fd) == 0;
}

static bool write_run_marker(const config_t *cfg, const char *name, int status) {
    char path[PATH_MAX];
    if (!path_join(path, sizeof(path), cfg->workdir, name)) return false;
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return false;
    int n;
    if (!strcmp(name, "run-start")) {
        n = dprintf(fd, "class=KqueuePublicAPI\nname=kqueue\ntype=0\n"
                    "started=%lld\nseed=%" PRIu64 "\n",
                    (long long)time(NULL), cfg->seed);
    } else {
        n = dprintf(fd, "ended=%lld\nstatus=%d\n", (long long)time(NULL), status);
    }
    bool ok = n > 0 && fsync(fd) == 0;
    if (close(fd)) ok = false;
    if (ok) {
        int dirfd = open(cfg->workdir, O_RDONLY);
        if (dirfd < 0) ok = false;
        else {
            ok = fsync(dirfd) == 0;
            if (close(dirfd)) ok = false;
        }
    }
    if (!ok) unlink(path);
    return ok;
}

typedef enum { SAVE_ERROR = -1, SAVE_EXISTS = 0, SAVE_NEW = 1 } save_status_t;

static save_status_t save_case(const config_t *cfg, const kqueue_case_t *tc) {
    char directory[PATH_MAX], path[PATH_MAX], temporary[PATH_MAX], name[64];
    if (!path_join(directory, sizeof(directory), cfg->workdir, "corpus"))
        return SAVE_ERROR;
    int n = snprintf(name, sizeof(name), "%016" PRIx64 ".case", input_hash(tc));
    if (n < 0 || (size_t)n >= sizeof(name) ||
        !path_join(path, sizeof(path), directory, name) ||
        !path_join(temporary, sizeof(temporary), directory, ".kqueue-XXXXXX"))
        return SAVE_ERROR;
    int fd = mkstemp(temporary);
    if (fd < 0) return SAVE_ERROR;
    bool ok = write_all(fd, tc, sizeof(*tc)) && fsync(fd) == 0;
    if (close(fd)) ok = false;
    if (!ok) { unlink(temporary); return SAVE_ERROR; }
    if (link(temporary, path) == 0) {
        unlink(temporary);
        int dirfd = open(directory, O_RDONLY);
        if (dirfd < 0) return SAVE_ERROR;
        ok = fsync(dirfd) == 0;
        if (close(dirfd)) ok = false;
        return ok ? SAVE_NEW : SAVE_ERROR;
    }
    int link_error = errno;
    unlink(temporary);
    if (link_error != EEXIST) return SAVE_ERROR;
    struct stat st;
    kqueue_case_t existing;
    return lstat(path, &st) == 0 && S_ISREG(st.st_mode) &&
        read_case(path, &existing) &&
        existing.feedback == feedback_hash(&existing.result) &&
        existing.step_count == tc->step_count &&
        memcmp(existing.steps, tc->steps,
               tc->step_count * sizeof(step_t)) == 0 ?
        SAVE_EXISTS : SAVE_ERROR;
}

static bool append_case(const kqueue_case_t *tc) {
    if (corpus_count >= MAX_CASES) return false;
    kqueue_case_t *copy = malloc(sizeof(*copy));
    if (!copy) return false;
    *copy = *tc;
    corpus[corpus_count++] = copy;
    return true;
}

static void load_corpus(const config_t *cfg) {
    char directory[PATH_MAX];
    if (!path_join(directory, sizeof(directory), cfg->workdir, "corpus")) return;
    DIR *dir = opendir(directory);
    if (!dir) return;
    struct dirent *ent;
    while ((ent = readdir(dir)) && corpus_count < MAX_CASES) {
        size_t len = strlen(ent->d_name);
        if (len < 6 || strcmp(ent->d_name + len - 5, ".case")) continue;
        char path[PATH_MAX];
        if (!path_join(path, sizeof(path), directory, ent->d_name)) continue;
        struct stat st;
        if (lstat(path, &st) || !S_ISREG(st.st_mode)) continue;
        kqueue_case_t tc;
        if (!read_case(path, &tc) || !tc.feedback ||
            tc.feedback != feedback_hash(&tc.result)) continue;
        uint64_t ih = input_hash(&tc);
        char expected[64];
        int n = snprintf(expected, sizeof(expected), "%016" PRIx64 ".case", ih);
        if (n < 0 || (size_t)n >= sizeof(expected) ||
            strcmp(ent->d_name, expected)) continue;
        if (seen_has(input_seen, ih) || seen_has(feedback_seen, tc.feedback)) continue;
        if (append_case(&tc)) {
            seen_add(input_seen, ih);
            seen_add(feedback_seen, tc.feedback);
            mark_features(&tc.result);
        }
    }
    closedir(dir);
}

static void release_corpus(void) {
    for (size_t i = 0; i < corpus_count; i++) free(corpus[i]);
    corpus_count = 0;
}

static uint32_t error_bit(int err) {
    switch (err) {
    case EBADF: return ERR_BADF;
    case ENOENT: return ERR_NOENT;
    case EINVAL: return ERR_INVAL;
    case EAGAIN: return ERR_AGAIN;
    case EPIPE: return ERR_PIPE;
    case EACCES: case EPERM: return ERR_ACCESS;
    default: return ERR_OTHER;
    }
}

static void record_error(result_t *result, int err) {
    if (err) result->error_bits |= error_bit(err);
}

static int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL);
    return flags < 0 ? -1 : fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static void release_resources(resources_t *r) {
    if (r->sock[0] >= 0) close(r->sock[0]);
    if (r->sock[1] >= 0) close(r->sock[1]);
    if (r->file >= 0) close(r->file);
    if (r->kq >= 0) close(r->kq);
    if (r->file_present) unlink(r->file_path);
}

static void resource_needs(const kqueue_case_t *tc, bool *socket_needed,
                           bool *file_needed) {
    *socket_needed = false;
    *file_needed = false;
    for (uint32_t i = 0; i < tc->step_count; i++) {
        const step_t *step = &tc->steps[i];
        unsigned slot = step->target % SLOT_COUNT;
        switch (step->action) {
        case ACT_REGISTER:
        case ACT_MODIFY:
            if (slot <= SLOT_WRITE_1) *socket_needed = true;
            else if (slot == SLOT_VNODE) *file_needed = true;
            break;
        case ACT_SOCKET_SEND:
        case ACT_SOCKET_RECV:
            *socket_needed = true;
            break;
        case ACT_FILE_WRITE:
        case ACT_FILE_TRUNCATE:
        case ACT_FILE_CHMOD:
        case ACT_FILE_UNLINK:
            *file_needed = true;
            break;
        case ACT_CLOSE:
            if (slot == SLOT_VNODE) *file_needed = true;
            else *socket_needed = true;
            break;
        default:
            break;
        }
    }
}

static bool prepare_resources(const config_t *cfg, const kqueue_case_t *tc,
                              resources_t *r) {
    bool socket_needed, file_needed;
    resource_needs(tc, &socket_needed, &file_needed);
    memset(r, 0, sizeof(*r));
    r->kq = r->sock[0] = r->sock[1] = r->file = -1;
    r->original_sock[0] = r->original_sock[1] = r->original_file = -1;
    r->kq = kqueue();
    if (r->kq < 0) return false;
    if (socket_needed) {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, r->sock)) {
            release_resources(r); return false;
        }
        r->original_sock[0] = r->sock[0];
        r->original_sock[1] = r->sock[1];
        int one = 1;
        for (unsigned i = 0; i < 2; i++) {
            if (set_nonblocking(r->sock[i]) ||
                setsockopt(r->sock[i], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one))) {
                release_resources(r); return false;
            }
        }
    }
    if (file_needed) {
        char directory[PATH_MAX];
        if (!path_join(directory, sizeof(directory), cfg->workdir, "tmp") ||
            !path_join(r->file_path, sizeof(r->file_path), directory,
                       "odyssey-kqueue-XXXXXX")) {
            release_resources(r); return false;
        }
        r->file = mkstemp(r->file_path);
        if (r->file < 0) { release_resources(r); return false; }
        r->file_present = true;
        r->original_file = r->file;
    }
    return true;
}

static int slot_filter(unsigned slot) {
    switch (slot) {
    case SLOT_READ_0: case SLOT_READ_1: return EVFILT_READ;
    case SLOT_WRITE_0: case SLOT_WRITE_1: return EVFILT_WRITE;
    case SLOT_VNODE: return EVFILT_VNODE;
    default: return EVFILT_USER;
    }
}

static uintptr_t slot_ident(const resources_t *r, unsigned slot) {
    switch (slot) {
    case SLOT_READ_0: case SLOT_WRITE_0: return (uintptr_t)r->original_sock[0];
    case SLOT_READ_1: case SLOT_WRITE_1: return (uintptr_t)r->original_sock[1];
    case SLOT_VNODE: return (uintptr_t)r->original_file;
    case SLOT_USER_0: return USER_IDENT_0;
    default: return USER_IDENT_1;
    }
}

static uint16_t register_flags(uint8_t option) {
    static const uint16_t flags[] = {
        0, EV_CLEAR, EV_ONESHOT, EV_DISPATCH,
        EV_CLEAR | EV_ONESHOT, EV_CLEAR | EV_DISPATCH,
        EV_ONESHOT | EV_DISPATCH, EV_CLEAR | EV_ONESHOT | EV_DISPATCH
    };
    return flags[option % (sizeof(flags) / sizeof(flags[0]))];
}

static uint32_t vnode_flags(uint32_t value) {
    uint32_t out = 0;
    if (value & 1) out |= NOTE_WRITE;
    if (value & 2) out |= NOTE_EXTEND;
    if (value & 4) out |= NOTE_ATTRIB;
    if (value & 8) out |= NOTE_DELETE;
    return out ? out : NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_DELETE;
}

static void record_receipt(result_t *result, int n, int err,
                           const struct kevent *receipt, uint32_t *success,
                           uint32_t bit) {
    if (n < 0) { record_error(result, err); return; }
    if (n != 1 || !(receipt->flags & EV_ERROR)) {
        result->error_bits |= ERR_UNEXPECTED_RECEIPT;
        return;
    }
    if (receipt->data) record_error(result, (int)receipt->data);
    else *success |= bit;
}

static void change_event(resources_t *r, result_t *result,
                         const struct kevent *change, uint32_t *success,
                         uint32_t bit) {
    struct kevent receipt;
    struct timespec zero = {0, 0};
    memset(&receipt, 0, sizeof(receipt));
    int n = kevent(r->kq, change, 1, &receipt, 1, &zero);
    int err = n < 0 ? errno : 0;
    record_receipt(result, n, err, &receipt, success, bit);
}

static unsigned event_slot(const resources_t *r, const struct kevent *ev) {
    for (unsigned slot = 0; slot < SLOT_COUNT; slot++)
        if (ev->filter == slot_filter(slot) && ev->ident == slot_ident(r, slot))
            return slot;
    return SLOT_COUNT;
}

static uint32_t data_class(intptr_t data) {
    if (data < 0) return 1U << 0;
    if (data == 0) return 1U << 1;
    if (data == 1) return 1U << 2;
    if (data <= 7) return 1U << 3;
    if (data <= 63) return 1U << 4;
    return 1U << 5;
}

static void poll_events(resources_t *r, result_t *result) {
    struct kevent events[MAX_EVENTS];
    struct timespec zero = {0, 0};
    int n = kevent(r->kq, NULL, 0, events, MAX_EVENTS, &zero);
    if (n < 0) { record_error(result, errno); return; }
    if ((uint32_t)n > result->max_batch) result->max_batch = (uint32_t)n;
    for (int i = 0; i < n; i++) {
        unsigned slot = event_slot(r, &events[i]);
        if (slot < SLOT_COUNT) result->event_slots |= 1U << slot;
        result->event_flags |= events[i].flags &
            (EV_EOF | EV_ERROR | EV_CLEAR | EV_ONESHOT | EV_DISPATCH);
        if (slot == SLOT_VNODE)
            result->event_fflags |= events[i].fflags &
                (NOTE_WRITE | NOTE_EXTEND | NOTE_ATTRIB | NOTE_DELETE);
        if (slot == SLOT_USER_0 || slot == SLOT_USER_1) {
            uint32_t user_flags = events[i].fflags & 0xff;
            if (user_flags) result->event_fflags |= 1U << 8;
            if (user_flags == 0xff) result->event_fflags |= 1U << 9;
            if (user_flags && (user_flags & (user_flags - 1)))
                result->event_fflags |= 1U << 10;
        }
        if (events[i].flags & EV_ERROR) record_error(result, (int)events[i].data);
        else result->event_data_classes |= data_class(events[i].data);
    }
}

static size_t io_size(uint8_t length) {
    static const uint8_t sizes[] = {0, 1, 2, 7, 15, 31, 63};
    return sizes[length % (sizeof(sizes) / sizeof(sizes[0]))];
}

static void execute_step(resources_t *r, result_t *result, const step_t *step) {
    unsigned slot = step->target % SLOT_COUNT;
    struct kevent change;
    uint8_t bytes[64];
    memset(bytes, (int)(step->value & 0xff), sizeof(bytes));
    ssize_t n;
    switch (step->action) {
    case ACT_REGISTER: {
        uint32_t fflags = 0;
        intptr_t data = 0;
        if (slot == SLOT_VNODE) fflags = vnode_flags(step->value);
        else if (slot >= SLOT_USER_0)
            fflags = NOTE_FFCOPY | (step->value & NOTE_FFLAGSMASK);
        else if (slot == SLOT_READ_0 || slot == SLOT_READ_1) {
            if (step->value & 1) { fflags = NOTE_LOWAT; data = 1 + (step->value % 64); }
        }
        EV_SET(&change, slot_ident(r, slot), slot_filter(slot),
               EV_ADD | EV_RECEIPT | register_flags(step->option),
               fflags, data, (void *)(uintptr_t)(slot + 1));
        change_event(r, result, &change, &result->register_ok, 1U << slot);
        break;
    }
    case ACT_MODIFY: {
        static const uint16_t flags[] = {EV_ENABLE, EV_DISABLE, EV_DELETE};
        EV_SET(&change, slot_ident(r, slot), slot_filter(slot),
               flags[step->option % 3] | EV_RECEIPT, 0, 0,
               (void *)(uintptr_t)(slot + 1));
        change_event(r, result, &change, &result->modify_ok, 1U << slot);
        break;
    }
    case ACT_TRIGGER_USER: {
        slot = SLOT_USER_0 + (step->target & 1);
        uint32_t fflags = NOTE_TRIGGER |
            ((step->option & 1) ? NOTE_FFOR : NOTE_FFCOPY) |
            (step->value & 0xff);
        EV_SET(&change, slot_ident(r, slot), EVFILT_USER, EV_RECEIPT,
               fflags, 0, (void *)(uintptr_t)(slot + 1));
        change_event(r, result, &change, &result->trigger_ok, 1U << slot);
        break;
    }
    case ACT_SOCKET_SEND: {
        int fd = r->sock[step->target & 1];
        n = fd >= 0 ? send(fd, bytes, io_size(step->length), 0) : -1;
        if (n >= 0) result->io_ok |= IO_SEND;
        else record_error(result, fd < 0 ? EBADF : errno);
        break;
    }
    case ACT_SOCKET_RECV: {
        int fd = r->sock[step->target & 1];
        n = fd >= 0 ? recv(fd, bytes, sizeof(bytes), 0) : -1;
        if (n >= 0) result->io_ok |= IO_RECV;
        else record_error(result, fd < 0 ? EBADF : errno);
        break;
    }
    case ACT_FILE_WRITE:
        n = r->file >= 0 ? pwrite(r->file, bytes, io_size(step->length),
                                   (off_t)(step->value % 128)) : -1;
        if (n >= 0) result->io_ok |= IO_FILE_WRITE;
        else record_error(result, r->file < 0 ? EBADF : errno);
        break;
    case ACT_FILE_TRUNCATE:
        if (r->file >= 0 && ftruncate(r->file, (off_t)io_size(step->length)) == 0)
            result->io_ok |= IO_TRUNCATE;
        else record_error(result, r->file < 0 ? EBADF : errno);
        break;
    case ACT_FILE_CHMOD:
        if (r->file >= 0 && fchmod(r->file, (step->value & 1) ? 0400 : 0600) == 0)
            result->io_ok |= IO_CHMOD;
        else record_error(result, r->file < 0 ? EBADF : errno);
        break;
    case ACT_FILE_UNLINK:
        if (r->file_present && unlink(r->file_path) == 0) {
            r->file_present = false;
            result->io_ok |= IO_UNLINK;
        } else record_error(result, r->file_present ? errno : ENOENT);
        break;
    case ACT_CLOSE: {
        int *fd = slot == SLOT_VNODE ? &r->file :
            &r->sock[slot <= SLOT_WRITE_1 ? slot / 2 : (step->target & 1)];
        if (*fd >= 0 && close(*fd) == 0) {
            *fd = -1; result->io_ok |= IO_CLOSE;
        } else record_error(result, *fd < 0 ? EBADF : errno);
        break;
    }
    case ACT_POLL: poll_events(r, result); break;
    default: break;
    }
}

static bool execute_case(const config_t *cfg, kqueue_case_t *tc) {
    resources_t resources;
    if (!prepare_resources(cfg, tc, &resources)) return false;
    result_t result = {0};
    for (uint32_t i = 0; i < tc->step_count; i++)
        execute_step(&resources, &result, &tc->steps[i]);
    release_resources(&resources);
    tc->result = result;
    tc->feedback = feedback_hash(&result);
    return true;
}

/* A pending case has no saved feedback yet; a corpus case must reproduce it. */
static int replay_case(const config_t *cfg, kqueue_case_t *tc) {
    uint64_t saved_feedback = tc->feedback;
    result_t saved_result = tc->result;
    if (!execute_case(cfg, tc)) return -1;
    if (!saved_feedback) return 0;
    return saved_feedback == tc->feedback &&
        memcmp(&saved_result, &tc->result, sizeof(saved_result)) == 0 ? 1 : 2;
}

static void add_step(kqueue_case_t *tc, uint8_t action, uint8_t target,
                     uint8_t option, uint8_t length, uint32_t value) {
    if (tc->step_count >= MAX_STEPS) return;
    tc->steps[tc->step_count++] = (step_t){action, target, option, length, value};
}

static void make_template(kqueue_case_t *tc) {
    memset(tc, 0, sizeof(*tc));
    tc->magic = CASE_MAGIC;
    tc->version = CASE_VERSION;
    switch (rnd(7)) {
    case 0:
        add_step(tc, ACT_REGISTER, SLOT_READ_0, 0, 0, 0);
        add_step(tc, ACT_SOCKET_SEND, 1, 0, 3, 0x41);
        add_step(tc, ACT_POLL, 0, 0, 0, 0);
        add_step(tc, ACT_SOCKET_RECV, 0, 0, 0, 0);
        add_step(tc, ACT_POLL, 0, 0, 0, 0);
        break;
    case 1:
        add_step(tc, ACT_REGISTER, SLOT_WRITE_0, 1, 0, 0);
        add_step(tc, ACT_POLL, 0, 0, 0, 0);
        add_step(tc, ACT_CLOSE, 1, 0, 0, 0);
        add_step(tc, ACT_POLL, 0, 0, 0, 0);
        break;
    case 2:
        add_step(tc, ACT_REGISTER, SLOT_VNODE, 1, 0, 15);
        add_step(tc, ACT_FILE_WRITE, 0, 0, 4, 0);
        add_step(tc, ACT_POLL, 0, 0, 0, 0);
        add_step(tc, ACT_FILE_TRUNCATE, 0, 0, 1, 0);
        add_step(tc, ACT_POLL, 0, 0, 0, 0);
        break;
    case 3:
        add_step(tc, ACT_REGISTER, SLOT_USER_0, 1, 0, 0x42);
        add_step(tc, ACT_TRIGGER_USER, 0, 0, 0, 0x24);
        add_step(tc, ACT_POLL, 0, 0, 0, 0);
        add_step(tc, ACT_MODIFY, SLOT_USER_0, 1, 0, 0);
        add_step(tc, ACT_TRIGGER_USER, 0, 1, 0, 0x11);
        add_step(tc, ACT_POLL, 0, 0, 0, 0);
        add_step(tc, ACT_MODIFY, SLOT_USER_0, 0, 0, 0);
        add_step(tc, ACT_POLL, 0, 0, 0, 0);
        break;
    case 4:
        add_step(tc, ACT_REGISTER, SLOT_READ_0, 0, 0, 0);
        add_step(tc, ACT_CLOSE, 0, 0, 0, 0);
        add_step(tc, ACT_POLL, 0, 0, 0, 0);
        add_step(tc, ACT_REGISTER, SLOT_READ_0, 1, 0, 0);
        add_step(tc, ACT_POLL, 0, 0, 0, 0);
        break;
    case 5:
        add_step(tc, ACT_REGISTER, SLOT_VNODE, 1, 0, 15);
        add_step(tc, ACT_FILE_CHMOD, 0, 0, 0, 1);
        add_step(tc, ACT_FILE_UNLINK, 0, 0, 0, 0);
        add_step(tc, ACT_POLL, 0, 0, 0, 0);
        add_step(tc, ACT_CLOSE, SLOT_VNODE, 0, 0, 0);
        break;
    default:
        add_step(tc, ACT_REGISTER, SLOT_USER_1, 2, 0, 0x15);
        add_step(tc, ACT_TRIGGER_USER, 1, 0, 0, 0x81);
        add_step(tc, ACT_POLL, 0, 0, 0, 0);
        add_step(tc, ACT_MODIFY, SLOT_USER_1, 2, 0, 0);
        add_step(tc, ACT_TRIGGER_USER, 1, 1, 0, 0x1);
        add_step(tc, ACT_POLL, 0, 0, 0, 0);
        break;
    }
}

static void mutate(kqueue_case_t *tc) {
    uint32_t index = rnd(tc->step_count);
    step_t *s = &tc->steps[index];
    switch (rnd(8)) {
    case 0: s->action = (uint8_t)rnd(ACT_COUNT); break;
    case 1: s->target = (uint8_t)rnd(SLOT_COUNT); break;
    case 2: s->option = (uint8_t)rnd(8); break;
    case 3: s->length = (uint8_t)rnd(7); break;
    case 4: s->value ^= (uint32_t)(1U << rnd(16)); break;
    case 5:
        if (tc->step_count < MAX_STEPS) {
            memmove(&tc->steps[index + 1], &tc->steps[index],
                    (tc->step_count - index) * sizeof(step_t));
            tc->step_count++;
            tc->steps[index].action = (uint8_t)rnd(ACT_COUNT);
        }
        break;
    case 6:
        if (tc->step_count > 1) {
            memmove(&tc->steps[index], &tc->steps[index + 1],
                    (tc->step_count - index - 1) * sizeof(step_t));
            tc->step_count--;
        }
        break;
    default:
        if (tc->step_count > 1) {
            uint32_t other = rnd(tc->step_count);
            step_t copy = tc->steps[index];
            tc->steps[index] = tc->steps[other];
            tc->steps[other] = copy;
        }
        break;
    }
}

static void generate_case(kqueue_case_t *tc) {
    bool from_corpus = corpus_count && rnd(10) < 7;
    if (from_corpus) {
        size_t index = rnd((uint32_t)corpus_count);
        *tc = *corpus[index];
    } else make_template(tc);
    unsigned changes = from_corpus ? 1 + rnd(3) : rnd(4);
    for (unsigned i = 0; i < changes; i++) mutate(tc);
    tc->feedback = 0;
    memset(&tc->result, 0, sizeof(tc->result));
}

static uint64_t elapsed_ms(const struct timespec *start) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    int64_t ns = (int64_t)(now.tv_sec - start->tv_sec) * INT64_C(1000000000) +
        (int64_t)now.tv_nsec - start->tv_nsec;
    return ns > 0 ? (uint64_t)(ns / INT64_C(1000000)) : 0;
}

static void print_result(const kqueue_case_t *tc) {
    const result_t *r = &tc->result;
    printf("feedback=%016" PRIx64 " register_ok=%02x modify_ok=%02x "
           "trigger_ok=%02x io_ok=%02x event_slots=%02x "
           "event_flags=%04x event_fflags=%04x errors=%02x "
           "data_classes=%02x max_batch=%u\n",
           tc->feedback, r->register_ok, r->modify_ok, r->trigger_ok,
           r->io_ok, r->event_slots, r->event_flags, r->event_fflags,
           r->error_bits, r->event_data_classes, r->max_batch);
}

static bool parse_u64(const char *s, uint64_t *out) {
    if (!s || !*s || *s == '-') return false;
    errno = 0;
    char *end;
    unsigned long long value = strtoull(s, &end, 0);
    if (errno || *end) return false;
    *out = (uint64_t)value;
    return true;
}

static void usage(FILE *out) {
    fprintf(out, "Usage:\n"
        "  odyssey-kqueue fuzz [--duration SEC] [--iterations N] "
        "[--workdir DIR] [--seed N]\n"
        "  odyssey-kqueue replay --case FILE [--workdir DIR]\n"
        "  odyssey-kqueue selftest\n\n"
        "Defaults: duration 60 seconds, iterations unlimited, "
        "workdir runs/kqueue.\n"
        "A pending-kqueue-PID.case is synchronized before every execution.\n");
}

static int selftest(void) {
    char path[] = "/tmp/odyssey-kqueue-selftest.XXXXXX";
    if (!mkdtemp(path)) { perror("mkdtemp"); return 1; }
    config_t cfg = {0};
    snprintf(cfg.workdir, sizeof(cfg.workdir), "%s", path);
    bool ok = prepare_workdir(&cfg);
    kqueue_case_t tc = {0}, loaded;
    tc.magic = CASE_MAGIC; tc.version = CASE_VERSION;
    add_step(&tc, ACT_REGISTER, SLOT_USER_0, 1, 0, 0);
    add_step(&tc, ACT_TRIGGER_USER, 0, 0, 0, 1);
    add_step(&tc, ACT_POLL, 0, 0, 0, 0);
    char pending[PATH_MAX] = {0};
    int pending_fd = ok ? create_pending(&cfg, pending, sizeof(pending)) : -1;
    if (ok) ok = pending_fd >= 0 && valid_case(&tc) &&
        write_pending(pending_fd, &tc);
    if (pending_fd >= 0 && close(pending_fd)) ok = false;
    if (ok) ok = read_case(pending, &loaded) &&
        memcmp(&tc, &loaded, sizeof(tc)) == 0;
    if (ok) {
        char link_path[PATH_MAX];
        ok = path_join(link_path, sizeof(link_path), path, "symlink.case");
        if (ok) {
            ok = symlink(pending, link_path) == 0;
            if (ok) {
                ok = !read_case(link_path, &loaded);
                unlink(link_path);
            }
        }
    }
    if (ok) {
        char fifo_path[PATH_MAX];
        ok = path_join(fifo_path, sizeof(fifo_path), path, "fifo.case");
        if (ok) {
            ok = mkfifo(fifo_path, 0600) == 0;
            if (ok) {
                ok = !read_case(fifo_path, &loaded);
                unlink(fifo_path);
            }
        }
    }
    if (ok) ok = execute_case(&cfg, &tc) &&
        (tc.result.register_ok & (1U << SLOT_USER_0)) &&
        (tc.result.trigger_ok & (1U << SLOT_USER_0)) &&
        (tc.result.event_slots & (1U << SLOT_USER_0));
    if (ok) ok = save_case(&cfg, &tc) == SAVE_NEW &&
        save_case(&cfg, &tc) == SAVE_EXISTS;
    if (ok) {
        load_corpus(&cfg);
        ok = corpus_count == 1 && seen_has(feedback_seen, tc.feedback) &&
            seen_has(input_seen, input_hash(&tc)) && !has_new_feature(&tc.result);
    }
    if (ok) {
        kqueue_case_t replayed = tc;
        ok = replay_case(&cfg, &replayed) == 1;
        replayed = tc;
        replayed.feedback = tc.feedback == 1 ? 2 : 1;
        if (ok) ok = replay_case(&cfg, &replayed) == 2;
        replayed = tc;
        replayed.result.error_bits ^= ERR_BADF;
        if (ok) ok = replay_case(&cfg, &replayed) == 2;
    }
    if (ok) {
        kqueue_case_t socket_case = {.magic=CASE_MAGIC, .version=CASE_VERSION};
        add_step(&socket_case, ACT_REGISTER, SLOT_READ_0, 0, 0, 0);
        add_step(&socket_case, ACT_SOCKET_SEND, 1, 0, 1, 0x41);
        add_step(&socket_case, ACT_POLL, 0, 0, 0, 0);
        ok = execute_case(&cfg, &socket_case) &&
            (socket_case.result.register_ok & (1U << SLOT_READ_0)) &&
            (socket_case.result.event_slots & (1U << SLOT_READ_0));
    }
    if (ok) {
        kqueue_case_t close_case = {.magic=CASE_MAGIC, .version=CASE_VERSION};
        add_step(&close_case, ACT_CLOSE, SLOT_WRITE_0, 0, 0, 0);
        add_step(&close_case, ACT_SOCKET_SEND, 0, 0, 1, 0x41);
        ok = execute_case(&cfg, &close_case) &&
            (close_case.result.io_ok & IO_CLOSE) &&
            (close_case.result.error_bits & ERR_BADF);
    }
    if (ok) {
        kqueue_case_t vnode_case = {.magic=CASE_MAGIC, .version=CASE_VERSION};
        add_step(&vnode_case, ACT_REGISTER, SLOT_VNODE, 1, 0, 15);
        add_step(&vnode_case, ACT_FILE_WRITE, 0, 0, 1, 0);
        add_step(&vnode_case, ACT_POLL, 0, 0, 0, 0);
        ok = execute_case(&cfg, &vnode_case) &&
            (vnode_case.result.register_ok & (1U << SLOT_VNODE)) &&
            (vnode_case.result.event_slots & (1U << SLOT_VNODE));
    }
    print_result(&tc);
    release_corpus();
    char corpus_path[PATH_MAX], tmp_path[PATH_MAX], case_path[PATH_MAX];
    char name[64];
    snprintf(name, sizeof(name), "%016" PRIx64 ".case", input_hash(&tc));
    path_join(corpus_path, sizeof(corpus_path), path, "corpus");
    path_join(tmp_path, sizeof(tmp_path), path, "tmp");
    path_join(case_path, sizeof(case_path), corpus_path, name);
    unlink(case_path); unlink(pending);
    rmdir(corpus_path); rmdir(tmp_path); rmdir(path);
    fprintf(stderr, "kqueue selftest: %s\n", ok ? "ok" : "failed");
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 2) { usage(stderr); return 2; }
    if (!strcmp(argv[1], "selftest")) return selftest();
    bool fuzz = !strcmp(argv[1], "fuzz");
    if (!fuzz && strcmp(argv[1], "replay")) { usage(stderr); return 2; }
    config_t cfg = {0};
    snprintf(cfg.workdir, sizeof(cfg.workdir), "runs/kqueue");
    cfg.duration = fuzz ? 60 : 0;
    cfg.seed = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32);
    const char *case_path = NULL;
    bool duration_set = false, iterations_set = false;
    static const struct option options[] = {
        {"duration", required_argument, NULL, 'd'},
        {"iterations", required_argument, NULL, 'i'},
        {"workdir", required_argument, NULL, 'w'},
        {"seed", required_argument, NULL, 's'},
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
    if (!prepare_workdir(&cfg)) { perror("workdir"); return 1; }
    signal(SIGPIPE, SIG_IGN);
    if (!fuzz) {
        kqueue_case_t tc;
        if (!read_case(case_path, &tc)) {
            fprintf(stderr, "invalid case: %s\n", case_path); return 1;
        }
        uint64_t saved_feedback = tc.feedback;
        int replay_status = replay_case(&cfg, &tc);
        if (replay_status < 0) { perror("kqueue setup"); return 1; }
        printf("saved_feedback=%016" PRIx64 " replay_feedback=%016" PRIx64
               " match=%s ", saved_feedback, tc.feedback,
               replay_status == 0 ? "unavailable" :
               (replay_status == 1 ? "yes" : "no"));
        print_result(&tc);
        return replay_status == 2 ? 3 : 0;
    }
    if (!write_run_marker(&cfg, "run-start", 0)) {
        fprintf(stderr, "cannot create run-start; use a fresh workdir "
                        "and copy prior corpus into it if needed\n");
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
    load_corpus(&cfg);
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    uint64_t executions = 0, discoveries = 0, skipped_non_novel = 0;
    int status = 0;
    while (!stop_requested && (!cfg.iterations || executions < cfg.iterations) &&
           (!cfg.duration || elapsed_ms(&start) < cfg.duration * UINT64_C(1000))) {
        if (corpus_count >= MAX_CASES) {
            fprintf(stderr, "corpus limit (%u cases) reached; stopping\n", MAX_CASES);
            status = 2;
            break;
        }
        kqueue_case_t tc;
        generate_case(&tc);
        if (!write_pending(pending_fd, &tc)) {
            perror("pending case"); status = 1; break;
        }
        if (!execute_case(&cfg, &tc)) {
            perror("kqueue setup"); status = 1; break;
        }
        executions++;
        if (seen_has(feedback_seen, tc.feedback) ||
            !has_new_feature(&tc.result)) { skipped_non_novel++; continue; }
        uint64_t ih = input_hash(&tc);
        if (seen_has(input_seen, ih)) { skipped_non_novel++; continue; }
        save_status_t saved = save_case(&cfg, &tc);
        if (saved == SAVE_ERROR) {
            fprintf(stderr, "could not save corpus case\n");
            status = 1; break;
        }
        seen_add(feedback_seen, tc.feedback);
        seen_add(input_seen, ih);
        mark_features(&tc.result);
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
           " calls_per_second=%.1f seed=%" PRIu64 "\n",
           executions, discoveries, skipped_non_novel, corpus_count, ms,
           ms ? (double)executions * 1000.0 / (double)ms : 0.0, cfg.seed);
    if (close(pending_fd)) status = 1;
    release_corpus();
    if (!write_run_marker(&cfg, "run-end", status)) {
        fprintf(stderr, "could not create run-end\n");
        status = 1;
    }
    return status;
}
