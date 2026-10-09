#define _DARWIN_C_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* AF_UNIX is local to this process: no path is bound and no network peer is used. */
#define CASE_MAGIC UINT32_C(0x4f445955)
#define LEGACY_CASE_VERSION 1U
#define CASE_VERSION 2U
#define MAX_STEPS 24U
#define MAX_CASES 32768U
#define SEEN_SLOTS 262144U
#define MAX_RIGHTS 3U
#define SEND_BYTES 48U
#define RECV_BYTES 96U
#define CONTROL_BYTES CMSG_SPACE(6 * sizeof(int))
#define CASE_SOCKET_RIGHTS 1U
#define CASE_SOCKET_SEND_TRAIT 2U
#define RIGHTS_SOCKET_SEND_OK (1U << 31)
#define VERSION_HASH_TAG UINT64_C(0x51a7456d43ca2b8e)
#define MODE_HASH_TAG UINT64_C(0x71794b757f6f3ea9)
#define SOCKET_SEND_TRAIT_HASH_TAG UINT64_C(0x1ce492f6b9537ad0)
#define CASE_GATE_HEADER_BYTES 20U
#define CASE_GATE_MAGIC "ODG1"
#define MAX_KNOWN_SHAPE_SKIP_STREAK 4096U

enum {
    ACT_SEND, ACT_RECV, ACT_SETOPT, ACT_GETOPT, ACT_SHUTDOWN,
    ACT_CLOSE, ACT_RECREATE, ACT_POLL, ACT_COUNT
};

enum {
    ERR_BADF = 1U << 0, ERR_INVAL = 1U << 1, ERR_AGAIN = 1U << 2,
    ERR_PIPE = 1U << 3, ERR_NOTCONN = 1U << 4, ERR_NOBUFS = 1U << 5,
    ERR_ACCESS = 1U << 6, ERR_OTHER = 1U << 7
};

enum {
    LIFE_CLOSE_0 = 1U << 0, LIFE_CLOSE_1 = 1U << 1,
    LIFE_RECREATE_STREAM = 1U << 2, LIFE_RECREATE_DGRAM = 1U << 3,
    LIFE_SHUT_RD = 1U << 4, LIFE_SHUT_WR = 1U << 5,
    LIFE_SHUT_RDWR = 1U << 6
};

typedef struct {
    uint8_t action, target, option, length;
    uint32_t value;
} step_t;

typedef struct {
    uint32_t send_ok, recv_ok, options_ok, lifecycle, recv_flags;
    uint32_t rights, poll_bits, errors, transfer_classes, errors_by_action;
} result_t;

typedef struct {
    uint32_t magic, version, step_count, reserved;
    uint64_t feedback;
    step_t steps[MAX_STEPS];
    result_t result;
} unixsock_case_t;

_Static_assert(sizeof(step_t) == 8, "step format changed");
_Static_assert(sizeof(unixsock_case_t) == 256, "case format changed");
_Static_assert(CONTROL_BYTES >= CMSG_SPACE(MAX_RIGHTS * sizeof(int)),
               "ancillary buffer cannot hold the maximum sent rights");

typedef struct {
    char workdir[PATH_MAX];
    uint64_t duration, iterations, seed;
    bool socket_rights;
    bool fd_audit;
    bool case_gate_stdio;
    bool skip_known_spin;
    bool skip_known_panic;
} config_t;

typedef struct {
    int sock[2];
    int source_fd;
    int kind;
} resources_t;

typedef union {
    struct cmsghdr align;
    uint8_t bytes[CONTROL_BYTES];
} control_t;

static volatile sig_atomic_t stop_requested;
static uint64_t rng_state;
static unixsock_case_t *corpus[MAX_CASES];
static size_t corpus_count;
static uint64_t input_seen[SEEN_SLOTS];
static uint64_t feedback_seen[SEEN_SLOTS];
static uint64_t feature_seen[SEEN_SLOTS];
static bool fd_audit_enabled;
static uint64_t fd_audit_checks;
static uint64_t fd_recovery_cases;
static uint64_t fd_recovered_total;
static bool fd_first_recovery_reported;
static uint64_t corpus_reobserved;
static uint64_t corpus_changed;
static uint64_t skipped_known_spin;
static uint64_t skipped_known_panic;
static bool case_gate_enabled;
static uint64_t case_gate_sequence;

typedef struct {
    uint8_t *open;
    int limit;
} fd_snapshot_t;

static bool fd_is_open(int fd) {
    int flags;
    do { flags = fcntl(fd, F_GETFD); } while (flags < 0 && errno == EINTR);
    return flags >= 0;
}

static bool take_fd_snapshot(fd_snapshot_t *snapshot) {
    struct rlimit resource_limit;
    if (getrlimit(RLIMIT_NOFILE, &resource_limit)) return false;
    if (resource_limit.rlim_cur == 0 || resource_limit.rlim_cur > 65536) {
        errno = ERANGE; return false;
    }
    int limit = (int)resource_limit.rlim_cur;
    snapshot->open = malloc((size_t)limit);
    if (!snapshot->open) return false;
    snapshot->limit = limit;
    for (int fd = 0; fd < limit; fd++)
        snapshot->open[fd] = fd_is_open(fd);
    return true;
}

static bool recover_new_fds(const fd_snapshot_t *snapshot,
                            unsigned *recovered, int *first_fd) {
    bool ok = true;
    *recovered = 0;
    *first_fd = -1;
    for (int fd = 0; fd < snapshot->limit; fd++) {
        if (snapshot->open[fd] || !fd_is_open(fd)) continue;
        if (*first_fd < 0) *first_fd = fd;
        if (close(fd) == 0) (*recovered)++;
        else ok = false;
    }
    return ok;
}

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

static uint64_t input_hash(const unixsock_case_t *tc) {
    uint64_t h = mix(tc->step_count);
    for (uint32_t i = 0; i < tc->step_count; i++) {
        const step_t *s = &tc->steps[i];
        uint64_t packed = (uint64_t)s->action | ((uint64_t)s->target << 8) |
            ((uint64_t)s->option << 16) | ((uint64_t)s->length << 24) |
            ((uint64_t)s->value << 32);
        h = mix(h ^ packed);
    }
    if (tc->version == CASE_VERSION) {
        h = mix(h ^ VERSION_HASH_TAG);
        if (tc->reserved & CASE_SOCKET_RIGHTS) h = mix(h ^ MODE_HASH_TAG);
        if (tc->reserved & CASE_SOCKET_SEND_TRAIT)
            h = mix(h ^ SOCKET_SEND_TRAIT_HASH_TAG);
    }
    return h ? h : 1;
}

static bool same_input(const unixsock_case_t *a, const unixsock_case_t *b) {
    return a->version == b->version && a->reserved == b->reserved &&
        a->step_count == b->step_count &&
        memcmp(a->steps, b->steps, a->step_count * sizeof(step_t)) == 0;
}

static uint64_t feedback_hash(const result_t *r, uint32_t version,
                              uint32_t mode) {
    uint64_t h = UINT64_C(0xe51d4bc7f924093a);
    const uint32_t fields[] = {
        r->send_ok, r->recv_ok, r->options_ok, r->lifecycle,
        r->recv_flags, r->rights, r->poll_bits, r->errors,
        r->transfer_classes, r->errors_by_action
    };
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
        h = mix(h ^ fields[i]);
    if (version == CASE_VERSION) {
        h = mix(h ^ VERSION_HASH_TAG);
        if (mode & CASE_SOCKET_RIGHTS) h = mix(h ^ MODE_HASH_TAG);
        if (mode & CASE_SOCKET_SEND_TRAIT)
            h = mix(h ^ SOCKET_SEND_TRAIT_HASH_TAG);
    }
    return h ? h : 1;
}

static size_t feedback_features(const result_t *r, uint32_t version,
                                uint32_t mode,
                                uint64_t out[15]) {
    const uint64_t fields[] = {
        r->send_ok, r->recv_ok, r->options_ok, r->lifecycle,
        r->recv_flags, r->rights, r->poll_bits, r->errors,
        r->transfer_classes, r->errors_by_action,
        ((uint64_t)r->send_ok << 32) | r->recv_ok,
        ((uint64_t)r->recv_flags << 32) | r->rights,
        ((uint64_t)r->lifecycle << 32) | r->errors,
        ((uint64_t)r->options_ok << 32) | r->poll_bits,
        ((uint64_t)r->transfer_classes << 32) | r->rights
    };
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        out[i] = mix(mix((uint64_t)i + 1) ^ fields[i]);
        if (version == CASE_VERSION) {
            out[i] = mix(out[i] ^ VERSION_HASH_TAG);
            if (mode & CASE_SOCKET_RIGHTS)
                out[i] = mix(out[i] ^ MODE_HASH_TAG);
            if (mode & CASE_SOCKET_SEND_TRAIT)
                out[i] = mix(out[i] ^ SOCKET_SEND_TRAIT_HASH_TAG);
        }
    }
    return sizeof(fields) / sizeof(fields[0]);
}

static bool has_new_feature(const result_t *r, uint32_t version,
                            uint32_t mode) {
    uint64_t features[15];
    size_t count = feedback_features(r, version, mode, features);
    for (size_t i = 0; i < count; i++)
        if (!seen_has(feature_seen, features[i])) return true;
    return false;
}

static void mark_features(const result_t *r, uint32_t version,
                          uint32_t mode) {
    uint64_t features[15];
    size_t count = feedback_features(r, version, mode, features);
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

static bool sync_directory(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    bool ok = fsync(fd) == 0;
    if (close(fd)) ok = false;
    return ok;
}

static bool sync_workdir_parent(const char *workdir) {
    char parent[PATH_MAX];
    size_t len = strlen(workdir);
    if (!len || len >= sizeof(parent)) return false;
    memcpy(parent, workdir, len + 1);
    while (len > 1 && parent[len - 1] == '/') parent[--len] = '\0';
    char *slash = strrchr(parent, '/');
    if (!slash) return sync_directory(".");
    if (slash == parent) slash[1] = '\0';
    else *slash = '\0';
    return sync_directory(parent);
}

static bool prepare_workdir(const config_t *cfg) {
    char path[PATH_MAX];
    return make_dir(cfg->workdir) && sync_workdir_parent(cfg->workdir) &&
        path_join(path, sizeof(path), cfg->workdir, "corpus") &&
        make_dir(path) && sync_directory(cfg->workdir);
}

static bool valid_case(const unixsock_case_t *tc) {
    if (tc->magic != CASE_MAGIC ||
        !((tc->version == LEGACY_CASE_VERSION && tc->reserved == 0) ||
          (tc->version == CASE_VERSION &&
           (tc->reserved == 0 || tc->reserved == CASE_SOCKET_RIGHTS ||
            tc->reserved == (CASE_SOCKET_RIGHTS | CASE_SOCKET_SEND_TRAIT)))) ||
        !tc->step_count || tc->step_count > MAX_STEPS) return false;
    for (uint32_t i = 0; i < tc->step_count; i++)
        if (tc->steps[i].action >= ACT_COUNT) return false;
    return true;
}

/* This is an opt-in fuzz quarantine for the confirmed file-rights input
   shape, not a kernel-root-cause test or a public-duplicate classifier. It
   intentionally keeps replay unrestricted for controlled regression work.
   A case can interleave unrelated operations between the three stages. */
static bool matches_internal_recv_spin_shape(const unixsock_case_t *tc) {
    if (tc->version != CASE_VERSION || tc->reserved != 0) return false;
    unsigned stage[2] = {0, 0};
    for (uint32_t i = 0; i < tc->step_count; i++) {
        const step_t *s = &tc->steps[i];
        unsigned target = s->target & 1U;
        if (s->action == ACT_RECREATE || s->action == ACT_CLOSE) {
            stage[0] = stage[1] = 0;
            continue;
        }
        if (s->action == ACT_SHUTDOWN) {
            unsigned how = s->option % 3U;
            if (how != SHUT_WR) stage[target] = 0;
            if (how != SHUT_RD) stage[target ^ 1U] = 0;
            continue;
        }
        if (s->action == ACT_SEND) {
            unsigned peer = target ^ 1U;
            if (s->length % (SEND_BYTES + 1U) == 0 &&
                s->option % 7U == 3U) {
                if (stage[peer] == 0) stage[peer] = 1;
            } else if (stage[peer] == 1) {
                stage[peer] = 0;
            }
            /* A later payload send to the same peer occurs in the positive
               21-step case, so stage 2 survives sends. */
        } else if (s->action == ACT_RECV) {
            size_t length = s->length % (RECV_BYTES + 1U);
            bool peek = (s->value & 1U) != 0;
            if (stage[target] == 1 && length == 0 && !peek &&
                s->option % 5U == 2U) {
                stage[target] = 2;
            } else if (stage[target] == 2 && length > 0 && peek &&
                       s->option % 5U == 3U) {
                return true;
            } else if (!peek) {
                stage[target] = 0;
            }
        }
    }
    return false;
}

/* A v2 socket-rights send uses at most one live endpoint in the whole case.
   The first nonzero choice naming an open endpoint consumes that budget in
   the original mode. In the send-trait mode, a failed send does not consume
   it; without executing the input we can only say that it may still be
   available. Return the actual/potential endpoint chosen for this send. */
static int first_socket_right(const step_t *s, const bool open_sock[2]) {
    unsigned mode = s->option % 7U;
    if (mode == 0 || mode > 3) return -1;
    unsigned count = 1U + (s->value % MAX_RIGHTS);
    for (unsigned i = 0; i < count; i++) {
        unsigned choice = (s->value >> (4U + i * 2U)) & 3U;
        if (choice && open_sock[choice & 1U]) return (int)(choice & 1U);
    }
    return -1;
}

/* Opt-in quarantine for a stream-socket sequence observed in the mutex-panic
   cluster: attempt to send a right to the sending endpoint itself, close it,
   then shut down its peer. A second, longer gated input had a zero-byte send
   and SHUT_RD, but its causal step is not established. Screen all payload
   sizes and shutdown directions as a precaution. This static input screen
   does not prove that any interleaved call succeeded or that the kernel root
   cause is the same. Single-case replay intentionally bypasses it. */
static bool matches_internal_mutex_panic_shape(const unixsock_case_t *tc) {
    if (tc->version != CASE_VERSION ||
        !(tc->reserved & CASE_SOCKET_RIGHTS)) return false;
    bool open_sock[2] = {true, true};
    bool stream = true;
    bool eager_budget = true;
    unsigned stage[2] = {0, 0}; /* 1: self-right sent; 2: sender closed */
    for (uint32_t i = 0; i < tc->step_count; i++) {
        const step_t *s = &tc->steps[i];
        unsigned target = s->target & 1U;
        unsigned peer = target ^ 1U;
        if (s->action == ACT_RECREATE) {
            open_sock[0] = open_sock[1] = true;
            stream = (s->option & 1U) == 0;
            stage[0] = stage[1] = 0;
            continue;
        }
        if (s->action == ACT_SEND) {
            int right = first_socket_right(s, open_sock);
            bool budget = tc->reserved & CASE_SOCKET_SEND_TRAIT ?
                true : eager_budget;
            if (stream && open_sock[target] && open_sock[peer] &&
                budget && right == (int)target)
                stage[target] = 1;
            if (!(tc->reserved & CASE_SOCKET_SEND_TRAIT) && right >= 0)
                eager_budget = false;
            continue;
        }
        if (s->action == ACT_CLOSE) {
            if (open_sock[target] && stage[target] == 1) stage[target] = 2;
            stage[peer] = 0;
            open_sock[target] = false;
            continue;
        }
        if (s->action == ACT_SHUTDOWN) {
            if (stream && open_sock[target] && stage[peer] == 2)
                return true;
            /* shutdown on a closed endpoint only returns EBADF; it cannot
               alter the queued self-right or the peer's shutdown state. */
            if (open_sock[target]) stage[0] = stage[1] = 0;
        }
    }
    return false;
}

static bool read_case(const char *path, unixsock_case_t *tc) {
    /* A corpus entry or replay path may be a FIFO or a symlink. Opening a
       FIFO normally can block before we ever get to validate its contents. */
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

static bool trace_record(int fd, const char *line) {
    if (fd < 0) return true;
    if (!write_all(fd, line, strlen(line))) {
        if (!errno) errno = EIO;
        return false;
    }
    return fsync(fd) == 0;
}

static bool trace_step(int fd, const char *phase, uint32_t index,
                       const step_t *step) {
    if (fd < 0) return true;
    static const char *const actions[ACT_COUNT] = {
        "send", "recv", "setopt", "getopt", "shutdown", "close",
        "recreate", "poll"
    };
    char line[160];
    int n = snprintf(line, sizeof(line),
                     "phase=%s step=%" PRIu32 " action=%s(%u) target=%u "
                     "option=%u length=%u\n",
                     phase, index, actions[step->action],
                     (unsigned)step->action, (unsigned)step->target,
                     (unsigned)step->option, (unsigned)step->length);
    if (n < 0 || (size_t)n >= sizeof(line)) {
        errno = EOVERFLOW;
        return false;
    }
    return trace_record(fd, line);
}

static int open_replay_trace(const config_t *cfg, const unixsock_case_t *tc,
                             char *path, size_t cap) {
    char name[128], header[128];
    for (unsigned attempt = 0; attempt < 1024; attempt++) {
        int n = snprintf(name, sizeof(name),
                         "replay-unixsock-%016" PRIx64 "-%lld-%ld-%u.steps",
                         input_hash(tc), (long long)time(NULL),
                         (long)getpid(), attempt);
        if (n < 0 || (size_t)n >= sizeof(name) ||
            !path_join(path, cap, cfg->workdir, name)) {
            errno = ENAMETOOLONG;
            return -1;
        }
        int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
        if (fd < 0) {
            if (errno == EEXIST) continue;
            return -1;
        }
        int high_fd = fcntl(fd, F_DUPFD, 64);
        if (high_fd < 0) {
            int saved_errno = errno;
            close(fd);
            unlink(path);
            errno = saved_errno;
            return -1;
        }
        if (close(fd)) {
            int saved_errno = errno;
            close(high_fd);
            unlink(path);
            errno = saved_errno;
            return -1;
        }
        fd = high_fd;
        n = snprintf(header, sizeof(header),
                     "input=%016" PRIx64 " version=%u steps=%u\n",
                     input_hash(tc), tc->version, tc->step_count);
        bool ok = n >= 0 && (size_t)n < sizeof(header) &&
                  sync_directory(cfg->workdir) && trace_record(fd, header);
        if (ok) return fd;
        int saved_errno = errno ? errno : EIO;
        close(fd);
        unlink(path);
        errno = saved_errno;
        return -1;
    }
    errno = EEXIST;
    return -1;
}

/* The stdio gate is deliberately synchronous.  A case cannot reach the
   kernel until a separate receiver has durably stored its exact 256 bytes
   and replied with the matching sequence number.  All diagnostics use
   stderr while the gate owns stdout. */
static void gate_put_u64(uint8_t *out, uint64_t value) {
    for (unsigned i = 0; i < 8; i++)
        out[i] = (uint8_t)(value >> (56U - 8U * i));
}

static void gate_put_u32(uint8_t *out, uint32_t value) {
    for (unsigned i = 0; i < 4; i++)
        out[i] = (uint8_t)(value >> (24U - 8U * i));
}

static bool gate_read_all(void *buffer, size_t len) {
    uint8_t *out = buffer;
    while (len) {
        ssize_t n = read(STDIN_FILENO, out, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            if (!n) errno = ECONNRESET;
            return false;
        }
        out += n; len -= (size_t)n;
    }
    return true;
}

static void gate_header(uint8_t out[CASE_GATE_HEADER_BYTES], uint8_t type,
                        uint8_t flags, uint64_t sequence, uint32_t length) {
    memcpy(out, CASE_GATE_MAGIC, 4);
    out[4] = type;
    out[5] = flags;
    out[6] = out[7] = 0;
    gate_put_u64(out + 8, sequence);
    gate_put_u32(out + 16, length);
}

static bool gate_send(uint8_t type, uint8_t flags, uint64_t sequence,
                      const void *payload, uint32_t length) {
    uint8_t header[CASE_GATE_HEADER_BYTES];
    gate_header(header, type, flags, sequence, length);
    if (!write_all(STDOUT_FILENO, header, sizeof(header)) ||
        (length && !write_all(STDOUT_FILENO, payload, length))) {
        if (!errno) errno = EPIPE;
        return false;
    }
    return true;
}

static bool gate_wait_ack(uint64_t sequence) {
    uint8_t ack[CASE_GATE_HEADER_BYTES], expected[CASE_GATE_HEADER_BYTES];
    gate_header(expected, 'A', 0, sequence, 0);
    if (!gate_read_all(ack, sizeof(ack))) return false;
    if (memcmp(ack, expected, sizeof(ack))) {
        errno = EPROTO;
        return false;
    }
    return true;
}

static int create_pending(const config_t *cfg, char *path, size_t cap) {
    char name[80];
    int n = snprintf(name, sizeof(name), "pending-unixsock-%ld.case", (long)getpid());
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

/* In gate mode, the receiver syncs the exact input before execution. */
static bool write_pending(int fd, const unixsock_case_t *tc, bool sync) {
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
    int n;
    if (!strcmp(name, "run-start"))
        n = dprintf(fd, "class=UnixSocketPublicAPI\nname=unixsock\ntype=0\n"
                     "started=%lld\nseed=%" PRIu64
                     "\ncase_version=%u\nsocket_rights=%u"
                     "\nsocket_send_trait=%u\ncase_gate=%u"
                     "\nskip_known_spin=%u\nskip_known_panic=%u\n",
                    (long long)time(NULL), cfg->seed,
                    CASE_VERSION, cfg->socket_rights ? 1U : 0U,
                    cfg->socket_rights ? 1U : 0U,
                    cfg->case_gate_stdio ? 1U : 0U,
                    cfg->skip_known_spin ? 1U : 0U,
                    cfg->skip_known_panic ? 1U : 0U);
    else
        n = dprintf(fd, "ended=%lld\nstatus=%d\nfd_checks=%" PRIu64
                    "\nfd_recovery_cases=%" PRIu64
                    "\nfd_recovered_total=%" PRIu64
                    "\ncorpus_reobserved=%" PRIu64
                    "\ncorpus_changed=%" PRIu64
                    "\nskipped_known_spin=%" PRIu64
                    "\nskipped_known_panic=%" PRIu64 "\n",
                    (long long)time(NULL), status, fd_audit_checks,
                    fd_recovery_cases, fd_recovered_total,
                    corpus_reobserved, corpus_changed, skipped_known_spin,
                    skipped_known_panic);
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

static save_status_t save_case(const config_t *cfg, const unixsock_case_t *tc) {
    char dir[PATH_MAX], path[PATH_MAX], temporary[PATH_MAX], name[64];
    if (!path_join(dir, sizeof(dir), cfg->workdir, "corpus")) return SAVE_ERROR;
    int n = snprintf(name, sizeof(name), "%016" PRIx64 ".case", input_hash(tc));
    if (n < 0 || (size_t)n >= sizeof(name) ||
        !path_join(path, sizeof(path), dir, name) ||
        !path_join(temporary, sizeof(temporary), dir, ".unixsock-XXXXXX"))
        return SAVE_ERROR;
    int fd = mkstemp(temporary);
    if (fd < 0) return SAVE_ERROR;
    bool ok = write_all(fd, tc, sizeof(*tc)) && fsync(fd) == 0;
    if (close(fd)) ok = false;
    if (!ok) { unlink(temporary); return SAVE_ERROR; }
    if (link(temporary, path) == 0) {
        unlink(temporary);
        int dirfd = open(dir, O_RDONLY);
        if (dirfd < 0) return SAVE_ERROR;
        ok = fsync(dirfd) == 0;
        if (close(dirfd)) ok = false;
        return ok ? SAVE_NEW : SAVE_ERROR;
    }
    int link_error = errno;
    unlink(temporary);
    if (link_error != EEXIST) return SAVE_ERROR;
    unixsock_case_t old;
    return read_case(path, &old) && same_input(&old, tc) ?
        SAVE_EXISTS : SAVE_ERROR;
}

static bool append_case(const unixsock_case_t *tc) {
    if (corpus_count >= MAX_CASES) return false;
    unixsock_case_t *copy = malloc(sizeof(*copy));
    if (!copy) return false;
    *copy = *tc;
    corpus[corpus_count++] = copy;
    return true;
}

static bool execute_case(unixsock_case_t *tc);

static bool execute_case_gated(unixsock_case_t *tc) {
    if (!case_gate_enabled) return execute_case(tc);
    if (case_gate_sequence == UINT64_MAX) { errno = EOVERFLOW; return false; }
    uint64_t sequence = ++case_gate_sequence;
    if (!gate_send('C', 0, sequence, tc, sizeof(*tc)) ||
        !gate_wait_ack(sequence)) return false;
    bool ok = execute_case(tc);
    int execution_errno = errno;
    if (!gate_send('D', ok ? 0 : 1, sequence, NULL, 0)) return false;
    errno = execution_errno;
    return ok;
}

static bool load_corpus(const config_t *cfg, int pending_fd) {
    char dirpath[PATH_MAX];
    if (!path_join(dirpath, sizeof(dirpath), cfg->workdir, "corpus")) {
        errno = ENAMETOOLONG; return false;
    }
    DIR *dir = opendir(dirpath);
    if (!dir) return false;
    bool ok = true;
    struct dirent *ent;
    while ((ent = readdir(dir)) && corpus_count < MAX_CASES) {
        size_t len = strlen(ent->d_name);
        if (len < 6 || strcmp(ent->d_name + len - 5, ".case")) continue;
        char path[PATH_MAX];
        if (!path_join(path, sizeof(path), dirpath, ent->d_name)) continue;
        unixsock_case_t tc;
        if (!read_case(path, &tc)) continue;
        uint64_t ih = input_hash(&tc);
        char expected[32];
        int n = snprintf(expected, sizeof(expected), "%016" PRIx64 ".case", ih);
        if (n < 0 || (size_t)n >= sizeof(expected) ||
            strcmp(ent->d_name, expected)) continue;
        if (cfg->skip_known_spin && matches_internal_recv_spin_shape(&tc)) {
            skipped_known_spin++;
            continue;
        }
        if (cfg->skip_known_panic &&
            matches_internal_mutex_panic_shape(&tc)) {
            skipped_known_panic++;
            continue;
        }
        uint64_t saved_feedback = tc.feedback;
        result_t saved_result = tc.result;
        tc.feedback = 0;
        memset(&tc.result, 0, sizeof(tc.result));
        if ((pending_fd >= 0 &&
             !write_pending(pending_fd, &tc, !case_gate_enabled)) ||
            !execute_case_gated(&tc)) { ok = false; break; }
        corpus_reobserved++;
        if (saved_feedback != tc.feedback ||
            memcmp(&saved_result, &tc.result, sizeof(saved_result)) != 0)
            corpus_changed++;
        if (seen_has(input_seen, ih) || seen_has(feedback_seen, tc.feedback)) continue;
        if (!append_case(&tc)) { ok = false; errno = ENOMEM; break; }
        seen_add(input_seen, ih);
        seen_add(feedback_seen, tc.feedback);
        mark_features(&tc.result, tc.version, tc.reserved);
    }
    int saved_errno = errno;
    closedir(dir);
    if (!ok) errno = saved_errno;
    return ok;
}

static void release_corpus(void) {
    for (size_t i = 0; i < corpus_count; i++) free(corpus[i]);
    corpus_count = 0;
}

static uint32_t error_bit(int err) {
    switch (err) {
    case EBADF: return ERR_BADF;
    case EINVAL: return ERR_INVAL;
    case EAGAIN: return ERR_AGAIN;
    case EPIPE: return ERR_PIPE;
    case ENOTCONN: return ERR_NOTCONN;
    case ENOBUFS: return ERR_NOBUFS;
    case EACCES: case EPERM: return ERR_ACCESS;
    default: return ERR_OTHER;
    }
}

static void record_error(result_t *out, unsigned action, int err) {
    uint32_t bit = error_bit(err);
    out->errors |= bit;
    out->errors_by_action |= 1U << (action * 3 +
        (bit == ERR_BADF ? 0 : bit == ERR_AGAIN ? 1 : 2));
}

static bool make_pair(resources_t *r, int kind) {
    int pair[2];
    if (socketpair(AF_UNIX, kind, 0, pair)) return false;
    int one = 1;
    for (unsigned i = 0; i < 2; i++) {
        int flags = fcntl(pair[i], F_GETFL);
        if (flags < 0 || fcntl(pair[i], F_SETFL, flags | O_NONBLOCK) ||
            setsockopt(pair[i], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one))) {
            close(pair[0]); close(pair[1]); return false;
        }
    }
    r->sock[0] = pair[0]; r->sock[1] = pair[1]; r->kind = kind;
    return true;
}

static bool prepare_resources(resources_t *r) {
    r->sock[0] = r->sock[1] = r->source_fd = -1;
    r->source_fd = open("/dev/null", O_RDONLY);
    if (r->source_fd < 0) return false;
    if (!make_pair(r, SOCK_STREAM)) { close(r->source_fd); return false; }
    return true;
}

static void release_resources(resources_t *r) {
    if (r->sock[0] >= 0) close(r->sock[0]);
    if (r->sock[1] >= 0) close(r->sock[1]);
    if (r->source_fd >= 0) close(r->source_fd);
}

static unsigned option_name(unsigned index) {
    switch (index % 5) {
    case 0: return SO_SNDBUF;
    case 1: return SO_RCVBUF;
    case 2: return SO_SNDLOWAT;
    case 3: return SO_RCVLOWAT;
    default: return SO_LINGER;
    }
}

/* A case may place one live socket endpoint in SCM_RIGHTS only when its
   stored mode opts in. Every other slot receives the known /dev/null fd. */
static int right_source(const resources_t *r, unsigned choice,
                        bool *socket_rights_budget) {
    if (!choice || !*socket_rights_budget) return r->source_fd;
    int endpoint = r->sock[choice & 1U];
    if (endpoint < 0) return r->source_fd;
    *socket_rights_budget = false;
    return endpoint;
}

static void fill_rights(const resources_t *r, const step_t *s,
                        unsigned count, unsigned mode, bool legacy_case,
                        bool *socket_rights_budget,
                        int rights[MAX_RIGHTS + 1U]) {
    for (unsigned i = 0; i < count; i++) {
        unsigned choice = (s->value >> (4 + i * 2)) & 3U;
        if (legacy_case) {
            rights[i] = choice == 0 ? r->source_fd : r->sock[choice & 1U];
            if (rights[i] < 0) rights[i] = r->source_fd;
        } else {
            rights[i] = mode <= 3 ?
                right_source(r, choice, socket_rights_budget) : r->source_fd;
        }
    }
    /* Legacy mode 5 left the extra advertised int as zero in control_t.
       Version 2 uses an explicitly initialized /dev/null fd instead. */
    if (mode == 5 && !legacy_case) rights[count] = r->source_fd;
}

static void do_send(resources_t *r, const step_t *s, result_t *out,
                    bool legacy_case, bool socket_send_trait,
                    bool *socket_rights_budget) {
    unsigned target = s->target & 1U;
    uint8_t payload[SEND_BYTES];
    for (size_t i = 0; i < sizeof(payload); i++)
        payload[i] = (uint8_t)(s->value + i * 17U);
    size_t len = s->length % (SEND_BYTES + 1U);
    unsigned iov_count = 1U + (s->value >> 8) % 3U;
    struct iovec iov[3];
    size_t first = iov_count == 1 ? len : len / iov_count;
    size_t second = iov_count == 2 ? len - first :
        iov_count == 3 ? (len - first) / 2 : 0;
    iov[0] = (struct iovec){.iov_base=payload, .iov_len=first};
    iov[1] = (struct iovec){.iov_base=payload + first, .iov_len=second};
    iov[2] = (struct iovec){.iov_base=payload + first + second,
                            .iov_len=len - first - second};
    control_t control = {0};
    struct msghdr msg = {.msg_iov=iov, .msg_iovlen=iov_count};
    unsigned mode = s->option % 7U;
    unsigned count = 1U + (s->value % MAX_RIGHTS);
    /* Reserved mode 1 preserves its original eager budget behavior for
       replay. New mode 3 commits the budget only if sendmsg succeeds. */
    bool trial_budget = *socket_rights_budget;
    bool *send_budget = socket_send_trait ? &trial_budget : socket_rights_budget;
    if (mode) {
        struct cmsghdr *hdr = (struct cmsghdr *)control.bytes;
        hdr->cmsg_level = SOL_SOCKET;
        hdr->cmsg_type = mode == 6 ? 0x7fff : SCM_RIGHTS;
        hdr->cmsg_len = CMSG_LEN(count * sizeof(int));
        int rights[MAX_RIGHTS + 1U];
        fill_rights(r, s, count, mode, legacy_case, send_budget,
                    rights);
        memcpy(CMSG_DATA(hdr), rights,
               (count + (mode == 5 && !legacy_case ? 1U : 0U)) * sizeof(int));
        msg.msg_control = control.bytes;
        msg.msg_controllen = mode == 3 ? CMSG_LEN(count * sizeof(int)) :
            CMSG_SPACE(count * sizeof(int));
        if (mode == 4) msg.msg_controllen = 1;
        if (mode == 5) hdr->cmsg_len += sizeof(int);
    }
    ssize_t n = sendmsg(r->sock[target], &msg, MSG_DONTWAIT);
    if (n < 0) { record_error(out, ACT_SEND, errno); return; }
    if (socket_send_trait && *socket_rights_budget && !trial_budget) {
        *socket_rights_budget = false;
        /* sendmsg accepted a live endpoint; receipt is not implied. */
        out->rights |= RIGHTS_SOCKET_SEND_OK;
    }
    out->send_ok |= 1U << (mode + (r->kind == SOCK_DGRAM ? 8 : 0));
    out->transfer_classes |= 1U << (n == 0 ? 0 : n <= 8 ? 1 : n <= 32 ? 2 : 3);
}

static unsigned close_received_rights(const control_t *control,
                                      const struct msghdr *msg,
                                      size_t control_capacity, bool peek) {
    /* Close visible non-PEEK rights, including a valid prefix when the kernel
       reports a cmsg_len larger than the supplied control buffer. */
    unsigned rights_count = 0;
    size_t used = msg->msg_controllen < control_capacity ?
        msg->msg_controllen : control_capacity;
    for (size_t offset = 0; used - offset >= sizeof(struct cmsghdr);) {
        const struct cmsghdr *hdr =
            (const struct cmsghdr *)(const void *)(control->bytes + offset);
        size_t length = hdr->cmsg_len;
        if (length < CMSG_LEN(0) || used - offset < CMSG_LEN(0)) break;
        if (hdr->cmsg_level == SOL_SOCKET && hdr->cmsg_type == SCM_RIGHTS) {
            size_t count = (length - CMSG_LEN(0)) / sizeof(int);
            size_t visible = (used - offset - CMSG_LEN(0)) / sizeof(int);
            if (count > visible) count = visible;
            for (size_t i = 0; i < count; i++) {
                int fd;
                memcpy(&fd, CMSG_DATA(hdr) + i * sizeof(int), sizeof(fd));
                /* XNU returns placeholder zeroes for MSG_PEEK rights. */
                if (!peek && fd >= 0) close(fd);
                rights_count++;
            }
        }
        if (length > used - offset) break;
        size_t advance = CMSG_SPACE(length - CMSG_LEN(0));
        if (advance > used - offset) break;
        offset += advance;
    }
    return rights_count;
}

/* A live endpoint sent through its own socket can remain queued after the
   original descriptor is closed. Consume bounded queued rights before closing
   an opt-in socket, including messages left behind by MSG_PEEK. */
static void drain_socket_rights(int fd) {
    if (fd < 0) return;
    for (unsigned attempt = 0; attempt < MAX_STEPS * 2U; attempt++) {
        uint8_t payload[RECV_BYTES];
        control_t control = {0};
        struct iovec iov = {.iov_base=payload, .iov_len=sizeof(payload)};
        struct msghdr msg = {.msg_iov=&iov, .msg_iovlen=1,
                             .msg_control=control.bytes,
                             .msg_controllen=sizeof(control.bytes)};
        ssize_t n = recvmsg(fd, &msg, MSG_DONTWAIT);
        if (n < 0) break;
        unsigned received = close_received_rights(&control, &msg,
                                                  sizeof(control.bytes), false);
        if (n == 0 && received == 0) break;
    }
}

static void do_recv(resources_t *r, const step_t *s, result_t *out) {
    unsigned target = s->target & 1U;
    uint8_t payload[RECV_BYTES] = {0};
    control_t control = {0};
    struct iovec iov = {.iov_base=payload,
                        .iov_len=s->length % (RECV_BYTES + 1U)};
    struct msghdr msg = {.msg_iov=&iov, .msg_iovlen=1};
    unsigned cap = s->option % 5U;
    if (cap) {
        msg.msg_control = control.bytes;
        msg.msg_controllen = cap == 1 ? sizeof(struct cmsghdr) :
            cap == 2 ? CMSG_SPACE(sizeof(int)) :
            cap == 3 ? CMSG_SPACE(3 * sizeof(int)) : sizeof(control.bytes);
    }
    size_t control_capacity = msg.msg_controllen;
    int flags = MSG_DONTWAIT | ((s->value & 1U) ? MSG_PEEK : 0);
    ssize_t n = recvmsg(r->sock[target], &msg, flags);
    if (n < 0) { record_error(out, ACT_RECV, errno); return; }
    out->recv_ok |= 1U << (cap + ((s->value & 1U) ? 8 : 0) +
                            (r->kind == SOCK_DGRAM ? 16 : 0));
    if (msg.msg_flags & MSG_CTRUNC) out->recv_flags |= 1U << 0;
    if (msg.msg_flags & MSG_TRUNC) out->recv_flags |= 1U << 1;
    if (n == 0) out->recv_flags |= 1U << 2;
    out->transfer_classes |= 1U << (4 + (n == 0 ? 0 : n <= 8 ? 1 : n <= 32 ? 2 : 3));
    unsigned rights_count = close_received_rights(&control, &msg,
                                                  control_capacity,
                                                  (flags & MSG_PEEK) != 0);
    out->rights |= 1U << (rights_count > 6 ? 6 : rights_count);
}

static void do_option(resources_t *r, const step_t *s, result_t *out,
                      bool set) {
    unsigned index = s->option % 5U;
    int fd = r->sock[s->target & 1U];
    int rc;
    if (index == 4) {
        struct linger value = {.l_onoff=(int)(s->value & 1U),
                               .l_linger=(int)((s->value >> 1) % 3U)};
        socklen_t len = sizeof(value);
        rc = set ? setsockopt(fd, SOL_SOCKET, SO_LINGER, &value, len) :
            getsockopt(fd, SOL_SOCKET, SO_LINGER, &value, &len);
    } else {
        int value = (int[]){1, 64, 4096, 65536}[(s->value >> 1) & 3U];
        socklen_t len = sizeof(value);
        rc = set ? setsockopt(fd, SOL_SOCKET, (int)option_name(index), &value, len) :
            getsockopt(fd, SOL_SOCKET, (int)option_name(index), &value, &len);
    }
    if (rc) { record_error(out, set ? ACT_SETOPT : ACT_GETOPT, errno); return; }
    out->options_ok |= 1U << (index + (set ? 0 : 8));
}

static void do_poll(resources_t *r, const step_t *s, result_t *out) {
    struct pollfd p = {.fd=r->sock[s->target & 1U],
                       .events=POLLIN | POLLOUT | POLLHUP};
    int rc = poll(&p, 1, 0);
    if (rc < 0) { record_error(out, ACT_POLL, errno); return; }
    unsigned shift = (s->target & 1U) * 4U;
    if (p.revents & POLLIN) out->poll_bits |= 1U << shift;
    if (p.revents & POLLOUT) out->poll_bits |= 1U << (shift + 1);
    if (p.revents & POLLHUP) out->poll_bits |= 1U << (shift + 2);
    if (p.revents & (POLLERR | POLLNVAL)) out->poll_bits |= 1U << (shift + 3);
}

static bool execute_case_traced(unixsock_case_t *tc, int trace_fd) {
    fd_snapshot_t before = {0};
    if (!take_fd_snapshot(&before)) return false;
    fd_audit_checks++;
    resources_t r;
    if (!prepare_resources(&r)) { free(before.open); return false; }
    memset(&tc->result, 0, sizeof(tc->result));
    bool legacy_case = tc->version == LEGACY_CASE_VERSION;
    bool socket_rights_mode = !legacy_case &&
        (tc->reserved & CASE_SOCKET_RIGHTS) != 0;
    bool socket_send_trait = socket_rights_mode &&
        (tc->reserved & CASE_SOCKET_SEND_TRAIT) != 0;
    bool socket_rights_possible = legacy_case || socket_rights_mode;
    bool socket_rights_budget = socket_rights_mode;
    int trace_errno = 0;
    for (uint32_t i = 0; i < tc->step_count; i++) {
        const step_t *s = &tc->steps[i];
        if (!trace_step(trace_fd, "before", i, s)) {
            trace_errno = errno ? errno : EIO;
            goto cleanup;
        }
        unsigned target = s->target & 1U;
        switch (s->action) {
        case ACT_SEND:
            do_send(&r, s, &tc->result, legacy_case, socket_send_trait,
                    &socket_rights_budget);
            break;
        case ACT_RECV: do_recv(&r, s, &tc->result); break;
        case ACT_SETOPT: do_option(&r, s, &tc->result, true); break;
        case ACT_GETOPT: do_option(&r, s, &tc->result, false); break;
        case ACT_SHUTDOWN: {
            unsigned how = s->option % 3U;
            if (shutdown(r.sock[target], (int)how))
                record_error(&tc->result, ACT_SHUTDOWN, errno);
            else tc->result.lifecycle |= LIFE_SHUT_RD << how;
            break;
        }
        case ACT_CLOSE:
            if (r.sock[target] >= 0) {
                if (socket_rights_possible) drain_socket_rights(r.sock[target]);
                close(r.sock[target]); r.sock[target] = -1;
                tc->result.lifecycle |= LIFE_CLOSE_0 << target;
            } else record_error(&tc->result, ACT_CLOSE, EBADF);
            break;
        case ACT_RECREATE:
            for (unsigned j = 0; j < 2; j++) {
                if (socket_rights_possible) drain_socket_rights(r.sock[j]);
                if (r.sock[j] >= 0) close(r.sock[j]);
                r.sock[j] = -1;
            }
            if (make_pair(&r, (s->option & 1U) ? SOCK_DGRAM : SOCK_STREAM))
                tc->result.lifecycle |= (s->option & 1U) ?
                    LIFE_RECREATE_DGRAM : LIFE_RECREATE_STREAM;
            else record_error(&tc->result, ACT_RECREATE, errno);
            break;
        case ACT_POLL: do_poll(&r, s, &tc->result); break;
        default: break;
        }
        if (!trace_step(trace_fd, "after", i, s)) {
            trace_errno = errno ? errno : EIO;
            goto cleanup;
        }
    }
    if (!trace_record(trace_fd, "phase=cleanup_begin\n"))
        trace_errno = errno ? errno : EIO;
cleanup:
    if (socket_rights_possible) {
        drain_socket_rights(r.sock[0]);
        drain_socket_rights(r.sock[1]);
    }
    release_resources(&r);
    unsigned recovered;
    int first_fd;
    bool recovered_ok = recover_new_fds(&before, &recovered, &first_fd);
    free(before.open);
    if (recovered || !recovered_ok) {
        fd_recovery_cases++;
        fd_recovered_total += recovered;
        if (fd_audit_enabled || !fd_first_recovery_reported) {
            fprintf(stderr, "unixsock fd-recovery input=%016" PRIx64
                    " recovered=%u first_fd=%d cleanup=%s\n",
                    input_hash(tc), recovered, first_fd,
                    recovered_ok ? "ok" : "failed");
            fd_first_recovery_reported = true;
        }
    }
    if (!recovered_ok || trace_errno) {
        errno = trace_errno ? trace_errno : EIO;
        return false;
    }
    tc->feedback = feedback_hash(&tc->result, tc->version, tc->reserved);
    return trace_record(trace_fd, "phase=cleanup_complete\n");
}

static bool execute_case(unixsock_case_t *tc) {
    return execute_case_traced(tc, -1);
}

/* Pending inputs have no recorded observation to compare against. */
static int replay_case_traced(unixsock_case_t *tc,
                              bool *stored_feedback_valid, int trace_fd) {
    uint64_t saved_feedback = tc->feedback;
    result_t saved_result = tc->result;
    *stored_feedback_valid = saved_feedback != 0 &&
        saved_feedback == feedback_hash(&saved_result, tc->version, tc->reserved);
    if (!execute_case_traced(tc, trace_fd)) return -1;
    if (!saved_feedback) return 0;
    return *stored_feedback_valid && saved_feedback == tc->feedback &&
        memcmp(&saved_result, &tc->result, sizeof(saved_result)) == 0 ? 1 : 2;
}

static int replay_case(unixsock_case_t *tc, bool *stored_feedback_valid) {
    return replay_case_traced(tc, stored_feedback_valid, -1);
}

static bool add_step(unixsock_case_t *tc, unsigned action, unsigned target,
                     unsigned option, unsigned length, uint32_t value) {
    if (tc->step_count >= MAX_STEPS) return false;
    tc->steps[tc->step_count++] = (step_t){(uint8_t)action, (uint8_t)target,
        (uint8_t)option, (uint8_t)length, value};
    return true;
}

static step_t random_step(void) {
    static const uint8_t weighted[] = {
        ACT_SEND, ACT_SEND, ACT_SEND, ACT_RECV, ACT_RECV, ACT_RECV,
        ACT_SETOPT, ACT_GETOPT, ACT_SHUTDOWN, ACT_CLOSE, ACT_RECREATE,
        ACT_POLL
    };
    step_t s = {.action=weighted[rnd(sizeof(weighted))],
                .target=(uint8_t)rnd(2), .option=(uint8_t)rnd(7),
                .length=(uint8_t)rnd(RECV_BYTES + 1U),
                .value=(uint32_t)rand64()};
    if (s.action == ACT_SEND) s.length %= SEND_BYTES + 1U;
    return s;
}

static void fresh_case(unixsock_case_t *tc, bool socket_rights) {
    memset(tc, 0, sizeof(*tc));
    tc->magic = CASE_MAGIC; tc->version = CASE_VERSION;
    tc->reserved = socket_rights ?
        CASE_SOCKET_RIGHTS | CASE_SOCKET_SEND_TRAIT : 0;
    if (rnd(3) == 0) add_step(tc, ACT_RECREATE, 0, rnd(2), 0, 0);
    unsigned sender = rnd(2);
    add_step(tc, ACT_SEND, sender, 1 + rnd(3), 1 + rnd(SEND_BYTES),
             (uint32_t)rand64());
    /* Keep some queued rights in flight across a lifecycle operation. The
       older SEND -> RECV prefix immediately consumed them in every fresh
       case, leaving close/shutdown ordering to later mutations alone. Avoid
       seeding the already observed SEND -> CLOSE(sender) -> SHUTDOWN(peer)
       sequence directly; replay of existing cases is unchanged. */
    unsigned route = rnd(4);
    if (route == 1 || route == 2)
        add_step(tc, ACT_SHUTDOWN, route == 1 ? sender : 1 - sender,
                 rnd(3), 0, 0);
    else if (route == 3)
        add_step(tc, ACT_CLOSE, 1 - sender, 0, 0, 0);
    if (route != 3)
        add_step(tc, ACT_RECV, 1 - sender, 2 + rnd(3),
                 1 + rnd(RECV_BYTES), 0);
    unsigned count = 3 + rnd(MAX_STEPS - tc->step_count - 2);
    for (unsigned i = 0; i < count; i++) {
        step_t s = random_step();
        add_step(tc, s.action, s.target, s.option, s.length, s.value);
    }
}

static void mutate_case(unixsock_case_t *tc) {
    unsigned changes = 1 + rnd(4);
    while (changes--) {
        unsigned edit = rnd(6);
        unsigned idx = rnd(tc->step_count);
        if (edit == 0 && tc->step_count < MAX_STEPS) {
            memmove(&tc->steps[idx + 1], &tc->steps[idx],
                    (tc->step_count - idx) * sizeof(step_t));
            tc->steps[idx] = random_step(); tc->step_count++;
        } else if (edit == 1 && tc->step_count > 1) {
            memmove(&tc->steps[idx], &tc->steps[idx + 1],
                    (tc->step_count - idx - 1) * sizeof(step_t));
            tc->step_count--;
            memset(&tc->steps[tc->step_count], 0, sizeof(step_t));
        } else if (edit == 2) tc->steps[idx] = random_step();
        else if (edit == 3) tc->steps[idx].option = (uint8_t)rnd(7);
        else if (edit == 4) tc->steps[idx].target ^= 1U;
        else {
            tc->steps[idx].length = (uint8_t)rnd(RECV_BYTES + 1U);
            tc->steps[idx].value ^= (uint32_t)rand64();
        }
    }
    tc->feedback = 0;
    memset(&tc->result, 0, sizeof(tc->result));
}

static void generate_case(unixsock_case_t *tc, bool socket_rights) {
    if (corpus_count && rnd(10) < 7) {
        *tc = *corpus[rnd((uint32_t)corpus_count)];
        tc->version = CASE_VERSION;
        tc->reserved = socket_rights ?
            CASE_SOCKET_RIGHTS | CASE_SOCKET_SEND_TRAIT : 0;
        mutate_case(tc);
    } else fresh_case(tc, socket_rights);
}

static uint64_t elapsed_ms(const struct timespec *start) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    uint64_t seconds = (uint64_t)(now.tv_sec - start->tv_sec) * 1000U;
    int64_t nanos = now.tv_nsec - start->tv_nsec;
    return nanos < 0 ? seconds - 1000U + (uint64_t)((nanos + 1000000000L) / 1000000L) :
        seconds + (uint64_t)(nanos / 1000000L);
}

static bool parse_u64(const char *arg, uint64_t *value) {
    if (!arg || !*arg || *arg == '-') return false;
    errno = 0;
    char *end;
    unsigned long long n = strtoull(arg, &end, 0);
    if (errno || *end) return false;
    *value = (uint64_t)n;
    return true;
}

static void print_result(const unixsock_case_t *tc) {
    const result_t *r = &tc->result;
    printf("feedback=%016" PRIx64 " send_ok=%08x recv_ok=%08x options_ok=%08x "
           "lifecycle=%08x recv_flags=%08x rights=%08x poll_bits=%08x "
           "errors=%08x transfer_classes=%08x errors_by_action=%08x\n",
           tc->feedback, r->send_ok, r->recv_ok, r->options_ok,
           r->lifecycle, r->recv_flags, r->rights, r->poll_bits,
           r->errors, r->transfer_classes, r->errors_by_action);
}

static void usage(FILE *out) {
    fprintf(out, "Usage:\n"
        "  odyssey-unixsock fuzz [--duration SECONDS] [--iterations N] "
        "[--workdir DIR] [--seed N] [--socket-rights] [--fd-audit] "
        "[--case-gate-stdio] [--skip-known-spin] [--skip-known-panic]\n"
        "  odyssey-unixsock replay --case FILE [--workdir DIR] [--fd-audit] "
        "[--trace-steps]\n"
        "  odyssey-unixsock selftest\n\n"
        "Defaults: duration 60 seconds, iterations unlimited, "
        "workdir runs/unixsock.\n"
        "New v2 cases send /dev/null rights by default. --socket-rights "
        "permits one socket endpoint right per v2 case.\n"
        "Replay honors stored v1/v2 semantics; v1 may pass socket rights "
        "and an extra fd 0 in malformed mode 5.\n"
        "--trace-steps writes and syncs each replay step before and after "
        "execution to a unique file in the workdir.\n"
        "--skip-known-spin omits one internal file-rights recvmsg spin "
        "input shape from fuzz and corpus loading; replay is unchanged. "
        "--skip-known-panic omits the observed socket self-rights, close, "
        "peer shutdown shape across payload sizes and directions. "
        "After 4096 consecutive generated "
        "shape skips, fuzz stops with status 2.\n"
        "A pending-unixsock-PID.case is synchronized before each execution "
        "unless the case gate synchronizes the input before ACK.\n"
        "--case-gate-stdio reserves stdout for framed case records and stdin "
        "for ACKs. Use scripts/remote-case-gate.py to receive them.\n");
}

/* Pure shape checks only: none of these cases may reach execute_case(). */
static bool selftest_known_spin_matcher(void) {
    unixsock_case_t positive = {.magic=CASE_MAGIC, .version=CASE_VERSION};
    if (!add_step(&positive, ACT_SEND, 0, 3, 0, UINT32_C(0xa8de22f5)) ||
        !add_step(&positive, ACT_RECV, 1, 2, 0, UINT32_C(0x75d05502)) ||
        !add_step(&positive, ACT_RECV, 1, 3, 54, UINT32_C(0x5eca8a35)) ||
        !valid_case(&positive) || !matches_internal_recv_spin_shape(&positive))
        return false;

    unixsock_case_t control = positive;
    control.steps[2].value &= ~UINT32_C(1); /* final recv without PEEK */
    if (matches_internal_recv_spin_shape(&control)) return false;
    control = positive;
    control.steps[2].length = 0; /* final PEEK has no payload buffer */
    if (matches_internal_recv_spin_shape(&control)) return false;
    control = positive;
    control.steps[0].option = 0; /* zero-byte send without rights */
    if (matches_internal_recv_spin_shape(&control)) return false;
    control = positive;
    control.steps[0].length = 1; /* send with a payload */
    if (matches_internal_recv_spin_shape(&control)) return false;
    control = positive;
    control.steps[1].value |= UINT32_C(1); /* zero-byte recv uses PEEK */
    if (matches_internal_recv_spin_shape(&control)) return false;

    unixsock_case_t interleaved = {.magic=CASE_MAGIC, .version=CASE_VERSION};
    if (!add_step(&interleaved, ACT_SEND, 0, 3, 0,
                  UINT32_C(0xa8de22f5)) ||
        !add_step(&interleaved, ACT_RECV, 1, 2, 0,
                  UINT32_C(0x75d05502)) ||
        !add_step(&interleaved, ACT_SEND, 0, 3, 31,
                  UINT32_C(0x64d06db9)) ||
        !add_step(&interleaved, ACT_SHUTDOWN, 0, SHUT_RD, 0, 0) ||
        !add_step(&interleaved, ACT_RECV, 1, 3, 54,
                  UINT32_C(0x5eca8a35)) ||
        !matches_internal_recv_spin_shape(&interleaved)) return false;
    interleaved.steps[3].option = SHUT_WR;
    return !matches_internal_recv_spin_shape(&interleaved);
}

/* Pure input-shape checks: these inputs never enter execute_case(). */
static bool selftest_known_panic_matcher(void) {
    unixsock_case_t positive = {.magic=CASE_MAGIC, .version=CASE_VERSION,
                                .reserved=CASE_SOCKET_RIGHTS};
    if (!add_step(&positive, ACT_SEND, 0, 2, 23, UINT32_C(1991815144)) ||
        !add_step(&positive, ACT_CLOSE, 0, 3, 85, UINT32_C(2702456299)) ||
        !add_step(&positive, ACT_SHUTDOWN, 1, 2, 74,
                  UINT32_C(1740312930)) ||
        !valid_case(&positive) ||
        !matches_internal_mutex_panic_shape(&positive)) return false;

    unixsock_case_t control = positive;
    control.reserved = CASE_SOCKET_RIGHTS | CASE_SOCKET_SEND_TRAIT;
    if (!matches_internal_mutex_panic_shape(&control)) return false;
    control.reserved = 0; /* file rights cannot self-reference */
    if (matches_internal_mutex_panic_shape(&control)) return false;
    control.version = LEGACY_CASE_VERSION; /* old format is not screened */
    if (matches_internal_mutex_panic_shape(&control)) return false;
    control = positive;
    control.steps[0].option = 0; /* no control message */
    if (matches_internal_mutex_panic_shape(&control)) return false;
    control = positive;
    control.steps[0].length = 0; /* newer gated input has zero payload */
    if (!matches_internal_mutex_panic_shape(&control)) return false;
    control = positive;
    control.steps[0].value = UINT32_C(16); /* first right is peer */
    if (matches_internal_mutex_panic_shape(&control)) return false;
    control = positive;
    control.steps[1].target = 1; /* peer closed instead of sender */
    if (matches_internal_mutex_panic_shape(&control)) return false;
    control = positive;
    control.steps[2].target = 0; /* shutdown on closed sender */
    if (matches_internal_mutex_panic_shape(&control)) return false;
    control = positive;
    control.steps[2].option = SHUT_RD; /* broader gated-input shape */
    if (!matches_internal_mutex_panic_shape(&control)) return false;
    control.steps[2].option = SHUT_WR;
    if (!matches_internal_mutex_panic_shape(&control)) return false;

    unixsock_case_t gated = {.magic=CASE_MAGIC, .version=CASE_VERSION,
                             .reserved=CASE_SOCKET_RIGHTS |
                                       CASE_SOCKET_SEND_TRAIT};
    if (!add_step(&gated, ACT_SEND, 1, 1, 0,
                  UINT32_C(1624307020)) ||
        !add_step(&gated, ACT_CLOSE, 1, 4, 25,
                  UINT32_C(2343284577)) ||
        !add_step(&gated, ACT_SHUTDOWN, 0, 3, 54,
                  UINT32_C(2551751229)) ||
        !valid_case(&gated) ||
        !matches_internal_mutex_panic_shape(&gated)) return false;
    gated.steps[2].target = 1; /* shutdown on the closed sender */
    if (matches_internal_mutex_panic_shape(&gated)) return false;

    unixsock_case_t closed_shutdown = positive;
    closed_shutdown.step_count = 2;
    if (!add_step(&closed_shutdown, ACT_SHUTDOWN, 0, SHUT_RD, 0, 0) ||
        !add_step(&closed_shutdown, ACT_SHUTDOWN, 1, SHUT_RDWR, 74,
                  UINT32_C(1740312930)) ||
        !matches_internal_mutex_panic_shape(&closed_shutdown)) return false;
    closed_shutdown.steps[3].target = 0;
    if (matches_internal_mutex_panic_shape(&closed_shutdown)) return false;

    unixsock_case_t interleaved = positive;
    interleaved.step_count = 1;
    if (!add_step(&interleaved, ACT_RECV, 0, 3, 40, 0) ||
        !add_step(&interleaved, ACT_CLOSE, 0, 3, 85,
                  UINT32_C(2702456299)) ||
        !add_step(&interleaved, ACT_SEND, 1, 1, 7, 0) ||
        !add_step(&interleaved, ACT_SHUTDOWN, 1, 2, 74,
                  UINT32_C(1740312930)) ||
        !matches_internal_mutex_panic_shape(&interleaved)) return false;
    interleaved.steps[2].action = ACT_RECREATE;
    interleaved.steps[2].option = 0; /* new pair has no queued right */
    if (matches_internal_mutex_panic_shape(&interleaved)) return false;

    unixsock_case_t datagram = positive;
    datagram.step_count = 0;
    if (!add_step(&datagram, ACT_RECREATE, 0, 1, 0, 0) ||
        !add_step(&datagram, ACT_SEND, 0, 2, 23,
                  UINT32_C(1991815144)) ||
        !add_step(&datagram, ACT_CLOSE, 0, 3, 85,
                  UINT32_C(2702456299)) ||
        !add_step(&datagram, ACT_SHUTDOWN, 1, 2, 74,
                  UINT32_C(1740312930)) ||
        matches_internal_mutex_panic_shape(&datagram)) return false;

    unixsock_case_t budget = positive;
    budget.step_count = 0;
    if (!add_step(&budget, ACT_SEND, 0, 2, 1, 16) ||
        !add_step(&budget, ACT_SEND, 0, 2, 23,
                  UINT32_C(1991815144)) ||
        !add_step(&budget, ACT_CLOSE, 0, 3, 85,
                  UINT32_C(2702456299)) ||
        !add_step(&budget, ACT_SHUTDOWN, 1, 2, 74,
                  UINT32_C(1740312930)) ||
        matches_internal_mutex_panic_shape(&budget)) return false;
    budget.reserved |= CASE_SOCKET_SEND_TRAIT;
    return matches_internal_mutex_panic_shape(&budget);
}

static int selftest(void) {
    char path[] = "/tmp/odyssey-unixsock-selftest.XXXXXX";
    if (!mkdtemp(path)) { perror("mkdtemp"); return 1; }
    config_t cfg = {0};
    snprintf(cfg.workdir, sizeof(cfg.workdir), "%s", path);
    bool ok = prepare_workdir(&cfg) && selftest_known_spin_matcher() &&
        selftest_known_panic_matcher();
    unixsock_case_t tc = {.magic=CASE_MAGIC, .version=CASE_VERSION}, loaded;
    add_step(&tc, ACT_SEND, 0, 1, 8, 0);
    add_step(&tc, ACT_RECV, 1, 4, 16, 0);
    char pending[PATH_MAX] = {0};
    int pending_fd = ok ? create_pending(&cfg, pending, sizeof(pending)) : -1;
    if (ok) ok = pending_fd >= 0 && valid_case(&tc) &&
        write_pending(pending_fd, &tc, true);
    if (pending_fd >= 0 && close(pending_fd)) ok = false;
    if (ok) ok = read_case(pending, &loaded) &&
        memcmp(&tc, &loaded, sizeof(tc)) == 0;
    if (ok) {
        fd_snapshot_t before = {0};
        ok = take_fd_snapshot(&before);
        if (ok) {
            int probe = open("/dev/null", O_RDONLY);
            unsigned recovered = 0;
            int first_fd = -1;
            ok = probe >= 0 && recover_new_fds(&before, &recovered,
                                                 &first_fd) &&
                recovered == 1 && first_fd == probe && !fd_is_open(probe);
            if (probe >= 0 && fd_is_open(probe)) close(probe);
            free(before.open);
        }
    }
    if (ok) {
        control_t control = {0};
        struct cmsghdr *hdr = (struct cmsghdr *)control.bytes;
        hdr->cmsg_level = SOL_SOCKET;
        hdr->cmsg_type = SCM_RIGHTS;
        hdr->cmsg_len = CMSG_LEN(3 * sizeof(int));
        int probe = open("/dev/null", O_RDONLY);
        if (probe >= 0) memcpy(CMSG_DATA(hdr), &probe, sizeof(probe));
        struct msghdr msg = {.msg_control=control.bytes,
                             .msg_controllen=CMSG_SPACE(sizeof(int))};
        if (probe < 0) ok = false;
        if (ok) ok = close_received_rights(&control, &msg,
                                           msg.msg_controllen, true) == 1 &&
                     fd_is_open(probe);
        if (ok) ok = close_received_rights(&control, &msg,
                                           msg.msg_controllen, false) == 1 &&
                     !fd_is_open(probe);
        if (probe >= 0 && fd_is_open(probe)) close(probe);
    }
    if (ok) {
        char fifo_path[PATH_MAX];
        bool created = path_join(fifo_path, sizeof(fifo_path), path,
                                 "blocked.case") && mkfifo(fifo_path, 0600) == 0;
        ok = created;
        if (created) {
            ok = !read_case(fifo_path, &loaded);
            if (unlink(fifo_path)) ok = false;
        }
    }
    if (ok) {
        char alias_path[PATH_MAX];
        bool created = path_join(alias_path, sizeof(alias_path), path,
                                 "alias.case") && symlink(pending, alias_path) == 0;
        ok = created;
        if (created) {
            ok = !read_case(alias_path, &loaded);
            if (unlink(alias_path)) ok = false;
        }
    }
    if (ok) ok = execute_case(&tc) && (tc.result.send_ok & (1U << 1)) &&
        (tc.result.recv_ok & (1U << 4)) && (tc.result.rights & (1U << 1));
    if (ok) {
        unixsock_case_t replayed = tc;
        bool saved_valid = false;
        ok = replay_case(&replayed, &saved_valid) == 1 && saved_valid;
        replayed = tc;
        replayed.feedback = tc.feedback == 1 ? 2 : 1;
        if (ok) ok = replay_case(&replayed, &saved_valid) == 2 && !saved_valid;
        replayed = tc;
        replayed.feedback = 0;
        if (ok) ok = replay_case(&replayed, &saved_valid) == 0 && !saved_valid;
    }
    if (ok) ok = save_case(&cfg, &tc) == SAVE_NEW &&
        save_case(&cfg, &tc) == SAVE_EXISTS;
    unixsock_case_t optin = tc;
    optin.reserved = CASE_SOCKET_RIGHTS;
    if (ok) ok = valid_case(&optin) && !same_input(&tc, &optin) &&
        input_hash(&tc) != input_hash(&optin) &&
        execute_case(&optin) && tc.feedback != optin.feedback &&
        save_case(&cfg, &optin) == SAVE_NEW &&
        save_case(&cfg, &optin) == SAVE_EXISTS;
    unixsock_case_t legacy = tc;
    legacy.version = LEGACY_CASE_VERSION;
    if (ok) ok = valid_case(&legacy) && !same_input(&tc, &legacy) &&
        input_hash(&tc) != input_hash(&legacy) &&
        execute_case(&legacy) &&
        legacy.feedback != tc.feedback && legacy.feedback != optin.feedback &&
        save_case(&cfg, &legacy) == SAVE_NEW &&
        save_case(&cfg, &legacy) == SAVE_EXISTS;
    if (ok) {
        unixsock_case_t file_right = {.magic=CASE_MAGIC, .version=CASE_VERSION,
            .reserved=CASE_SOCKET_RIGHTS | CASE_SOCKET_SEND_TRAIT};
        add_step(&file_right, ACT_SEND, 0, 1, 8, 0);
        add_step(&file_right, ACT_RECV, 1, 4, 16, 0);
        unixsock_case_t socket_right = file_right;
        socket_right.steps[0].value = 33; /* one right: live endpoint 0 */
        ok = valid_case(&file_right) && valid_case(&socket_right) &&
            input_hash(&file_right) != input_hash(&socket_right) &&
            execute_case(&file_right) && execute_case(&socket_right) &&
            (file_right.result.send_ok & (1U << 1)) &&
            (socket_right.result.send_ok & (1U << 1)) &&
            (file_right.result.rights & 0x7fU) ==
                (socket_right.result.rights & 0x7fU) &&
            !(file_right.result.rights & RIGHTS_SOCKET_SEND_OK) &&
            (socket_right.result.rights & RIGHTS_SOCKET_SEND_OK) &&
            file_right.feedback != socket_right.feedback;
    }
    if (ok) {
        resources_t failed_send;
        ok = prepare_resources(&failed_send);
        if (ok) {
            close(failed_send.sock[0]);
            failed_send.sock[0] = -1;
            result_t result = {0};
            bool budget = true;
            step_t failed = {.action=ACT_SEND, .target=0, .option=1,
                             .length=8, .value=1U << 4};
            do_send(&failed_send, &failed, &result, false, true, &budget);
            ok = budget && (result.errors & ERR_BADF) &&
                !(result.rights & RIGHTS_SOCKET_SEND_OK);
            release_resources(&failed_send);
        }
    }
    if (ok) {
        resources_t fake = {.sock={100, 101}, .source_fd=42};
        bool budget = false;
        step_t sample = {.value=1U << 4};
        int rights[MAX_RIGHTS + 1U] = {0};
        fill_rights(&fake, &sample, 2, 1, false, &budget, rights);
        ok = rights[0] == 42 && rights[1] == 42;
        budget = true;
        fill_rights(&fake, &sample, 2, 1, false, &budget, rights);
        ok = ok && rights[0] == 101 && rights[1] == 42 && !budget;
        rights[2] = 0;
        fill_rights(&fake, &sample, 2, 5, false, &budget, rights);
        ok = ok && rights[0] == 42 && rights[1] == 42 && rights[2] == 42;
        fill_rights(&fake, &sample, 2, 1, true, &budget, rights);
        ok = ok && rights[0] == 101 && rights[1] == 42;
    }
    if (ok) {
        unixsock_case_t stale = tc;
        stale.result.errors ^= ERR_BADF;
        stale.feedback = feedback_hash(&stale.result, stale.version,
                                       stale.reserved);
        char directory[PATH_MAX], stale_path[PATH_MAX], name[64];
        int n = snprintf(name, sizeof(name), "%016" PRIx64 ".case",
                         input_hash(&stale));
        ok = n > 0 && (size_t)n < sizeof(name) &&
            path_join(directory, sizeof(directory), path, "corpus") &&
            path_join(stale_path, sizeof(stale_path), directory, name);
        if (ok) {
            int fd = open(stale_path, O_WRONLY | O_TRUNC);
            ok = fd >= 0 && write_all(fd, &stale, sizeof(stale)) &&
                fsync(fd) == 0;
            if (fd >= 0 && close(fd)) ok = false;
        }
    }
    if (ok) {
        ok = load_corpus(&cfg, -1) && corpus_count == 3 &&
            corpus_reobserved == 3 && corpus_changed >= 1 &&
            seen_has(feedback_seen, tc.feedback) &&
            seen_has(feedback_seen, optin.feedback) &&
            seen_has(feedback_seen, legacy.feedback) &&
            seen_has(input_seen, input_hash(&tc)) &&
            seen_has(input_seen, input_hash(&optin)) &&
            seen_has(input_seen, input_hash(&legacy)) &&
            !has_new_feature(&tc.result, tc.version, tc.reserved) &&
            !has_new_feature(&optin.result, optin.version, optin.reserved) &&
            !has_new_feature(&legacy.result, legacy.version, legacy.reserved);
    }
    if (ok) {
        unixsock_case_t datagram = {.magic=CASE_MAGIC, .version=CASE_VERSION};
        add_step(&datagram, ACT_RECREATE, 0, 1, 0, 0);
        add_step(&datagram, ACT_SEND, 1, 2, 24, 1);
        add_step(&datagram, ACT_RECV, 0, 3, 24, 0);
        ok = execute_case(&datagram) &&
            (datagram.result.lifecycle & LIFE_RECREATE_DGRAM) &&
            datagram.result.send_ok && datagram.result.recv_ok;
    }
    print_result(&tc);
    release_corpus();
    char corpus_dir[PATH_MAX], case_path[PATH_MAX], name[64];
    snprintf(name, sizeof(name), "%016" PRIx64 ".case", input_hash(&tc));
    path_join(corpus_dir, sizeof(corpus_dir), path, "corpus");
    path_join(case_path, sizeof(case_path), corpus_dir, name);
    unlink(case_path);
    snprintf(name, sizeof(name), "%016" PRIx64 ".case", input_hash(&optin));
    path_join(case_path, sizeof(case_path), corpus_dir, name);
    unlink(case_path);
    snprintf(name, sizeof(name), "%016" PRIx64 ".case", input_hash(&legacy));
    path_join(case_path, sizeof(case_path), corpus_dir, name);
    unlink(case_path); unlink(pending); rmdir(corpus_dir); rmdir(path);
    fprintf(stderr, "unixsock selftest: %s\n", ok ? "ok" : "failed");
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 2) { usage(stderr); return 2; }
    if (!strcmp(argv[1], "selftest")) return selftest();
    bool fuzz = !strcmp(argv[1], "fuzz");
    if (!fuzz && strcmp(argv[1], "replay")) { usage(stderr); return 2; }
    config_t cfg = {0};
    snprintf(cfg.workdir, sizeof(cfg.workdir), "runs/unixsock");
    cfg.duration = fuzz ? 60 : 0;
    cfg.seed = (uint64_t)time(NULL) ^ ((uint64_t)getpid() << 32);
    const char *case_path = NULL;
    bool duration_set = false, iterations_set = false;
    bool trace_steps = false;
    static const struct option options[] = {
        {"duration", required_argument, NULL, 'd'},
        {"iterations", required_argument, NULL, 'i'},
        {"workdir", required_argument, NULL, 'w'},
        {"seed", required_argument, NULL, 's'},
        {"case", required_argument, NULL, 'c'},
        {"socket-rights", no_argument, NULL, 'r'},
        {"fd-audit", no_argument, NULL, 'a'},
        {"case-gate-stdio", no_argument, NULL, 'g'},
        {"skip-known-spin", no_argument, NULL, 'k'},
        {"skip-known-panic", no_argument, NULL, 'p'},
        {"trace-steps", no_argument, NULL, 't'},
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
                value > UINT64_MAX / UINT64_C(1000)) { usage(stderr); return 2; }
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
        case 'r':
            if (!fuzz) { usage(stderr); return 2; }
            cfg.socket_rights = true; break;
        case 'a': cfg.fd_audit = true; break;
        case 'g':
            if (!fuzz) { usage(stderr); return 2; }
            cfg.case_gate_stdio = true; break;
        case 'k':
            if (!fuzz) { usage(stderr); return 2; }
            cfg.skip_known_spin = true; break;
        case 'p':
            if (!fuzz) { usage(stderr); return 2; }
            cfg.skip_known_panic = true; break;
        case 't':
            if (fuzz) { usage(stderr); return 2; }
            trace_steps = true; break;
        case 'h': usage(stdout); return 0;
        default: usage(stderr); return 2;
        }
    }
    if (optind != argc || (fuzz && case_path) || (!fuzz && !case_path)) {
        usage(stderr); return 2;
    }
    if (fuzz && iterations_set && !duration_set) cfg.duration = 0;
    if (fuzz && !cfg.duration && !cfg.iterations) {
        fprintf(stderr, "provide a positive duration or iteration limit\n"); return 2;
    }
    if (cfg.case_gate_stdio &&
        (isatty(STDIN_FILENO) || isatty(STDOUT_FILENO))) {
        fprintf(stderr, "case gate requires binary stdin/stdout pipes\n");
        return 2;
    }
    if (!prepare_workdir(&cfg)) { perror("workdir"); return 1; }
    fd_audit_enabled = cfg.fd_audit;
    case_gate_enabled = cfg.case_gate_stdio;
    signal(SIGPIPE, SIG_IGN);
    if (!fuzz) {
        unixsock_case_t tc;
        if (!read_case(case_path, &tc)) {
            fprintf(stderr, "invalid case: %s\n", case_path); return 1;
        }
        int trace_fd = -1;
        char trace_path[PATH_MAX];
        if (trace_steps) {
            trace_fd = open_replay_trace(&cfg, &tc, trace_path,
                                         sizeof(trace_path));
            if (trace_fd < 0) { perror("step trace"); return 1; }
            fprintf(stderr, "step trace: %s\n", trace_path);
        }
        uint64_t stored_feedback = tc.feedback;
        bool stored_feedback_valid = false;
        int replay_status = replay_case_traced(&tc, &stored_feedback_valid,
                                               trace_fd);
        int replay_errno = errno;
        if (trace_fd >= 0 && close(trace_fd)) {
            perror("step trace close");
            return 1;
        }
        errno = replay_errno;
        if (replay_status < 0) {
            perror(trace_steps ? "step trace or replay" : "unixsock setup");
            return 1;
        }
        print_result(&tc);
        if (stored_feedback) {
            printf("stored_feedback=%016" PRIx64 " stored_feedback_valid=%s "
                   "feedback_match=%s\n", stored_feedback,
                   stored_feedback_valid ? "yes" : "no",
                   !stored_feedback_valid ? "invalid_stored" :
                   replay_status == 1 ? "yes" : "no");
        } else {
            puts("stored_feedback=none feedback_match=unavailable");
        }
        return replay_status == 2 ? 3 : 0;
    }
    if (!write_run_marker(&cfg, "run-start", 0)) {
        fprintf(stderr, "cannot create run-start; use a fresh workdir "
                        "and copy prior corpus into it if needed\n");
        if (case_gate_enabled) gate_send('E', 1, case_gate_sequence, NULL, 0);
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
        perror("pending case"); write_run_marker(&cfg, "run-end", 1);
        if (case_gate_enabled) gate_send('E', 1, case_gate_sequence, NULL, 0);
        return 1;
    }
    if (!load_corpus(&cfg, pending_fd)) {
        perror("load corpus");
        close(pending_fd);
        write_run_marker(&cfg, "run-end", 1);
        release_corpus();
        if (case_gate_enabled) gate_send('E', 1, case_gate_sequence, NULL, 0);
        return 1;
    }
    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    uint64_t attempts = 0, executions = 0, discoveries = 0;
    uint64_t skipped_non_novel = 0;
    unsigned known_shape_skip_streak = 0;
    int status = 0;
    while (!stop_requested && (!cfg.iterations || executions < cfg.iterations) &&
           (!cfg.duration || elapsed_ms(&start) < cfg.duration * UINT64_C(1000))) {
        if (corpus_count >= MAX_CASES) {
            fprintf(stderr, "corpus limit (%u cases) reached; stopping\n", MAX_CASES);
            status = 2; break;
        }
        unixsock_case_t tc;
        generate_case(&tc, cfg.socket_rights);
        attempts++;
        bool skip_spin = cfg.skip_known_spin &&
            matches_internal_recv_spin_shape(&tc);
        bool skip_panic = !skip_spin && cfg.skip_known_panic &&
            matches_internal_mutex_panic_shape(&tc);
        if (skip_spin || skip_panic) {
            if (skip_spin) skipped_known_spin++;
            else skipped_known_panic++;
            if (++known_shape_skip_streak >= MAX_KNOWN_SHAPE_SKIP_STREAK) {
                fprintf(stderr, "known input shapes skipped %u consecutive "
                        "generated cases; stopping without progress\n",
                        known_shape_skip_streak);
                status = 2;
                break;
            }
            continue;
        }
        known_shape_skip_streak = 0;
        if (!write_pending(pending_fd, &tc, !case_gate_enabled)) {
            perror("pending case"); status = 1; break;
        }
        if (!execute_case_gated(&tc)) {
            perror("unixsock setup"); status = 1; break;
        }
        executions++;
        if (seen_has(feedback_seen, tc.feedback) ||
            !has_new_feature(&tc.result, tc.version, tc.reserved)) {
            skipped_non_novel++; continue;
        }
        uint64_t ih = input_hash(&tc);
        if (seen_has(input_seen, ih)) { skipped_non_novel++; continue; }
        save_status_t saved = save_case(&cfg, &tc);
        if (saved == SAVE_ERROR) {
            fprintf(stderr, "could not save corpus case\n"); status = 1; break;
        }
        seen_add(feedback_seen, tc.feedback);
        seen_add(input_seen, ih);
        mark_features(&tc.result, tc.version, tc.reserved);
        if (saved == SAVE_NEW) {
            discoveries++;
            if (!append_case(&tc)) {
                fprintf(stderr, "could not retain new corpus case in memory\n");
                status = 1; break;
            }
        }
    }
    uint64_t ms = elapsed_ms(&start);
    fprintf(case_gate_enabled ? stderr : stdout,
           "attempts=%" PRIu64 " executions=%" PRIu64
           " discoveries=%" PRIu64 " skipped_non_novel=%" PRIu64
           " skipped_known_spin=%" PRIu64
           " skipped_known_panic=%" PRIu64
           " corpus=%zu elapsed_ms=%" PRIu64
           " calls_per_second=%.1f seed=%" PRIu64
           " fd_checks=%" PRIu64 " fd_recovery_cases=%" PRIu64
           " fd_recovered_total=%" PRIu64
           " corpus_reobserved=%" PRIu64
           " corpus_changed=%" PRIu64 "\n",
           attempts, executions, discoveries, skipped_non_novel,
           skipped_known_spin, skipped_known_panic, corpus_count, ms,
           ms ? (double)executions * 1000.0 / (double)ms : 0.0, cfg.seed,
           fd_audit_checks, fd_recovery_cases, fd_recovered_total,
           corpus_reobserved, corpus_changed);
    if (close(pending_fd)) status = 1;
    release_corpus();
    if (!write_run_marker(&cfg, "run-end", status)) {
        fprintf(stderr, "could not create run-end\n"); status = 1;
    }
    if (case_gate_enabled && !gate_send('E', (uint8_t)status,
                                         case_gate_sequence, NULL, 0)) {
        perror("case gate completion"); status = 1;
    }
    return status;
}
