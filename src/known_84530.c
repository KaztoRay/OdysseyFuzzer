#define _DARWIN_C_SOURCE
#include <aio.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Historical AIO/kqueue disclosure path, CVE-2026-84530. This probe only
 * reports a redacted candidate observation. Apple fixed the macOS issue in
 * Tahoe 26.7. The credited researcher's macOS PoC does not document a tested
 * macOS build, so no observation here is an automatic CVE confirmation. */
#define KNOWN_ID "CVE-2026-84530"
#define MAX_DURATION 5U
#define MAX_ITERATIONS 4U
#define POLLS_PER_ITERATION 100U
#define POLL_INTERVAL_MS 10U
#define FIFO_READ_BYTES 16U
#define EXTINFO_CAPACITY 16U
#define TIMER_MARKER UINT64_C(0x5151515152525252)
#define AIO_MARKER UINT64_C(0x4141414142424242)
#ifndef PROC_PIDFDKQUEUE_EXTINFO
#define PROC_PIDFDKQUEUE_EXTINFO 9
#endif

/* The public libproc entry point returns a knote count for this flavor.
 * Errors are returned as zero with errno set by the libproc wrapper. */
extern int proc_pidfdinfo(int pid, int fd, int flavor, void *buffer,
                          int buffersize);

/* Match the 64-bit Darwin kevent_extinfo ABI described by the XNU source.
 * Naming these local avoids depending on SDK-private structure declarations. */
typedef struct {
    uint64_t ident;
    int16_t filter;
    uint16_t flags;
    int32_t qos;
    uint64_t udata;
    uint32_t fflags;
    uint32_t xflags;
    int64_t data;
    uint64_t ext[4];
} audit_kevent_qos_t;

typedef struct {
    audit_kevent_qos_t event;
    uint64_t sdata;
    int32_t status;
    int32_t sfflags;
    uint64_t reserved[2];
} audit_extinfo_t;

_Static_assert(sizeof(audit_extinfo_t) == 104, "extinfo ABI layout changed");
_Static_assert(offsetof(audit_extinfo_t, sdata) == 72,
               "extinfo saved-data offset changed");

typedef struct {
    uint32_t version;
    uint32_t polls_per_iteration;
    uint32_t poll_interval_ms;
    uint32_t fifo_read_bytes;
    uint32_t max_iterations;
    uint32_t reserved;
    uint64_t timer_marker;
    uint64_t aio_marker;
} recorded_input_t;

_Static_assert(sizeof(recorded_input_t) == 40,
               "recorded input layout changed");

static const recorded_input_t known_input = {
    .version = 1,
    .polls_per_iteration = POLLS_PER_ITERATION,
    .poll_interval_ms = POLL_INTERVAL_MS,
    .fifo_read_bytes = FIFO_READ_BYTES,
    .max_iterations = MAX_ITERATIONS,
    .timer_marker = TIMER_MARKER,
    .aio_marker = AIO_MARKER,
};

typedef struct {
    struct aiocb *cb;
    atomic_bool done;
    int result;
} submit_context_t;

typedef struct {
    uint64_t aio_observed;
    uint64_t timer_observed;
    uint64_t pointer_like;
    bool timer_pointer_like;
    bool baseline_missing;
    bool unexpected_data;
    bool candidate;
} observation_t;

static uint64_t now_ms(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000U + (uint64_t)now.tv_nsec / 1000000U;
}

static bool parse_u64(const char *text, uint64_t *out) {
    if (!text || !*text || !out) return false;
    for (const char *cursor = text; *cursor; cursor++) {
        if (*cursor < '0' || *cursor > '9') return false;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long value = strtoull(text, &end, 10);
    if (errno || *end) return false;
    *out = (uint64_t)value;
    return true;
}

static bool valid_config(uint64_t duration, uint64_t iterations,
                         const char *workdir) {
    return duration >= 1 && duration <= MAX_DURATION &&
        iterations >= 1 && iterations <= MAX_ITERATIONS &&
        workdir && *workdir && strlen(workdir) <= 1000;
}

static bool make_dir(const char *path) {
    char copy[1200];
    size_t length = strlen(path);
    if (!length || length >= sizeof(copy)) return false;
    memcpy(copy, path, length + 1);
    for (char *cursor = copy + 1; *cursor; cursor++) {
        if (*cursor != '/') continue;
        *cursor = 0;
        if (mkdir(copy, 0700) && errno != EEXIST) return false;
        *cursor = '/';
    }
    if (mkdir(copy, 0700) && errno != EEXIST) return false;
    struct stat st;
    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static bool create_file(const char *path, const void *bytes, size_t length) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) return false;
    const uint8_t *cursor = bytes;
    bool ok = true;
    while (length) {
        ssize_t count = write(fd, cursor, length);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) { ok = false; break; }
        cursor += count;
        length -= (size_t)count;
    }
    if (ok) ok = fsync(fd) == 0;
    if (close(fd)) ok = false;
    return ok;
}

static bool sync_directory(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    bool ok = fsync(fd) == 0;
    if (close(fd)) ok = false;
    return ok;
}

static bool preserve_input(const char *workdir, uint64_t duration,
                           uint64_t iterations) {
    char input_path[1200], marker_path[1200], marker[1200];
    int input_length = snprintf(input_path, sizeof(input_path),
                                "%s/input.bin", workdir);
    int marker_length = snprintf(marker_path, sizeof(marker_path),
                                 "%s/run-start", workdir);
    int text_length = snprintf(marker, sizeof(marker),
        "class=KernelAIO\nname=AIO-kqueue\ntype=0\n"
        "known_issue_id=" KNOWN_ID "\n"
        "classification=previously_disclosed\n"
        "evidence_status=redacted_candidate_only\n"
        "advisory=https://support.apple.com/en-us/149042\n"
        "reproducer_reference=https://github.com/vschko/CaseStudies/"
        "blob/main/CVE-2026-84530/poc-macos.c\n"
        "duration=%" PRIu64 "\niterations=%" PRIu64 "\nstarted=%lld\n",
        duration, iterations, (long long)time(NULL));
    return input_length >= 0 && marker_length >= 0 && text_length >= 0 &&
        (size_t)input_length < sizeof(input_path) &&
        (size_t)marker_length < sizeof(marker_path) &&
        (size_t)text_length < sizeof(marker) &&
        create_file(input_path, &known_input, sizeof(known_input)) &&
        create_file(marker_path, marker, (size_t)text_length) &&
        sync_directory(workdir);
}

static bool looks_like_kernel_pointer(uint64_t value) {
    return value != UINT64_MAX &&
        (value & UINT64_C(0xffff000000000000)) ==
            UINT64_C(0xffff000000000000);
}

static bool read_extinfo(int kqueue_fd, audit_extinfo_t *out, size_t *count) {
    memset(out, 0, sizeof(audit_extinfo_t) * EXTINFO_CAPACITY);
    errno = 0;
    int returned = proc_pidfdinfo(getpid(), kqueue_fd,
        PROC_PIDFDKQUEUE_EXTINFO, out,
        (int)(sizeof(audit_extinfo_t) * EXTINFO_CAPACITY));
    if (returned == 0 && errno != 0) return false;
    if (returned < 0) return false;
    *count = (size_t)returned;
    if (*count > EXTINFO_CAPACITY) *count = EXTINFO_CAPACITY;
    return true;
}

static void inspect_records(const audit_extinfo_t *records, size_t count,
                            uint64_t aiocb_address, observation_t *obs,
                            uint64_t *stable_value, unsigned *stable_hits) {
    for (size_t index = 0; index < count; index++) {
        const audit_extinfo_t *record = &records[index];
        if (record->event.filter == EVFILT_TIMER &&
            record->event.ident == 123 &&
            record->event.udata == TIMER_MARKER) {
            obs->timer_observed++;
            if (looks_like_kernel_pointer(record->sdata))
                obs->timer_pointer_like = true;
        }
        if (aiocb_address == 0 || record->event.filter != EVFILT_AIO ||
            record->event.ident != aiocb_address ||
            record->event.udata != AIO_MARKER) continue;
        obs->aio_observed++;
        if (record->event.data != 0) {
            obs->unexpected_data = true;
            continue;
        }
        if (!looks_like_kernel_pointer(record->sdata)) continue;
        obs->pointer_like++;
        if (*stable_value == record->sdata) {
            (*stable_hits)++;
        } else {
            *stable_value = record->sdata;
            *stable_hits = 1;
        }
        if (*stable_hits >= 2) obs->candidate = true;
    }
}

static bool open_fifo_pair(int *read_fd, int *write_fd,
                           uint32_t attempt) {
    const char *tmp = getenv("TMPDIR");
    if (!tmp || !*tmp) tmp = "/tmp";
    size_t tmp_length = strlen(tmp);
    char path[1200];
    int length = snprintf(path, sizeof(path), "%s%sodyssey-84530-%ld-%u-%u",
        tmp, tmp[tmp_length - 1] == '/' ? "" : "/", (long)getpid(),
        attempt, arc4random());
    if (length < 0 || (size_t)length >= sizeof(path)) return false;
    if (mkfifo(path, 0600)) return false;
    int reader = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (reader < 0) { unlink(path); return false; }
    int writer = open(path, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (writer < 0) { close(reader); unlink(path); return false; }
    int flags = fcntl(reader, F_GETFL);
    bool ok = flags >= 0 && fcntl(reader, F_SETFL, flags & ~O_NONBLOCK) == 0;
    if (unlink(path)) ok = false;
    if (!ok) { close(reader); close(writer); return false; }
    *read_fd = reader;
    *write_fd = writer;
    return true;
}

static void *submit_aio_read(void *opaque) {
    submit_context_t *context = opaque;
    context->result = aio_read(context->cb);
    atomic_store_explicit(&context->done, true, memory_order_release);
    return NULL;
}

static void timeout_exit(int signum) {
    (void)signum;
    static const char message[] = "known-84530 watchdog: probe timed out\n";
    (void)write(STDERR_FILENO, message, sizeof(message) - 1);
    _exit(124);
}

static void usage(FILE *out) {
    fprintf(out, "Usage: known-84530 [--duration SEC] [--iterations N] "
        "[--workdir DIR]\n"
        "       known-84530 --selftest\n"
        "Redacted candidate oracle only; no result proves a CVE match.\n");
}

static int selftest(void) {
    uint64_t parsed = 0;
    if (!parse_u64("4", &parsed) || parsed != MAX_ITERATIONS ||
        parse_u64("-1", &parsed) || parse_u64("1x", &parsed) ||
        !valid_config(5, 1, "runs/test") ||
        valid_config(6, 1, "runs/test") ||
        valid_config(5, MAX_ITERATIONS + 1U, "runs/test") ||
        known_input.fifo_read_bytes != FIFO_READ_BYTES ||
        known_input.polls_per_iteration != POLLS_PER_ITERATION ||
        known_input.aio_marker != AIO_MARKER) return 1;
    audit_extinfo_t records[2] = {0};
    records[0].event.filter = EVFILT_TIMER;
    records[0].event.ident = 123;
    records[0].event.udata = TIMER_MARKER;
    records[1].event.filter = EVFILT_AIO;
    records[1].event.ident = 0x1234;
    records[1].event.udata = AIO_MARKER;
    records[1].sdata = UINT64_C(0xfffffff012345678);
    observation_t observation = {0};
    uint64_t stable_value = 0;
    unsigned stable_hits = 0;
    inspect_records(records, 2, 0x1234, &observation,
                    &stable_value, &stable_hits);
    if (observation.candidate || observation.aio_observed != 1 ||
        observation.timer_observed != 1 || observation.pointer_like != 1 ||
        observation.timer_pointer_like || observation.unexpected_data)
        return 1;
    inspect_records(records, 2, 0x1234, &observation,
                    &stable_value, &stable_hits);
    if (!observation.candidate || observation.pointer_like != 2 ||
        stable_hits != 2) return 1;
    records[1].event.udata++;
    observation = (observation_t){0};
    inspect_records(records, 2, 0x1234, &observation,
                    &stable_value, &stable_hits);
    if (observation.aio_observed != 0 || observation.candidate) return 1;
    puts("known-84530 selftest passed");
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--selftest")) return selftest();

    const char *workdir = "runs/known/CVE-2026-84530";
    uint64_t duration = 5, iterations = 1;
    static const struct option options[] = {
        {"duration", required_argument, NULL, 'd'},
        {"iterations", required_argument, NULL, 'i'},
        {"workdir", required_argument, NULL, 'w'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0}
    };
    int opt;
    while ((opt = getopt_long(argc, argv, "", options, NULL)) != -1) {
        uint64_t value;
        if (opt == 'h') { usage(stdout); return 0; }
        if (opt == 'w') { workdir = optarg; continue; }
        if (!parse_u64(optarg, &value)) { usage(stderr); return 2; }
        if (opt == 'd') duration = value;
        else if (opt == 'i') iterations = value;
        else { usage(stderr); return 2; }
    }
    if (optind != argc || !valid_config(duration, iterations, workdir)) {
        usage(stderr);
        return 2;
    }
    if (!make_dir(workdir) || !preserve_input(workdir, duration, iterations)) {
        fprintf(stderr, "could not preserve known-path input and run marker\n");
        return 1;
    }

    struct sigaction action = {0};
    action.sa_handler = timeout_exit;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGALRM, &action, NULL)) { perror("sigaction"); return 1; }
    alarm(5);
    uint64_t deadline = now_ms() + duration * UINT64_C(1000);
    uint64_t strict_deadline = now_ms() + UINT64_C(4000);
    if (deadline > strict_deadline) deadline = strict_deadline;
    observation_t obs = {0};
    int status = 0;
    bool api_failed = false;
    uint64_t attempts = 0;
    audit_extinfo_t records[EXTINFO_CAPACITY];

    for (uint64_t iteration = 0; iteration < iterations &&
         now_ms() < deadline && !obs.candidate; iteration++) {
        int kq = kqueue();
        if (kq < 0) { api_failed = true; break; }
        struct kevent timer;
        EV_SET(&timer, 123, EVFILT_TIMER, EV_ADD | EV_ENABLE, 0, 60000,
               (void *)(uintptr_t)TIMER_MARKER);
        if (kevent(kq, &timer, 1, NULL, 0, NULL) != 0) {
            api_failed = true;
            close(kq);
            break;
        }
        size_t count = 0;
        if (!read_extinfo(kq, records, &count)) {
            api_failed = true;
            close(kq);
            break;
        }
        uint64_t stable_value = 0;
        unsigned stable_hits = 0;
        uint64_t timer_before = obs.timer_observed;
        inspect_records(records, count, 0, &obs,
                        &stable_value, &stable_hits);
        if (obs.timer_observed == timer_before) {
            obs.baseline_missing = true;
            close(kq);
            break;
        }

        int read_fd = -1, write_fd = -1;
        if (!open_fifo_pair(&read_fd, &write_fd, (uint32_t)iteration)) {
            api_failed = true;
            close(kq);
            break;
        }
        char buffer[FIFO_READ_BYTES] = {0};
        struct aiocb cb;
        memset(&cb, 0, sizeof(cb));
        cb.aio_fildes = read_fd;
        cb.aio_buf = buffer;
        cb.aio_nbytes = sizeof(buffer);
        cb.aio_sigevent.sigev_notify = SIGEV_KEVENT;
        cb.aio_sigevent.sigev_signo = kq;
        cb.aio_sigevent.sigev_value.sival_ptr =
            (void *)(uintptr_t)AIO_MARKER;
        submit_context_t context = {.cb = &cb, .result = -2};
        atomic_init(&context.done, false);
        pthread_t thread;
        int thread_error = pthread_create(&thread, NULL,
                                          submit_aio_read, &context);
        if (thread_error) {
            api_failed = true;
            close(read_fd); close(write_fd); close(kq);
            break;
        }
        attempts++;

        for (unsigned poll = 0; poll < POLLS_PER_ITERATION &&
             now_ms() < deadline && !obs.candidate &&
             !obs.timer_pointer_like && !obs.unexpected_data; poll++) {
            if (atomic_load_explicit(&context.done, memory_order_acquire) &&
                context.result != 0) {
                api_failed = true;
                break;
            }
            if (!read_extinfo(kq, records, &count)) {
                api_failed = true;
                break;
            }
            inspect_records(records, count, (uint64_t)(uintptr_t)&cb,
                            &obs, &stable_value, &stable_hits);
            if (!obs.candidate) {
                struct timespec pause = {.tv_sec = 0,
                    .tv_nsec = POLL_INTERVAL_MS * 1000000L};
                (void)nanosleep(&pause, NULL);
            }
        }

        const char unblock[FIFO_READ_BYTES] = {'Z'};
        ssize_t written = write(write_fd, unblock, sizeof(unblock));
        if (written != (ssize_t)sizeof(unblock)) api_failed = true;
        if (close(write_fd)) api_failed = true;
        if (pthread_join(thread, NULL)) {
            static const char message[] =
                "known-84530: submitter join failed\n";
            (void)write(STDERR_FILENO, message, sizeof(message) - 1);
            _exit(124);
        }
        if (context.result != 0) api_failed = true;
        if (context.result == 0) {
            uint64_t completion_deadline = now_ms() + 500;
            while (aio_error(&cb) == EINPROGRESS &&
                   now_ms() < completion_deadline) {
                struct timespec pause = {.tv_sec = 0, .tv_nsec = 10000000L};
                (void)nanosleep(&pause, NULL);
            }
            if (aio_error(&cb) == EINPROGRESS) {
                (void)aio_cancel(read_fd, &cb);
                completion_deadline = now_ms() + 250;
                while (aio_error(&cb) == EINPROGRESS &&
                       now_ms() < completion_deadline) {
                    struct timespec pause = {.tv_sec = 0,
                                             .tv_nsec = 10000000L};
                    (void)nanosleep(&pause, NULL);
                }
            }
            int completion_status = aio_error(&cb);
            if (completion_status == EINPROGRESS) {
                /* Do not reuse the stack-backed aiocb or buffer while an AIO
                 * request can still write to them. Process exit reclaims it. */
                static const char message[] =
                    "known-84530: AIO completion did not finish\n";
                (void)write(STDERR_FILENO, message, sizeof(message) - 1);
                _exit(124);
            }
            ssize_t completion_result = aio_return(&cb);
            if (completion_status != 0 || completion_result <= 0)
                api_failed = true;
        }
        if (close(read_fd)) api_failed = true;
        if (close(kq)) api_failed = true;
        if (api_failed) break;
    }

    alarm(0);
    const char *oracle = "unavailable";
    if (!api_failed && obs.timer_observed > 0 &&
        !obs.timer_pointer_like && !obs.baseline_missing &&
        !obs.unexpected_data) {
        if (obs.candidate) oracle = "candidate";
        else if (obs.aio_observed >= 2) oracle = "not_observed";
    }
    printf("known_issue=%s attempts=%" PRIu64 " aio_observed=%" PRIu64
           " timer_observed=%" PRIu64 " pointer_like=%" PRIu64
           " oracle=%s\n", KNOWN_ID, attempts, obs.aio_observed,
           obs.timer_observed, obs.pointer_like, oracle);
    if (api_failed) status = 1;
    return status;
}
