#define _DARWIN_C_SOURCE
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/IOReturn.h>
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
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define MAX_SCALARS 16
#define MAX_BYTES 4096
#define MAX_CASES 20000
#define MAX_ACTIVE_SELECTORS 4096
#define SEEN_SLOTS 131072
#define STATUS_CACHE_SLOTS 64U
#define CASE_MAGIC 0x4f445946U
#define CASE_VERSION 2U
#define CONTENT_FEEDBACK_NAMESPACE 1U
#define CONTENT_FEEDBACK_LIMIT_SHIFT 1U
#define DEFAULT_CONTENT_FEEDBACK_LIMIT 512U
#define DEFAULT_CONTENT_FEEDBACK_PROBES 4096U
#define DEFAULT_CONTENT_FEEDBACK_BYTES 1024U
#define CONTENT_FEEDBACK_MAX_ATTEMPTS 3U
#define CONTENT_FEEDBACK_ALL_PROBES_PER_SELECTOR 128U
#define CONTENT_FEEDBACK_ALL_CASES_PER_SELECTOR 32U
#define ADAPTIVE_STAT_CAP 1000000U
#define ADAPTIVE_UNIFORM_PERIOD 5U
#define ADAPTIVE_CANDIDATES 4U

typedef struct {
    uint32_t magic, version, selector, scalar_count, byte_count;
    uint64_t feedback;
    uint64_t scalar[MAX_SCALARS];
    uint8_t bytes[MAX_BYTES];
    int32_t result_code;
    uint32_t result_scalars, result_bytes, reserved;
} testcase_t;

typedef struct {
    char service[128], registry_name[128], dir[1024], corpus_dir[1150], selector_file[1024];
    uint32_t open_type, selector_start, selector_max, max_bytes, max_scalars, workers;
    uint32_t checkpoint_every, type_max, success_bias;
    uint32_t output_feedback_selector, output_feedback_bytes;
    uint32_t output_feedback_limit, output_feedback_probes;
    bool output_feedback_enabled, output_feedback_all, adaptive_selectors;
    uint64_t duration, iterations, seed;
} config_t;

typedef struct {
    uint32_t attempts, successes, new_status, new_content;
} selector_stats_t;

typedef struct {
    config_t cfg;
    testcase_t *corpus[MAX_CASES];
    uint32_t successful_indices[MAX_CASES];
    uint64_t seen[SEEN_SLOTS];
    uint64_t content_seen[SEEN_SLOTS], content_attempted[SEEN_SLOTS];
    uint8_t content_attempt_counts[SEEN_SLOTS], content_inflight[SEEN_SLOTS];
    uint16_t *all_output_probes, *all_output_cases;
    size_t count, successful_count;
    uint32_t content_count, content_checks;
    uint64_t content_discoveries, content_save_errors;
    uint32_t active_selectors[MAX_ACTIVE_SELECTORS], active_count;
    selector_stats_t *selector_stats;
    pthread_mutex_t lock;
    int stop;
    uint64_t executions, discoveries, errors, success_seed_uses, status_cache_hits;
    uint64_t successes, unsupported, bad_arguments, other_returns;
    uint64_t confirmation_calls, unstable_content;
    uint64_t adaptive_uniform_calls, adaptive_guided_calls;
    struct timespec started;
} state_t;

typedef struct {
    state_t *state;
    uint32_t id;
    uint64_t rng, scheduled_cases, status_cache_hits;
    uint64_t status_cache[STATUS_CACHE_SLOTS];
} worker_t;

typedef struct {
    kern_return_t kr;
    uint32_t scalar_count;
    size_t byte_count;
    uint64_t scalars[MAX_SCALARS];
    uint8_t bytes[MAX_BYTES];
} response_t;

static uint64_t mix(uint64_t x) {
    x ^= x >> 30; x *= UINT64_C(0xbf58476d1ce4e5b9);
    x ^= x >> 27; x *= UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

static uint64_t rand64(worker_t *w) {
    w->rng += UINT64_C(0x9e3779b97f4a7c15);
    return mix(w->rng);
}

static uint32_t rnd(worker_t *w, uint32_t n) {
    return n ? (uint32_t)(rand64(w) % n) : 0;
}

/* Updates happen under the corpus lock (or before workers start); scheduler
 * reads are atomic because mutation can choose a selector outside that lock. */
static void bounded_stat_add(uint32_t *field, uint32_t amount) {
    uint32_t old = __atomic_load_n(field, __ATOMIC_RELAXED);
    uint32_t next = old >= ADAPTIVE_STAT_CAP || amount >= ADAPTIVE_STAT_CAP - old ?
        ADAPTIVE_STAT_CAP : old + amount;
    __atomic_store_n(field, next, __ATOMIC_RELAXED);
}

static selector_stats_t selector_snapshot(const state_t *s, uint32_t selector) {
    const selector_stats_t *stats = &s->selector_stats[selector];
    return (selector_stats_t){
        .attempts = __atomic_load_n(&stats->attempts, __ATOMIC_RELAXED),
        .successes = __atomic_load_n(&stats->successes, __ATOMIC_RELAXED),
        .new_status = __atomic_load_n(&stats->new_status, __ATOMIC_RELAXED),
        .new_content = __atomic_load_n(&stats->new_content, __ATOMIC_RELAXED)
    };
}

/* Success is a reachability signal, not a repeatable reward. Novel feedback
 * earns more than a success already seen, and its value decays with attempts. */
static uint64_t selector_score(const selector_stats_t *stats) {
    uint64_t feedback = (uint64_t)stats->new_status * 4096U +
        (uint64_t)stats->new_content * 8192U;
    return feedback / ((uint64_t)stats->attempts + 16U) +
        256U / ((uint64_t)stats->attempts + 4U) +
        (stats->successes ? 16U : 0U);
}

static bool rewardable_status(kern_return_t kr) {
    return kr != kIOReturnUnsupported;
}

/* Pure selection step: ties keep the first sampled candidate. */
static uint32_t best_scored_selector(const uint32_t *candidates,
                                     const selector_stats_t *stats,
                                     uint32_t count) {
    uint32_t best = 0;
    uint64_t score = selector_score(&stats[0]);
    for (uint32_t i = 1; i < count; i++) {
        uint64_t candidate_score = selector_score(&stats[i]);
        if (candidate_score > score) { best = i; score = candidate_score; }
    }
    return candidates[best];
}

static bool scheduler_policy_selftest(void) {
    selector_stats_t repeated = {.attempts=40, .successes=100};
    selector_stats_t first_success = {.attempts=40, .successes=1};
    selector_stats_t new_status = {.attempts=40, .successes=1, .new_status=1};
    selector_stats_t new_content = {.attempts=40, .successes=1, .new_content=1};
    selector_stats_t cold = {0};
    selector_stats_t stale = {.attempts=80};
    selector_stats_t stale_novel = {.attempts=1000, .successes=1, .new_status=1};
    if (selector_score(&repeated) != selector_score(&first_success) ||
        selector_score(&new_status) <= selector_score(&repeated) ||
        selector_score(&new_status) <= selector_score(&cold) ||
        selector_score(&new_content) <= selector_score(&new_status) ||
        selector_score(&cold) <= selector_score(&stale) ||
        selector_score(&stale_novel) >= selector_score(&cold) ||
        rewardable_status(kIOReturnUnsupported) ||
        !rewardable_status(KERN_SUCCESS) ||
        !rewardable_status(kIOReturnBadArgument)) return false;
    const uint32_t candidates[] = {3, 5, 7, 9};
    const selector_stats_t scores[] = {repeated, new_status, new_content, stale};
    if (best_scored_selector(candidates, scores, 4) != 7) return false;
    const selector_stats_t tied[] = {first_success, repeated};
    const uint32_t tied_candidates[] = {11, 12};
    return best_scored_selector(tied_candidates, tied, 2) == 11;
}

static uint64_t elapsed_ms(const struct timespec *start) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    int64_t ns = (int64_t)(now.tv_sec - start->tv_sec) * INT64_C(1000000000) +
        (int64_t)now.tv_nsec - start->tv_nsec;
    return ns > 0 ? (uint64_t)(ns / 1000000) : 0;
}

static void usage(FILE *out) {
    fprintf(out, "Usage:\n"
        "  odyssey-fuzz list [--class IOKitClass]\n"
        "  odyssey-fuzz scan [--class IOKitClass] [--type-max N]\n"
        "  odyssey-fuzz profile --class IOKitClass [--type N] [--selector-start N] [--selector-max N]\n"
        "  odyssey-fuzz fuzz --class IOKitClass [options]\n"
        "  odyssey-fuzz replay --class IOKitClass --case path [--type N]\n"
        "  odyssey-fuzz selftest\n\n"
        "Options: --type N (default 0), --name REGISTRY_NAME, --workdir PATH, --corpus-dir PATH, --workers N,\n"
        "  --duration SEC, --iterations N, --selector-max N,\n"
        "  --max-bytes N, --max-scalars N, --seed N, --selector-file PATH,\n"
        "  --checkpoint-every N (1=durable, larger=faster), --type-max N,\n"
        "  --success-bias 0-100 (default 0; successful corpus selection chance),\n"
        "  --adaptive-selectors (opt-in; adaptive feedback scheduling with full-range exploration),\n"
        "  --output-feedback-selector N or --output-feedback-all (opt-in),\n"
        "  --output-feedback-bytes N (default 1024),\n"
        "  --output-feedback-limit N (default 512), --output-feedback-probes N (default 4096)\n");
}

static bool parse_u64(const char *s, uint64_t *out) {
    if (!s || *s < '0' || *s > '9') return false;
    errno = 0;
    char *end;
    unsigned long long value = strtoull(s, &end, 0);
    if (errno || *end) return false;
    *out = (uint64_t)value;
    return true;
}

static bool make_dir(const char *path) {
    char tmp[1150];
    if (strlen(path) >= sizeof(tmp)) return false;
    strcpy(tmp, path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p != '/') continue;
        *p = 0;
        if (mkdir(tmp, 0700) != 0 && errno != EEXIST) { perror(tmp); return false; }
        *p = '/';
    }
    if (mkdir(tmp, 0700) != 0 && errno != EEXIST) { perror(tmp); return false; }
    return true;
}

static bool sync_directory(const char *path) {
    int fd = open(path, O_RDONLY | O_DIRECTORY);
    if (fd < 0) return false;
    bool ok = fsync(fd) == 0;
    if (close(fd) != 0) ok = false;
    return ok;
}

static bool valid_case(const testcase_t *tc) {
    uint32_t content_limit = tc->reserved >> CONTENT_FEEDBACK_LIMIT_SHIFT;
    return tc->magic == CASE_MAGIC && tc->version == CASE_VERSION &&
        tc->scalar_count <= MAX_SCALARS && tc->byte_count <= MAX_BYTES &&
        (tc->reserved == 0 ||
         ((tc->reserved & CONTENT_FEEDBACK_NAMESPACE) != 0 &&
          content_limit <= MAX_BYTES));
}

static bool is_content_case(const testcase_t *tc) {
    return (tc->reserved & CONTENT_FEEDBACK_NAMESPACE) != 0;
}

static uint32_t case_content_limit(const testcase_t *tc) {
    uint32_t limit = tc->reserved >> CONTENT_FEEDBACK_LIMIT_SHIFT;
    return limit ? limit : DEFAULT_CONTENT_FEEDBACK_BYTES;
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

static bool read_case(const char *path, testcase_t *tc, bool *result_observed) {
    FILE *f = fopen(path, "rb");
    if (!f) return false;
    memset(tc, 0, sizeof(*tc));
    size_t size = fread(tc, 1, sizeof(*tc), f);
    bool old = size == offsetof(testcase_t, result_code) && tc->version == 1;
    bool ok = (size == sizeof(*tc) || old) && fgetc(f) == EOF;
    if (old) tc->version = CASE_VERSION;
    ok = ok && valid_case(tc);
    if (result_observed) *result_observed = ok && !old;
    fclose(f);
    return ok;
}

static uint64_t case_hash(const testcase_t *tc) {
    uint64_t h = mix(tc->selector ^ ((uint64_t)tc->scalar_count << 32) ^ tc->byte_count);
    for (uint32_t i = 0; i < tc->scalar_count; i++) h = mix(h ^ tc->scalar[i]);
    for (uint32_t i = 0; i < tc->byte_count; i++) h = mix(h ^ tc->bytes[i]);
    return h;
}

/* Output and status cases have separate filename namespaces. */
static int save_case(state_t *s, const testcase_t *tc, testcase_t *persisted) {
    char path[1280], tmp[1280];
    int n;
    if (is_content_case(tc))
        n = snprintf(path, sizeof(path), "%s/c%016" PRIx64 ".case",
            s->cfg.corpus_dir, tc->feedback);
    else
        n = snprintf(path, sizeof(path), "%s/%016" PRIx64 ".case",
            s->cfg.corpus_dir, tc->feedback);
    int m = snprintf(tmp, sizeof(tmp), "%s/.odyssey-XXXXXX", s->cfg.corpus_dir);
    if (n < 0 || m < 0 || (size_t)n >= sizeof(path) || (size_t)m >= sizeof(tmp)) return -1;
    int fd = mkstemp(tmp);
    if (fd < 0) return -1;
    bool ok = write_all(fd, tc, sizeof(*tc)) && fsync(fd) == 0;
    if (close(fd) != 0) ok = false;
    int result = -1;
    if (ok) {
        if (link(tmp, path) == 0) {
            int dir_fd = open(s->cfg.corpus_dir, O_RDONLY | O_DIRECTORY);
            if (dir_fd >= 0) {
                bool synced = fsync(dir_fd) == 0;
                if (close(dir_fd) != 0) synced = false;
                if (synced) {
                    result = 1;
                    if (persisted) *persisted = *tc;
                }
            }
        }
        else if (errno == EEXIST) {
            testcase_t existing;
            bool observed;
            if (read_case(path, &existing, &observed) && observed &&
                existing.feedback == tc->feedback &&
                is_content_case(&existing) == is_content_case(tc)) {
                result = 0;
                if (persisted) *persisted = existing;
            }
        }
    }
    unlink(tmp);
    return result;
}

static bool seen_has(const uint64_t table[SEEN_SLOTS], uint64_t key) {
    if (!key) key = 1;
    size_t slot = (size_t)mix(key) & (SEEN_SLOTS - 1);
    for (size_t i = 0; i < SEEN_SLOTS; i++) {
        if (table[slot] == key) return true;
        if (!table[slot]) return false;
        slot = (slot + 1) & (SEEN_SLOTS - 1);
    }
    return false;
}

static bool seen_add(uint64_t table[SEEN_SLOTS], uint64_t key) {
    if (!key) key = 1;
    size_t slot = (size_t)mix(key) & (SEEN_SLOTS - 1);
    for (size_t i = 0; i < SEEN_SLOTS; i++) {
        if (table[slot] == key) return false;
        if (!table[slot]) { table[slot] = key; return true; }
        slot = (slot + 1) & (SEEN_SLOTS - 1);
    }
    return false;
}

static bool mark_seen(state_t *s, uint64_t key) {
    return seen_add(s->seen, key);
}

/* The caller holds the corpus lock. Slots remain assigned so an unstable
 * output can be retried without losing its per-key attempt limit. */
static size_t content_attempt_slot(state_t *s, uint64_t key) {
    if (!key) key = 1;
    size_t slot = (size_t)mix(key) & (SEEN_SLOTS - 1);
    for (size_t i = 0; i < SEEN_SLOTS; i++) {
        if (s->content_attempted[slot] == key) return slot;
        if (!s->content_attempted[slot]) {
            s->content_attempted[slot] = key;
            return slot;
        }
        slot = (slot + 1) & (SEEN_SLOTS - 1);
    }
    return SEEN_SLOTS;
}

static bool append_case(state_t *s, const testcase_t *tc, bool result_observed) {
    if (s->count >= MAX_CASES) return false;
    testcase_t *copy = malloc(sizeof(*copy));
    if (!copy) return false;
    *copy = *tc;
    if (result_observed && tc->feedback && tc->result_code == KERN_SUCCESS &&
        tc->selector < s->cfg.selector_max &&
        tc->scalar_count <= s->cfg.max_scalars && tc->byte_count <= s->cfg.max_bytes)
        s->successful_indices[s->successful_count++] = (uint32_t)s->count;
    s->corpus[s->count++] = copy;
    return true;
}

static void seed_selector_stats(state_t *s, const testcase_t *tc,
                                bool result_observed) {
    if (!s->cfg.adaptive_selectors || !s->selector_stats || !result_observed ||
        tc->selector >= s->cfg.selector_max) return;
    selector_stats_t *stats = &s->selector_stats[tc->selector];
    /* Historical attempt totals are unavailable; eight calls per retained
     * case gives the known feedback a useful but finite starting weight. */
    bounded_stat_add(&stats->attempts, 8);
    if (tc->result_code == KERN_SUCCESS)
        bounded_stat_add(&stats->successes, 1);
    if (is_content_case(tc))
        bounded_stat_add(&stats->new_content, 1);
    else if (rewardable_status((kern_return_t)tc->result_code))
        bounded_stat_add(&stats->new_status, 1);
}

static bool case_filename_key(const char *name, uint64_t *key, bool *content_name) {
    size_t length = strlen(name);
    bool content = length == 22 && name[0] == 'c';
    if ((!content && length != 21) || strcmp(name + length - 5, ".case")) return false;
    const char *hex = name + (content ? 1 : 0);
    uint64_t value = 0;
    for (size_t i = 0; i < 16; i++) {
        unsigned char c = (unsigned char)hex[i];
        unsigned digit;
        if (c >= '0' && c <= '9') digit = c - '0';
        else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
        else return false;
        value = (value << 4) | digit;
    }
    *key = value;
    *content_name = content;
    return true;
}

static void load_corpus(state_t *s) {
    char pattern[1280];
    snprintf(pattern, sizeof(pattern), "%s", s->cfg.corpus_dir);
    DIR *dir = opendir(pattern);
    if (!dir) return;
    struct dirent *ent;
    while ((ent = readdir(dir)) && s->count < MAX_CASES) {
        uint64_t filename_key;
        bool content_name;
        if (!case_filename_key(ent->d_name, &filename_key, &content_name)) continue;
        char path[1400];
        snprintf(path, sizeof(path), "%s/%s", pattern, ent->d_name);
        testcase_t tc;
        bool result_observed;
        if (!read_case(path, &tc, &result_observed) || !tc.feedback) continue;
        if (content_name != is_content_case(&tc)) continue;
        if (content_name ? filename_key != tc.feedback :
            (filename_key != case_hash(&tc) && filename_key != tc.feedback)) continue;
        uint64_t *table = is_content_case(&tc) ?
            s->content_seen : s->seen;
        if (seen_has(table, tc.feedback)) continue;
        if (append_case(s, &tc, result_observed)) {
            seen_add(table, tc.feedback);
            if (is_content_case(&tc)) {
                s->content_count++;
                if (s->all_output_cases && tc.selector < s->cfg.selector_max &&
                    s->all_output_cases[tc.selector] < CONTENT_FEEDBACK_ALL_CASES_PER_SELECTOR)
                    s->all_output_cases[tc.selector]++;
            }
            seed_selector_stats(s, &tc, result_observed);
        }
    }
    closedir(dir);
}

static bool load_selectors(state_t *s) {
    if (!s->cfg.selector_file[0]) return true;
    FILE *f = fopen(s->cfg.selector_file, "r");
    if (!f) { perror(s->cfg.selector_file); return false; }
    char line[128];
    while (fgets(line, sizeof(line), f) && s->active_count < MAX_ACTIVE_SELECTORS) {
        char *end;
        errno = 0;
        unsigned long value = strtoul(line, &end, 0);
        if (errno || value >= s->cfg.selector_max ||
            (end == line) || (*end != '\n' && *end != 0)) continue;
        bool duplicate = false;
        for (uint32_t i = 0; i < s->active_count; i++)
            if (s->active_selectors[i] == value) duplicate = true;
        if (!duplicate) s->active_selectors[s->active_count++] = (uint32_t)value;
    }
    fclose(f);
    if (!s->active_count) {
        fprintf(stderr, "No valid selectors in %s\n", s->cfg.selector_file);
        return false;
    }
    return true;
}

static io_service_t find_service(const char *class_name, const char *registry_name) {
    CFMutableDictionaryRef matching = IOServiceMatching(class_name);
    if (!matching) return IO_OBJECT_NULL;
    io_iterator_t it = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceGetMatchingServices(kIOMainPortDefault, matching, &it);
    if (kr != KERN_SUCCESS) return IO_OBJECT_NULL;
    io_service_t service, selected = IO_OBJECT_NULL;
    while ((service = IOIteratorNext(it))) {
        if (!registry_name || !*registry_name) { selected = service; break; }
        io_name_t name;
        if (IORegistryEntryGetName(service, name) == KERN_SUCCESS &&
            strcmp(name, registry_name) == 0) { selected = service; break; }
        IOObjectRelease(service);
    }
    IOObjectRelease(it);
    return selected;
}

static void list_services(const char *class_name) {
    CFMutableDictionaryRef matching = IOServiceMatching(class_name ? class_name : "IOService");
    if (!matching) { fprintf(stderr, "Cannot create matching query\n"); return; }
    io_iterator_t it = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceGetMatchingServices(kIOMainPortDefault, matching, &it);
    if (kr != KERN_SUCCESS) { fprintf(stderr, "Service query failed: 0x%x\n", kr); return; }
    io_service_t service;
    unsigned total = 0;
    while ((service = IOIteratorNext(it))) {
        io_name_t name, cls;
        if (IORegistryEntryGetName(service, name) == KERN_SUCCESS &&
            IOObjectGetClass(service, cls) == KERN_SUCCESS)
            printf("%s\t%s\n", cls, name);
        total++;
        IOObjectRelease(service);
    }
    IOObjectRelease(it);
    fprintf(stderr, "%u services\n", total);
}

static void scan_services(const char *class_name, uint32_t type_max) {
    CFMutableDictionaryRef matching = IOServiceMatching(class_name ? class_name : "IOService");
    if (!matching) return;
    io_iterator_t it = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceGetMatchingServices(kIOMainPortDefault, matching, &it);
    if (kr != KERN_SUCCESS) { fprintf(stderr, "Service query failed: 0x%x\n", kr); return; }
    io_service_t service;
    unsigned checked = 0, opened = 0;
    while ((service = IOIteratorNext(it))) {
        io_name_t cls, name;
        if (IOObjectGetClass(service, cls) == KERN_SUCCESS &&
            IORegistryEntryGetName(service, name) == KERN_SUCCESS) {
            for (uint32_t type = 0; type <= type_max; type++) {
                io_connect_t connection = IO_OBJECT_NULL;
                if (IOServiceOpen(service, mach_task_self(), type, &connection) == KERN_SUCCESS) {
                    printf("%s\t%u\t%s\n", cls, type, name);
                    fflush(stdout);
                    IOServiceClose(connection);
                    opened++;
                }
            }
        }
        checked++;
        IOObjectRelease(service);
    }
    IOObjectRelease(it);
    fprintf(stderr, "checked=%u openable=%u\n", checked, opened);
}

static int profile_service(const config_t *cfg) {
    io_service_t service = find_service(cfg->service, cfg->registry_name);
    if (!service) { fprintf(stderr, "Class not found: %s\n", cfg->service); return 1; }
    io_connect_t connection = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceOpen(service, mach_task_self(), cfg->open_type, &connection);
    IOObjectRelease(service);
    if (kr != KERN_SUCCESS) { fprintf(stderr, "IOServiceOpen: 0x%x\n", kr); return 1; }
    uint32_t hits = 0;
    for (uint32_t selector = cfg->selector_start; selector < cfg->selector_max; selector++) {
        uint64_t output_scalars[MAX_SCALARS] = {0};
        uint8_t output_bytes[MAX_BYTES] = {0};
        uint32_t scalar_count = MAX_SCALARS;
        size_t byte_count = MAX_BYTES;
        fprintf(stderr, "before class=%s type=%u selector=%u\n",
            cfg->service, cfg->open_type, selector);
        fflush(stderr);
        kr = IOConnectCallMethod(connection, selector, NULL, 0, NULL, 0,
            output_scalars, &scalar_count, output_bytes, &byte_count);
        if (kr != kIOReturnUnsupported) {
            printf("%u\t0x%x\t%u\t%zu\n", selector, kr, scalar_count, byte_count);
            fflush(stdout);
            hits++;
        }
    }
    IOServiceClose(connection);
    fprintf(stderr, "calls=%u non_unsupported=%u\n",
        cfg->selector_max - cfg->selector_start, hits);
    return 0;
}

static const uint64_t boundaries[] = {
    0, 1, 2, 3, 7, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256,
    0xffff, 0x10000, 0xffffffff, UINT64_MAX, UINT64_MAX - 1
};

static bool output_feedback_selects(const config_t *cfg, uint32_t selector) {
    return cfg->output_feedback_enabled && selector < cfg->selector_max &&
        (cfg->output_feedback_all || selector == cfg->output_feedback_selector);
}

static uint32_t selector_candidate(worker_t *w) {
    state_t *s = w->state;
    if (s->active_count && rnd(w, 10) != 0)
        return s->active_selectors[rnd(w, s->active_count)];
    return rnd(w, s->cfg.selector_max);
}

static uint32_t choose_selector_with_preference(worker_t *w, uint32_t preferred,
                                                 bool use_preferred) {
    state_t *s = w->state;
    /* The adaptive path reserves one fifth of final inputs for uniform
     * exploration, so 5/16 of its guided inputs keeps the output selector's
     * original one-quarter forced share of final inputs. */
    if (s->cfg.output_feedback_enabled && !s->cfg.output_feedback_all &&
        (s->cfg.adaptive_selectors ? rnd(w, 16) < 5 : rnd(w, 4) == 0))
        return s->cfg.output_feedback_selector;
    if (!s->cfg.adaptive_selectors || !s->selector_stats)
        return selector_candidate(w);
    uint32_t candidates[ADAPTIVE_CANDIDATES];
    selector_stats_t snapshots[ADAPTIVE_CANDIDATES];
    for (uint32_t i = 0; i < ADAPTIVE_CANDIDATES; i++) {
        uint32_t candidate = i == 0 && use_preferred &&
            preferred < s->cfg.selector_max ? preferred : selector_candidate(w);
        candidates[i] = candidate;
        snapshots[i] = selector_snapshot(s, candidate);
    }
    return best_scored_selector(candidates, snapshots, ADAPTIVE_CANDIDATES);
}

static uint32_t choose_selector(worker_t *w) {
    return choose_selector_with_preference(w, 0, false);
}

static uint32_t choose_byte_count(worker_t *w) {
    static const uint32_t sizes[] = {
        0, 1, 2, 4, 8, 16, 24, 32, 48, 64, 96, 128, 256, 512, 1024, 2048, 4096
    };
    uint32_t max = w->state->cfg.max_bytes;
    if (rnd(w, 5) == 0) return rnd(w, max + 1);
    uint32_t n = 0;
    while (n < sizeof(sizes) / sizeof(sizes[0]) && sizes[n] <= max) n++;
    return sizes[rnd(w, n)];
}

/* Called while the corpus lock is held. The index table avoids a corpus scan
 * for every mutation and is updated whenever an observed success is appended. */
static size_t choose_corpus_index(worker_t *w, bool *from_success) {
    state_t *s = w->state;
    *from_success = false;
    if (s->cfg.success_bias && s->successful_count &&
        rnd(w, 100) < s->cfg.success_bias) {
        *from_success = true;
        return s->successful_indices[rnd(w, (uint32_t)s->successful_count)];
    }
    return rnd(w, (uint32_t)s->count);
}

static void bound_to_config(worker_t *w, testcase_t *tc) {
    const config_t *cfg = &w->state->cfg;
    if (tc->selector >= cfg->selector_max) tc->selector = choose_selector(w);
    if (tc->scalar_count > cfg->max_scalars) tc->scalar_count = cfg->max_scalars;
    if (tc->byte_count > cfg->max_bytes) tc->byte_count = cfg->max_bytes;
}

static void mutate(worker_t *w, testcase_t *tc) {
    state_t *s = w->state;
    bool from_success = false;
    pthread_mutex_lock(&s->lock);
    if (s->count && rnd(w, 10) < 8) {
        *tc = *s->corpus[choose_corpus_index(w, &from_success)];
        if (from_success) s->success_seed_uses++;
    } else {
        memset(tc, 0, sizeof(*tc));
        tc->magic = CASE_MAGIC; tc->version = CASE_VERSION;
        tc->selector = choose_selector(w);
        tc->scalar_count = rnd(w, s->cfg.max_scalars + 1);
        tc->byte_count = choose_byte_count(w);
        for (uint32_t i = 0; i < tc->scalar_count; i++)
            tc->scalar[i] = boundaries[rnd(w, sizeof(boundaries) / sizeof(boundaries[0]))];
    }
    pthread_mutex_unlock(&s->lock);
    bound_to_config(w, tc);
    if (!from_success && s->active_count && rnd(w, 5) != 0)
        tc->selector = choose_selector(w);
    tc->feedback = 0;
    tc->result_code = 0;
    tc->result_scalars = 0;
    tc->result_bytes = 0;
    tc->reserved = 0;
    unsigned changes = 1 + rnd(w, 5);
    for (unsigned c = 0; c < changes; c++) {
        switch (rnd(w, 10)) {
        case 0:
            if (!from_success || rnd(w, 5) == 0) tc->selector = choose_selector(w);
            break;
        case 1: tc->scalar_count = rnd(w, s->cfg.max_scalars + 1); break;
        case 2: tc->byte_count = choose_byte_count(w); break;
        case 3:
            if (tc->scalar_count) tc->scalar[rnd(w, tc->scalar_count)] =
                boundaries[rnd(w, sizeof(boundaries) / sizeof(boundaries[0]))];
            break;
        case 4: if (tc->scalar_count) tc->scalar[rnd(w, tc->scalar_count)] = rand64(w); break;
        case 5:
            if (tc->scalar_count) tc->scalar[rnd(w, tc->scalar_count)] +=
                rnd(w, 2) ? 1 : UINT64_MAX;
            break;
        case 6:
            if (tc->byte_count) tc->bytes[rnd(w, tc->byte_count)] ^=
                (uint8_t)(1U << rnd(w, 8));
            break;
        case 7: if (tc->byte_count) {
            uint32_t at = rnd(w, tc->byte_count);
            uint32_t len = 1 + rnd(w, 32);
            if (len > tc->byte_count - at) len = tc->byte_count - at;
            memset(tc->bytes + at, rnd(w, 2) ? 0xff : 0, len);
        } break;
        case 8: if (tc->byte_count) {
            uint32_t at = rnd(w, tc->byte_count);
            tc->bytes[at] = (uint8_t)rand64(w);
        } break;
        case 9: if (tc->byte_count >= 8) {
            uint32_t at = rnd(w, tc->byte_count - 7);
            at &= ~7U;
            uint64_t value = boundaries[rnd(w, sizeof(boundaries) / sizeof(boundaries[0]))];
            memcpy(tc->bytes + at, &value, sizeof(value));
        } break;
        }
    }
    if (s->cfg.adaptive_selectors) {
        w->scheduled_cases++;
        if (w->scheduled_cases % ADAPTIVE_UNIFORM_PERIOD == 0) {
            /* Applied last so one in five final test inputs explores the
             * whole configured selector range, even with a biased corpus. */
            tc->selector = rnd(w, s->cfg.selector_max);
            __sync_fetch_and_add(&s->adaptive_uniform_calls, 1);
        } else {
            tc->selector = choose_selector_with_preference(w, tc->selector, true);
            __sync_fetch_and_add(&s->adaptive_guided_calls, 1);
        }
    }
}

static uint64_t feedback_key(const testcase_t *tc, kern_return_t kr,
                             uint32_t out_scalars, size_t out_bytes) {
    // Unsupported selectors share one bucket; reachable methods keep selector context.
    uint32_t selector = kr == kIOReturnUnsupported ? 0 : tc->selector;
    uint64_t key = ((uint64_t)selector << 32) ^ (uint32_t)kr;
    key = mix(key ^ ((uint64_t)out_scalars << 32) ^ out_bytes);
    return key ? key : 1;
}

static bool response_content_valid(const response_t *r) {
    return r->kr == KERN_SUCCESS && r->scalar_count <= MAX_SCALARS &&
        r->byte_count <= MAX_BYTES && (r->scalar_count || r->byte_count);
}

static uint64_t content_feedback_key(const testcase_t *tc, const response_t *r,
                                     uint32_t byte_limit) {
    uint64_t key = mix(UINT64_C(0x4f445946434f4e31) ^
        feedback_key(tc, r->kr, r->scalar_count, r->byte_count));
    for (uint32_t i = 0; i < r->scalar_count; i++)
        key = mix(key ^ r->scalars[i] ^ ((uint64_t)i << 32));
    size_t n = r->byte_count < byte_limit ? r->byte_count : byte_limit;
    for (size_t i = 0; i < n; i += sizeof(uint64_t)) {
        uint64_t word = 0;
        size_t length = n - i < sizeof(word) ? n - i : sizeof(word);
        memcpy(&word, r->bytes + i, length);
        key = mix(key ^ word ^ ((uint64_t)i << 32));
    }
    return key ? key : 1;
}

static bool same_response(const response_t *a, const response_t *b, uint32_t byte_limit) {
    return response_content_valid(a) && response_content_valid(b) &&
        a->kr == b->kr && a->scalar_count == b->scalar_count &&
        a->byte_count == b->byte_count &&
        memcmp(a->scalars, b->scalars, a->scalar_count * sizeof(uint64_t)) == 0 &&
        memcmp(a->bytes, b->bytes,
               a->byte_count < byte_limit ? a->byte_count : byte_limit) == 0;
}

static void execute(io_connect_t connection, const testcase_t *tc, response_t *response) {
    memset(response, 0, sizeof(*response));
    response->scalar_count = MAX_SCALARS;
    response->byte_count = MAX_BYTES;
    response->kr = IOConnectCallMethod(connection, tc->selector, tc->scalar,
        tc->scalar_count, tc->bytes, tc->byte_count,
        response->scalars, &response->scalar_count,
        response->bytes, &response->byte_count);
}

/* Each confirmation uses a new user-client connection, including fresh outputs. */
static bool confirm_response(state_t *s, io_service_t service, const testcase_t *tc,
                             const response_t *initial, uint32_t byte_limit) {
    for (unsigned i = 0; i < 2; i++) {
        io_connect_t connection = IO_OBJECT_NULL;
        if (IOServiceOpen(service, mach_task_self(), s->cfg.open_type, &connection) != KERN_SUCCESS)
            return false;
        response_t repeated;
        execute(connection, tc, &repeated);
        __sync_fetch_and_add(&s->confirmation_calls, 1);
        IOServiceClose(connection);
        if (!same_response(initial, &repeated, byte_limit)) return false;
    }
    return true;
}

static void record_status_feedback(worker_t *w, testcase_t *tc, const response_t *response) {
    state_t *s = w->state;
    tc->result_code = (int32_t)response->kr;
    tc->result_scalars = response->scalar_count;
    tc->result_bytes = response->byte_count > UINT32_MAX ? UINT32_MAX :
        (uint32_t)response->byte_count;
    tc->feedback = feedback_key(tc, response->kr,
        response->scalar_count, response->byte_count);
    tc->reserved = 0;
    size_t cache_slot = (size_t)mix(tc->feedback) & (STATUS_CACHE_SLOTS - 1U);
    if (!s->cfg.adaptive_selectors && w->status_cache[cache_slot] == tc->feedback) {
        w->status_cache_hits++;
        return;
    }
    pthread_mutex_lock(&s->lock);
    selector_stats_t *stats = s->cfg.adaptive_selectors && s->selector_stats &&
        tc->selector < s->cfg.selector_max ? &s->selector_stats[tc->selector] : NULL;
    if (stats) {
        bounded_stat_add(&stats->attempts, 1);
        if (response->kr == KERN_SUCCESS)
            bounded_stat_add(&stats->successes, 1);
    }
    bool known = seen_has(s->seen, tc->feedback);
    if (!known && s->count < MAX_CASES) {
        testcase_t persisted;
        int saved = save_case(s, tc, &persisted);
        if (saved >= 0) {
            if (append_case(s, &persisted, true)) {
                known = mark_seen(s, tc->feedback);
                if (saved == 1) {
                    s->discoveries++;
                    if (stats && rewardable_status(response->kr))
                        bounded_stat_add(&stats->new_status, 1);
                }
            } else {
                fprintf(stderr, "worker %u: could not retain status corpus case\n", w->id);
                __sync_fetch_and_add(&s->errors, 1);
            }
        } else if (saved < 0) {
            fprintf(stderr, "worker %u: could not save status corpus case\n", w->id);
            __sync_fetch_and_add(&s->errors, 1);
        }
    }
    if (known && !s->cfg.adaptive_selectors)
        w->status_cache[cache_slot] = tc->feedback;
    pthread_mutex_unlock(&s->lock);
}

static void record_content_feedback(worker_t *w, io_service_t service,
                                    const testcase_t *input, const response_t *response) {
    state_t *s = w->state;
    if (!output_feedback_selects(&s->cfg, input->selector) ||
        !response_content_valid(response)) return;
    uint32_t byte_limit = s->cfg.output_feedback_bytes;
    uint64_t key = content_feedback_key(input, response, byte_limit);
    bool candidate = false;
    size_t attempt_slot = SEEN_SLOTS;
    pthread_mutex_lock(&s->lock);
    if (s->count < MAX_CASES &&
        s->content_discoveries < s->cfg.output_feedback_limit &&
        s->content_checks < s->cfg.output_feedback_probes &&
        (!s->cfg.output_feedback_all ||
         (s->all_output_probes[input->selector] < CONTENT_FEEDBACK_ALL_PROBES_PER_SELECTOR &&
          s->all_output_cases[input->selector] < CONTENT_FEEDBACK_ALL_CASES_PER_SELECTOR)) &&
        !seen_has(s->content_seen, key)) {
        attempt_slot = content_attempt_slot(s, key);
        if (attempt_slot < SEEN_SLOTS &&
            s->content_attempt_counts[attempt_slot] < CONTENT_FEEDBACK_MAX_ATTEMPTS &&
            !s->content_inflight[attempt_slot]) {
            s->content_attempt_counts[attempt_slot]++;
            s->content_inflight[attempt_slot] = 1;
            s->content_checks++;
            if (s->cfg.output_feedback_all)
                s->all_output_probes[input->selector]++;
            candidate = true;
        }
    }
    pthread_mutex_unlock(&s->lock);
    if (!candidate) return;
    if (!confirm_response(s, service, input, response, byte_limit)) {
        pthread_mutex_lock(&s->lock);
        s->unstable_content++;
        s->content_inflight[attempt_slot] = 0;
        pthread_mutex_unlock(&s->lock);
        return;
    }
    testcase_t tc = *input;
    tc.feedback = key;
    tc.result_code = (int32_t)response->kr;
    tc.result_scalars = response->scalar_count;
    tc.result_bytes = (uint32_t)response->byte_count;
    tc.reserved = CONTENT_FEEDBACK_NAMESPACE |
        (byte_limit << CONTENT_FEEDBACK_LIMIT_SHIFT);
    pthread_mutex_lock(&s->lock);
    if (s->count < MAX_CASES &&
        s->content_discoveries < s->cfg.output_feedback_limit &&
        (!s->cfg.output_feedback_all ||
         s->all_output_cases[tc.selector] < CONTENT_FEEDBACK_ALL_CASES_PER_SELECTOR) &&
        !seen_has(s->content_seen, key)) {
        testcase_t persisted;
        int saved = save_case(s, &tc, &persisted);
        if (saved >= 0) {
            if (append_case(s, &persisted, true)) {
                seen_add(s->content_seen, key);
                s->content_count++;
                if (s->cfg.output_feedback_all &&
                    s->all_output_cases[tc.selector] < CONTENT_FEEDBACK_ALL_CASES_PER_SELECTOR)
                    s->all_output_cases[tc.selector]++;
                if (saved == 1) {
                    s->content_discoveries++;
                    s->discoveries++;
                    if (s->cfg.adaptive_selectors && s->selector_stats &&
                        tc.selector < s->cfg.selector_max)
                        bounded_stat_add(&s->selector_stats[tc.selector].new_content, 1);
                }
            } else {
                fprintf(stderr, "worker %u: could not retain output corpus case\n", w->id);
                s->content_save_errors++;
                __sync_fetch_and_add(&s->errors, 1);
            }
        } else {
            fprintf(stderr, "worker %u: could not save output corpus case\n", w->id);
            s->content_save_errors++;
            __sync_fetch_and_add(&s->errors, 1);
        }
    }
    s->content_inflight[attempt_slot] = 0;
    pthread_mutex_unlock(&s->lock);
}

static bool checkpoint(worker_t *w, int fd, const testcase_t *tc, bool sync) {
    const uint8_t *bytes = (const uint8_t *)tc;
    size_t written = 0;
    while (written < sizeof(*tc)) {
        ssize_t count = pwrite(fd, bytes + written, sizeof(*tc) - written,
                               (off_t)written);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        written += (size_t)count;
    }
    if (sync && fsync(fd) != 0) return false;
    (void)w;
    return true;
}

static void *worker_main(void *arg) {
    worker_t *w = arg;
    state_t *s = w->state;
    io_service_t service = find_service(s->cfg.service, s->cfg.registry_name);
    if (!service) { fprintf(stderr, "worker %u: class not found\n", w->id); __sync_fetch_and_add(&s->errors, 1); return NULL; }
    io_connect_t connection = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceOpen(service, mach_task_self(), s->cfg.open_type, &connection);
    if (kr != KERN_SUCCESS) {
        fprintf(stderr, "worker %u: IOServiceOpen returned 0x%x\n", w->id, kr);
        IOObjectRelease(service);
        __sync_fetch_and_add(&s->errors, 1);
        return NULL;
    }
    char path[1280];
    snprintf(path, sizeof(path), "%s/pending-%u.case", s->cfg.dir, w->id);
    int fd = open(path, O_CREAT | O_TRUNC | O_RDWR, 0600);
    if (fd < 0) {
        perror(path);
        IOServiceClose(connection); IOObjectRelease(service);
        __sync_fetch_and_add(&s->errors, 1); return NULL;
    }
    if (!sync_directory(s->cfg.dir)) {
        fprintf(stderr, "worker %u: could not sync pending case directory\n", w->id);
        close(fd); IOServiceClose(connection); IOObjectRelease(service);
        __sync_fetch_and_add(&s->errors, 1); return NULL;
    }
    uint64_t local = 0;
    while (!__atomic_load_n(&s->stop, __ATOMIC_RELAXED)) {
        if (s->cfg.duration && elapsed_ms(&s->started) >= s->cfg.duration * 1000) break;
        if (s->cfg.iterations && __atomic_load_n(&s->executions, __ATOMIC_RELAXED) >= s->cfg.iterations) break;
        testcase_t tc;
        mutate(w, &tc);
        bool sync = s->cfg.checkpoint_every == 1 ||
            (local % s->cfg.checkpoint_every == 0);
        if (!checkpoint(w, fd, &tc, sync)) {
            fprintf(stderr, "worker %u: checkpoint failed\n", w->id);
            __sync_fetch_and_add(&s->errors, 1); break;
        }
        response_t response;
        execute(connection, &tc, &response);
        kr = response.kr;
        if (kr == KERN_SUCCESS) __sync_fetch_and_add(&s->successes, 1);
        else if (kr == kIOReturnUnsupported) __sync_fetch_and_add(&s->unsupported, 1);
        else if (kr == kIOReturnBadArgument) __sync_fetch_and_add(&s->bad_arguments, 1);
        else __sync_fetch_and_add(&s->other_returns, 1);
        record_status_feedback(w, &tc, &response);
        record_content_feedback(w, service, &tc, &response);
        __sync_fetch_and_add(&s->executions, 1);
        local++;
    }
    bool pending_closed = fsync(fd) == 0;
    if (close(fd) != 0) pending_closed = false;
    if (!pending_closed)
        __sync_fetch_and_add(&s->errors, 1);
    IOServiceClose(connection);
    IOObjectRelease(service);
    return NULL;
}

static void print_stats(state_t *s) {
    uint64_t ms = elapsed_ms(&s->started);
    uint64_t execs = __atomic_load_n(&s->executions, __ATOMIC_RELAXED);
    pthread_mutex_lock(&s->lock);
    size_t count = s->count;
    size_t successful_count = s->successful_count;
    uint64_t discoveries = s->discoveries;
    uint64_t success_seed_uses = s->success_seed_uses;
    uint32_t content_count = s->content_count;
    uint32_t content_checks = s->content_checks;
    uint64_t content_discoveries = s->content_discoveries;
    uint64_t content_save_errors = s->content_save_errors;
    pthread_mutex_unlock(&s->lock);
    fprintf(stderr, "executions=%" PRIu64 " rate=%.1f/s corpus=%zu successful_corpus=%zu new=%" PRIu64
        " success_seed_uses=%" PRIu64 " success=%" PRIu64
        " unsupported=%" PRIu64 " bad_argument=%" PRIu64
        " other=%" PRIu64 " errors=%" PRIu64
        " status_cache_hits=%" PRIu64 "\n",
        execs, ms ? (double)execs * 1000 / ms : 0, count, successful_count,
        discoveries, success_seed_uses, s->successes, s->unsupported,
        s->bad_arguments, s->other_returns, s->errors, s->status_cache_hits);
    if (s->cfg.output_feedback_enabled) {
        if (s->cfg.output_feedback_all) {
            uint32_t probed_selectors = 0, corpus_selectors = 0;
            for (uint32_t i = 0; i < s->cfg.selector_max; i++) {
                probed_selectors += s->all_output_probes[i] != 0;
                corpus_selectors += s->all_output_cases[i] != 0;
            }
            fprintf(stderr, "output_mode=all output_corpus=%u output_new=%" PRIu64
                " output_probes=%u/%u confirmation_calls=%" PRIu64
                " unstable_output=%" PRIu64 " output_save_errors=%" PRIu64
                " output_probed_selectors=%u output_corpus_selectors=%u"
                " per_selector_probe_limit=%u per_selector_case_limit=%u\n",
                content_count, content_discoveries, content_checks,
                s->cfg.output_feedback_probes, s->confirmation_calls,
                s->unstable_content, content_save_errors, probed_selectors,
                corpus_selectors, CONTENT_FEEDBACK_ALL_PROBES_PER_SELECTOR,
                CONTENT_FEEDBACK_ALL_CASES_PER_SELECTOR);
        } else {
            fprintf(stderr, "output_selector=%u output_corpus=%u output_new=%" PRIu64
                " output_probes=%u/%u confirmation_calls=%" PRIu64
                " unstable_output=%" PRIu64 " output_save_errors=%" PRIu64 "\n",
                s->cfg.output_feedback_selector, content_count, content_discoveries,
                content_checks, s->cfg.output_feedback_probes,
                s->confirmation_calls, s->unstable_content, content_save_errors);
        }
    }
    if (s->cfg.adaptive_selectors) {
        uint32_t attempted = 0, reachable = 0, status_feedback = 0, output_feedback = 0;
        for (uint32_t i = 0; i < s->cfg.selector_max; i++) {
            selector_stats_t stats = selector_snapshot(s, i);
            attempted += stats.attempts != 0;
            reachable += stats.successes != 0;
            status_feedback += stats.new_status != 0;
            output_feedback += stats.new_content != 0;
        }
        fprintf(stderr, "adaptive_selectors=1 uniform_floor=1/%u"
            " uniform_scheduled=%" PRIu64 " guided_scheduled=%" PRIu64
            " attempted_selectors=%u reachable_selectors=%u"
            " status_feedback_selectors=%u output_feedback_selectors=%u\n",
            ADAPTIVE_UNIFORM_PERIOD, s->adaptive_uniform_calls,
            s->adaptive_guided_calls, attempted, reachable,
            status_feedback, output_feedback);
    }
}

static bool write_run_end(const char *dir, int status) {
    char path[1150];
    int n = snprintf(path, sizeof(path), "%s/run-end", dir);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd < 0) { perror(path); return false; }
    bool ok = dprintf(fd, "ended=%lld\nstatus=%d\n", (long long)time(NULL), status) > 0 &&
        fsync(fd) == 0;
    if (close(fd)) ok = false;
    return ok && sync_directory(dir);
}

static int fuzz(config_t cfg) {
    if (!cfg.corpus_dir[0]) {
        int n = snprintf(cfg.corpus_dir, sizeof(cfg.corpus_dir), "%s/corpus", cfg.dir);
        if (n < 0 || (size_t)n >= sizeof(cfg.corpus_dir)) return 1;
    }
    if (!make_dir(cfg.dir)) return 1;
    if (!make_dir(cfg.corpus_dir)) return 1;
    char marker[1150];
    int n = snprintf(marker, sizeof(marker), "%s/run-start", cfg.dir);
    if (n < 0 || (size_t)n >= sizeof(marker)) return 1;
    int marker_fd = open(marker, O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (marker_fd < 0) { perror(marker); return 1; }
    bool marker_ok = dprintf(marker_fd, "class=%s\nname=%s\ntype=%u\nstarted=%lld\n",
        cfg.service, cfg.registry_name, cfg.open_type, (long long)time(NULL)) > 0 &&
        fsync(marker_fd) == 0;
    if (close(marker_fd)) marker_ok = false;
    if (!marker_ok || !sync_directory(cfg.dir)) { unlink(marker); return 1; }
    state_t *s = calloc(1, sizeof(*s));
    if (!s) { write_run_end(cfg.dir, 1); return 1; }
    s->cfg = cfg;
    if (pthread_mutex_init(&s->lock, NULL)) {
        free(s); write_run_end(cfg.dir, 1); return 1;
    }
    if (cfg.adaptive_selectors) {
        s->selector_stats = calloc(cfg.selector_max, sizeof(*s->selector_stats));
        if (!s->selector_stats) {
            pthread_mutex_destroy(&s->lock); free(s);
            write_run_end(cfg.dir, 1); return 1;
        }
    }
    if (cfg.output_feedback_all) {
        s->all_output_probes = calloc(cfg.selector_max, sizeof(*s->all_output_probes));
        s->all_output_cases = calloc(cfg.selector_max, sizeof(*s->all_output_cases));
        if (!s->all_output_probes || !s->all_output_cases) {
            free(s->all_output_probes); free(s->all_output_cases);
            free(s->selector_stats);
            pthread_mutex_destroy(&s->lock); free(s);
            write_run_end(cfg.dir, 1); return 1;
        }
    }
    if (!load_selectors(s)) {
        free(s->all_output_probes); free(s->all_output_cases);
        free(s->selector_stats);
        pthread_mutex_destroy(&s->lock); free(s); write_run_end(cfg.dir, 1); return 1;
    }
    load_corpus(s);
    fprintf(stderr, "Loaded %zu corpus cases (%zu eligible successes, %u output cases); class=%s type=%u workers=%u active_selectors=%u success_bias=%u\n",
        s->count, s->successful_count, s->content_count, cfg.service, cfg.open_type, cfg.workers,
        s->active_count, cfg.success_bias);
    if (cfg.adaptive_selectors)
        fprintf(stderr, "adaptive_selectors=1 selector_range=%u uniform_floor=1/%u\n",
            cfg.selector_max, ADAPTIVE_UNIFORM_PERIOD);
    clock_gettime(CLOCK_MONOTONIC, &s->started);
    pthread_t *threads = calloc(cfg.workers, sizeof(*threads));
    worker_t *workers = calloc(cfg.workers, sizeof(*workers));
    if (!threads || !workers) {
        free(threads); free(workers);
        for (size_t i = 0; i < s->count; i++) free(s->corpus[i]);
        free(s->all_output_probes); free(s->all_output_cases);
        free(s->selector_stats);
        pthread_mutex_destroy(&s->lock); free(s); write_run_end(cfg.dir, 1); return 1;
    }
    uint32_t started_workers = 0;
    bool launch_error = false;
    for (uint32_t i = 0; i < cfg.workers; i++) {
        workers[i] = (worker_t){.state=s, .id=i, .rng=mix(cfg.seed + i)};
        if (pthread_create(&threads[i], NULL, worker_main, &workers[i])) {
            __atomic_store_n(&s->stop, 1, __ATOMIC_RELAXED);
            launch_error = true; break;
        }
        started_workers++;
    }
    for (uint32_t i = 0; i < started_workers; i++) pthread_join(threads[i], NULL);
    for (uint32_t i = 0; i < started_workers; i++)
        s->status_cache_hits += workers[i].status_cache_hits;
    print_stats(s);
    int result = s->errors || launch_error ? 1 : 0;
    if (!write_run_end(cfg.dir, result)) result = 1;
    for (size_t i = 0; i < s->count; i++) free(s->corpus[i]);
    free(s->all_output_probes); free(s->all_output_cases);
    free(s->selector_stats);
    pthread_mutex_destroy(&s->lock);
    free(threads); free(workers); free(s);
    return result;
}

static int replay(const config_t *cfg, const char *path) {
    testcase_t tc;
    if (!read_case(path, &tc, NULL)) { fprintf(stderr, "Invalid case: %s\n", path); return 1; }
    io_service_t service = find_service(cfg->service, cfg->registry_name);
    if (!service) { fprintf(stderr, "Class not found: %s\n", cfg->service); return 1; }
    io_connect_t connection = IO_OBJECT_NULL;
    kern_return_t kr = IOServiceOpen(service, mach_task_self(), cfg->open_type, &connection);
    IOObjectRelease(service);
    if (kr != KERN_SUCCESS) { fprintf(stderr, "IOServiceOpen: 0x%x\n", kr); return 1; }
    response_t response;
    execute(connection, &tc, &response);
    IOServiceClose(connection);
    printf("selector=%u scalars=%u bytes=%u saved_return=0x%x return=0x%x output_scalars=%u output_bytes=%zu\n",
        tc.selector, tc.scalar_count, tc.byte_count, (uint32_t)tc.result_code,
        response.kr, response.scalar_count, response.byte_count);
    bool content = is_content_case(&tc);
    uint64_t current = content ?
        (response_content_valid(&response) ?
         content_feedback_key(&tc, &response, case_content_limit(&tc)) : 0) :
        feedback_key(&tc, response.kr, response.scalar_count, response.byte_count);
    printf("feedback_kind=%s saved_feedback=%016" PRIx64
           " current_feedback=%016" PRIx64 " feedback_match=%s\n",
           content ? "output" : "status", tc.feedback, current,
           tc.feedback && current == tc.feedback ? "yes" : "no");
    return 0;
}

static int selftest(void) {
    if (!scheduler_policy_selftest()) return 1;
    config_t output_cfg = {.selector_max=64, .output_feedback_enabled=true,
        .output_feedback_selector=3};
    if (!output_feedback_selects(&output_cfg, 3) ||
        output_feedback_selects(&output_cfg, 4)) return 1;
    output_cfg.output_feedback_all = true;
    if (!output_feedback_selects(&output_cfg, 4) ||
        output_feedback_selects(&output_cfg, 64)) return 1;
    state_t *s = calloc(1, sizeof(*s));
    if (!s) return 1;
    s->cfg.selector_max = 256; s->cfg.max_bytes = MAX_BYTES; s->cfg.max_scalars = MAX_SCALARS;
    pthread_mutex_init(&s->lock, NULL);
    worker_t w = {.state=s, .rng=1234};
    for (int i = 0; i < 10000; i++) {
        testcase_t tc;
        mutate(&w, &tc);
        if (!valid_case(&tc) || tc.selector >= s->cfg.selector_max ||
            tc.scalar_count > s->cfg.max_scalars || tc.byte_count > s->cfg.max_bytes) return 1;
        if (i % 100 == 0 && !append_case(s, &tc, false)) return 1;
    }
    if (s->successful_count || s->success_seed_uses) return 1;
    s->cfg.success_bias = 100;
    bool from_success;
    for (int i = 0; i < 100; i++) {
        size_t chosen = choose_corpus_index(&w, &from_success);
        if (from_success || chosen >= s->count) return 1;
    }
    testcase_t success = *s->corpus[0];
    success.selector = 255;
    success.scalar_count = 1;
    success.byte_count = 8;
    success.feedback = 0xabc;
    success.result_code = KERN_SUCCESS;
    size_t success_index = s->count;
    if (!append_case(s, &success, true) || s->successful_count != 1 ||
        s->successful_indices[0] != success_index) return 1;
    testcase_t unobserved = success;
    unobserved.selector = 254;
    unobserved.feedback++;
    if (!append_case(s, &unobserved, false) || s->successful_count != 1) return 1;
    testcase_t too_large = success;
    too_large.selector = s->cfg.selector_max + 1;
    too_large.scalar_count = MAX_SCALARS;
    too_large.byte_count = MAX_BYTES;
    too_large.feedback += 2;
    too_large.result_code = kIOReturnBadArgument;
    s->cfg.max_scalars = 8;
    s->cfg.max_bytes = 8;
    if (!append_case(s, &too_large, true) || s->successful_count != 1) return 1;
    state_t *bounds_state = calloc(1, sizeof(*bounds_state));
    if (!bounds_state) return 1;
    bounds_state->cfg = s->cfg;
    if (pthread_mutex_init(&bounds_state->lock, NULL)) return 1;
    if (!append_case(bounds_state, &too_large, true) || bounds_state->successful_count) return 1;
    worker_t bounds_worker = {.state=bounds_state, .rng=98765};
    for (int i = 0; i < 1000; i++) {
        testcase_t bounded;
        mutate(&bounds_worker, &bounded);
        if (bounded.selector >= bounds_state->cfg.selector_max ||
            bounded.scalar_count > bounds_state->cfg.max_scalars ||
            bounded.byte_count > bounds_state->cfg.max_bytes) return 1;
    }
    free(bounds_state->corpus[0]);
    pthread_mutex_destroy(&bounds_state->lock);
    free(bounds_state);
    s->cfg.success_bias = 0;
    worker_t baseline = w;
    size_t unbiased = choose_corpus_index(&w, &from_success);
    if (from_success || unbiased != rnd(&baseline, (uint32_t)s->count) ||
        w.rng != baseline.rng) return 1;
    s->cfg.success_bias = 100;
    for (int i = 0; i < 1000; i++) {
        size_t chosen = choose_corpus_index(&w, &from_success);
        if (!from_success || chosen != success_index) return 1;
    }
    s->active_count = 2;
    s->active_selectors[0] = 13;
    s->active_selectors[1] = 42;
    unsigned preserved = 0;
    for (int i = 0; i < 10000; i++) {
        testcase_t tc;
        mutate(&w, &tc);
        if (!valid_case(&tc) || tc.selector >= s->cfg.selector_max ||
            tc.scalar_count > s->cfg.max_scalars || tc.byte_count > s->cfg.max_bytes) return 1;
        preserved += tc.selector == success.selector;
    }
    if (preserved < 6000 || s->success_seed_uses < 7000 ||
        s->success_seed_uses > 9000) return 1;
    s->cfg.adaptive_selectors = true;
    s->selector_stats = calloc(s->cfg.selector_max, sizeof(*s->selector_stats));
    if (!s->selector_stats) return 1;
    s->cfg.output_feedback_enabled = true;
    s->cfg.output_feedback_selector = 42;
    worker_t adaptive_a = {.state=s, .rng=UINT64_C(0x12345678)};
    worker_t adaptive_b = {.state=s, .rng=UINT64_C(0x12345678)};
    uint32_t full_range_uses = 0;
    for (uint32_t i = 0; i < 1000; i++) {
        testcase_t a, b;
        mutate(&adaptive_a, &a);
        mutate(&adaptive_b, &b);
        if (!valid_case(&a) || !valid_case(&b) ||
            a.selector >= s->cfg.selector_max || b.selector >= s->cfg.selector_max ||
            a.selector != b.selector || case_hash(&a) != case_hash(&b)) return 1;
        if ((i + 1) % ADAPTIVE_UNIFORM_PERIOD == 0 &&
            a.selector != 13 && a.selector != 42)
            full_range_uses++;
    }
    if (adaptive_a.scheduled_cases != 1000 || adaptive_b.scheduled_cases != 1000 ||
        s->adaptive_uniform_calls != 400 || s->adaptive_guided_calls != 1600 ||
        !full_range_uses)
        return 1;
    s->cfg.output_feedback_enabled = false;
    s->cfg.adaptive_selectors = false;
    free(s->selector_stats);
    s->selector_stats = NULL;
    uint64_t k = feedback_key(s->corpus[0], KERN_SUCCESS, 0, 0);
    if (!mark_seen(s, k) || mark_seen(s, k)) return 1;
    response_t cached_response = {.kr=KERN_SUCCESS};
    testcase_t cached_input = *s->corpus[0];
    record_status_feedback(&w, &cached_input, &cached_response);
    record_status_feedback(&w, &cached_input, &cached_response);
    if (w.status_cache_hits != 1 || cached_input.feedback != k) return 1;
    char temp[] = "/tmp/odyssey-selftest.XXXXXX";
    if (!mkdtemp(temp)) return 1;
    snprintf(s->cfg.dir, sizeof(s->cfg.dir), "%s", temp);
    char corpus_dir[1150], path[1280];
    snprintf(corpus_dir, sizeof(corpus_dir), "%s/corpus", temp);
    if (!make_dir(corpus_dir)) return 1;
    snprintf(s->cfg.corpus_dir, sizeof(s->cfg.corpus_dir), "%s", corpus_dir);
    testcase_t sample = success;
    sample.feedback = k;
    sample.result_code = KERN_SUCCESS;
    if (save_case(s, &sample, NULL) != 1) return 1;
    snprintf(path, sizeof(path), "%s/%016" PRIx64 ".case", corpus_dir, sample.feedback);
    testcase_t loaded;
    bool observed = false;
    if (!read_case(path, &loaded, &observed) || !observed || loaded.feedback != k ||
        case_hash(&loaded) != case_hash(&sample)) return 1;
    state_t *loaded_state = calloc(1, sizeof(*loaded_state));
    if (!loaded_state) return 1;
    loaded_state->cfg = s->cfg;
    load_corpus(loaded_state);
    if (loaded_state->count != 1 || loaded_state->successful_count != 1) return 1;
    free(loaded_state->corpus[0]);
    free(loaded_state);
    response_t response = {0};
    response.kr = KERN_SUCCESS;
    response.scalar_count = 2;
    response.byte_count = 4;
    response.scalars[0] = 0x1234;
    response.scalars[1] = 0x5678;
    response.bytes[0] = 0x11;
    response.bytes[1] = 0x22;
    response.bytes[2] = 0x33;
    response.bytes[3] = 0x44;
    if (!response_content_valid(&response)) return 1;
    uint64_t output_key = content_feedback_key(&sample, &response, 2);
    response_t changed = response;
    changed.bytes[3] ^= 1;
    if (!same_response(&response, &changed, 2) ||
        content_feedback_key(&sample, &changed, 2) != output_key) return 1;
    changed.bytes[1] ^= 1;
    if (same_response(&response, &changed, 2) ||
        content_feedback_key(&sample, &changed, 2) == output_key) return 1;
    changed = response;
    changed.byte_count = MAX_BYTES + 1;
    if (response_content_valid(&changed) || same_response(&response, &changed, 2)) return 1;
    testcase_t output_sample = sample;
    output_sample.feedback = output_key;
    output_sample.result_scalars = response.scalar_count;
    output_sample.result_bytes = (uint32_t)response.byte_count;
    output_sample.reserved = CONTENT_FEEDBACK_NAMESPACE |
        (2U << CONTENT_FEEDBACK_LIMIT_SHIFT);
    if (!valid_case(&output_sample) || case_content_limit(&output_sample) != 2 ||
        output_sample.feedback == sample.feedback ||
        save_case(s, &output_sample, NULL) != 1 ||
        save_case(s, &output_sample, NULL) != 0) return 1;
    char output_path[1280];
    snprintf(output_path, sizeof(output_path), "%s/c%016" PRIx64 ".case",
        corpus_dir, output_sample.feedback);
    loaded_state = calloc(1, sizeof(*loaded_state));
    if (!loaded_state) return 1;
    loaded_state->cfg = s->cfg;
    load_corpus(loaded_state);
    if (loaded_state->count != 2 || loaded_state->content_count != 1 ||
        loaded_state->successful_count != 2) return 1;
    for (size_t i = 0; i < loaded_state->count; i++) free(loaded_state->corpus[i]);
    free(loaded_state);
    unlink(output_path);
    char legacy_path[1280];
    snprintf(legacy_path, sizeof(legacy_path), "%s/%016" PRIx64 ".case",
        corpus_dir, case_hash(&sample));
    if (!strcmp(path, legacy_path) || rename(path, legacy_path) != 0) return 1;
    FILE *legacy = fopen(legacy_path, "wb");
    if (!legacy) return 1;
    sample.version = 1;
    if (fwrite(&sample, 1, offsetof(testcase_t, result_code), legacy) !=
        offsetof(testcase_t, result_code)) return 1;
    fclose(legacy);
    if (!read_case(legacy_path, &loaded, &observed) || observed ||
        loaded.version != CASE_VERSION) return 1;
    loaded_state = calloc(1, sizeof(*loaded_state));
    if (!loaded_state) return 1;
    loaded_state->cfg = s->cfg;
    load_corpus(loaded_state);
    if (loaded_state->count != 1 || loaded_state->successful_count != 0) return 1;
    free(loaded_state->corpus[0]);
    free(loaded_state);
    unlink(legacy_path);
    rmdir(corpus_dir);
    rmdir(temp);
    for (size_t i = 0; i < s->count; i++) free(s->corpus[i]);
    pthread_mutex_destroy(&s->lock); free(s);
    puts("selftest passed");
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) { usage(stderr); return 2; }
    if (!strcmp(argv[1], "selftest")) return selftest();
    if (strcmp(argv[1], "fuzz") && strcmp(argv[1], "replay") &&
        strcmp(argv[1], "list") && strcmp(argv[1], "scan") &&
        strcmp(argv[1], "profile")) {
        usage(stderr); return 2;
    }
    config_t cfg = {.open_type=0, .selector_max=256, .max_bytes=1024,
        .max_scalars=8, .workers=1, .checkpoint_every=1, .duration=60,
        .seed=(uint64_t)time(NULL),
        .output_feedback_bytes=DEFAULT_CONTENT_FEEDBACK_BYTES,
        .output_feedback_limit=DEFAULT_CONTENT_FEEDBACK_LIMIT,
        .output_feedback_probes=DEFAULT_CONTENT_FEEDBACK_PROBES};
    cfg.type_max = 4;
    bool duration_set = false, iterations_set = false, feedback_tuning_set = false;
    bool output_selector_set = false;
    const char *case_path = NULL;
    static struct option opts[] = {
        {"class", required_argument, 0, 'c'}, {"name", required_argument, 0, 'n'},
        {"type", required_argument, 0, 't'},
        {"workdir", required_argument, 0, 'd'}, {"workers", required_argument, 0, 'w'},
        {"corpus-dir", required_argument, 0, 'K'},
        {"duration", required_argument, 0, 'D'}, {"iterations", required_argument, 0, 'i'},
        {"selector-max", required_argument, 0, 'S'},
        {"selector-start", required_argument, 0, 'Q'},
        {"max-bytes", required_argument, 0, 'B'},
        {"max-scalars", required_argument, 0, 'N'}, {"seed", required_argument, 0, 's'},
        {"checkpoint-every", required_argument, 0, 'C'}, {"case", required_argument, 0, 'f'},
        {"type-max", required_argument, 0, 'T'},
        {"selector-file", required_argument, 0, 'F'},
        {"success-bias", required_argument, 0, 'P'},
        {"adaptive-selectors", no_argument, 0, 'A'},
        {"output-feedback-selector", required_argument, 0, 'O'},
        {"output-feedback-all", no_argument, 0, 'U'},
        {"output-feedback-bytes", required_argument, 0, 'Y'},
        {"output-feedback-limit", required_argument, 0, 'L'},
        {"output-feedback-probes", required_argument, 0, 'R'},
        {"help", no_argument, 0, 'h'}, {0,0,0,0}
    };
    optind = 2;
    int opt;
    while ((opt = getopt_long(argc, argv, "", opts, NULL)) != -1) {
        uint64_t num;
        if (opt == 'h') { usage(stdout); return 0; }
        if (opt == 'c') { if (strlen(optarg) >= sizeof(cfg.service)) return 2; strcpy(cfg.service, optarg); continue; }
        if (opt == 'n') { if (strlen(optarg) >= sizeof(cfg.registry_name)) return 2; strcpy(cfg.registry_name, optarg); continue; }
        if (opt == 'd') { if (strlen(optarg) >= sizeof(cfg.dir)) return 2; strcpy(cfg.dir, optarg); continue; }
        if (opt == 'K') { if (strlen(optarg) >= sizeof(cfg.corpus_dir)) return 2; strcpy(cfg.corpus_dir, optarg); continue; }
        if (opt == 'f') { case_path = optarg; continue; }
        if (opt == 'F') { if (strlen(optarg) >= sizeof(cfg.selector_file)) return 2; strcpy(cfg.selector_file, optarg); continue; }
        if (opt == 'A') { cfg.adaptive_selectors = true; continue; }
        if (opt == 'U') { cfg.output_feedback_enabled = true; cfg.output_feedback_all = true; continue; }
        if (!parse_u64(optarg, &num)) { fprintf(stderr, "Invalid number: %s\n", optarg); return 2; }
        switch (opt) {
        case 't': if (num > UINT32_MAX) return 2; cfg.open_type = (uint32_t)num; break;
        case 'w': if (num < 1 || num > 64) return 2; cfg.workers = (uint32_t)num; break;
        case 'D':
            if (num > UINT64_MAX / 1000U) return 2;
            cfg.duration = num; duration_set = true; break;
        case 'i': cfg.iterations = num; iterations_set = true; break;
        case 'S': if (num < 1 || num > 65536) return 2; cfg.selector_max = (uint32_t)num; break;
        case 'Q': if (num >= 65536) return 2; cfg.selector_start = (uint32_t)num; break;
        case 'B': if (num > MAX_BYTES) return 2; cfg.max_bytes = (uint32_t)num; break;
        case 'N': if (num > MAX_SCALARS) return 2; cfg.max_scalars = (uint32_t)num; break;
        case 's': cfg.seed = num; break;
        case 'C': if (num < 1 || num > 1000000) return 2; cfg.checkpoint_every = (uint32_t)num; break;
        case 'T': if (num > 255) return 2; cfg.type_max = (uint32_t)num; break;
        case 'P': if (num > 100) return 2; cfg.success_bias = (uint32_t)num; break;
        case 'O':
            if (num >= 65536) return 2;
            cfg.output_feedback_selector = (uint32_t)num;
            cfg.output_feedback_enabled = true;
            output_selector_set = true;
            break;
        case 'Y':
            if (num < 1 || num > MAX_BYTES) return 2;
            cfg.output_feedback_bytes = (uint32_t)num;
            feedback_tuning_set = true;
            break;
        case 'L':
            if (num < 1 || num > MAX_CASES) return 2;
            cfg.output_feedback_limit = (uint32_t)num;
            feedback_tuning_set = true;
            break;
        case 'R':
            if (num < 1 || num > SEEN_SLOTS / 2) return 2;
            cfg.output_feedback_probes = (uint32_t)num;
            feedback_tuning_set = true;
            break;
        default: usage(stderr); return 2;
        }
    }
    if (feedback_tuning_set && !cfg.output_feedback_enabled) {
        fprintf(stderr, "--output-feedback-selector or --output-feedback-all is required with output feedback tuning\n");
        return 2;
    }
    if (cfg.output_feedback_all && output_selector_set) {
        fprintf(stderr, "Choose either --output-feedback-selector or --output-feedback-all\n");
        return 2;
    }
    if (output_selector_set && cfg.output_feedback_selector >= cfg.selector_max) {
        fprintf(stderr, "Output feedback selector must be below --selector-max\n");
        return 2;
    }
    if (!strcmp(argv[1], "list")) { list_services(cfg.service[0] ? cfg.service : NULL); return 0; }
    if (!strcmp(argv[1], "scan")) { scan_services(cfg.service[0] ? cfg.service : NULL, cfg.type_max); return 0; }
    if (!cfg.service[0]) { fprintf(stderr, "--class is required\n"); return 2; }
    if (!strcmp(argv[1], "profile")) {
        if (cfg.selector_start >= cfg.selector_max) return 2;
        return profile_service(&cfg);
    }
    if (!cfg.dir[0]) snprintf(cfg.dir, sizeof(cfg.dir), "runs/%s-%u", cfg.service, cfg.open_type);
    if (!strcmp(argv[1], "replay")) {
        if (!case_path) { fprintf(stderr, "--case is required\n"); return 2; }
        return replay(&cfg, case_path);
    }
    if (iterations_set && !duration_set) cfg.duration = 0;
    if (!cfg.duration && !cfg.iterations) { fprintf(stderr, "Set --duration or --iterations\n"); return 2; }
    return fuzz(cfg);
}
