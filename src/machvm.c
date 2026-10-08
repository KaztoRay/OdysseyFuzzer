#define _DARWIN_C_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <inttypes.h>
#include <limits.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach/vm_region.h>
#include <mach/vm_statistics.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define CASE_MAGIC UINT32_C(0x4f445956)
#define CASE_VERSION 2U
#define MAX_STEPS 24U
#define MAX_SLOTS 8U
#define MAX_TOTAL_PAGES 256U
#define MAX_PAGES_PER_MAPPING 64U
#define MAX_CASES 32768U
#define SEEN_SLOTS 524288U

enum {
    ACT_ALLOCATE, ACT_PROTECT, ACT_INHERIT, ACT_REMAP,
    ACT_REGION, ACT_DEALLOCATE, ACT_COUNT
};

enum {
    ERROR_INVALID_ADDRESS = 1U << 0,
    ERROR_PROTECTION = 1U << 1,
    ERROR_NO_SPACE = 1U << 2,
    ERROR_INVALID_ARGUMENT = 1U << 3,
    ERROR_RESOURCE = 1U << 4,
    ERROR_FAILURE = 1U << 5,
    ERROR_OTHER = 1U << 6
};

enum {
    SKIP_OCCUPIED = 1U << 0,
    SKIP_EMPTY = 1U << 1,
    SKIP_CAP = 1U << 2,
    SKIP_ZERO = 1U << 3
};

typedef struct {
    uint8_t action, target, other, option;
    uint32_t value;
} step_t;

typedef struct {
    uint32_t allocated, protected, inherited, remapped, regioned;
    uint32_t deallocated, region_traits, errors, peak_live, skipped;
} result_t;

typedef struct {
    uint32_t magic, version, step_count, reserved;
    uint64_t feedback;
    step_t steps[MAX_STEPS];
    result_t result;
} machvm_case_t;

_Static_assert(sizeof(step_t) == 8, "step format changed");
_Static_assert(sizeof(machvm_case_t) == 256, "case format changed");

typedef struct {
    char workdir[PATH_MAX];
    char seed_corpus[PATH_MAX];
    uint64_t duration, iterations, seed;
} config_t;

typedef struct {
    mach_vm_address_t address;
    uint32_t pages;
    bool live;
} mapping_t;

typedef struct {
    mapping_t slots[MAX_SLOTS];
    mach_port_t task;
    mach_vm_size_t page_size;
    uint32_t total_pages, live_count;
} vm_state_t;

static volatile sig_atomic_t stop_requested;
static uint64_t rng_state;
static mach_vm_size_t page_size;
static machvm_case_t *corpus[MAX_CASES];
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

static uint64_t input_hash(const machvm_case_t *tc) {
    uint64_t h = mix(tc->step_count);
    for (uint32_t i = 0; i < tc->step_count; i++) {
        const step_t *s = &tc->steps[i];
        uint64_t step = (uint64_t)s->action | ((uint64_t)s->target << 8) |
            ((uint64_t)s->other << 16) | ((uint64_t)s->option << 24) |
            ((uint64_t)s->value << 32);
        h = mix(h ^ step);
    }
    return h ? h : 1;
}

static uint64_t feedback_hash_v1(const result_t *r) {
    uint64_t h = UINT64_C(0x8161d3c1421463cb);
    const uint32_t fields[] = {
        r->allocated, r->protected, r->inherited, r->remapped,
        r->regioned, r->deallocated, r->region_traits, r->peak_live,
        r->errors & (ERROR_RESOURCE | ERROR_OTHER)
    };
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
        h = mix(h ^ fields[i]);
    return h ? h : 1;
}

static uint64_t feedback_hash(const result_t *r) {
    uint64_t h = UINT64_C(0x8161d3c1421463cb);
    const uint32_t fields[] = {
        r->allocated, r->protected, r->inherited, r->remapped,
        r->regioned, r->deallocated, r->region_traits, r->peak_live,
        r->errors, r->skipped
    };
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
        h = mix(h ^ fields[i]);
    return h ? h : 1;
}

static size_t feedback_features(const result_t *r, uint64_t out[14]) {
    const uint64_t values[] = {
        r->allocated, r->protected, r->inherited, r->remapped,
        r->regioned, r->deallocated, r->region_traits, r->peak_live,
        r->errors, r->skipped,
        r->remapped ? r->region_traits : 0,
        r->protected ? r->region_traits : 0,
        r->inherited ? r->region_traits : 0,
        ((uint64_t)r->peak_live << 8) | r->errors
    };
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++)
        out[i] = mix(mix((uint64_t)i + 1) ^ values[i]);
    return sizeof(values) / sizeof(values[0]);
}

static bool has_new_feature(const result_t *r) {
    uint64_t features[14];
    size_t count = feedback_features(r, features);
    for (size_t i = 0; i < count; i++)
        if (!seen_has(feature_seen, features[i])) return true;
    return false;
}

static void mark_features(const result_t *r) {
    uint64_t features[14];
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
    return make_dir(cfg->workdir) &&
        path_join(path, sizeof(path), cfg->workdir, "corpus") && make_dir(path);
}

static bool write_all(int fd, const void *data, size_t len) {
    const uint8_t *bytes = data;
    while (len) {
        ssize_t n = write(fd, bytes, len);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        bytes += n; len -= (size_t)n;
    }
    return true;
}

static bool valid_case(const machvm_case_t *tc) {
    if (tc->magic != CASE_MAGIC ||
        (tc->version != 1 && tc->version != CASE_VERSION) ||
        tc->step_count == 0 || tc->step_count > MAX_STEPS) return false;
    for (uint32_t i = 0; i < tc->step_count; i++)
        if (tc->steps[i].action >= ACT_COUNT) return false;
    return true;
}

static bool read_case(const char *path, machvm_case_t *tc) {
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

static int create_pending(const config_t *cfg, char *pending, size_t cap) {
    char name[80];
    int n = snprintf(name, sizeof(name), "pending-machvm-%ld.case", (long)getpid());
    if (n < 0 || (size_t)n >= sizeof(name) ||
        !path_join(pending, cap, cfg->workdir, name)) return -1;
    int fd = open(pending, O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0) return -1;
    int dirfd = open(cfg->workdir, O_RDONLY);
    bool ok = dirfd >= 0 && fsync(dirfd) == 0;
    if (dirfd >= 0 && close(dirfd)) ok = false;
    if (!ok) { close(fd); unlink(pending); return -1; }
    return fd;
}

static bool write_pending(int fd, const machvm_case_t *tc) {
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
    int n = !strcmp(name, "run-start") ?
        dprintf(fd, "class=MachVMUserAPI\nname=mach_vm\ntype=0\n"
                "started=%lld\nseed=%" PRIu64 "\n",
                (long long)time(NULL), cfg->seed) :
        dprintf(fd, "ended=%lld\nstatus=%d\n", (long long)time(NULL), status);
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

static save_status_t save_case(const config_t *cfg, const machvm_case_t *tc) {
    char directory[PATH_MAX], path[PATH_MAX], temporary[PATH_MAX], name[64];
    if (!path_join(directory, sizeof(directory), cfg->workdir, "corpus"))
        return SAVE_ERROR;
    int n = snprintf(name, sizeof(name), "%016" PRIx64 ".case", input_hash(tc));
    if (n < 0 || (size_t)n >= sizeof(name) ||
        !path_join(path, sizeof(path), directory, name) ||
        !path_join(temporary, sizeof(temporary), directory, ".machvm-XXXXXX"))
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
    machvm_case_t existing;
    return lstat(path, &st) == 0 && S_ISREG(st.st_mode) &&
        read_case(path, &existing) &&
        existing.feedback == (existing.version == 1 ?
            feedback_hash_v1(&existing.result) : feedback_hash(&existing.result)) &&
        existing.step_count == tc->step_count &&
        memcmp(existing.steps, tc->steps,
               tc->step_count * sizeof(step_t)) == 0 ?
        SAVE_EXISTS : SAVE_ERROR;
}

static bool append_case(const machvm_case_t *tc) {
    if (corpus_count >= MAX_CASES) return false;
    machvm_case_t *copy = malloc(sizeof(*copy));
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

static void load_corpus_directory(const char *directory) {
    struct dirent **entries = NULL;
    int entry_count = scandir(directory, &entries, NULL, NULL);
    if (entry_count < 0) return;
    if (entry_count > 1)
        qsort(entries, (size_t)entry_count, sizeof(*entries), compare_dirent_names);
    for (int i = 0; i < entry_count; i++) {
        if (corpus_count >= MAX_CASES) break;
        const struct dirent *entry = entries[i];
        size_t len = strlen(entry->d_name);
        if (len < 6 || strcmp(entry->d_name + len - 5, ".case")) continue;
        char path[PATH_MAX];
        if (!path_join(path, sizeof(path), directory, entry->d_name)) continue;
        struct stat st;
        if (lstat(path, &st) || !S_ISREG(st.st_mode)) continue;
        machvm_case_t tc;
        if (!read_case(path, &tc) || !tc.feedback) continue;
        uint64_t expected_feedback = tc.version == 1 ?
            feedback_hash_v1(&tc.result) : feedback_hash(&tc.result);
        if (tc.feedback != expected_feedback) continue;
        uint64_t ih = input_hash(&tc);
        char expected[64];
        int n = snprintf(expected, sizeof(expected), "%016" PRIx64 ".case", ih);
        if (n < 0 || (size_t)n >= sizeof(expected) ||
            strcmp(entry->d_name, expected)) continue;
        tc.version = CASE_VERSION;
        tc.feedback = feedback_hash(&tc.result);
        if (seen_has(input_seen, ih) || seen_has(feedback_seen, tc.feedback)) continue;
        if (has_new_feature(&tc.result) && append_case(&tc)) {
            seen_add(input_seen, ih);
            seen_add(feedback_seen, tc.feedback);
            mark_features(&tc.result);
        }
    }
    for (int i = 0; i < entry_count; i++) free(entries[i]);
    free(entries);
}

static void load_corpus(const config_t *cfg) {
    if (cfg->seed_corpus[0]) load_corpus_directory(cfg->seed_corpus);
    char directory[PATH_MAX];
    if (path_join(directory, sizeof(directory), cfg->workdir, "corpus"))
        load_corpus_directory(directory);
}

static void release_corpus(void) {
    for (size_t i = 0; i < corpus_count; i++) free(corpus[i]);
    corpus_count = 0;
}

static uint32_t pages_for(uint8_t encoded) {
    static const uint8_t pages[] = {0, 1, 2, 4, 8, 16, 32, 64, 3, 7, 15, 31};
    return pages[encoded % (sizeof(pages) / sizeof(pages[0]))];
}

static vm_prot_t protection_for(uint8_t encoded) {
    switch (encoded % 3) {
    case 0: return VM_PROT_NONE;
    case 1: return VM_PROT_READ;
    default: return VM_PROT_READ | VM_PROT_WRITE;
    }
}

static vm_inherit_t inheritance_for(uint8_t encoded) {
    switch (encoded % 3) {
    case 0: return VM_INHERIT_SHARE;
    case 1: return VM_INHERIT_COPY;
    default: return VM_INHERIT_NONE;
    }
}

static uint32_t error_bit(kern_return_t status) {
    switch (status) {
    case KERN_INVALID_ADDRESS: return ERROR_INVALID_ADDRESS;
    case KERN_PROTECTION_FAILURE: return ERROR_PROTECTION;
    case KERN_NO_SPACE: return ERROR_NO_SPACE;
    case KERN_INVALID_ARGUMENT: return ERROR_INVALID_ARGUMENT;
    case KERN_RESOURCE_SHORTAGE: return ERROR_RESOURCE;
    case KERN_FAILURE: return ERROR_FAILURE;
    default: return ERROR_OTHER;
    }
}

static void record_status(result_t *r, kern_return_t status) {
    if (status != KERN_SUCCESS) r->errors |= error_bit(status);
}

static void update_peak(vm_state_t *state, result_t *result) {
    if (state->live_count > result->peak_live)
        result->peak_live = state->live_count;
}

static uint32_t subrange_pages(const mapping_t *mapping, uint32_t offset,
                               uint8_t length) {
    uint32_t requested = pages_for(length);
    if (!requested) requested = 1;
    uint32_t available = mapping->pages - offset;
    return requested < available ? requested : available;
}

static void execute_step(vm_state_t *state, result_t *result, const step_t *step) {
    unsigned slot_id = step->target % MAX_SLOTS;
    mapping_t *slot = &state->slots[slot_id];
    uint32_t pages, offset;
    kern_return_t status;
    switch (step->action) {
    case ACT_ALLOCATE: {
        if (slot->live) { result->skipped |= SKIP_OCCUPIED; break; }
        pages = pages_for(step->option);
        if (!pages) { result->skipped |= SKIP_ZERO; break; }
        if (state->total_pages + pages > MAX_TOTAL_PAGES ||
            pages > MAX_PAGES_PER_MAPPING) {
            result->skipped |= SKIP_CAP; break;
        }
        mach_vm_address_t address = 0;
        status = mach_vm_allocate(state->task, &address,
                                  (mach_vm_size_t)pages * state->page_size,
                                  VM_FLAGS_ANYWHERE);
        record_status(result, status);
        if (status == KERN_SUCCESS) {
            *slot = (mapping_t){.address=address, .pages=pages, .live=true};
            state->total_pages += pages;
            state->live_count++;
            result->allocated |= 1U << slot_id;
            update_peak(state, result);
        }
        break;
    }
    case ACT_PROTECT:
        if (!slot->live) { result->skipped |= SKIP_EMPTY; break; }
        offset = (step->value & 0xff) % slot->pages;
        pages = subrange_pages(slot, offset, step->other);
        status = mach_vm_protect(state->task,
                                 slot->address + (mach_vm_address_t)offset * state->page_size,
                                 (mach_vm_size_t)pages * state->page_size,
                                 ((step->option / 3) & 1) != 0,
                                 protection_for(step->option));
        record_status(result, status);
        if (status == KERN_SUCCESS) result->protected |= 1U << slot_id;
        break;
    case ACT_INHERIT:
        if (!slot->live) { result->skipped |= SKIP_EMPTY; break; }
        offset = (step->value & 0xff) % slot->pages;
        pages = subrange_pages(slot, offset, step->other);
        status = mach_vm_inherit(state->task,
                                 slot->address + (mach_vm_address_t)offset * state->page_size,
                                 (mach_vm_size_t)pages * state->page_size,
                                 inheritance_for(step->option));
        record_status(result, status);
        if (status == KERN_SUCCESS) result->inherited |= 1U << slot_id;
        break;
    case ACT_REMAP: {
        if (!slot->live) { result->skipped |= SKIP_EMPTY; break; }
        unsigned dest_id = step->other % MAX_SLOTS;
        mapping_t *destination = &state->slots[dest_id];
        if (destination->live) { result->skipped |= SKIP_OCCUPIED; break; }
        offset = ((step->value >> 8) & 0xff) % slot->pages;
        pages = subrange_pages(slot, offset, (uint8_t)step->value);
        if (state->total_pages + pages > MAX_TOTAL_PAGES) {
            result->skipped |= SKIP_CAP; break;
        }
        mach_vm_address_t address = 0;
        vm_prot_t current = VM_PROT_NONE, maximum = VM_PROT_NONE;
        status = mach_vm_remap(state->task, &address,
                               (mach_vm_size_t)pages * state->page_size,
                               0, VM_FLAGS_ANYWHERE, state->task,
                               slot->address + (mach_vm_address_t)offset * state->page_size,
                               (step->option & 1) != 0, &current, &maximum,
                               inheritance_for(step->option >> 1));
        record_status(result, status);
        if (status == KERN_SUCCESS) {
            *destination = (mapping_t){.address=address, .pages=pages, .live=true};
            state->total_pages += pages;
            state->live_count++;
            result->remapped |= 1U << dest_id;
            update_peak(state, result);
        }
        break;
    }
    case ACT_REGION: {
        if (!slot->live) { result->skipped |= SKIP_EMPTY; break; }
        offset = (step->value & 0xff) % slot->pages;
        mach_vm_address_t query = slot->address +
            (mach_vm_address_t)offset * state->page_size;
        mach_vm_address_t address = query;
        mach_vm_size_t size = 0;
        vm_region_basic_info_data_64_t info = {0};
        mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t object_name = MACH_PORT_NULL;
        status = mach_vm_region(state->task, &address, &size,
                                VM_REGION_BASIC_INFO_64,
                                (vm_region_info_t)&info, &count, &object_name);
        if (MACH_PORT_VALID(object_name))
            mach_port_deallocate(mach_task_self(), object_name);
        record_status(result, status);
        if (status == KERN_SUCCESS) {
            result->regioned |= 1U << slot_id;
            if (info.protection == VM_PROT_NONE) result->region_traits |= 1U << 0;
            if (info.protection & VM_PROT_READ) result->region_traits |= 1U << 1;
            if (info.protection & VM_PROT_WRITE) result->region_traits |= 1U << 2;
            if (info.max_protection & VM_PROT_READ) result->region_traits |= 1U << 3;
            if (info.max_protection & VM_PROT_WRITE) result->region_traits |= 1U << 4;
            if (info.inheritance == VM_INHERIT_SHARE) result->region_traits |= 1U << 5;
            if (info.inheritance == VM_INHERIT_COPY) result->region_traits |= 1U << 6;
            if (info.inheritance == VM_INHERIT_NONE) result->region_traits |= 1U << 7;
            if (info.shared) result->region_traits |= 1U << 8;
            if (address <= query && query - address < size)
                result->region_traits |= 1U << 9;
            if (address == query) result->region_traits |= 1U << 10;
        }
        break;
    }
    case ACT_DEALLOCATE:
        if (!slot->live) { result->skipped |= SKIP_EMPTY; break; }
        status = mach_vm_deallocate(state->task, slot->address,
                                    (mach_vm_size_t)slot->pages * state->page_size);
        record_status(result, status);
        if (status == KERN_SUCCESS) {
            state->total_pages -= slot->pages;
            state->live_count--;
            slot->live = false;
            result->deallocated |= 1U << slot_id;
        }
        break;
    default: break;
    }
}

static bool execute_case(machvm_case_t *tc) {
    vm_state_t state = {.task=mach_task_self(), .page_size=page_size};
    result_t result = {0};
    for (uint32_t i = 0; i < tc->step_count; i++)
        execute_step(&state, &result, &tc->steps[i]);
    bool cleaned = true;
    for (unsigned i = 0; i < MAX_SLOTS; i++) {
        mapping_t *slot = &state.slots[i];
        if (!slot->live) continue;
        kern_return_t status = mach_vm_deallocate(state.task, slot->address,
            (mach_vm_size_t)slot->pages * state.page_size);
        if (status != KERN_SUCCESS) {
            record_status(&result, status);
            cleaned = false;
        }
    }
    tc->result = result;
    tc->feedback = feedback_hash(&result);
    return cleaned;
}

/* A pending case has no saved result. Compare all result fields because the
   v1 feedback hash intentionally omitted several common error categories. */
static int replay_case(machvm_case_t *tc) {
    uint64_t saved_feedback = tc->feedback;
    result_t saved_result = tc->result;
    uint32_t saved_version = tc->version;
    if (!execute_case(tc)) return -1;
    if (!saved_feedback) return 0;
    uint64_t comparable_feedback = saved_version == 1 ?
        feedback_hash_v1(&tc->result) : tc->feedback;
    return saved_feedback == comparable_feedback &&
        memcmp(&saved_result, &tc->result, sizeof(saved_result)) == 0 ? 1 : 2;
}

static void add_step(machvm_case_t *tc, uint8_t action, uint8_t target,
                     uint8_t other, uint8_t option, uint32_t value) {
    if (tc->step_count >= MAX_STEPS) return;
    tc->steps[tc->step_count++] = (step_t){action, target, other, option, value};
}

static void make_template(machvm_case_t *tc) {
    memset(tc, 0, sizeof(*tc));
    tc->magic = CASE_MAGIC;
    tc->version = CASE_VERSION;
    switch (rnd(6)) {
    case 0:
        add_step(tc, ACT_ALLOCATE, 0, 0, 3, 0);
        add_step(tc, ACT_REGION, 0, 0, 0, 0);
        add_step(tc, ACT_PROTECT, 0, 1, 1, 0);
        add_step(tc, ACT_REGION, 0, 0, 0, 0);
        add_step(tc, ACT_INHERIT, 0, 2, 0, 0);
        add_step(tc, ACT_DEALLOCATE, 0, 0, 0, 0);
        break;
    case 1:
        add_step(tc, ACT_ALLOCATE, 0, 0, 4, 0);
        add_step(tc, ACT_REMAP, 0, 1, 1, 3);
        add_step(tc, ACT_REGION, 1, 0, 0, 0);
        add_step(tc, ACT_DEALLOCATE, 1, 0, 0, 0);
        add_step(tc, ACT_DEALLOCATE, 0, 0, 0, 0);
        break;
    case 2:
        add_step(tc, ACT_ALLOCATE, 0, 0, 2, 0);
        add_step(tc, ACT_PROTECT, 0, 1, 3, 0);
        add_step(tc, ACT_REGION, 0, 0, 0, 0);
        add_step(tc, ACT_REMAP, 0, 1, 0, 1);
        add_step(tc, ACT_REGION, 1, 0, 0, 0);
        add_step(tc, ACT_DEALLOCATE, 1, 0, 0, 0);
        add_step(tc, ACT_DEALLOCATE, 0, 0, 0, 0);
        break;
    case 3:
        add_step(tc, ACT_ALLOCATE, 0, 0, 2, 0);
        add_step(tc, ACT_ALLOCATE, 1, 0, 2, 0);
        add_step(tc, ACT_INHERIT, 0, 1, 2, 0);
        add_step(tc, ACT_REMAP, 1, 2, 3, 1);
        add_step(tc, ACT_REGION, 2, 0, 0, 0);
        add_step(tc, ACT_DEALLOCATE, 2, 0, 0, 0);
        add_step(tc, ACT_DEALLOCATE, 1, 0, 0, 0);
        add_step(tc, ACT_DEALLOCATE, 0, 0, 0, 0);
        break;
    case 4:
        add_step(tc, ACT_ALLOCATE, 0, 0, 7, 0);
        add_step(tc, ACT_PROTECT, 0, 2, 2, 17);
        add_step(tc, ACT_INHERIT, 0, 3, 1, 31);
        add_step(tc, ACT_REGION, 0, 0, 0, 31);
        add_step(tc, ACT_DEALLOCATE, 0, 0, 0, 0);
        break;
    default:
        add_step(tc, ACT_ALLOCATE, 0, 0, 0, 0);
        add_step(tc, ACT_ALLOCATE, 0, 0, 1, 0);
        add_step(tc, ACT_REGION, 0, 0, 0, 0);
        add_step(tc, ACT_DEALLOCATE, 0, 0, 0, 0);
        break;
    }
}

static void mutate(machvm_case_t *tc) {
    uint32_t index = rnd(tc->step_count);
    step_t *step = &tc->steps[index];
    switch (rnd(8)) {
    case 0: step->action = (uint8_t)rnd(ACT_COUNT); break;
    case 1: step->target = (uint8_t)rnd(MAX_SLOTS); break;
    case 2: step->other = (uint8_t)rnd(MAX_SLOTS); break;
    case 3: step->option = (uint8_t)rnd(12); break;
    case 4: step->value ^= 1U << rnd(16); break;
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

static void generate_case(machvm_case_t *tc) {
    bool from_corpus = corpus_count && rnd(10) < 7;
    if (from_corpus) *tc = *corpus[rnd((uint32_t)corpus_count)];
    else make_template(tc);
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

static bool parse_u64(const char *text, uint64_t *out) {
    if (!text || !*text || *text == '-') return false;
    errno = 0;
    char *end;
    unsigned long long value = strtoull(text, &end, 0);
    if (errno || *end) return false;
    *out = (uint64_t)value;
    return true;
}

static void print_result(const machvm_case_t *tc) {
    const result_t *r = &tc->result;
    printf("feedback=%016" PRIx64 " allocated=%02x protected=%02x "
           "inherited=%02x remapped=%02x regioned=%02x deallocated=%02x "
           "region_traits=%04x errors=%02x peak_live=%u skipped=%02x\n",
           tc->feedback, r->allocated, r->protected, r->inherited,
           r->remapped, r->regioned, r->deallocated, r->region_traits,
           r->errors, r->peak_live, r->skipped);
}

static void usage(FILE *out) {
    fprintf(out, "Usage:\n"
        "  odyssey-machvm fuzz [--duration SEC] [--iterations N] "
        "[--workdir DIR] [--seed N] [--seed-corpus DIR]\n"
        "  odyssey-machvm replay --case FILE [--workdir DIR]\n"
        "  odyssey-machvm selftest\n\n"
        "Defaults: duration 60 seconds, iterations unlimited, "
        "workdir runs/machvm-<time>-<pid>. Each fuzz run needs a fresh workdir.\n");
}

static int selftest(void) {
    char path[] = "/tmp/odyssey-machvm-selftest.XXXXXX";
    if (!mkdtemp(path)) { perror("mkdtemp"); return 1; }
    config_t cfg = {0};
    snprintf(cfg.workdir, sizeof(cfg.workdir), "%s", path);
    bool ok = prepare_workdir(&cfg);
    machvm_case_t tc = {.magic=CASE_MAGIC, .version=CASE_VERSION}, loaded;
    add_step(&tc, ACT_ALLOCATE, 0, 0, 3, 0);
    add_step(&tc, ACT_REGION, 0, 0, 0, 0);
    add_step(&tc, ACT_PROTECT, 0, 2, 1, 0);
    add_step(&tc, ACT_INHERIT, 0, 2, 0, 0);
    add_step(&tc, ACT_REMAP, 0, 1, 1, 2);
    add_step(&tc, ACT_REGION, 1, 0, 0, 0);
    add_step(&tc, ACT_DEALLOCATE, 1, 0, 0, 0);
    add_step(&tc, ACT_DEALLOCATE, 0, 0, 0, 0);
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
    if (ok) ok = execute_case(&tc) &&
        (tc.result.allocated & 1U) && (tc.result.protected & 1U) &&
        (tc.result.inherited & 1U) && (tc.result.remapped & 2U) &&
        (tc.result.regioned & 3U) == 3U &&
        (tc.result.deallocated & 3U) == 3U;
    if (ok) ok = save_case(&cfg, &tc) == SAVE_NEW &&
        save_case(&cfg, &tc) == SAVE_EXISTS;
    if (ok) {
        load_corpus(&cfg);
        ok = corpus_count == 1 && seen_has(feedback_seen, tc.feedback) &&
            seen_has(input_seen, input_hash(&tc)) && !has_new_feature(&tc.result);
    }
    if (ok) {
        machvm_case_t replayed = tc;
        ok = replay_case(&replayed) == 1;
        replayed = tc;
        replayed.feedback = 0;
        if (ok) ok = replay_case(&replayed) == 0;
        replayed = tc;
        replayed.version = 1;
        replayed.feedback = feedback_hash_v1(&replayed.result);
        replayed.result.errors ^= ERROR_INVALID_ADDRESS;
        if (ok) ok = replay_case(&replayed) == 2;
    }
    print_result(&tc);
    release_corpus();
    char corpus_path[PATH_MAX], case_path[PATH_MAX], name[64];
    snprintf(name, sizeof(name), "%016" PRIx64 ".case", input_hash(&tc));
    path_join(corpus_path, sizeof(corpus_path), path, "corpus");
    path_join(case_path, sizeof(case_path), corpus_path, name);
    unlink(case_path); unlink(pending);
    rmdir(corpus_path); rmdir(path);
    fprintf(stderr, "machvm selftest: %s\n", ok ? "ok" : "failed");
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    if (argc < 2) { usage(stderr); return 2; }
    long system_page_size = sysconf(_SC_PAGESIZE);
    if (system_page_size < 4096 || system_page_size > 65536 ||
        (system_page_size & (system_page_size - 1))) {
        fprintf(stderr, "unsupported page size\n"); return 1;
    }
    page_size = (mach_vm_size_t)system_page_size;
    if (!strcmp(argv[1], "selftest")) return selftest();
    bool fuzz = !strcmp(argv[1], "fuzz");
    if (!fuzz && strcmp(argv[1], "replay")) { usage(stderr); return 2; }
    config_t cfg = {0};
    snprintf(cfg.workdir, sizeof(cfg.workdir), "runs/machvm-%lld-%ld",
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
        fprintf(stderr, "provide a positive duration or iteration limit\n"); return 2;
    }
    if (cfg.seed_corpus[0]) {
        struct stat st;
        if (lstat(cfg.seed_corpus, &st) || !S_ISDIR(st.st_mode)) {
            fprintf(stderr, "seed corpus must be a regular directory\n"); return 2;
        }
    }
    if (!prepare_workdir(&cfg)) { perror("workdir"); return 1; }
    if (!fuzz) {
        machvm_case_t tc;
        if (!read_case(case_path, &tc)) {
            fprintf(stderr, "invalid case: %s\n", case_path); return 1;
        }
        uint32_t saved_version = tc.version;
        uint64_t saved_feedback = tc.feedback;
        int replay_status = replay_case(&tc);
        if (replay_status < 0) {
            fprintf(stderr, "VM cleanup failed\n"); return 1;
        }
        uint64_t comparable_feedback = saved_version == 1 ?
            feedback_hash_v1(&tc.result) : tc.feedback;
        printf("saved_version=%u saved_feedback=%016" PRIx64
               " replay_feedback=%016" PRIx64 " match=%s ",
               saved_version, saved_feedback, comparable_feedback,
               replay_status == 0 ? "unavailable" :
               (replay_status == 1 ? "yes" : "no"));
        print_result(&tc);
        return replay_status == 2 ? 3 : 0;
    }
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
        perror("pending case"); write_run_marker(&cfg, "run-end", 1); return 1;
    }
    load_corpus(&cfg);
    size_t loaded_cases = corpus_count;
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
        machvm_case_t tc;
        generate_case(&tc);
        if (!write_pending(pending_fd, &tc)) {
            perror("pending case"); status = 1; break;
        }
        if (!execute_case(&tc)) {
            fprintf(stderr, "VM cleanup failed; last input remains in pending case\n");
            status = 1; break;
        }
        executions++;
        if (seen_has(feedback_seen, tc.feedback) || !has_new_feature(&tc.result)) {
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
        mark_features(&tc.result);
        if (saved == SAVE_NEW) {
            discoveries++;
            if (!append_case(&tc)) {
                fprintf(stderr, "could not retain new corpus case in memory\n");
                status = 1; break;
            }
        }
    }
    uint64_t elapsed = elapsed_ms(&start);
    printf("executions=%" PRIu64 " discoveries=%" PRIu64
           " skipped_non_novel=%" PRIu64 " corpus=%zu loaded_cases=%zu elapsed_ms=%" PRIu64
           " calls_per_second=%.1f seed=%" PRIu64 " page_size=%" PRIu64
           " workdir=%s\n",
           executions, discoveries, skipped_non_novel, corpus_count,
           loaded_cases, elapsed,
           elapsed ? (double)executions * 1000.0 / (double)elapsed : 0.0,
           cfg.seed, (uint64_t)page_size, cfg.workdir);
    if (close(pending_fd)) status = 1;
    release_corpus();
    if (!write_run_marker(&cfg, "run-end", status)) status = 1;
    return status;
}
