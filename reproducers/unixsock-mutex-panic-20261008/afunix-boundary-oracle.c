#define _DARWIN_C_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

/*
 * One-shot AF_UNIX descriptor provenance control for a dedicated test Mac.
 * This program does not invoke the known panic-triggering shutdown. It is not
 * a privilege-escalation proof: its sender and receiver run in one process.
 * Build and execute only on a Mac that may safely reboot if the kernel fails.
 */

#define MAX_OBSERVED_RIGHTS 4U
#define CONTROL_BYTES CMSG_SPACE(MAX_OBSERVED_RIGHTS * sizeof(int))

typedef union {
    struct cmsghdr align;
    unsigned char bytes[CONTROL_BYTES];
} control_t;

typedef struct {
    int fd[MAX_OBSERVED_RIGHTS];
    size_t count;
    bool malformed;
} observed_rights_t;

static const unsigned char sent_marker[] = "ODYSSEY-SENT-CANARY-20261009";
static const unsigned char held_marker[] = "ODYSSEY-NEVER-SENT-20261009";

static int usage(const char *name) {
    fprintf(stderr,
            "usage: %s --mode transfer|self-pre-shutdown\n"
            "  transfer: one bounded datagram SCM_RIGHTS identity/content check\n"
            "  self-pre-shutdown: original self-rights lifecycle through sender "
            "close, then bounded drain; never calls shutdown\n"
            "  Run only on the dedicated test Mac; no fuzzing or iteration.\n",
            name);
    return 2;
}

static bool write_all(int fd, const unsigned char *data, size_t length) {
    size_t done = 0;
    while (done < length) {
        ssize_t n = write(fd, data + done, length - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        done += (size_t)n;
    }
    return true;
}

static bool make_path(char *out, size_t capacity, const char *dir,
                      const char *name) {
    int n = snprintf(out, capacity, "%s/%s", dir, name);
    return n > 0 && (size_t)n < capacity;
}

static int create_marker(const char *path, const unsigned char *value,
                         size_t length) {
    int fd = open(path, O_CREAT | O_EXCL | O_RDWR, 0600);
    if (fd < 0) return -1;
    if (!write_all(fd, value, length) || fsync(fd) != 0) {
        int saved = errno ? errno : EIO;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

static bool same_regular_file(const struct stat *a, const struct stat *b) {
    return S_ISREG(a->st_mode) && S_ISREG(b->st_mode) &&
           a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
           a->st_size == b->st_size;
}

static bool has_marker(int fd, const unsigned char *expected, size_t length) {
    unsigned char bytes[64] = {0};
    if (length > sizeof(bytes)) return false;
    ssize_t n = pread(fd, bytes, length, 0);
    return n == (ssize_t)length && memcmp(bytes, expected, length) == 0;
}

static void print_stat(const char *name, const struct stat *st) {
    printf("%s dev=%ju ino=%ju type=%#o size=%jd\n", name,
           (uintmax_t)st->st_dev, (uintmax_t)st->st_ino,
           (unsigned)(st->st_mode & S_IFMT), (intmax_t)st->st_size);
}

static bool configure_pair(int pair[2], int kind) {
    if (socketpair(AF_UNIX, kind, 0, pair) != 0) return false;
    for (unsigned i = 0; i < 2; i++) {
        int flags = fcntl(pair[i], F_GETFL);
        int one = 1;
        if (flags < 0 || fcntl(pair[i], F_SETFL, flags | O_NONBLOCK) != 0 ||
            setsockopt(pair[i], SOL_SOCKET, SO_NOSIGPIPE, &one,
                       sizeof(one)) != 0) {
            close(pair[0]);
            close(pair[1]);
            pair[0] = pair[1] = -1;
            return false;
        }
    }
    return true;
}

static ssize_t send_rights(int socket_fd, const int *fds, size_t count,
                           const unsigned char *payload, size_t length) {
    if (count == 0 || count > MAX_OBSERVED_RIGHTS) {
        errno = EINVAL;
        return -1;
    }
    control_t control = {0};
    struct cmsghdr *hdr = (struct cmsghdr *)(void *)control.bytes;
    hdr->cmsg_level = SOL_SOCKET;
    hdr->cmsg_type = SCM_RIGHTS;
    hdr->cmsg_len = CMSG_LEN(count * sizeof(int));
    memcpy(CMSG_DATA(hdr), fds, count * sizeof(int));
    struct iovec iov = {.iov_base=(void *)payload, .iov_len=length};
    struct msghdr msg = {.msg_iov=&iov, .msg_iovlen=1,
                         .msg_control=control.bytes,
                         .msg_controllen=CMSG_SPACE(count * sizeof(int))};
    return sendmsg(socket_fd, &msg, MSG_DONTWAIT);
}

static bool wait_readable(int fd) {
    struct pollfd p = {.fd=fd, .events=POLLIN};
    for (unsigned attempt = 0; attempt < 3; attempt++) {
        int rc = poll(&p, 1, 1000);
        if (rc > 0 && (p.revents & POLLIN)) return true;
        if (rc == 0) continue;
        if (rc < 0 && errno == EINTR) continue;
        break;
    }
    return false;
}

/* Parse only bytes the kernel says it returned. MSG_PEEK is never requested. */
static observed_rights_t parse_rights(const control_t *control,
                                      const struct msghdr *msg) {
    observed_rights_t out = {0};
    if (msg->msg_flags & (MSG_CTRUNC | MSG_TRUNC)) out.malformed = true;
    size_t used = msg->msg_controllen;
    if (used > sizeof(control->bytes)) {
        used = sizeof(control->bytes);
        out.malformed = true;
    }
    for (size_t offset = 0; offset < used;) {
        if (used - offset < sizeof(struct cmsghdr)) {
            out.malformed = true;
            break;
        }
        const struct cmsghdr *hdr =
            (const struct cmsghdr *)(const void *)(control->bytes + offset);
        size_t length = hdr->cmsg_len;
        if (length < CMSG_LEN(0) || length > used - offset) {
            out.malformed = true;
            break;
        }
        size_t data_length = length - CMSG_LEN(0);
        if (hdr->cmsg_level != SOL_SOCKET || hdr->cmsg_type != SCM_RIGHTS ||
            data_length % sizeof(int) != 0) {
            out.malformed = true;
        } else {
            size_t count = data_length / sizeof(int);
            const unsigned char *data = CMSG_DATA(hdr);
            for (size_t i = 0; i < count; i++) {
                int fd;
                memcpy(&fd, data + i * sizeof(fd), sizeof(fd));
                if (out.count == MAX_OBSERVED_RIGHTS) {
                    out.malformed = true;
                    break;
                }
                out.fd[out.count++] = fd;
            }
        }
        size_t advance = CMSG_SPACE(data_length);
        if (advance > used - offset) break; /* final header without padding */
        offset += advance;
    }
    return out;
}

/* Skip inherited/owned descriptors and stdio if malformed control names one. */
static void close_observed(const observed_rights_t *rights,
                           const int *owned, size_t owned_count) {
    for (size_t i = 0; i < rights->count; i++) {
        int fd = rights->fd[i];
        if (fd < 3) continue;
        bool skip = false;
        for (size_t j = 0; j < owned_count; j++)
            if (fd == owned[j]) skip = true;
        for (size_t j = 0; j < i; j++)
            if (fd == rights->fd[j]) skip = true;
        if (!skip) close(fd);
    }
}

static int transfer_mode(void) {
    char dir[] = "/tmp/odyssey-afunix-oracle.XXXXXX";
    char sent_path[sizeof(dir) + 32] = {0};
    char held_path[sizeof(dir) + 32] = {0};
    int sent_fd = -1, held_fd = -1, pair[2] = {-1, -1};
    int status = 1;
    struct stat sent_stat, held_stat;
    if (!mkdtemp(dir)) { perror("mkdtemp"); return 1; }
    if (!make_path(sent_path, sizeof(sent_path), dir, "sent.canary") ||
        !make_path(held_path, sizeof(held_path), dir, "never-sent.canary")) {
        fprintf(stderr, "marker path too long\n");
        goto done;
    }
    sent_fd = create_marker(sent_path, sent_marker, sizeof(sent_marker) - 1);
    held_fd = create_marker(held_path, held_marker, sizeof(held_marker) - 1);
    if (sent_fd < 0 || held_fd < 0 || fstat(sent_fd, &sent_stat) != 0 ||
        fstat(held_fd, &held_stat) != 0) {
        perror("create/fstat marker");
        goto done;
    }
    if (!configure_pair(pair, SOCK_DGRAM)) {
        perror("socketpair");
        goto done;
    }
    print_stat("expected_sent", &sent_stat);
    print_stat("never_sent", &held_stat);
    fflush(stdout);
    const unsigned char payload = 0x5a;
    if (send_rights(pair[0], &sent_fd, 1, &payload, 1) != 1) {
        perror("sendmsg");
        goto done;
    }
    if (!wait_readable(pair[1])) {
        fprintf(stderr, "peer did not become readable within 3 seconds\n");
        goto done;
    }
    unsigned char received_payload = 0;
    control_t control = {0};
    struct iovec iov = {.iov_base=&received_payload, .iov_len=1};
    struct msghdr msg = {.msg_iov=&iov, .msg_iovlen=1,
                         .msg_control=control.bytes,
                         .msg_controllen=sizeof(control.bytes)};
    ssize_t n = recvmsg(pair[1], &msg, MSG_DONTWAIT);
    if (n < 0) { perror("recvmsg"); goto done; }
    observed_rights_t rights = parse_rights(&control, &msg);
    bool candidate = n != 1 || received_payload != payload ||
                     rights.count != 1;
    if (rights.malformed) {
        fprintf(stderr, "inconclusive control: rights=%zu flags=%#x "
                "controllen=%zu malformed=1\n", rights.count,
                msg.msg_flags, (size_t)msg.msg_controllen);
    }
    for (size_t i = 0; i < rights.count; i++) {
        struct stat actual;
        int received_fd = rights.fd[i];
        if (received_fd < 0 || fstat(received_fd, &actual) != 0) {
            candidate = true;
            printf("received[%zu] invalid_fd=%d\n", i, received_fd);
            continue;
        }
        char label[32];
        snprintf(label, sizeof(label), "received[%zu]", i);
        print_stat(label, &actual);
        bool expected_identity = same_regular_file(&actual, &sent_stat);
        bool expected_content = expected_identity &&
            has_marker(received_fd, sent_marker, sizeof(sent_marker) - 1);
        bool held_identity = same_regular_file(&actual, &held_stat);
        bool held_content = held_identity &&
            has_marker(received_fd, held_marker, sizeof(held_marker) - 1);
        if (!expected_identity || !expected_content || held_identity ||
            held_content) candidate = true;
        printf("oracle[%zu] expected_identity=%d expected_content=%d "
               "never_sent_identity=%d never_sent_content=%d\n", i,
               expected_identity, expected_content,
               held_identity, held_content);
    }
    int owned[] = {sent_fd, held_fd, pair[0], pair[1]};
    close_observed(&rights, owned, sizeof(owned) / sizeof(owned[0]));
    status = rights.malformed ? 1 : candidate ? 3 : 0;
    printf("RESULT mode=transfer verdict=%s\n",
           status == 0 ? "expected" : status == 3 ? "candidate" :
           "inconclusive");
done:
    if (pair[0] >= 0) close(pair[0]);
    if (pair[1] >= 0) close(pair[1]);
    if (sent_fd >= 0) close(sent_fd);
    if (held_fd >= 0) close(held_fd);
    if (sent_path[0]) unlink(sent_path);
    if (held_path[0]) unlink(held_path);
    if (rmdir(dir) != 0) perror("rmdir private marker directory");
    return status;
}

static int self_pre_shutdown_mode(void) {
    static const unsigned char payload[23] = {
        0xe8, 0xf9, 0x0a, 0x1b, 0x2c, 0x3d, 0x4e,
        0x5f, 0x70, 0x81, 0x92, 0xa3, 0xb4, 0xc5,
        0xd6, 0xe7, 0xf8, 0x09, 0x1a, 0x2b, 0x3c,
        0x4d, 0x5e
    };
    int null_fd = -1, pair[2] = {-1, -1};
    int status = 1;
    struct stat null_stat;
    null_fd = open("/dev/null", O_RDONLY);
    if (null_fd < 0) { perror("open /dev/null"); goto done; }
    if (fstat(null_fd, &null_stat) != 0) {
        perror("fstat /dev/null"); goto done;
    }
    if (!configure_pair(pair, SOCK_STREAM)) {
        perror("socketpair");
        goto done;
    }
    int rights_to_send[2] = {pair[0], null_fd};
    if (send_rights(pair[0], rights_to_send, 2, payload,
                    sizeof(payload)) != (ssize_t)sizeof(payload)) {
        perror("sendmsg self-rights");
        goto done;
    }
    /* Match the original sender-side EAGAIN probe before closing it. */
    unsigned char probe_payload[96];
    control_t probe_control = {0};
    struct iovec probe_iov = {.iov_base=probe_payload,
                              .iov_len=sizeof(probe_payload)};
    struct msghdr probe = {.msg_iov=&probe_iov, .msg_iovlen=1,
                           .msg_control=probe_control.bytes,
                           .msg_controllen=sizeof(probe_control.bytes)};
    ssize_t probed = recvmsg(pair[0], &probe, MSG_DONTWAIT);
    if (probed >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
        fprintf(stderr, "sender probe did not return EAGAIN: n=%zd errno=%d\n",
                probed, errno);
        goto done;
    }
    if (close(pair[0]) != 0) { perror("close sender"); goto done; }
    pair[0] = -1;
    puts("PRE_SHUTDOWN_REACHED self-right queued, sender closed; "
         "shutdown deliberately omitted");
    fflush(stdout);

    /* Drain after the checkpoint so cleanup does not leave a queued cycle. */
    if (!wait_readable(pair[1])) {
        fprintf(stderr, "inconclusive: queued peer data not readable\n");
        goto done;
    }
    unsigned char received_payload[96] = {0};
    control_t control = {0};
    struct iovec iov = {.iov_base=received_payload,
                        .iov_len=sizeof(received_payload)};
    struct msghdr msg = {.msg_iov=&iov, .msg_iovlen=1,
                         .msg_control=control.bytes,
                         .msg_controllen=sizeof(control.bytes)};
    ssize_t n = recvmsg(pair[1], &msg, MSG_DONTWAIT);
    if (n < 0) { perror("recvmsg peer drain"); goto done; }
    observed_rights_t rights = parse_rights(&control, &msg);
    bool valid = n == (ssize_t)sizeof(payload) &&
                 memcmp(received_payload, payload, sizeof(payload)) == 0 &&
                 !rights.malformed && rights.count == 2;
    if (valid) {
        struct stat first, second;
        valid = rights.fd[0] >= 0 && rights.fd[1] >= 0 &&
                fstat(rights.fd[0], &first) == 0 &&
                fstat(rights.fd[1], &second) == 0 &&
                S_ISSOCK(first.st_mode) && S_ISCHR(second.st_mode) &&
                second.st_rdev == null_stat.st_rdev;
        if (valid) {
            print_stat("received_socket", &first);
            print_stat("expected_dev_null", &null_stat);
            print_stat("received_dev_null", &second);
        }
    }
    int owned[] = {null_fd, pair[1]};
    close_observed(&rights, owned, sizeof(owned) / sizeof(owned[0]));
    status = valid ? 0 : 1;
    printf("RESULT mode=self-pre-shutdown verdict=%s\n",
           valid ? "expected" : "inconclusive");
done:
    if (pair[0] >= 0) close(pair[0]);
    if (pair[1] >= 0) close(pair[1]);
    if (null_fd >= 0) close(null_fd);
    return status;
}

int main(int argc, char **argv) {
    if (argc != 3 || strcmp(argv[1], "--mode") != 0)
        return usage(argv[0]);
    if (strcmp(argv[2], "transfer") == 0) return transfer_mode();
    if (strcmp(argv[2], "self-pre-shutdown") == 0)
        return self_pre_shutdown_mode();
    return usage(argv[0]);
}
