#define _DARWIN_C_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

/* One-shot controls for standalone-shutdown.c. Run only on a dedicated Mac
   that may safely reboot. Every parameter must be supplied explicitly. */
static int usage(const char *program) {
    fprintf(stderr,
            "usage: %s --shutdown rd|wr --rights self|file "
            "--sender-close yes|no\n",
            program);
    return 2;
}

int main(int argc, char **argv) {
    static const uint8_t payload[23] = {
        0xe8, 0xf9, 0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f,
        0x70, 0x81, 0x92, 0xa3, 0xb4, 0xc5, 0xd6, 0xe7,
        0xf8, 0x09, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e
    };
    int how = -1;
    int self_right = -1;
    int sender_close = -1;
    int null_fd = -1;
    int second_null_fd = -1;
    int pair[2] = {-1, -1};
    int status = 1;

    if (argc != 7) return usage(argv[0]);
    for (int i = 1; i < argc; i += 2) {
        if (strcmp(argv[i], "--shutdown") == 0 && how == -1) {
            if (strcmp(argv[i + 1], "rd") == 0) how = SHUT_RD;
            else if (strcmp(argv[i + 1], "wr") == 0) how = SHUT_WR;
            else return usage(argv[0]);
        } else if (strcmp(argv[i], "--rights") == 0 && self_right == -1) {
            if (strcmp(argv[i + 1], "self") == 0) self_right = 1;
            else if (strcmp(argv[i + 1], "file") == 0) self_right = 0;
            else return usage(argv[0]);
        } else if (strcmp(argv[i], "--sender-close") == 0 &&
                   sender_close == -1) {
            if (strcmp(argv[i + 1], "yes") == 0) sender_close = 1;
            else if (strcmp(argv[i + 1], "no") == 0) sender_close = 0;
            else return usage(argv[0]);
        } else {
            return usage(argv[0]);
        }
    }
    if (how == -1 || self_right == -1 || sender_close == -1)
        return usage(argv[0]);

    /* Keep the original ordering: first /dev/null, then the socketpair. */
    null_fd = open("/dev/null", O_RDONLY);
    if (null_fd < 0) { perror("open /dev/null"); goto done; }
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) < 0) {
        perror("socketpair");
        goto done;
    }
    for (unsigned i = 0; i < 2; i++) {
        int flags = fcntl(pair[i], F_GETFL);
        if (flags < 0 || fcntl(pair[i], F_SETFL, flags | O_NONBLOCK) < 0) {
            perror("set O_NONBLOCK");
            goto done;
        }
        int one = 1;
        if (setsockopt(pair[i], SOL_SOCKET, SO_NOSIGPIPE,
                       &one, sizeof(one)) < 0) {
            perror("set SO_NOSIGPIPE");
            goto done;
        }
    }
    if (!self_right) {
        /* Preserve two SCM_RIGHTS slots when replacing the socket right. */
        second_null_fd = open("/dev/null", O_RDONLY);
        if (second_null_fd < 0) {
            perror("open second /dev/null");
            goto done;
        }
    }

    union {
        struct cmsghdr align;
        uint8_t bytes[CMSG_SPACE(6 * sizeof(int))];
    } control = {0};
    struct cmsghdr *cmsg = (struct cmsghdr *)control.bytes;
    int rights[2] = {self_right ? pair[0] : second_null_fd, null_fd};
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(rights));
    memcpy(CMSG_DATA(cmsg), rights, sizeof(rights));
    struct iovec iov = {.iov_base=(void *)payload, .iov_len=sizeof(payload)};
    struct msghdr msg = {.msg_iov=&iov, .msg_iovlen=1,
                         .msg_control=control.bytes,
                         .msg_controllen=CMSG_SPACE(sizeof(rights))};
    ssize_t sent = sendmsg(pair[0], &msg, MSG_DONTWAIT);
    if (sent < 0) { perror("sendmsg"); goto done; }
    if (sent != (ssize_t)sizeof(payload)) {
        fprintf(stderr, "sendmsg sent %zd of %zu bytes\n", sent,
                sizeof(payload));
        goto done;
    }

    /* The original fuzzer probes endpoint 0 before closing it. No payload
       was sent toward endpoint 0, so its bounded drain should return EAGAIN. */
    uint8_t drain_payload[96];
    union {
        struct cmsghdr align;
        uint8_t bytes[CMSG_SPACE(6 * sizeof(int))];
    } drain_control = {0};
    struct iovec drain_iov = {.iov_base=drain_payload,
                             .iov_len=sizeof(drain_payload)};
    struct msghdr drain_msg = {.msg_iov=&drain_iov, .msg_iovlen=1,
                              .msg_control=drain_control.bytes,
                              .msg_controllen=sizeof(drain_control.bytes)};
    ssize_t drained = recvmsg(pair[0], &drain_msg, MSG_DONTWAIT);
    if (drained >= 0 || (errno != EAGAIN && errno != EWOULDBLOCK)) {
        if (drained < 0) perror("sender drain recvmsg");
        else fprintf(stderr, "unexpected sender drain result: %zd\n", drained);
        goto done;
    }

    if (sender_close) {
        if (close(pair[0]) < 0) { perror("close endpoint 0"); goto done; }
        pair[0] = -1;
    }
    fprintf(stderr, "control: shutdown=%s rights=%s sender-close=%s; "
            "sendmsg=%zd sender-probe=EAGAIN; invoking shutdown\n",
            how == SHUT_RD ? "rd" : "wr", self_right ? "self" : "file",
            sender_close ? "yes" : "no", sent);
    fflush(stderr);
    if (shutdown(pair[1], how) < 0) {
        perror("shutdown endpoint 1");
        goto done;
    }
    puts("shutdown returned; no kernel panic observed in this run");
    fflush(stdout);
    status = 0;

done:
    if (pair[0] >= 0) close(pair[0]);
    if (pair[1] >= 0) close(pair[1]);
    if (second_null_fd >= 0) close(second_null_fd);
    if (null_fd >= 0) close(null_fd);
    return status;
}
