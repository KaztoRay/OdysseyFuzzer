#define _DARWIN_C_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <unistd.h>

/* One-shot implementation of the three-step case extracted from case 142.
   Run only on the dedicated Mac mini over SSH; a stuck recvmsg may require
   a reboot. */

#define CONTROL_BYTES CMSG_SPACE(6 * sizeof(int))

typedef union {
    struct cmsghdr align;
    uint8_t bytes[CONTROL_BYTES];
} control_t;

static size_t close_received_rights(struct msghdr *msg, size_t capacity) {
    size_t used = msg->msg_controllen < capacity ? msg->msg_controllen : capacity;
    if (used < CMSG_LEN(0)) return 0;
    struct cmsghdr *hdr = (struct cmsghdr *)msg->msg_control;
    if (hdr->cmsg_level != SOL_SOCKET || hdr->cmsg_type != SCM_RIGHTS ||
        hdr->cmsg_len < CMSG_LEN(0))
        return 0;
    size_t count = (hdr->cmsg_len - CMSG_LEN(0)) / sizeof(int);
    size_t visible = (used - CMSG_LEN(0)) / sizeof(int);
    if (count > visible) count = visible;
    for (size_t i = 0; i < count; i++) {
        int received_fd = -1;
        memcpy(&received_fd, (const uint8_t *)CMSG_DATA(hdr) +
                             i * sizeof(int), sizeof(received_fd));
        if (received_fd >= 0) close(received_fd);
    }
    return count;
}

int main(int argc, char **argv) {
    if (argc != 2 || strcmp(argv[1], "--run") != 0) {
        fprintf(stderr, "usage: %s --run\n", argv[0]);
        return 2;
    }

    int pair[2] = {-1, -1};
    int null_fd = -1;
    int status = 1;
    null_fd = open("/dev/null", O_RDONLY);
    if (null_fd < 0) {
        perror("open /dev/null");
        goto done;
    }
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) < 0) {
        perror("socketpair");
        goto done;
    }
    int one = 1;
    for (unsigned i = 0; i < 2; i++) {
        int flags = fcntl(pair[i], F_GETFL);
        if (flags < 0 || fcntl(pair[i], F_SETFL, flags | O_NONBLOCK) < 0 ||
            setsockopt(pair[i], SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) < 0) {
            perror("prepare socketpair");
            goto done;
        }
    }
    status = 0;

    control_t send_control = {0};
    struct cmsghdr *hdr = (struct cmsghdr *)send_control.bytes;
    hdr->cmsg_level = SOL_SOCKET;
    hdr->cmsg_type = SCM_RIGHTS;
    hdr->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(hdr), &null_fd, sizeof(null_fd));
    uint8_t send_payload[48];
    for (size_t i = 0; i < sizeof(send_payload); i++)
        send_payload[i] = (uint8_t)(UINT32_C(0xa8de22f5) + i * 17U);
    struct iovec zero_iov[2] = {
        {.iov_base=send_payload, .iov_len=0},
        {.iov_base=send_payload, .iov_len=0}
    };
    struct msghdr send_msg = {.msg_iov=zero_iov, .msg_iovlen=2,
                             .msg_control=send_control.bytes,
                             .msg_controllen=CMSG_LEN(sizeof(int))};
    ssize_t sent = sendmsg(pair[0], &send_msg, MSG_DONTWAIT);
    if (sent < 0) {
        perror("zero-byte sendmsg with file right");
        status = 1;
    } else if (sent != 0) {
        fprintf(stderr, "unexpected sendmsg result: %zd\n", sent);
        status = 1;
    }

    uint8_t drain_payload[96] = {0};
    control_t drain_control = {0};
    struct iovec drain_iov = {.iov_base=drain_payload, .iov_len=0};
    struct msghdr drain_msg = {.msg_iov=&drain_iov, .msg_iovlen=1,
                              .msg_control=drain_control.bytes,
                              .msg_controllen=CMSG_SPACE(sizeof(int))};
    fprintf(stderr, "before zero-byte non-PEEK recvmsg\n");
    fflush(stderr);
    ssize_t drained = recvmsg(pair[1], &drain_msg, MSG_DONTWAIT);
    if (drained < 0) {
        perror("zero-byte recvmsg");
        status = 1;
    } else {
        size_t visible_rights = close_received_rights(&drain_msg,
                                                       CMSG_SPACE(sizeof(int)));
        if (drain_msg.msg_controllen >= CMSG_LEN(0)) {
            const struct cmsghdr *received =
                (const struct cmsghdr *)drain_control.bytes;
            fprintf(stderr, "step10 control level=%d type=%d len=%zu visible_rights=%zu\n",
                    received->cmsg_level, received->cmsg_type,
                    (size_t)received->cmsg_len, visible_rights);
        } else {
            fprintf(stderr, "step10 no control visible_rights=%zu\n", visible_rights);
        }
        if (drained != 0) {
            fprintf(stderr, "unexpected zero-byte recvmsg result: %zd\n", drained);
            status = 1;
        }
    }

    uint8_t peek_payload[96] = {0};
    control_t peek_control = {0};
    struct iovec peek_iov = {.iov_base=peek_payload,
                            .iov_len=54};
    struct msghdr peek_msg = {.msg_iov=&peek_iov, .msg_iovlen=1,
                             .msg_control=peek_control.bytes,
                             .msg_controllen=CMSG_SPACE(3 * sizeof(int))};
    fprintf(stderr, "before positive-length MSG_DONTWAIT|MSG_PEEK recvmsg\n");
    fflush(stderr);
    ssize_t peeked = recvmsg(pair[1], &peek_msg, MSG_DONTWAIT | MSG_PEEK);
    if (peeked < 0) {
        perror("positive-length MSG_PEEK recvmsg");
        status = 1;
    } else {
        fprintf(stderr, "MSG_PEEK returned %zd bytes\n", peeked);
    }

done:
    if (pair[0] >= 0) close(pair[0]);
    if (pair[1] >= 0) close(pair[1]);
    if (null_fd >= 0) close(null_fd);
    return status;
}
