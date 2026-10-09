#define _DARWIN_C_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

/* Keep the previously tested trigger byte-for-byte in its own source file. */
#define main odyssey_original_shutdown_main
#include "standalone-shutdown.c"
#undef main

static int check_marker(const char *path, int *denied) {
    int fd = open(path, O_RDONLY);
    if (fd >= 0) {
        unsigned char byte;
        ssize_t n = read(fd, &byte, sizeof(byte));
        int saved_errno = errno;
        close(fd);
        if (n >= 0) {
            fprintf(stderr, "MARKER_READABLE bytes=%zd\n", n);
            *denied = 0;
            return 0;
        }
        if (saved_errno != EPERM && saved_errno != EACCES) {
            fprintf(stderr, "MARKER_READ_ERROR errno=%d (%s)\n",
                    saved_errno, strerror(saved_errno));
            return 1;
        }
        fprintf(stderr, "MARKER_DENIED operation=read errno=%d (%s)\n",
                saved_errno, strerror(saved_errno));
        *denied = 1;
        return 0;
    }

    int saved_errno = errno;
    if (saved_errno != EPERM && saved_errno != EACCES) {
        fprintf(stderr, "MARKER_OPEN_ERROR errno=%d (%s)\n",
                saved_errno, strerror(saved_errno));
        return 1;
    }
    fprintf(stderr, "MARKER_DENIED operation=open errno=%d (%s)\n",
            saved_errno, strerror(saved_errno));
    *denied = 1;
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 3 ||
        (strcmp(argv[1], "--verify-only") != 0 &&
         strcmp(argv[1], "--trigger") != 0) ||
        argv[2][0] != '/') {
        fprintf(stderr, "usage: %s --verify-only|--trigger /absolute/outside-container/marker\n",
                argv[0]);
        return 2;
    }

    const int trigger = strcmp(argv[1], "--trigger") == 0;
    const uid_t uid = getuid();
    const uid_t euid = geteuid();
    fprintf(stderr,
            "SANDBOX_REACHABILITY mode=%s pid=%ld uid=%lu euid=%lu gid=%lu egid=%lu marker=%s\n",
            trigger ? "trigger" : "verify-only", (long)getpid(),
            (unsigned long)uid, (unsigned long)euid,
            (unsigned long)getgid(), (unsigned long)getegid(), argv[2]);
    fflush(stderr);

    if (uid != euid) {
        fputs("REFUSE_TRIGGER changed effective UID\n", stderr);
        return 1;
    }

    int denied = 0;
    if (check_marker(argv[2], &denied) != 0) {
        fflush(stderr);
        return 1;
    }
    fflush(stderr);

    if (!trigger) {
        return 0;
    }
    if (!denied) {
        fputs("REFUSE_TRIGGER marker was readable\n", stderr);
        fflush(stderr);
        return 1;
    }

    /* An unsigned same-UID control must have read this marker first. The
       caller must preserve that output and the marker's ownership/mode. */
    fputs("TRIGGER_BEGIN sandbox marker denied; entering original one-shot PoC\n",
          stderr);
    fflush(stderr);
    return odyssey_original_shutdown_main();
}
