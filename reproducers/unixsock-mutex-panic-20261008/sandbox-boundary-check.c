#define _DARWIN_C_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

/* A live-process boundary control. This omits the known fatal shutdown and
 * cannot establish what happens after the kernel panic. Execute only on the
 * dedicated test Mac, with a same-UID marker outside the app container. */
#define main odyssey_boundary_oracle_main
#include "afunix-boundary-oracle.c"
#undef main

static int marker_denied(const char *path, const char *phase) {
    int fd = open(path, O_RDONLY);
    if (fd >= 0) {
        close(fd);
        fprintf(stderr, "%s marker=READABLE\n", phase);
        return 0;
    }
    int saved = errno;
    if (saved == EPERM || saved == EACCES) {
        fprintf(stderr, "%s marker=DENIED errno=%d\n", phase, saved);
        return 1;
    }
    fprintf(stderr, "%s marker=ERROR errno=%d (%s)\n", phase,
            saved, strerror(saved));
    return -1;
}

int main(int argc, char **argv) {
    if (argc != 2 || argv[1][0] != '/') {
        fprintf(stderr, "usage: %s /absolute/outside-container/marker\n",
                argv[0]);
        return 2;
    }
    uid_t before_uid = getuid(), before_euid = geteuid();
    gid_t before_gid = getgid(), before_egid = getegid();
    fprintf(stderr, "IDENTITY_BEFORE uid=%lu euid=%lu gid=%lu egid=%lu\n",
            (unsigned long)before_uid, (unsigned long)before_euid,
            (unsigned long)before_gid, (unsigned long)before_egid);
    if (before_uid == 0 || before_uid != before_euid ||
        marker_denied(argv[1], "BEFORE") != 1) {
        fputs("INCONCLUSIVE: invalid low-privilege sandbox preflight\n", stderr);
        return 1;
    }
    fflush(stderr);

    char *oracle_args[] = {argv[0], "--mode", "self-pre-shutdown", NULL};
    int oracle_status = odyssey_boundary_oracle_main(3, oracle_args);
    if (oracle_status != 0) {
        fprintf(stderr, "INCONCLUSIVE: oracle status=%d\n", oracle_status);
        return 1;
    }

    uid_t after_uid = getuid(), after_euid = geteuid();
    gid_t after_gid = getgid(), after_egid = getegid();
    fprintf(stderr, "IDENTITY_AFTER uid=%lu euid=%lu gid=%lu egid=%lu\n",
            (unsigned long)after_uid, (unsigned long)after_euid,
            (unsigned long)after_gid, (unsigned long)after_egid);
    int denied = marker_denied(argv[1], "AFTER");
    if (before_uid != after_uid || before_euid != after_euid ||
        before_gid != after_gid || before_egid != after_egid || denied == 0) {
        fputs("RESULT mode=sandbox-boundary verdict=candidate\n", stderr);
        return 3;
    }
    if (denied < 0) {
        fputs("RESULT mode=sandbox-boundary verdict=inconclusive\n", stderr);
        return 1;
    }
    fputs("RESULT mode=sandbox-boundary verdict=expected\n", stderr);
    return 0;
}
