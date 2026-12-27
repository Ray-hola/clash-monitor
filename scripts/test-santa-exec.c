// Probe the kernel's actual exec decision without running ANY application code.
// A successful spawn stays suspended until we reap our own disposable child.
#include <errno.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 3 || argv[2][0] != '/' ||
        (strcmp(argv[1], "allow") && strcmp(argv[1], "deny"))) return 2;
    posix_spawnattr_t attr;
    pid_t child;
    char *args[] = {argv[2], "--version", NULL};
    char *env[] = {"PATH=/usr/bin:/bin", NULL};
    if (posix_spawnattr_init(&attr) ||
        posix_spawnattr_setflags(&attr, POSIX_SPAWN_START_SUSPENDED)) return 3;
    int err = posix_spawn(&child, argv[2], NULL, &attr, args, env);
    posix_spawnattr_destroy(&attr);
    if (!err) {
        // ES can terminate the child after spawn returned. Wait while it
        // remains suspended. Never resume, and distinguish a kernel kill
        // from the cleanup signal sent by this probe.
        const int attempts = strcmp(argv[1], "deny") == 0 ? 300 : 100;
        for (int i=0; i<attempts; ++i) {
            int status;
            pid_t ended = waitpid(child, &status, WNOHANG);
            if (ended < 0) return 5;
            if (ended == child) {
                if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) return 6;
                printf("kernel kill pid=%d\n", child);
                return strcmp(argv[1], "deny") != 0;
            }
            usleep(10000);
        }
        if (kill(child, SIGKILL) || waitpid(child, NULL, 0) != child) return 4;
        printf("allowed (suspended)\n");
        return strcmp(argv[1], "allow") != 0;
    }
    printf("spawn errno=%d (%s)\n", err, strerror(err));
    // ENOENT, invalid signatures and timeouts do not demonstrate an ES denial.
    return !strcmp(argv[1], "deny") && (err == EPERM || err == EACCES) ? 0 : 1;
}
