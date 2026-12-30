// Darwin's PF ioctl layout is private. Preserve all three pfctl checks and
// their exact output, without forking a multi-threaded Python audit process.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int remaining(uint64_t until) {
    uint64_t now = clock_gettime_nsec_np(CLOCK_MONOTONIC);
    return now >= until ? 0 : (int)((until - now + 999999) / 1000000);
}

// Fixed read-only commands only. Never take a path, arguments or environment
// from the caller. All descriptors, including the audit channel, are excluded.
int cm_pf_read(int query, uint32_t uid, char *out, int capacity) {
    if (!out || capacity < 1 || capacity > 4194304 || query < 0 || query > 2 ||
        (query == 2 && (!uid || uid >= 5000))) return -1;
    char anchor[64];
    snprintf(anchor, sizeof(anchor), "com.apple/clashforclaude-%u", uid);
    char *const args[3][5] = {
        {"/sbin/pfctl", "-s", "info", NULL},
        {"/sbin/pfctl", "-sr", NULL},
        {"/sbin/pfctl", "-a", anchor, "-sr", NULL}
    };
    char *const env[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C", NULL};
    int fds[2], total = 0, rc = -1;
    if (pipe(fds)) return -1;
    posix_spawnattr_t attr;
    posix_spawn_file_actions_t actions;
    pid_t pid;
    if (fds[0] < 3 || fds[1] < 3 || posix_spawnattr_init(&attr)) goto done;
    if (posix_spawn_file_actions_init(&actions)) goto attributes;
    uint64_t deadline = clock_gettime_nsec_np(CLOCK_MONOTONIC) + 1000000000ULL;
    if (posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT) ||
        posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0) ||
        posix_spawn_file_actions_adddup2(&actions, fds[1], 1) ||
        posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0) ||
        posix_spawn(&pid, args[query][0], &actions, &attr, args[query], env)) goto cleanup;
    close(fds[1]);
    fds[1] = -1;
    while (total < capacity) {
        struct pollfd p = {.fd = fds[0], .events = POLLIN};
        int timeout = remaining(deadline);
        int ready = timeout ? poll(&p, 1, timeout) : 0;
        if (ready < 0 && errno == EINTR) continue;
        if (ready == 0) { rc = -2; break; }
        if (ready < 0 || !(p.revents & (POLLIN | POLLHUP))) break;
        ssize_t n = read(fds[0], out + total, (size_t)(capacity - total));
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) break;
        if (n > 0) { total += (int)n; continue; }
        // EOF is not proof of a successful exit. Keep the same deadline.
        while (remaining(deadline)) {
            int status;
            pid_t waited = waitpid(pid, &status, WNOHANG);
            if (waited == pid) {
                if (WIFEXITED(status) && WEXITSTATUS(status) == 0)
                    rc = remaining(deadline) ? total : -2;
                goto cleanup;
            }
            if (waited < 0 && errno != EINTR) goto cleanup;
            if (waited == 0) usleep(100);
        }
        rc = -2;
        break;
    }
    // Only the unreaped child created above may be signalled.
    if (waitpid(pid, NULL, WNOHANG) == 0) {
        kill(pid, SIGKILL);
        while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
    }
cleanup:
    posix_spawn_file_actions_destroy(&actions);
attributes:
    posix_spawnattr_destroy(&attr);
done:
    close(fds[0]);
    if (fds[1] >= 0) close(fds[1]);
    return rc;
}
