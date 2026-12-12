// Read-only Darwin snapshots. Keep all ABI-dependent structures in the SDK.
#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <libproc.h>
#include <net/if.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/proc.h>

struct cm_process {
    uint32_t pid, parent, uid, ruid, gid, rgid;
    uint64_t birth;
};

int cm_processes(struct cm_process *out, int capacity) {
    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0};
    if (capacity < 1 || capacity > 131072) return -1;
    size_t bytes = (size_t)capacity * sizeof(struct kinfo_proc);
    struct kinfo_proc *rows = malloc(bytes);
    if (!rows) return -1;
    if (sysctl(mib, 4, rows, &bytes, NULL, 0) != 0) {
        int error = errno;
        free(rows);
        return error == ENOMEM ? -2 : -1;
    }
    if (!bytes || bytes % sizeof(*rows) || bytes / sizeof(*rows) > (size_t)capacity) {
        free(rows);
        return -1;
    }
    int n = 0;
    for (size_t i = 0; i < bytes / sizeof(*rows); ++i) {
        const struct extern_proc *p = &rows[i].kp_proc;
        const struct eproc *e = &rows[i].kp_eproc;
        if (p->p_stat == SZOMB || p->p_pid <= 0) continue;
        out[n++] = (struct cm_process){
            p->p_pid, e->e_ppid, e->e_ucred.cr_uid, e->e_pcred.p_ruid,
            e->e_ucred.cr_groups[0], e->e_pcred.p_rgid,
            (uint64_t)p->p_starttime.tv_sec * 1000000 + p->p_starttime.tv_usec
        };
    }
    free(rows);
    return n;
}

int cm_alive(int pid, uint32_t uid, uint32_t gid, const char *expected) {
    struct proc_bsdinfo info;
    if (pid <= 0 || !expected ||
        proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) != sizeof(info) ||
        info.pbi_status == SZOMB || info.pbi_pid != (uint32_t)pid ||
        info.pbi_uid != uid || info.pbi_ruid != uid ||
        info.pbi_gid != gid || info.pbi_rgid != gid) return 0;
    char path[PROC_PIDPATHINFO_MAXSIZE];
    if (proc_pidpath(pid, path, sizeof(path)) <= 0) return 0;
    return strcmp(path, expected) == 0;
}

// Require both flags and an address from the live controller on the same device.
int cm_interface(const char *name, const char *const *expected, int count) {
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list) < 0) return -1;
    int match = 0;
    for (struct ifaddrs *it = list; it && match != 2; it = it->ifa_next) {
        if (!it->ifa_addr || strcmp(name, it->ifa_name) ||
            (it->ifa_flags & (IFF_UP | IFF_RUNNING)) != (IFF_UP | IFF_RUNNING)) continue;
        match = 1;
        const int family = it->ifa_addr->sa_family;
        const void *addr;
        size_t len;
        if (family == AF_INET) {
            addr = &((struct sockaddr_in *)it->ifa_addr)->sin_addr;
            len = sizeof(struct in_addr);
        } else if (family == AF_INET6) {
            addr = &((struct sockaddr_in6 *)it->ifa_addr)->sin6_addr;
            len = sizeof(struct in6_addr);
        } else continue;
        for (int i = 0; i < count; i++) {
            struct in6_addr raw;
            if (inet_pton(family, expected[i], &raw) == 1 && !memcmp(addr, &raw, len)) {
                match = 2;
                break;
            }
        }
    }
    freeifaddrs(list);
    return match;
}

// Evidence for a *paused* recheck only. Never a permission to forward traffic.
// Require the exact system executable, observed start time, and both Claude
// ancestors. Any ambiguity (including disappearance partway through) fails.
int cm_confirm_ps(int pid, uint64_t birth, int parent, uint32_t uid, uint32_t gid) {
    struct proc_bsdinfo helper;
    struct kinfo_proc row;
    char path[PROC_PIDPATHINFO_MAXSIZE];
    if (pid <= 0 || parent <= 0 || !birth ||
        proc_pidpath(pid, path, sizeof(path)) <= 0 || strcmp(path, "/bin/ps")) return 0;
    if (!cm_alive(parent, uid, gid, "/Applications/Claude.app/Contents/Helpers/disclaimer") ||
        proc_pidinfo(parent, PROC_PIDTBSDINFO, 0, &helper, sizeof(helper)) != sizeof(helper) ||
        !cm_alive(helper.pbi_ppid, uid, gid, "/Applications/Claude.app/Contents/MacOS/Claude")) return 0;

    // Compare against the same kernel fields used for the initial snapshot.
    // PROC_PIDTBSDINFO may reject a setuid child even for its real user.
    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
    size_t size = sizeof(row);
    if (sysctl(mib, 4, &row, &size, NULL, 0) || size != sizeof(row)) return 0;
    const struct extern_proc *p = &row.kp_proc;
    const struct eproc *e = &row.kp_eproc;
    return p->p_pid == pid && p->p_stat != SZOMB && e->e_ppid == parent &&
           e->e_pcred.p_ruid == uid && e->e_ucred.cr_uid == 0 &&
           e->e_ucred.cr_groups[0] == gid && e->e_pcred.p_rgid == gid &&
           (uint64_t)p->p_starttime.tv_sec * 1000000 + p->p_starttime.tv_usec == birth;
}
