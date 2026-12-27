// Read-only Darwin snapshots. Keep all ABI-dependent structures in the SDK.
#include <arpa/inet.h>
#include <errno.h>
#include <dlfcn.h>
#include <ifaddrs.h>
#include <libproc.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/proc.h>
#include <unistd.h>

// Read only the kernel's signing identity and developer team. This is an
// observation, never permission to route a flow or signal an unrelated PID.
typedef int (*csops_read)(pid_t, unsigned int, void *, size_t);
static int signing_field(csops_read query, pid_t pid, unsigned int op, char *out) {
    struct { uint32_t type, total; char value[256]; } blob = {0};
    if (query(pid, op, &blob, sizeof(blob))) return 0;
    size_t n = ntohl(blob.total);
    if (n <= 8 || n > sizeof(blob) || blob.value[n - 9] != 0) return 0;
    memcpy(out, blob.value, n - 8);
    return 1;
}

int cm_claude_identity(const char *team, const char *name) {
    if (strcmp(team, "Q6L2SF6YDW")) return 0;
    static const char *const names[] = {
        "com.anthropic.claude-code", "com.anthropic.claudefordesktop",
        "com.anthropic.claudefordesktop.helper", "com.anthropic.claude.ios-sim",
        "chrome-native-host", "app-cu-helper", "claude-ssh-askpass",
        "permission-fixer", "disclaimer", "chrome_crashpad_handler", "ShipIt",
        "app_shim_loader", "spawn-helper", "github-mcp-server", NULL
    };
    for (int i = 0; names[i]; ++i)
        if (!strcmp(name, names[i])) return 1;
    return 0;
}

struct cm_process {
    uint32_t pid, parent, uid, ruid, gid, rgid;
    uint64_t birth;
};

int cm_outside_claude(const struct cm_process *rows, int count, uint32_t uid,
                      uint32_t gid, uint32_t *out) {
    csops_read query = (csops_read)dlsym(RTLD_DEFAULT, "csops");
    char name[256], team[256];
    if (!query || !signing_field(query, getpid(), 11, name)) return -1;
    int n = 0;
    for (int i = 0; i < count; ++i) {
        const struct cm_process *p = rows + i;
        if ((p->uid != uid && p->ruid != uid) ||
            (p->uid == uid && p->ruid == uid && p->gid == gid && p->rgid == gid)) continue;
        if (signing_field(query, p->pid, 14, team) && !strcmp(team, "Q6L2SF6YDW") &&
            signing_field(query, p->pid, 11, name) && cm_claude_identity(team, name))
            out[n++] = p->pid;
    }
    return n;
}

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

// Count connected peers only. A TCP listener or an unconnected UDP socket
// supplies no remote endpoint. A peer is not proof of direction or delivery.
static int same_owner(const struct cm_process *p) {
    struct proc_bsdinfo info;
    return proc_pidinfo(p->pid, PROC_PIDTBSDINFO, 0, &info, sizeof(info)) == sizeof(info) &&
           info.pbi_pid == p->pid && info.pbi_status != SZOMB &&
           info.pbi_uid == p->uid && info.pbi_ruid == p->uid &&
           info.pbi_gid == p->gid && info.pbi_rgid == p->gid &&
           info.pbi_start_tvsec * 1000000 + info.pbi_start_tvusec == p->birth;
}

int cm_peers(const struct cm_process *p, uint16_t port, uint32_t *totals) {
    if (!p || !port || !totals || !same_owner(p)) return -1;
    int size = proc_pidinfo(p->pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (size <= 0 || size > 1024 * 1024) return -1;
    size += 32 * sizeof(struct proc_fdinfo);
    struct proc_fdinfo *list = malloc(size);
    if (!list) return -1;
    int bytes = proc_pidinfo(p->pid, PROC_PIDLISTFDS, 0, list, size);
    int partial = bytes <= 0 || bytes >= size || bytes % sizeof(*list);
    int count = partial ? 0 : bytes / (int)sizeof(*list);
    uint32_t gateway = 0, other = 0;
    for (int i = 0; i < count; i++) {
        if (list[i].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
        struct socket_fdinfo fd;
        if (proc_pidfdinfo(p->pid, list[i].proc_fd, PROC_PIDFDSOCKETINFO, &fd, sizeof(fd)) != sizeof(fd)) {
            partial = 1;
            continue;
        }
        const struct socket_info *s = &fd.psi;
        if (s->soi_family != AF_INET && s->soi_family != AF_INET6) continue;
        const struct in_sockinfo *ip;
        if (s->soi_kind == SOCKINFO_TCP && s->soi_protocol == IPPROTO_TCP) {
            if (s->soi_proto.pri_tcp.tcpsi_state != TSI_S_ESTABLISHED) continue;
            ip = &s->soi_proto.pri_tcp.tcpsi_ini;
        } else if (s->soi_kind == SOCKINFO_IN && s->soi_protocol == IPPROTO_UDP) {
            ip = &s->soi_proto.pri_in;
        } else continue;
        if (!ip->insi_fport) continue;
        const struct in6_addr *addr6 = &ip->insi_faddr.ina_6;
        int v4 = (ip->insi_vflag & INI_IPV4) || IN6_IS_ADDR_V4MAPPED(addr6);
        if (s->soi_protocol == IPPROTO_TCP && v4 && ntohs(ip->insi_fport) == port &&
            ntohl(ip->insi_faddr.ina_46.i46a_addr4.s_addr) == INADDR_LOOPBACK) gateway++;
        else other++;
    }
    free(list);
    if (!same_owner(p)) return -1;
    totals[0] += gateway;
    totals[1] += other;
    return partial ? -1 : 0;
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

// A positive observation can only request a paused audit, never authorize I/O.
// Keep failure stages distinct for diagnostics. No process arguments are read.
enum ps_result {
    PS_CONFIRMED = 1, PS_INVALID = -1, PS_UNREADABLE = -2, PS_WRONG_PATH = -3,
    PS_HELPER = -4, PS_ANCESTRY = -5, PS_GONE = -6, PS_CHANGED = -7,
    PS_SNAPSHOT = -8
};

static int in_snapshot(const struct cm_process *rows, int count,
                       const struct proc_bsdinfo *info, uint32_t uid, uint32_t gid) {
    for (int i = 0; i < count; ++i) {
        const struct cm_process *r = &rows[i];
        if (r->pid != info->pbi_pid) continue;
        return r->uid == uid && r->ruid == uid && r->gid == gid && r->rgid == gid &&
               r->parent == info->pbi_ppid && r->birth &&
               r->birth == info->pbi_start_tvsec * 1000000 + info->pbi_start_tvusec;
    }
    return 0;
}

static int check_ps(int pid, uint64_t birth, int parent, uint32_t uid, uint32_t gid,
                    const struct cm_process *rows, int count) {
    struct proc_bsdinfo helper;
    struct kinfo_proc row;
    char path[PROC_PIDPATHINFO_MAXSIZE];
    if (pid <= 0 || parent <= 0 || !birth || !uid || !gid) return PS_INVALID;
    if (proc_pidpath(pid, path, sizeof(path)) <= 0) return PS_UNREADABLE;
    if (strcmp(path, "/bin/ps")) return PS_WRONG_PATH;
    if (proc_pidinfo(parent, PROC_PIDTBSDINFO, 0, &helper, sizeof(helper)) != sizeof(helper) ||
        helper.pbi_pid != (uint32_t)parent) return PS_HELPER;
    if (rows) {
        struct proc_bsdinfo main;
        if (!in_snapshot(rows, count, &helper, uid, gid) ||
            proc_pidinfo(helper.pbi_ppid, PROC_PIDTBSDINFO, 0, &main, sizeof(main)) != sizeof(main) ||
            main.pbi_pid != helper.pbi_ppid || !in_snapshot(rows, count, &main, uid, gid))
            return PS_SNAPSHOT;
    }
    char staged_helper[160], staged_main[160];
    snprintf(staged_helper, sizeof(staged_helper),
             "/private/var/ClashMonitor-%u/Claude.app/Contents/Helpers/disclaimer", uid);
    snprintf(staged_main, sizeof(staged_main),
             "/private/var/ClashMonitor-%u/Claude.app/Contents/MacOS/Claude", uid);
    if (!(cm_alive(parent, uid, gid, "/Applications/Claude.app/Contents/Helpers/disclaimer") &&
          cm_alive(helper.pbi_ppid, uid, gid, "/Applications/Claude.app/Contents/MacOS/Claude")) &&
        !(cm_alive(parent, uid, gid, staged_helper) &&
          cm_alive(helper.pbi_ppid, uid, gid, staged_main))) return PS_ANCESTRY;

    // Compare against the same kernel fields used for the initial snapshot.
    // PROC_PIDTBSDINFO may reject a setuid child even for its real user.
    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
    size_t size = sizeof(row);
    if (sysctl(mib, 4, &row, &size, NULL, 0) || size != sizeof(row)) return PS_GONE;
    const struct extern_proc *p = &row.kp_proc;
    const struct eproc *e = &row.kp_eproc;
    return p->p_pid == pid && p->p_stat != SZOMB && e->e_ppid == parent &&
           e->e_pcred.p_ruid == uid && e->e_ucred.cr_uid == 0 &&
           e->e_ucred.cr_groups[0] == gid && e->e_pcred.p_rgid == gid &&
           (uint64_t)p->p_starttime.tv_sec * 1000000 + p->p_starttime.tv_usec == birth
           ? PS_CONFIRMED : PS_CHANGED;
}

int cm_confirm_ps(int pid, uint64_t birth, int parent, uint32_t uid, uint32_t gid) {
    return check_ps(pid, birth, parent, uid, gid, NULL, 0) == PS_CONFIRMED;
}

// Bind a single candidate to this exact kernel snapshot before Python builds
// the process tree. The caller still rejects multiple failures and descendants.
int cm_audit_processes(struct cm_process *out, int capacity, uint32_t uid,
                       uint32_t gid, int result[2]) {
    result[0] = -1;
    result[1] = 0;
    int count = cm_processes(out, capacity);
    int candidate = -1;
    for (int i = 0; i < count; ++i) {
        const struct cm_process *p = &out[i];
        if (p->uid != 0 || p->ruid != uid || p->gid != gid || p->rgid != gid) continue;
        if (candidate >= 0) return count;
        candidate = i;
    }
    if (candidate >= 0) {
        const struct cm_process *p = &out[candidate];
        result[0] = candidate;
        result[1] = check_ps(p->pid, p->birth, p->parent, uid, gid, out, count);
    }
    return count;
}
