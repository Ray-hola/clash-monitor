// Read-only Darwin snapshots. Keep all ABI-dependent structures in the SDK.
#include <arpa/inet.h>
#include <errno.h>
#include <dlfcn.h>
#include <ifaddrs.h>
#include <libproc.h>
#include <mach/message.h>
#include <net/if.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <sys/proc.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

// Read only the kernel's signing identity and developer team. This is an
// observation, never permission to route a flow or signal an unrelated PID.
typedef int (*csops_read)(pid_t, unsigned int, void *, size_t);
static int signing_field(csops_read query, pid_t pid, unsigned int op,
                         char *out, size_t out_size) {
    if (!query || !out || out_size == 0) return 0;
    memset(out, 0, out_size);
    struct { uint32_t type, total; char value[256]; } blob = {0};
    if (query(pid, op, &blob, sizeof(blob))) return 0;
    size_t n = ntohl(blob.total);
    if (n <= 8 || n > sizeof(blob) || blob.value[n - 9] != 0) return 0;
    size_t len = n - 8;
    if (len > out_size) return 0;
    memcpy(out, blob.value, len);
    out[out_size - 1] = '\0';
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
    if (!query || !signing_field(query, getpid(), 11, name, sizeof(name))) return -1;
    int n = 0;
    for (int i = 0; i < count; ++i) {
        const struct cm_process *p = rows + i;
        if ((p->uid != uid && p->ruid != uid) ||
            (p->uid == uid && p->ruid == uid && p->gid == gid && p->rgid == gid)) continue;
        if (signing_field(query, p->pid, 14, team, sizeof(team)) && !strcmp(team, "Q6L2SF6YDW") &&
            signing_field(query, p->pid, 11, name, sizeof(name)) && cm_claude_identity(team, name))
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

// Read-only listener ownership and peer identity checks for supervised local
// proxies (e.g., built-in Mihomo) and authenticated Unix control sockets.
// Requires exact real, effective, and saved UID/GID match (rejecting UINT32_MAX
// as an invalid sentinel while supporting macOS unsigned nobody == 4294967294).
enum cm_listener_result {
    CM_LISTEN_OWNED           =   1,
    CM_LISTEN_NOT_FOUND       =   0,
    CM_LISTEN_INVALID         =  -1,
    CM_LISTEN_NO_PROC         =  -2,
    CM_LISTEN_NOT_ALIVE       =  -3,
    CM_LISTEN_CRED_MISMATCH   =  -4,
    CM_LISTEN_BIRTH_MISMATCH  =  -5,
    CM_LISTEN_PATH_MISMATCH   =  -6,
    CM_LISTEN_FDS_ERROR       =  -7,
    CM_LISTEN_CHANGED         =  -8,
    CM_LISTEN_REUSEPORT       =  -9,
    CM_LISTEN_UNEXPECTED_BIND = -10,
};

struct cm_peer_info {
    uint32_t pid;
    uint32_t uid;
    uint32_t gid;
    int32_t pid_version;
    uint64_t birth_us;
    char path[PROC_PIDPATHINFO_MAXSIZE];
};

static int listener_owner_info_status(int pid, uint64_t expected_birth,
                                      uint32_t uid, uint32_t gid,
                                      struct proc_bsdinfo *out,
                                      uint64_t *birth_out) {
    if (pid <= 0 || uid == UINT32_MAX || gid == UINT32_MAX || !out)
        return CM_LISTEN_INVALID;
    memset(out, 0, sizeof(*out));
    if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, out, sizeof(*out)) != (int)sizeof(*out))
        return CM_LISTEN_NO_PROC;
    if (out->pbi_pid != (uint32_t)pid)
        return CM_LISTEN_NO_PROC;
    if ((out->pbi_status != SRUN && out->pbi_status != SSLEEP) ||
        (out->pbi_flags & PROC_FLAG_INEXIT) != 0)
        return CM_LISTEN_NOT_ALIVE;
    if (out->pbi_uid != uid || out->pbi_ruid != uid || out->pbi_svuid != uid)
        return CM_LISTEN_CRED_MISMATCH;
    if (out->pbi_gid != gid || out->pbi_rgid != gid || out->pbi_svgid != gid)
        return CM_LISTEN_CRED_MISMATCH;
    if (out->pbi_start_tvsec > (UINT64_MAX - 999999ULL) / 1000000ULL ||
        out->pbi_start_tvusec >= 1000000ULL)
        return CM_LISTEN_BIRTH_MISMATCH;
    uint64_t observed =
        (uint64_t)out->pbi_start_tvsec * 1000000ULL + (uint64_t)out->pbi_start_tvusec;
    if (observed == 0)
        return CM_LISTEN_BIRTH_MISMATCH;
    if (expected_birth != 0 && observed != expected_birth)
        return CM_LISTEN_BIRTH_MISMATCH;
    if (birth_out)
        *birth_out = observed;
    return 1;
}

static int is_loopback_v4_listener(const struct socket_info *s, uint16_t port) {
    if (s->soi_kind != SOCKINFO_TCP || s->soi_protocol != IPPROTO_TCP ||
        s->soi_type != SOCK_STREAM)
        return 0;
    if (s->soi_family != AF_INET && s->soi_family != AF_INET6)
        return 0;
    const struct tcp_sockinfo *tcp = &s->soi_proto.pri_tcp;
    if (tcp->tcpsi_state != TSI_S_LISTEN)
        return 0;
    const struct in_sockinfo *ip = &tcp->tcpsi_ini;
    if (ip->insi_fport != 0)
        return 0;
    if (ip->insi_lport <= 0 || ip->insi_lport > 0xffff)
        return 0;
    if (ntohs((uint16_t)ip->insi_lport) != port)
        return 0;
    if (ntohl(ip->insi_laddr.ina_46.i46a_addr4.s_addr) != INADDR_LOOPBACK)
        return 0;
    if (s->soi_family == AF_INET) {
        return (ip->insi_vflag & INI_IPV4) != 0 && (ip->insi_vflag & INI_IPV6) == 0;
    }
    // Dual-stack AF_INET6 socket bound to ::ffff:127.0.0.1: XNU may convert
    // insi_vflag to INI_IPV4-only or keep INI_IPV6 with an IPv4-mapped address.
    if ((ip->insi_vflag & INI_IPV4) != 0 && (ip->insi_vflag & INI_IPV6) == 0)
        return 1;
    return (ip->insi_vflag & INI_IPV6) != 0 && IN6_IS_ADDR_V4MAPPED(&ip->insi_laddr.ina_6);
}

static int is_unexpected_strict_bind(const struct socket_info *s, uint16_t allowed_port) {
    if (s->soi_family != AF_INET && s->soi_family != AF_INET6)
        return 0;
    if (s->soi_kind == SOCKINFO_TCP && s->soi_protocol == IPPROTO_TCP &&
        s->soi_type == SOCK_STREAM && s->soi_proto.pri_tcp.tcpsi_state == TSI_S_LISTEN) {
        return !is_loopback_v4_listener(s, allowed_port);
    }
    if (s->soi_kind == SOCKINFO_IN && s->soi_protocol == IPPROTO_UDP) {
        const struct in_sockinfo *ip = &s->soi_proto.pri_in;
        if (ip->insi_lport > 0 && ip->insi_lport <= 0xffff) {
            uint16_t lp = ntohs((uint16_t)ip->insi_lport);
            if (lp == 53 || lp == 5353 || (lp >= 7890 && lp <= 7899) ||
                lp == 9090 || lp == 17893 || lp == allowed_port)
                return 1;
        }
    }
    return 0;
}

int cm_process_birth(int pid, uint32_t uid, uint32_t gid,
                     const char *expected_path, uint64_t *birth_out) {
    if (!birth_out || (expected_path && expected_path[0] == '\0'))
        return 0;
    *birth_out = 0;
    struct proc_bsdinfo before;
    uint64_t observed = 0;
    if (listener_owner_info_status(pid, 0, uid, gid, &before, &observed) != 1)
        return 0;
    if (expected_path) {
        char path[PROC_PIDPATHINFO_MAXSIZE];
        int plen = proc_pidpath(pid, path, sizeof(path));
        if (plen <= 0 || (size_t)plen >= sizeof(path) || strcmp(path, expected_path) != 0)
            return 0;
        struct proc_bsdinfo after;
        if (listener_owner_info_status(pid, observed, uid, gid, &after, NULL) != 1 ||
            after.pbi_start_tvsec != before.pbi_start_tvsec ||
            after.pbi_start_tvusec != before.pbi_start_tvusec)
            return 0;
    }
    *birth_out = observed;
    return 1;
}

int cm_check_listener(int pid, uint64_t birth, uint32_t uid, uint32_t gid,
                      const char *expected_path, uint16_t port,
                      int strict_no_extra) {
    if (pid <= 0 || port == 0 || uid == UINT32_MAX || gid == UINT32_MAX ||
        (expected_path && expected_path[0] == '\0'))
        return CM_LISTEN_INVALID;

    struct proc_bsdinfo before;
    uint64_t observed_birth = 0;
    int owner_status =
        listener_owner_info_status(pid, birth, uid, gid, &before, &observed_birth);
    if (owner_status != 1)
        return owner_status;

    if (expected_path) {
        char path[PROC_PIDPATHINFO_MAXSIZE];
        int plen = proc_pidpath(pid, path, sizeof(path));
        if (plen <= 0 || (size_t)plen >= sizeof(path) || strcmp(path, expected_path) != 0)
            return CM_LISTEN_PATH_MISMATCH;
    }

    const size_t max_bytes = 1024 * 1024;
    struct proc_fdinfo *list = NULL;
    int count = 0;
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        int size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
        if (size <= 0 || (size_t)size > max_bytes || (size_t)size % sizeof(*list) != 0)
            return CM_LISTEN_FDS_ERROR;
        size_t slack = (64U << attempt) * sizeof(struct proc_fdinfo);
        size_t cap = (size_t)size > max_bytes - slack ? max_bytes : (size_t)size + slack;
        list = malloc(cap);
        if (!list)
            return CM_LISTEN_FDS_ERROR;
        int bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, list, (int)cap);
        if (bytes <= 0 || (size_t)bytes % sizeof(*list) != 0) {
            free(list);
            return CM_LISTEN_FDS_ERROR;
        }
        if ((size_t)bytes <= cap - sizeof(*list)) {
            count = bytes / (int)sizeof(*list);
            break;
        }
        free(list);
        list = NULL;
        if (cap == max_bytes)
            return CM_LISTEN_FDS_ERROR;
    }
    if (!list)
        return CM_LISTEN_FDS_ERROR;

    int found = 0;
    int saw_reuseport = 0;
    int saw_unexpected = 0;
    int partial = 0;
    for (int i = 0; i < count; ++i) {
        if (list[i].proc_fdtype != PROX_FDTYPE_SOCKET)
            continue;
        struct socket_fdinfo fd;
        memset(&fd, 0, sizeof(fd));
        errno = 0;
        int n = proc_pidfdinfo(pid, list[i].proc_fd, PROC_PIDFDSOCKETINFO,
                               &fd, sizeof(fd));
        if (n != (int)sizeof(fd)) {
            if (n <= 0 && (errno == ESRCH || errno == EPERM)) {
                free(list);
                return CM_LISTEN_CHANGED;
            }
            if (n == 0 && (errno == EBADF || errno == ENOTSOCK || errno == ENOENT)) {
                partial = 1;
                continue;
            }
            // Fail closed immediately on any truncated kernel read (n > 0) or
            // non-transient error (ENOMEM/EFAULT/EINVAL/EACCES/EINTR/etc.).
            free(list);
            return CM_LISTEN_FDS_ERROR;
        }
        if (is_loopback_v4_listener(&fd.psi, port)) {
            if (((uint16_t)fd.psi.soi_options & SO_REUSEPORT) != 0) {
                saw_reuseport = 1;
                continue;
            }
            found = 1;
        } else if (strict_no_extra && is_unexpected_strict_bind(&fd.psi, port)) {
            saw_unexpected = 1;
        }
    }
    free(list);

    if (expected_path) {
        char path_after[PROC_PIDPATHINFO_MAXSIZE];
        int plen = proc_pidpath(pid, path_after, sizeof(path_after));
        if (plen <= 0 || (size_t)plen >= sizeof(path_after) ||
            strcmp(path_after, expected_path) != 0)
            return CM_LISTEN_CHANGED;
    }

    struct proc_bsdinfo after;
    if (listener_owner_info_status(pid, observed_birth, uid, gid, &after, NULL) != 1 ||
        after.pbi_start_tvsec != before.pbi_start_tvsec ||
        after.pbi_start_tvusec != before.pbi_start_tvusec) {
        return CM_LISTEN_CHANGED;
    }
    if (saw_reuseport)
        return CM_LISTEN_REUSEPORT;
    if (saw_unexpected)
        return CM_LISTEN_UNEXPECTED_BIND;
    if (found)
        return CM_LISTEN_OWNED;
    return partial ? CM_LISTEN_FDS_ERROR : CM_LISTEN_NOT_FOUND;
}

// Strict boolean wrapper: returns 1 ONLY on CM_LISTEN_OWNED, and 0 for every
// negative diagnostic or non-match (preventing truthy -1 fail-open bugs).
int cm_owns_listener(int pid, uint32_t uid, uint32_t gid, uint16_t port) {
    return cm_check_listener(pid, 0, uid, gid, NULL, port, 0) == CM_LISTEN_OWNED ? 1 : 0;
}

typedef uid_t (*audit_token_euid_fn)(audit_token_t);
typedef gid_t (*audit_token_egid_fn)(audit_token_t);
typedef pid_t (*audit_token_pid_fn)(audit_token_t);
typedef int (*audit_token_pidversion_fn)(audit_token_t);

int cm_peer_audit_info(int sock_fd, struct cm_peer_info *out) {
    if (sock_fd < 0 || !out)
        return 0;
    memset(out, 0, sizeof(*out));

    uid_t euid = 0;
    gid_t egid = 0;
    if (getpeereid(sock_fd, &euid, &egid) != 0)
        return 0;

    pid_t peer_pid = 0;
    socklen_t pid_len = sizeof(peer_pid);
    if (getsockopt(sock_fd, SOL_LOCAL, LOCAL_PEERPID, &peer_pid, &pid_len) != 0 ||
        pid_len != sizeof(peer_pid) || peer_pid <= 1)
        return 0;

    audit_token_t token;
    memset(&token, 0, sizeof(token));
    socklen_t tok_len = sizeof(token);
    if (getsockopt(sock_fd, SOL_LOCAL, LOCAL_PEERTOKEN, &token, &tok_len) != 0 ||
        tok_len != sizeof(token))
        return 0;

    audit_token_euid_fn to_euid =
        (audit_token_euid_fn)dlsym(RTLD_DEFAULT, "audit_token_to_euid");
    audit_token_egid_fn to_egid =
        (audit_token_egid_fn)dlsym(RTLD_DEFAULT, "audit_token_to_egid");
    audit_token_pid_fn to_pid =
        (audit_token_pid_fn)dlsym(RTLD_DEFAULT, "audit_token_to_pid");
    audit_token_pidversion_fn to_pidversion =
        (audit_token_pidversion_fn)dlsym(RTLD_DEFAULT, "audit_token_to_pidversion");
    if (!to_euid || !to_egid || !to_pid || !to_pidversion)
        return 0;

    if (to_euid(token) != euid || to_egid(token) != egid || to_pid(token) != peer_pid)
        return 0;
    int pid_ver = to_pidversion(token);

    struct proc_bsdinfo before;
    memset(&before, 0, sizeof(before));
    if (proc_pidinfo(peer_pid, PROC_PIDTBSDINFO, 0, &before, sizeof(before)) != (int)sizeof(before) ||
        before.pbi_pid != (uint32_t)peer_pid ||
        (before.pbi_status != SRUN && before.pbi_status != SSLEEP) ||
        (before.pbi_flags & PROC_FLAG_INEXIT) != 0 ||
        before.pbi_uid != (uint32_t)euid || before.pbi_gid != (uint32_t)egid ||
        before.pbi_start_tvsec > (UINT64_MAX - 999999ULL) / 1000000ULL ||
        before.pbi_start_tvusec >= 1000000ULL)
        return 0;
    uint64_t birth_us =
        (uint64_t)before.pbi_start_tvsec * 1000000ULL + (uint64_t)before.pbi_start_tvusec;
    if (birth_us == 0)
        return 0;

    int plen = proc_pidpath(peer_pid, out->path, sizeof(out->path));
    if (plen <= 0 || (size_t)plen >= sizeof(out->path)) {
        memset(out, 0, sizeof(*out));
        return 0;
    }

    struct proc_bsdinfo after;
    memset(&after, 0, sizeof(after));
    if (proc_pidinfo(peer_pid, PROC_PIDTBSDINFO, 0, &after, sizeof(after)) != (int)sizeof(after) ||
        after.pbi_pid != (uint32_t)peer_pid ||
        after.pbi_start_tvsec != before.pbi_start_tvsec ||
        after.pbi_start_tvusec != before.pbi_start_tvusec ||
        after.pbi_uid != (uint32_t)euid || after.pbi_gid != (uint32_t)egid) {
        memset(out, 0, sizeof(*out));
        return 0;
    }

    out->pid = (uint32_t)peer_pid;
    out->uid = (uint32_t)euid;
    out->gid = (uint32_t)egid;
    out->pid_version = (int32_t)pid_ver;
    out->birth_us = birth_us;
    return 1;
}

// Kernel-verified loopback TCP client process attribution for the self-developed
// Rust security core (`intercept.rs`). Scans processes belonging to `expected_uid`
// via `KERN_PROC_UID` (prioritizing `expected_protected_gid`) to match an active
// or half-closed IPv4 loopback TCP socket `(local_port == client_port,
// foreign_port == gateway_port)` with anti-spoofing code-signing metadata and
// pre/post `PROC_PIDTBSDINFO` TOCTOU verification.
typedef struct cm_client_owner {
    int32_t pid;
    uint32_t uid;
    uint32_t gid;
    int32_t is_protected_gid;
    uint64_t birth_us;
    uint32_t cs_flags;
    uint32_t reserved;
    char team_id[32];
    char signing_id[256];
    char exe_path[1024];
} cm_client_owner_t;

_Static_assert(sizeof(cm_client_owner_t) == 1344, "cm_client_owner_t size");
_Static_assert(offsetof(cm_client_owner_t, birth_us) == 16, "cm_client_owner_t birth_us offset");
_Static_assert(offsetof(cm_client_owner_t, cs_flags) == 24, "cm_client_owner_t cs_flags offset");
_Static_assert(offsetof(cm_client_owner_t, team_id) == 32, "cm_client_owner_t team_id offset");
_Static_assert(offsetof(cm_client_owner_t, signing_id) == 64, "cm_client_owner_t signing_id offset");
_Static_assert(offsetof(cm_client_owner_t, exe_path) == 320, "cm_client_owner_t exe_path offset");

static int bsdinfo_birth_us(const struct proc_bsdinfo *info, uint64_t *birth_out) {
    if (!info || !birth_out)
        return 0;
    if (info->pbi_start_tvsec > (UINT64_MAX - 999999ULL) / 1000000ULL ||
        info->pbi_start_tvusec >= 1000000ULL)
        return 0;
    uint64_t birth =
        (uint64_t)info->pbi_start_tvsec * 1000000ULL + (uint64_t)info->pbi_start_tvusec;
    if (birth == 0)
        return 0;
    *birth_out = birth;
    return 1;
}

static int cm_processes_for_uid(uid_t uid, struct cm_process **rows_out) {
    if (!rows_out)
        return -1;
    *rows_out = NULL;

    int mib[] = {CTL_KERN, KERN_PROC, KERN_PROC_UID, (int)uid};
    size_t cap = 1024;
    struct kinfo_proc *krows = NULL;
    size_t bytes = 0;

    for (;;) {
        if (cap > 131072)
            return -1;
        bytes = cap * sizeof(*krows);
        krows = malloc(bytes);
        if (!krows)
            return -1;
        errno = 0;
        if (sysctl(mib, 4, krows, &bytes, NULL, 0) != 0) {
            int err = errno;
            free(krows);
            krows = NULL;
            if (err == ENOMEM && cap < 131072) {
                cap *= 2;
                continue;
            }
            return -1;
        }
        if (bytes % sizeof(*krows) != 0) {
            free(krows);
            return -1;
        }
        size_t count = bytes / sizeof(*krows);
        if (count > cap) {
            free(krows);
            return -1;
        }
        if (count == cap && cap < 131072) {
            free(krows);
            krows = NULL;
            cap *= 2;
            continue;
        }
        break;
    }

    size_t total = bytes / sizeof(*krows);
    if (total == 0) {
        free(krows);
        return 0;
    }
    struct cm_process *out = malloc(total * sizeof(*out));
    if (!out) {
        free(krows);
        return -1;
    }
    int n = 0;
    for (size_t i = 0; i < total; ++i) {
        const struct extern_proc *p = &krows[i].kp_proc;
        const struct eproc *e = &krows[i].kp_eproc;
        if (p->p_stat == SZOMB || p->p_pid <= 0)
            continue;
        if (e->e_ucred.cr_ngroups <= 0)
            continue;
        if (p->p_starttime.tv_sec < 0 || p->p_starttime.tv_usec < 0 ||
            (uint64_t)p->p_starttime.tv_sec > (UINT64_MAX - 999999ULL) / 1000000ULL ||
            (uint64_t)p->p_starttime.tv_usec >= 1000000ULL)
            continue;
        uint64_t birth =
            (uint64_t)p->p_starttime.tv_sec * 1000000ULL +
            (uint64_t)p->p_starttime.tv_usec;
        if (birth == 0)
            continue;
        out[n++] = (struct cm_process){
            (uint32_t)p->p_pid,
            (uint32_t)e->e_ppid,
            (uint32_t)e->e_ucred.cr_uid,
            (uint32_t)e->e_pcred.p_ruid,
            (uint32_t)e->e_ucred.cr_groups[0],
            (uint32_t)e->e_pcred.p_rgid,
            birth
        };
    }
    free(krows);
    if (n == 0) {
        free(out);
        return 0;
    }
    *rows_out = out;
    return n;
}

static int is_active_tcp_client_state(int state) {
    switch (state) {
    case TSI_S_ESTABLISHED:
    case TSI_S_FIN_WAIT_1:
    case TSI_S_FIN_WAIT_2:
    case TSI_S__CLOSE_WAIT:
    case TSI_S_CLOSING:
    case TSI_S_LAST_ACK:
        return 1;
    default:
        return 0;
    }
}

static int socket_matches_loopback_pair(int pid, uint16_t client_port, uint16_t gateway_port) {
    const size_t max_bytes = 1024 * 1024;
    struct proc_fdinfo *list = NULL;
    int count = 0;

    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        int size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
        if (size <= 0 || (size_t)size > max_bytes || (size_t)size % sizeof(*list) != 0)
            return 0;
        size_t slack = (64U << attempt) * sizeof(struct proc_fdinfo);
        size_t cap = (size_t)size > max_bytes - slack ? max_bytes : (size_t)size + slack;
        list = malloc(cap);
        if (!list)
            return 0;
        int bytes = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, list, (int)cap);
        if (bytes <= 0 || (size_t)bytes % sizeof(*list) != 0) {
            free(list);
            return 0;
        }
        if ((size_t)bytes <= cap - sizeof(*list)) {
            count = bytes / (int)sizeof(*list);
            break;
        }
        free(list);
        list = NULL;
        if (cap == max_bytes)
            return 0;
    }
    if (!list)
        return 0;

    const uint32_t loopback_be = htonl(INADDR_LOOPBACK);
    int matched = 0;
    for (int i = 0; i < count; ++i) {
        if (list[i].proc_fdtype != PROX_FDTYPE_SOCKET)
            continue;
        struct socket_fdinfo fd;
        memset(&fd, 0, sizeof(fd));
        errno = 0;
        int n = proc_pidfdinfo(pid, list[i].proc_fd, PROC_PIDFDSOCKETINFO, &fd, sizeof(fd));
        if (n != (int)sizeof(fd)) {
            if (n <= 0 && (errno == ESRCH || errno == EPERM))
                break;
            continue;
        }
        const struct socket_info *s = &fd.psi;
        if (s->soi_kind != SOCKINFO_TCP || s->soi_protocol != IPPROTO_TCP ||
            s->soi_type != SOCK_STREAM)
            continue;
        if (s->soi_family != AF_INET && s->soi_family != AF_INET6)
            continue;
        if (!is_active_tcp_client_state(s->soi_proto.pri_tcp.tcpsi_state))
            continue;
        const struct in_sockinfo *ip = &s->soi_proto.pri_tcp.tcpsi_ini;
        if (ip->insi_lport <= 0 || ip->insi_lport > 0xffff ||
            ip->insi_fport <= 0 || ip->insi_fport > 0xffff)
            continue;
        if (ntohs((uint16_t)ip->insi_lport) != client_port ||
            ntohs((uint16_t)ip->insi_fport) != gateway_port)
            continue;
        if (ip->insi_laddr.ina_46.i46a_addr4.s_addr != loopback_be ||
            ip->insi_faddr.ina_46.i46a_addr4.s_addr != loopback_be)
            continue;
        int is_v4_loop = 0;
        if (s->soi_family == AF_INET) {
            is_v4_loop = (ip->insi_vflag & INI_IPV4) != 0 && (ip->insi_vflag & INI_IPV6) == 0;
        } else {
            // Dual-stack AF_INET6 socket connected to ::ffff:127.0.0.1: XNU may
            // convert insi_vflag to INI_IPV4-only or keep INI_IPV6 with IPv4-mapped
            // addresses on both endpoints. Pure IPv6 [::1] is strictly rejected.
            if ((ip->insi_vflag & INI_IPV4) != 0 && (ip->insi_vflag & INI_IPV6) == 0) {
                is_v4_loop = 1;
            } else if ((ip->insi_vflag & INI_IPV6) != 0 &&
                       IN6_IS_ADDR_V4MAPPED(&ip->insi_laddr.ina_6) &&
                       IN6_IS_ADDR_V4MAPPED(&ip->insi_faddr.ina_6)) {
                is_v4_loop = 1;
            }
        }
        if (is_v4_loop) {
            matched = 1;
            break;
        }
    }
    free(list);
    return matched;
}

int cm_tcp_client_owner(uint16_t client_port, uint16_t gateway_port,
                        uint32_t expected_uid, uint32_t expected_protected_gid,
                        cm_client_owner_t *out) {
    if (out)
        memset(out, 0, sizeof(*out));
    if (!client_port || !gateway_port || expected_uid == UINT32_MAX || !out)
        return -1;

    struct cm_process *rows = NULL;
    int count = cm_processes_for_uid((uid_t)expected_uid, &rows);
    if (count < 0)
        return -1;
    if (count == 0)
        return 0;

    csops_read query = (csops_read)dlsym(RTLD_DEFAULT, "csops");
    int found = 0;

    // Pass 0: check protected-GID processes first (fast path: usually 3-15 processes).
    // Pass 1: check other processes of expected_uid (to detect unprotected piggybacking).
    int start_pass = (expected_protected_gid == UINT32_MAX) ? 1 : 0;
    for (int pass = start_pass; pass < 2 && !found; ++pass) {
        for (int i = 0; i < count; ++i) {
            const struct cm_process *p = &rows[i];
            if (p->pid == 0 || p->pid > (uint32_t)INT32_MAX)
                continue;
            // Require euid == expected_uid && ruid == expected_uid (reject setuid anomalies).
            if (p->uid != expected_uid || p->ruid != expected_uid)
                continue;
            int is_prot_hint = (expected_protected_gid != UINT32_MAX &&
                                (p->gid == expected_protected_gid ||
                                 p->rgid == expected_protected_gid));
            if ((pass == 0 && !is_prot_hint) || (pass == 1 && is_prot_hint))
                continue;

            int pid = (int)p->pid;
            struct proc_bsdinfo before;
            memset(&before, 0, sizeof(before));
            uint64_t before_birth = 0;
            if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &before, sizeof(before)) !=
                    (int)sizeof(before) ||
                before.pbi_pid != p->pid ||
                (before.pbi_status != SRUN && before.pbi_status != SSLEEP) ||
                (before.pbi_flags & PROC_FLAG_INEXIT) != 0 ||
                !bsdinfo_birth_us(&before, &before_birth) ||
                before_birth != p->birth ||
                before.pbi_uid != expected_uid ||
                before.pbi_ruid != expected_uid ||
                before.pbi_gid != p->gid ||
                before.pbi_rgid != p->rgid) {
                continue;
            }

            if (!socket_matches_loopback_pair(pid, client_port, gateway_port))
                continue;

            memset(out, 0, sizeof(*out));
            out->pid = (int32_t)pid;
            out->uid = (uint32_t)before.pbi_uid;
            out->gid = (uint32_t)before.pbi_gid;
            out->is_protected_gid =
                (expected_protected_gid != UINT32_MAX &&
                 before.pbi_uid == expected_uid &&
                 before.pbi_ruid == expected_uid &&
                 (before.pbi_gid == expected_protected_gid ||
                  before.pbi_rgid == expected_protected_gid))
                    ? 1
                    : 0;
            out->birth_us = before_birth;
            out->reserved = 0;

            if (query) {
                uint32_t cs_flags = 0;
                if (query((pid_t)pid, 0 /* CS_OPS_STATUS */, &cs_flags, sizeof(cs_flags)) == 0) {
                    out->cs_flags = cs_flags;
                }
                (void)signing_field(query, (pid_t)pid, 14 /* CS_OPS_TEAMID */,
                                    out->team_id, sizeof(out->team_id));
                (void)signing_field(query, (pid_t)pid, 11 /* CS_OPS_IDENTITY */,
                                    out->signing_id, sizeof(out->signing_id));
            }

            char pathbuf[PROC_PIDPATHINFO_MAXSIZE];
            memset(pathbuf, 0, sizeof(pathbuf));
            int plen = proc_pidpath(pid, pathbuf, sizeof(pathbuf));
            if (plen > 0 && (size_t)plen < sizeof(pathbuf)) {
                size_t copy_len = (size_t)plen;
                if (copy_len >= sizeof(out->exe_path))
                    copy_len = sizeof(out->exe_path) - 1;
                memcpy(out->exe_path, pathbuf, copy_len);
                out->exe_path[copy_len] = '\0';
            }

            struct proc_bsdinfo after;
            memset(&after, 0, sizeof(after));
            uint64_t after_birth = 0;
            int verified =
                proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &after, sizeof(after)) ==
                    (int)sizeof(after) &&
                after.pbi_pid == before.pbi_pid &&
                (after.pbi_status == SRUN || after.pbi_status == SSLEEP) &&
                (after.pbi_flags & PROC_FLAG_INEXIT) == 0 &&
                (after.pbi_flags & PROC_FLAG_EXEC) == (before.pbi_flags & PROC_FLAG_EXEC) &&
                bsdinfo_birth_us(&after, &after_birth) &&
                after_birth == before_birth &&
                after.pbi_start_tvsec == before.pbi_start_tvsec &&
                after.pbi_start_tvusec == before.pbi_start_tvusec &&
                after.pbi_uid == before.pbi_uid &&
                after.pbi_ruid == before.pbi_ruid &&
                after.pbi_svuid == before.pbi_svuid &&
                after.pbi_gid == before.pbi_gid &&
                after.pbi_rgid == before.pbi_rgid &&
                after.pbi_svgid == before.pbi_svgid;

            if (verified && plen > 0 && (size_t)plen < sizeof(pathbuf)) {
                char path_after[PROC_PIDPATHINFO_MAXSIZE];
                int plen_after = proc_pidpath(pid, path_after, sizeof(path_after));
                if (plen_after != plen || memcmp(path_after, pathbuf, (size_t)plen) != 0)
                    verified = 0;
            }

            if (!verified) {
                memset(out, 0, sizeof(*out));
                continue;
            }

            found = 1;
            break;
        }
    }

    free(rows);
    return found;
}
