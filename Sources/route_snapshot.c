// Darwin read-only equivalent of "route -n get 1.1.1.1". A new routing
// socket per query excludes stale replies and avoids spawning /sbin/route.
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <net/route.h>
#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

// 1 match, 0 unsafe, -1 unreadable, -2 timeout. Never write routing changes.
int cm_tun_route(const char *device, int milliseconds) {
    if (!device || milliseconds < 1 || milliseconds > 1100) return -1;
    unsigned int index = if_nametoindex(device);
    if (!index) return 0;
    struct {
        struct rt_msghdr header;
        struct sockaddr_in dst;
    } request = {0};
    request.header.rtm_msglen = sizeof(request);
    request.header.rtm_version = RTM_VERSION;
    request.header.rtm_type = RTM_GET;
    request.header.rtm_addrs = RTA_DST;
    request.header.rtm_seq = (int)(arc4random() & 0x7fffffff);
    request.dst.sin_len = sizeof(request.dst);
    request.dst.sin_family = AF_INET;
    request.dst.sin_addr.s_addr = htonl(0x01010101u);
    const uint64_t deadline = clock_gettime_nsec_np(CLOCK_MONOTONIC) + milliseconds * 1000000ULL;
    int fd = socket(PF_ROUTE, SOCK_RAW, AF_INET);
    if (fd < 0) return -1;
    int result = -1;
    if (send(fd, &request, sizeof(request), MSG_DONTWAIT) != sizeof(request)) goto end;
    for (;;) {
        uint64_t now = clock_gettime_nsec_np(CLOCK_MONOTONIC);
        if (now >= deadline) { result = -2; break; }
        struct pollfd p = {.fd = fd, .events = POLLIN};
        int ready = poll(&p, 1, (int)((deadline - now + 999999) / 1000000));
        if (ready < 0 && errno == EINTR) continue;
        if (!ready) { result = -2; break; }
        if (ready < 0 || !(p.revents & POLLIN)) break;
        union { struct rt_msghdr h; char bytes[4096]; } reply;
        ssize_t n = recv(fd, &reply, sizeof(reply), MSG_DONTWAIT);
        if (n < 0 && errno == EINTR) continue;
        if (n < (ssize_t)sizeof(reply.h)) break;
        if (reply.h.rtm_type != RTM_GET || reply.h.rtm_pid != getpid() ||
            reply.h.rtm_seq != request.header.rtm_seq) continue;
        if (reply.h.rtm_version != RTM_VERSION || reply.h.rtm_msglen != n ||
            reply.h.rtm_errno || !(reply.h.rtm_addrs & RTA_DST)) break;
        if (clock_gettime_nsec_np(CLOCK_MONOTONIC) >= deadline) { result = -2; break; }
        result = reply.h.rtm_index == index && if_nametoindex(device) == index &&
                 (reply.h.rtm_flags & RTF_UP) && !(reply.h.rtm_flags & (RTF_REJECT | RTF_BLACKHOLE));
        break;
    }
end:
    close(fd);
    return result;
}
