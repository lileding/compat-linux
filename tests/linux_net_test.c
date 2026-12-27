#include <stdint.h>
#include <stddef.h>

/* Linux x86_64 syscall numbers */
#define L_SYS_read		0
#define L_SYS_write		1
#define L_SYS_close		3
#define L_SYS_pipe2		293
#define L_SYS_socket		41
#define L_SYS_connect		42
#define L_SYS_accept		43
#define L_SYS_sendto		44
#define L_SYS_recvfrom		45
#define L_SYS_sendmsg		46
#define L_SYS_recvmsg		47
#define L_SYS_shutdown		48
#define L_SYS_bind		49
#define L_SYS_listen		50
#define L_SYS_getsockname	51
#define L_SYS_getpeername	52
#define L_SYS_socketpair	53
#define L_SYS_setsockopt	54
#define L_SYS_getsockopt	55
#define L_SYS_unlink		87
#define L_SYS_exit_group	231
#define L_SYS_epoll_ctl		233
#define L_SYS_epoll_pwait	281
#define L_SYS_accept4		288
#define L_SYS_epoll_create1	291

#define AF_UNIX			1
#define AF_INET			2
#define AF_NETLINK		16

#define SOCK_STREAM		1
#define SOCK_DGRAM		2
#define SOCK_RAW		3
#define SOCK_NONBLOCK		0x800
#define SOCK_CLOEXEC		0x80000

#define SOL_SOCKET		1
#define SO_REUSEADDR		2
#define SO_ERROR		4
#define IPPROTO_TCP		6
#define TCP_NODELAY		1

#define SHUT_WR			1
#define SCM_RIGHTS		1

#define EPOLL_CLOEXEC		0x80000
#define EPOLL_CTL_ADD		1
#define EPOLLOUT		0x004U

#define EINPROGRESS		115
#define EAFNOSUPPORT		97

struct linux_sockaddr_in {
	uint16_t sin_family;
	uint16_t sin_port;
	uint32_t sin_addr;
	uint8_t  sin_zero[8];
};

struct linux_sockaddr_un {
	uint16_t sun_family;
	char     sun_path[108];
};

struct linux_iovec {
	void   *iov_base;
	size_t  iov_len;
};

struct linux_msghdr {
	void     *msg_name;
	uint32_t  msg_namelen;
	uint32_t  pad0;
	void     *msg_iov;
	uint64_t  msg_iovlen;
	void     *msg_control;
	uint64_t  msg_controllen;
	int32_t   msg_flags;
	int32_t   pad1;
};

struct linux_cmsghdr {
	uint64_t cmsg_len;
	int32_t  cmsg_level;
	int32_t  cmsg_type;
};

struct linux_epoll_event {
	uint32_t events;
	uint64_t data;
} __attribute__((packed));

static inline int64_t
sc1(uint64_t nr, uint64_t a1)
{
	int64_t ret;
	__asm__ __volatile__("syscall" : "=a"(ret) : "a"(nr), "D"(a1) : "rcx", "r11", "memory");
	return ret;
}

static inline int64_t
sc2(uint64_t nr, uint64_t a1, uint64_t a2)
{
	int64_t ret;
	__asm__ __volatile__("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2) : "rcx", "r11", "memory");
	return ret;
}

static inline int64_t
sc3(uint64_t nr, uint64_t a1, uint64_t a2, uint64_t a3)
{
	int64_t ret;
	__asm__ __volatile__("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
	return ret;
}

static inline int64_t
sc4(uint64_t nr, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4)
{
	int64_t ret;
	register uint64_t r10 __asm__("r10") = a4;
	__asm__ __volatile__("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10) : "rcx", "r11", "memory");
	return ret;
}

static inline int64_t
sc5(uint64_t nr, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5)
{
	int64_t ret;
	register uint64_t r10 __asm__("r10") = a4;
	register uint64_t r8 __asm__("r8") = a5;
	__asm__ __volatile__("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8) : "rcx", "r11", "memory");
	return ret;
}

static inline int64_t
sc6(uint64_t nr, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6)
{
	int64_t ret;
	register uint64_t r10 __asm__("r10") = a4;
	register uint64_t r8 __asm__("r8") = a5;
	register uint64_t r9 __asm__("r9") = a6;
	__asm__ __volatile__("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
	return ret;
}

static void
zero_mem(void *p, size_t n)
{
	uint8_t *b = (uint8_t *)p;
	while (n--)
		*b++ = 0;
}

static void
copy_mem(void *dst, const void *src, size_t n)
{
	uint8_t *d = (uint8_t *)dst;
	const uint8_t *s = (const uint8_t *)src;
	while (n--)
		*d++ = *s++;
}

static size_t
s_len(const char *s)
{
	size_t n = 0;
	while (s[n])
		n++;
	return n;
}

static int
s_eq_n(const char *a, const char *b, size_t n)
{
	for (size_t i = 0; i < n; i++) {
		if (a[i] != b[i])
			return 0;
	}
	return 1;
}

static void
wr_str(const char *s)
{
	sc3(L_SYS_write, 1, (uint64_t)(uintptr_t)s, s_len(s));
}

static void
wr_i64(int64_t v)
{
	char buf[32];
	int i = 0;
	uint64_t u;
	if (v < 0) {
		wr_str("-");
		u = (uint64_t)(-(v + 1)) + 1ULL;
	} else {
		u = (uint64_t)v;
	}
	if (u == 0) {
		wr_str("0");
		return;
	}
	while (u > 0 && i < 30) {
		buf[i++] = (char)('0' + (u % 10));
		u /= 10;
	}
	while (i > 0) {
		char c = buf[--i];
		sc3(L_SYS_write, 1, (uint64_t)(uintptr_t)&c, 1);
	}
}

static int
fail_at(const char *msg, int64_t val)
{
	wr_str("[linux_net_test] FAIL: ");
	wr_str(msg);
	wr_str(" val=");
	wr_i64(val);
	wr_str("\n");
	return 1;
}

#define CHECK(cond, name, val) do { \
	if (!(cond)) return fail_at((name), (int64_t)(val)); \
} while (0)

static inline uint32_t
htonl_val(uint32_t x)
{
	return ((x & 0xffU) << 24) | ((x & 0xff00U) << 8) |
	    ((x >> 8) & 0xff00U) | ((x >> 24) & 0xffU);
}

int
run_tests(void)
{
	int64_t r;

	/* 1. AF_NETLINK NETLINK_ROUTE: bind, getsockname, RTM_GETLINK, RTM_GETADDR */
	{
		struct { uint16_t fam; uint16_t pad; uint32_t pid; uint32_t groups; } nlsa;
		struct { uint32_t len; uint16_t type; uint16_t flags; uint32_t seq; uint32_t pid; uint8_t fam; uint8_t pad[3]; } nlreq;
		uint8_t nlbuf[4096];

		r = sc3(L_SYS_socket, AF_NETLINK, SOCK_RAW, 99);
		CHECK(r == -93 /* -EPROTONOSUPPORT */, "socket(AF_NETLINK, proto=99) -> -EPROTONOSUPPORT", r);

		int64_t nl = sc3(L_SYS_socket, AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0);
		CHECK(nl >= 0, "socket(AF_NETLINK, NETLINK_ROUTE)", nl);

		zero_mem(&nlsa, sizeof(nlsa));
		nlsa.fam = AF_NETLINK;
		r = sc3(L_SYS_bind, (uint64_t)nl, (uint64_t)(uintptr_t)&nlsa, sizeof(nlsa));
		CHECK(r == 0, "netlink bind", r);

		uint32_t nllen = sizeof(nlsa);
		zero_mem(&nlsa, sizeof(nlsa));
		r = sc3(L_SYS_getsockname, (uint64_t)nl, (uint64_t)(uintptr_t)&nlsa,
		    (uint64_t)(uintptr_t)&nllen);
		CHECK(r == 0 && nlsa.fam == AF_NETLINK && nlsa.pid != 0 && nllen == 12,
		    "netlink getsockname", nlsa.pid);

		/* RTM_GETLINK (18) */
		zero_mem(&nlreq, sizeof(nlreq));
		nlreq.len = 17;
		nlreq.type = 18;
		nlreq.flags = 0x301; /* NLM_F_REQUEST | NLM_F_DUMP */
		nlreq.seq = 1;
		struct { uint16_t fam; uint16_t pad; uint32_t pid; uint32_t groups; } dst;
		zero_mem(&dst, sizeof(dst));
		dst.fam = AF_NETLINK;
		r = sc6(L_SYS_sendto, (uint64_t)nl, (uint64_t)(uintptr_t)&nlreq, 17, 0,
		    (uint64_t)(uintptr_t)&dst, sizeof(dst));
		CHECK(r == 17, "netlink sendto RTM_GETLINK", r);

		int got_link = 0, got_done = 0;
		for (int iter = 0; iter < 8 && !got_done; iter++) {
			uint32_t flen = sizeof(dst);
			r = sc6(L_SYS_recvfrom, (uint64_t)nl, (uint64_t)(uintptr_t)nlbuf,
			    sizeof(nlbuf), 0, (uint64_t)(uintptr_t)&dst,
			    (uint64_t)(uintptr_t)&flen);
			CHECK(r > 0 && dst.fam == AF_NETLINK && dst.pid == 0, "netlink recvfrom GETLINK", r);
			uint32_t pos = 0;
			while (pos + 16 <= (uint32_t)r) {
				uint32_t mlen = *(uint32_t *)(nlbuf + pos);
				uint16_t mtype = *(uint16_t *)(nlbuf + pos + 4);
				if (mtype == 16) got_link++;
				if (mtype == 3) { got_done = 1; break; }
				uint32_t step = (mlen + 3U) & ~3U;
				if (step < 16) break;
				pos += step;
			}
		}
		CHECK(got_link > 0 && got_done, "netlink RTM_NEWLINK + DONE", got_link);

		/* RTM_GETADDR (22) */
		nlreq.type = 22;
		nlreq.seq = 2;
		r = sc6(L_SYS_sendto, (uint64_t)nl, (uint64_t)(uintptr_t)&nlreq, 17, 0,
		    (uint64_t)(uintptr_t)&dst, sizeof(dst));
		CHECK(r == 17, "netlink sendto RTM_GETADDR", r);

		int got_addr = 0;
		got_done = 0;
		for (int iter = 0; iter < 8 && !got_done; iter++) {
			uint32_t flen = sizeof(dst);
			r = sc6(L_SYS_recvfrom, (uint64_t)nl, (uint64_t)(uintptr_t)nlbuf,
			    sizeof(nlbuf), 0, (uint64_t)(uintptr_t)&dst,
			    (uint64_t)(uintptr_t)&flen);
			CHECK(r > 0, "netlink recvfrom GETADDR", r);
			uint32_t pos = 0;
			while (pos + 16 <= (uint32_t)r) {
				uint32_t mlen = *(uint32_t *)(nlbuf + pos);
				uint16_t mtype = *(uint16_t *)(nlbuf + pos + 4);
				if (mtype == 20) got_addr++;
				if (mtype == 3) { got_done = 1; break; }
				uint32_t step = (mlen + 3U) & ~3U;
				if (step < 16) break;
				pos += step;
			}
		}
		CHECK(got_addr > 0 && got_done, "netlink RTM_NEWADDR + DONE", got_addr);
		sc1(L_SYS_close, (uint64_t)nl);
	}

	/* 2. Loopback IPv4 TCP server + non-blocking client + epoll + SO_ERROR */
	int64_t srv = sc3(L_SYS_socket, AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	CHECK(srv >= 0, "tcp socket srv", srv);

	int one = 1;
	r = sc5(L_SYS_setsockopt, (uint64_t)srv, SOL_SOCKET, SO_REUSEADDR,
	    (uint64_t)(uintptr_t)&one, sizeof(one));
	CHECK(r == 0, "setsockopt SO_REUSEADDR", r);

	struct linux_sockaddr_in addr;
	zero_mem(&addr, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_port = 0;
	addr.sin_addr = htonl_val(0x7f000001U); /* 127.0.0.1 */

	r = sc3(L_SYS_bind, (uint64_t)srv, (uint64_t)(uintptr_t)&addr, sizeof(addr));
	CHECK(r == 0, "tcp bind", r);

	struct linux_sockaddr_in bound;
	zero_mem(&bound, sizeof(bound));
	uint32_t alen = sizeof(bound);
	r = sc3(L_SYS_getsockname, (uint64_t)srv, (uint64_t)(uintptr_t)&bound,
	    (uint64_t)(uintptr_t)&alen);
	CHECK(r == 0 && bound.sin_family == AF_INET && bound.sin_port != 0 && alen == 16,
	    "tcp getsockname", r);

	r = sc2(L_SYS_listen, (uint64_t)srv, 8);
	CHECK(r == 0, "tcp listen", r);

	int64_t cli = sc3(L_SYS_socket, AF_INET,
	    SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
	CHECK(cli >= 0, "tcp nonblock client socket", cli);

	r = sc5(L_SYS_setsockopt, (uint64_t)cli, IPPROTO_TCP, TCP_NODELAY,
	    (uint64_t)(uintptr_t)&one, sizeof(one));
	CHECK(r == 0, "setsockopt TCP_NODELAY", r);

	r = sc3(L_SYS_connect, (uint64_t)cli, (uint64_t)(uintptr_t)&bound, sizeof(bound));
	CHECK(r == 0 || r == -EINPROGRESS, "tcp nonblock connect", r);

	if (r == -EINPROGRESS) {
		int64_t ep = sc1(L_SYS_epoll_create1, EPOLL_CLOEXEC);
		CHECK(ep >= 0, "epoll_create1", ep);
		struct linux_epoll_event ev;
		ev.events = EPOLLOUT;
		ev.data = 0x1234ULL;
		r = sc4(L_SYS_epoll_ctl, (uint64_t)ep, EPOLL_CTL_ADD,
		    (uint64_t)cli, (uint64_t)(uintptr_t)&ev);
		CHECK(r == 0, "epoll_ctl tcp cli", r);
		struct linux_epoll_event out_ev;
		zero_mem(&out_ev, sizeof(out_ev));
		r = sc6(L_SYS_epoll_pwait, (uint64_t)ep,
		    (uint64_t)(uintptr_t)&out_ev, 1, 2000, 0, 0);
		CHECK(r == 1 && (out_ev.events & EPOLLOUT) && out_ev.data == 0x1234ULL,
		    "epoll_pwait tcp connect", r);
		sc1(L_SYS_close, (uint64_t)ep);
	}

	int so_err = -1;
	uint32_t elen = sizeof(so_err);
	r = sc5(L_SYS_getsockopt, (uint64_t)cli, SOL_SOCKET, SO_ERROR,
	    (uint64_t)(uintptr_t)&so_err, (uint64_t)(uintptr_t)&elen);
	CHECK(r == 0 && so_err == 0, "getsockopt SO_ERROR", so_err);

	struct linux_sockaddr_in peer;
	zero_mem(&peer, sizeof(peer));
	uint32_t plen = sizeof(peer);
	int64_t acc = sc4(L_SYS_accept4, (uint64_t)srv, (uint64_t)(uintptr_t)&peer,
	    (uint64_t)(uintptr_t)&plen, SOCK_CLOEXEC);
	CHECK(acc >= 0 && peer.sin_family == AF_INET && plen == 16, "tcp accept4", acc);

	struct linux_sockaddr_in cli_peer;
	zero_mem(&cli_peer, sizeof(cli_peer));
	uint32_t cplen = sizeof(cli_peer);
	r = sc3(L_SYS_getpeername, (uint64_t)cli, (uint64_t)(uintptr_t)&cli_peer,
	    (uint64_t)(uintptr_t)&cplen);
	CHECK(r == 0 && cli_peer.sin_port == bound.sin_port, "tcp getpeername", r);

	const char *ping = "ping_tcp";
	r = sc6(L_SYS_sendto, (uint64_t)cli, (uint64_t)(uintptr_t)ping, 8, 0, 0, 0);
	CHECK(r == 8, "tcp sendto", r);
	char tbuf[16];
	zero_mem(tbuf, sizeof(tbuf));
	r = sc6(L_SYS_recvfrom, (uint64_t)acc, (uint64_t)(uintptr_t)tbuf, sizeof(tbuf),
	    0, 0, 0);
	CHECK(r == 8 && s_eq_n(tbuf, "ping_tcp", 8), "tcp recvfrom", r);
	CHECK(sc2(L_SYS_shutdown, (uint64_t)cli, SHUT_WR) == 0, "tcp shutdown", -1);
	sc1(L_SYS_close, (uint64_t)acc);
	sc1(L_SYS_close, (uint64_t)cli);
	sc1(L_SYS_close, (uint64_t)srv);

	/* 3. Loopback IPv4 UDP sendto / recvfrom */
	int64_t u1 = sc3(L_SYS_socket, AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	int64_t u2 = sc3(L_SYS_socket, AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	CHECK(u1 >= 0 && u2 >= 0, "udp sockets", u1);
	r = sc3(L_SYS_bind, (uint64_t)u1, (uint64_t)(uintptr_t)&addr, sizeof(addr));
	CHECK(r == 0, "udp bind", r);
	zero_mem(&bound, sizeof(bound));
	alen = sizeof(bound);
	r = sc3(L_SYS_getsockname, (uint64_t)u1, (uint64_t)(uintptr_t)&bound,
	    (uint64_t)(uintptr_t)&alen);
	CHECK(r == 0 && bound.sin_port != 0, "udp getsockname", r);

	r = sc6(L_SYS_sendto, (uint64_t)u2, (uint64_t)(uintptr_t)"udp_msg", 7, 0,
	    (uint64_t)(uintptr_t)&bound, sizeof(bound));
	CHECK(r == 7, "udp sendto", r);
	zero_mem(&peer, sizeof(peer));
	plen = sizeof(peer);
	zero_mem(tbuf, sizeof(tbuf));
	r = sc6(L_SYS_recvfrom, (uint64_t)u1, (uint64_t)(uintptr_t)tbuf, sizeof(tbuf),
	    0, (uint64_t)(uintptr_t)&peer, (uint64_t)(uintptr_t)&plen);
	CHECK(r == 7 && s_eq_n(tbuf, "udp_msg", 7) && peer.sin_family == AF_INET,
	    "udp recvfrom", r);
	sc1(L_SYS_close, (uint64_t)u1);
	sc1(L_SYS_close, (uint64_t)u2);

	/* 4. socketpair + sendmsg/recvmsg SCM_RIGHTS fd passing */
	int sv[2] = {-1, -1};
	r = sc4(L_SYS_socketpair, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0,
	    (uint64_t)(uintptr_t)sv);
	CHECK(r == 0 && sv[0] >= 0 && sv[1] >= 0, "socketpair", r);

	int pfds[2] = {-1, -1};
	r = sc2(L_SYS_pipe2, (uint64_t)(uintptr_t)pfds, 0);
	CHECK(r == 0 && pfds[0] >= 0 && pfds[1] >= 0, "pipe2 for SCM_RIGHTS", r);

	uint8_t sdata = 'X';
	struct linux_iovec siov;
	siov.iov_base = &sdata;
	siov.iov_len = 1;
	uint8_t scbuf[24];
	zero_mem(scbuf, sizeof(scbuf));
	struct linux_cmsghdr scmsg;
	scmsg.cmsg_len = 20;
	scmsg.cmsg_level = SOL_SOCKET;
	scmsg.cmsg_type = SCM_RIGHTS;
	copy_mem(scbuf, &scmsg, sizeof(scmsg));
	copy_mem(scbuf + 16, &pfds[0], 4);

	struct linux_msghdr smsg;
	zero_mem(&smsg, sizeof(smsg));
	smsg.msg_iov = &siov;
	smsg.msg_iovlen = 1;
	smsg.msg_control = scbuf;
	smsg.msg_controllen = 24;
	r = sc3(L_SYS_sendmsg, (uint64_t)sv[0], (uint64_t)(uintptr_t)&smsg, 0);
	CHECK(r == 1, "sendmsg SCM_RIGHTS", r);
	sc1(L_SYS_close, (uint64_t)pfds[0]);

	uint8_t rdata = 0;
	struct linux_iovec riov;
	riov.iov_base = &rdata;
	riov.iov_len = 1;
	uint8_t rcbuf[24];
	zero_mem(rcbuf, sizeof(rcbuf));
	struct linux_msghdr rmsg;
	zero_mem(&rmsg, sizeof(rmsg));
	rmsg.msg_iov = &riov;
	rmsg.msg_iovlen = 1;
	rmsg.msg_control = rcbuf;
	rmsg.msg_controllen = sizeof(rcbuf);
	r = sc3(L_SYS_recvmsg, (uint64_t)sv[1], (uint64_t)(uintptr_t)&rmsg, 0);
	CHECK(r == 1 && rdata == 'X' && rmsg.msg_controllen >= 20, "recvmsg SCM_RIGHTS", r);

	struct linux_cmsghdr rcmsg;
	copy_mem(&rcmsg, rcbuf, sizeof(rcmsg));
	int recv_fd = -1;
	copy_mem(&recv_fd, rcbuf + 16, 4);
	CHECK(rcmsg.cmsg_level == SOL_SOCKET && rcmsg.cmsg_type == SCM_RIGHTS && recv_fd >= 0,
	    "SCM_RIGHTS cmsg header", rcmsg.cmsg_type);

	CHECK(sc3(L_SYS_write, (uint64_t)pfds[1], (uint64_t)(uintptr_t)"fdpass!", 7) == 7,
	    "write pipe for passed fd", -1);
	zero_mem(tbuf, sizeof(tbuf));
	r = sc3(L_SYS_read, (uint64_t)recv_fd, (uint64_t)(uintptr_t)tbuf, 10);
	CHECK(r == 7 && s_eq_n(tbuf, "fdpass!", 7), "read passed fd", r);
	sc1(L_SYS_close, (uint64_t)recv_fd);
	sc1(L_SYS_close, (uint64_t)pfds[1]);
	sc1(L_SYS_close, (uint64_t)sv[0]);
	sc1(L_SYS_close, (uint64_t)sv[1]);

	/* 5. AF_UNIX filesystem socket bind/listen/connect/accept */
	sc1(L_SYS_unlink, (uint64_t)(uintptr_t)"/tmp/test_unix.sock");
	int64_t usrv = sc3(L_SYS_socket, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	int64_t ucli = sc3(L_SYS_socket, AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	CHECK(usrv >= 0 && ucli >= 0, "unix sockets", usrv);

	struct linux_sockaddr_un sun;
	zero_mem(&sun, sizeof(sun));
	sun.sun_family = AF_UNIX;
	copy_mem(sun.sun_path, "/tmp/test_unix.sock", 20);
	uint32_t sunlen = (uint32_t)(2 + 20);

	r = sc3(L_SYS_bind, (uint64_t)usrv, (uint64_t)(uintptr_t)&sun, sunlen);
	CHECK(r == 0, "unix bind", r);
	r = sc2(L_SYS_listen, (uint64_t)usrv, 4);
	CHECK(r == 0, "unix listen", r);
	r = sc3(L_SYS_connect, (uint64_t)ucli, (uint64_t)(uintptr_t)&sun, sunlen);
	CHECK(r == 0, "unix connect", r);
	int64_t uacc = sc3(L_SYS_accept, (uint64_t)usrv, 0, 0);
	CHECK(uacc >= 0, "unix accept", uacc);
	CHECK(sc3(L_SYS_write, (uint64_t)ucli, (uint64_t)(uintptr_t)"ux", 2) == 2, "unix write", -1);
	zero_mem(tbuf, sizeof(tbuf));
	r = sc3(L_SYS_read, (uint64_t)uacc, (uint64_t)(uintptr_t)tbuf, 4);
	CHECK(r == 2 && s_eq_n(tbuf, "ux", 2), "unix read", r);

	sc1(L_SYS_close, (uint64_t)uacc);
	sc1(L_SYS_close, (uint64_t)ucli);
	sc1(L_SYS_close, (uint64_t)usrv);
	sc1(L_SYS_unlink, (uint64_t)(uintptr_t)"/tmp/test_unix.sock");

	wr_str("[linux_net_test] ALL PASS\n");
	return 0;
}

__attribute__((naked)) void
_start(void)
{
	__asm__ __volatile__(
	    "andq $-16, %%rsp\n\t"
	    "call run_tests\n\t"
	    "movq %%rax, %%rdi\n\t"
	    "movl $231, %%eax\n\t"
	    "syscall\n\t"
	    "hlt"
	    :
	    :
	    : "memory");
}
