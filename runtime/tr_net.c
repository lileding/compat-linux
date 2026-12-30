#include "translator.h"

static int
linux_af_to_dfly(int laf, int *daf)
{
	switch (laf) {
	case L_AF_UNSPEC: *daf = DFLY_AF_UNSPEC; return 0;
	case L_AF_UNIX:   *daf = DFLY_AF_UNIX; return 0;
	case L_AF_INET:   *daf = DFLY_AF_INET; return 0;
	case L_AF_INET6:  *daf = DFLY_AF_INET6; return 0;
	default:          return -L_EAFNOSUPPORT;
	}
}

static uint16_t
dfly_af_to_linux(uint8_t daf)
{
	if (daf == DFLY_AF_INET6)
		return L_AF_INET6;
	return (uint16_t)daf;
}

static uint64_t
linux_socktype_to_dfly(uint64_t ltype)
{
	uint64_t dt = ltype & 0xfULL;
	if (ltype & L_SOCK_NONBLOCK)
		dt |= DFLY_SOCK_NONBLOCK;
	if (ltype & L_SOCK_CLOEXEC)
		dt |= DFLY_SOCK_CLOEXEC;
	return dt;
}

static uint64_t
linux_msgflags_to_dfly(uint64_t lf)
{
	uint64_t df = 0;
	if (lf & L_MSG_OOB)          df |= DFLY_MSG_OOB;
	if (lf & L_MSG_PEEK)         df |= DFLY_MSG_PEEK;
	if (lf & L_MSG_DONTROUTE)    df |= DFLY_MSG_DONTROUTE;
	if (lf & L_MSG_CTRUNC)       df |= DFLY_MSG_CTRUNC;
	if (lf & L_MSG_TRUNC)        df |= DFLY_MSG_TRUNC;
	if (lf & L_MSG_DONTWAIT)     df |= DFLY_MSG_DONTWAIT;
	if (lf & L_MSG_EOR)          df |= DFLY_MSG_EOR;
	if (lf & L_MSG_WAITALL)      df |= DFLY_MSG_WAITALL;
	if (lf & L_MSG_NOSIGNAL)     df |= DFLY_MSG_NOSIGNAL;
	if (lf & L_MSG_CMSG_CLOEXEC) df |= DFLY_MSG_CMSG_CLOEXEC;
	return df;
}

static uint32_t
dfly_msgflags_to_linux(uint32_t df)
{
	uint32_t lf = 0;
	if (df & DFLY_MSG_OOB)          lf |= L_MSG_OOB;
	if (df & DFLY_MSG_PEEK)         lf |= L_MSG_PEEK;
	if (df & DFLY_MSG_DONTROUTE)    lf |= L_MSG_DONTROUTE;
	if (df & DFLY_MSG_CTRUNC)       lf |= L_MSG_CTRUNC;
	if (df & DFLY_MSG_TRUNC)        lf |= L_MSG_TRUNC;
	if (df & DFLY_MSG_DONTWAIT)     lf |= L_MSG_DONTWAIT;
	if (df & DFLY_MSG_EOR)          lf |= L_MSG_EOR;
	if (df & DFLY_MSG_WAITALL)      lf |= L_MSG_WAITALL;
	if (df & DFLY_MSG_NOSIGNAL)     lf |= L_MSG_NOSIGNAL;
	if (df & DFLY_MSG_CMSG_CLOEXEC) lf |= L_MSG_CMSG_CLOEXEC;
	return lf;
}

static int64_t
linux_sockaddr_to_dfly(const void *src_p, uint32_t srclen,
    uint8_t dst[128], uint32_t *dstlen, int for_connect)
{
	if (src_p == NULL)
		return -L_EFAULT;
	if (srclen < 2 || srclen > 128)
		return -L_EINVAL;
	const uint8_t *src = (const uint8_t *)src_p;
	uint16_t lfam = 0;
	k_memcpy(&lfam, src, 2);
	int daf = 0;
	int err = linux_af_to_dfly((int)lfam, &daf);
	if (err < 0)
		return err;

	k_bzero(dst, 128);
	if (daf == DFLY_AF_UNIX) {
		if (srclen > 2 && src[2] == 0)
			return for_connect ? -111 /* ECONNREFUSED */ : -L_EINVAL;
		if (g_chroot_mode && srclen > 2 && src[2] == '/') {
			char upath[128];
			size_t plen = srclen - 2;
			if (plen >= sizeof(upath))
				plen = sizeof(upath) - 1;
			k_memcpy(upath, src + 2, plen);
			upath[plen] = 0;
			char rbuf[512];
			const char *rp = upath;
			int rerr = resolve_guest_path(L_AT_FDCWD, upath, rbuf,
			    sizeof(rbuf), RGP_WRITE | RGP_NOFOLLOW, &rp, NULL);
			if (rerr < 0)
				return rerr;
			size_t rplen = k_strlen(rp);
			if (rplen >= 104)
				return -L_EINVAL;
			k_memcpy(dst + 2, rp, rplen + 1);
			dst[0] = (uint8_t)(2 + rplen + 1);
			dst[1] = DFLY_AF_UNIX;
			*dstlen = (uint32_t)(2 + rplen + 1);
			return 0;
		}
		uint32_t dlen = srclen;
		if (dlen > 106)
			dlen = 106;
		k_memcpy(dst, src, dlen);
		if (dlen > 2 && dlen < 106 && dst[dlen - 1] != 0)
			dst[dlen++] = 0;
		if (dlen == 106)
			dst[105] = 0;
		dst[0] = (uint8_t)dlen;
		dst[1] = DFLY_AF_UNIX;
		*dstlen = dlen;
		return 0;
	} else if (daf == DFLY_AF_INET) {
		if (srclen < 16)
			return -L_EINVAL;
		k_memcpy(dst, src, 16);
		dst[0] = 16;
		dst[1] = DFLY_AF_INET;
		*dstlen = 16;
		return 0;
	} else if (daf == DFLY_AF_INET6) {
		if (srclen < 28)
			return -L_EINVAL;
		k_memcpy(dst, src, 28);
		dst[0] = 28;
		dst[1] = DFLY_AF_INET6;
		*dstlen = 28;
		return 0;
	} else {
		k_memcpy(dst, src, srclen);
		dst[0] = (uint8_t)srclen;
		dst[1] = DFLY_AF_UNSPEC;
		*dstlen = srclen;
		return 0;
	}
}

static void
dfly_sockaddr_to_linux(const uint8_t *src, uint32_t srclen,
    void *dst_p, uint32_t dst_maxlen, uint32_t *out_len)
{
	uint32_t slen = srclen;
	if (slen == 0 && src[0] != 0)
		slen = (uint32_t)src[0];
	uint16_t lfam = (slen >= 2) ? dfly_af_to_linux(src[1]) : 0;
	if (g_chroot_mode && slen > 2 && src[1] == DFLY_AF_UNIX && src[2] == '/') {
		char hpath[128], spath[128];
		size_t plen = slen - 2;
		if (plen >= sizeof(hpath))
			plen = sizeof(hpath) - 1;
		k_memcpy(hpath, src + 2, plen);
		hpath[plen] = 0;
		if (strip_chroot_prefix(hpath, spath, sizeof(spath))) {
			size_t spl = k_strlen(spath) + 1;
			uint32_t out_total = (uint32_t)(2 + spl);
			uint32_t cplen = (out_total < dst_maxlen) ?
			    out_total : dst_maxlen;
			uint8_t *dst = (uint8_t *)dst_p;
			if (cplen >= 2) {
				k_memcpy(dst, &lfam, 2);
				if (cplen > 2)
					k_memcpy(dst + 2, spath, cplen - 2);
			} else if (cplen == 1) {
				dst[0] = (uint8_t)(lfam & 0xff);
			}
			*out_len = out_total;
			return;
		}
	}
	uint32_t cplen = (slen < dst_maxlen) ? slen : dst_maxlen;
	uint8_t *dst = (uint8_t *)dst_p;
	if (cplen >= 2) {
		k_memcpy(dst, &lfam, 2);
		if (cplen > 2)
			k_memcpy(dst + 2, src + 2, cplen - 2);
	} else if (cplen == 1) {
		dst[0] = (uint8_t)(lfam & 0xff);
	}
	*out_len = slen;
}

static int
linux_sockopt_to_dfly(int llevel, int lopt, int *dlevel, int *dopt)
{
	if (llevel == L_SOL_SOCKET) {
		*dlevel = DFLY_SOL_SOCKET;
		switch (lopt) {
		case L_SO_DEBUG:     *dopt = DFLY_SO_DEBUG; return 0;
		case L_SO_REUSEADDR: *dopt = DFLY_SO_REUSEADDR; return 0;
		case L_SO_TYPE:      *dopt = DFLY_SO_TYPE; return 0;
		case L_SO_ERROR:     *dopt = DFLY_SO_ERROR; return 0;
		case L_SO_DONTROUTE: *dopt = DFLY_SO_DONTROUTE; return 0;
		case L_SO_BROADCAST: *dopt = DFLY_SO_BROADCAST; return 0;
		case L_SO_SNDBUF:    *dopt = DFLY_SO_SNDBUF; return 0;
		case L_SO_RCVBUF:    *dopt = DFLY_SO_RCVBUF; return 0;
		case L_SO_KEEPALIVE: *dopt = DFLY_SO_KEEPALIVE; return 0;
		case L_SO_OOBINLINE: *dopt = DFLY_SO_OOBINLINE; return 0;
		case L_SO_LINGER:    *dopt = DFLY_SO_LINGER; return 0;
		case L_SO_REUSEPORT: *dopt = DFLY_SO_REUSEPORT; return 0;
		case L_SO_RCVLOWAT:  *dopt = DFLY_SO_RCVLOWAT; return 0;
		case L_SO_SNDLOWAT:  *dopt = DFLY_SO_SNDLOWAT; return 0;
		case L_SO_RCVTIMEO:
		case L_SO_RCVTIMEO_NEW: *dopt = DFLY_SO_RCVTIMEO; return 0;
		case L_SO_SNDTIMEO:
		case L_SO_SNDTIMEO_NEW: *dopt = DFLY_SO_SNDTIMEO; return 0;
		case L_SO_ACCEPTCONN:   *dopt = DFLY_SO_ACCEPTCONN; return 0;
		case L_SO_PASSCRED:     *dopt = DFLY_SO_PASSCRED; return 0;
		default: return -L_ENOPROTOOPT;
		}
	} else if (llevel == L_IPPROTO_TCP) {
		*dlevel = DFLY_IPPROTO_TCP;
		switch (lopt) {
		case L_TCP_NODELAY:   *dopt = DFLY_TCP_NODELAY; return 0;
		case L_TCP_MAXSEG:    *dopt = DFLY_TCP_MAXSEG; return 0;
		case L_TCP_CORK:      *dopt = DFLY_TCP_NOPUSH; return 0;
		case L_TCP_KEEPIDLE:  *dopt = DFLY_TCP_KEEPIDLE; return 0;
		case L_TCP_KEEPINTVL: *dopt = DFLY_TCP_KEEPINTVL; return 0;
		case L_TCP_KEEPCNT:   *dopt = DFLY_TCP_KEEPCNT; return 0;
		default: return -L_ENOPROTOOPT;
		}
	} else if (llevel == L_IPPROTO_IP) {
		*dlevel = DFLY_IPPROTO_IP;
		switch (lopt) {
		case L_IP_TOS:            *dopt = DFLY_IP_TOS; return 0;
		case L_IP_TTL:            *dopt = DFLY_IP_TTL; return 0;
		case L_IP_MULTICAST_TTL:  *dopt = DFLY_IP_MULTICAST_TTL; return 0;
		case L_IP_MULTICAST_LOOP: *dopt = DFLY_IP_MULTICAST_LOOP; return 0;
		default: return -L_ENOPROTOOPT;
		}
	} else if (llevel == L_IPPROTO_IPV6) {
		*dlevel = DFLY_IPPROTO_IPV6;
		switch (lopt) {
		case L_IPV6_V6ONLY: *dopt = DFLY_IPV6_V6ONLY; return 0;
		default: return -L_ENOPROTOOPT;
		}
	}
	return -L_ENOPROTOOPT;
}


/*
 * Userspace AF_NETLINK (NETLINK_ROUTE) emulation backed by DragonFly
 * sysctl(CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST, 0).
 */
#define L_AF_NETLINK		16
#define L_NETLINK_ROUTE		0
#define L_SOL_NETLINK		270
#define L_SOCK_DGRAM		2
#define L_SOCK_RAW		3

#define L_NLMSG_NOOP		1
#define L_NLMSG_ERROR		2
#define L_NLMSG_DONE		3

#define L_NLM_F_REQUEST		0x0001
#define L_NLM_F_MULTI		0x0002
#define L_NLM_F_ACK		0x0004

#define L_RTM_NEWLINK		16
#define L_RTM_GETLINK		18
#define L_RTM_NEWADDR		20
#define L_RTM_GETADDR		22
#define L_RTM_GETROUTE		26

#define L_IFLA_ADDRESS		1
#define L_IFLA_BROADCAST	2
#define L_IFLA_IFNAME		3
#define L_IFLA_MTU		4

#define L_IFA_ADDRESS		1
#define L_IFA_LOCAL		2
#define L_IFA_LABEL		3
#define L_IFA_BROADCAST		4

#define L_ARPHRD_ETHER		1
#define L_ARPHRD_LOOPBACK	772

#define L_IFF_UP		0x00001U
#define L_IFF_BROADCAST		0x00002U
#define L_IFF_LOOPBACK		0x00008U
#define L_IFF_POINTOPOINT	0x00010U
#define L_IFF_RUNNING		0x00040U
#define L_IFF_MULTICAST		0x01000U
#define L_IFF_LOWER_UP		0x10000U

#define L_IFA_F_PERMANENT	0x80
#define L_RT_SCOPE_UNIVERSE	0
#define L_RT_SCOPE_LINK		253
#define L_RT_SCOPE_HOST		254

#define DFLY_CTL_NET		4
#define DFLY_PF_ROUTE		17
#define DFLY_NET_RT_IFLIST	3
#define DFLY_RTM_NEWADDR	12
#define DFLY_RTM_IFINFO		14
#define DFLY_RTAX_NETMASK	2
#define DFLY_RTAX_IFA		5
#define DFLY_RTAX_BRD		7
#define DFLY_RTAX_MAX		8
#define DFLY_AF_LINK		18
#define DFLY_IFF_UP		0x0001
#define DFLY_IFF_BROADCAST	0x0002
#define DFLY_IFF_LOOPBACK	0x0008
#define DFLY_IFF_POINTOPOINT	0x0010
#define DFLY_IFF_RUNNING	0x0040
#define DFLY_IFF_MULTICAST	0x8000

struct linux_sockaddr_nl {
	uint16_t	nl_family;
	uint16_t	nl_pad;
	uint32_t	nl_pid;
	uint32_t	nl_groups;
};
_Static_assert(sizeof(struct linux_sockaddr_nl) == 12, "linux_sockaddr_nl size");

struct linux_nlmsghdr {
	uint32_t	nlmsg_len;
	uint16_t	nlmsg_type;
	uint16_t	nlmsg_flags;
	uint32_t	nlmsg_seq;
	uint32_t	nlmsg_pid;
};
_Static_assert(sizeof(struct linux_nlmsghdr) == 16, "linux_nlmsghdr size");

struct linux_nlmsgerr {
	int32_t			error;
	struct linux_nlmsghdr	msg;
};
_Static_assert(sizeof(struct linux_nlmsgerr) == 20, "linux_nlmsgerr size");

struct linux_ifinfomsg {
	uint8_t		ifi_family;
	uint8_t		__ifi_pad;
	uint16_t	ifi_type;
	int32_t		ifi_index;
	uint32_t	ifi_flags;
	uint32_t	ifi_change;
};
_Static_assert(sizeof(struct linux_ifinfomsg) == 16, "linux_ifinfomsg size");

struct linux_ifaddrmsg {
	uint8_t		ifa_family;
	uint8_t		ifa_prefixlen;
	uint8_t		ifa_flags;
	uint8_t		ifa_scope;
	uint32_t	ifa_index;
};
_Static_assert(sizeof(struct linux_ifaddrmsg) == 8, "linux_ifaddrmsg size");

struct linux_rtattr {
	uint16_t	rta_len;
	uint16_t	rta_type;
};
_Static_assert(sizeof(struct linux_rtattr) == 4, "linux_rtattr size");

/* DragonFly BSD x86_64 routing message layouts (verified against <net/route.h>) */
struct dfly_if_msghdr {
	uint16_t	ifm_msglen;
	uint8_t		ifm_version;
	uint8_t		ifm_type;
	uint16_t	ifm_index;
	uint16_t	ifm_pad0;
	int32_t		ifm_flags;
	int32_t		ifm_addrs;
	uint8_t		ifi_type;
	uint8_t		ifi_pad1[7];
	uint64_t	ifi_mtu;
	uint8_t		ifi_rest[144];
};
_Static_assert(sizeof(struct dfly_if_msghdr) == 176, "dfly_if_msghdr size");

struct dfly_ifa_msghdr {
	uint16_t	ifam_msglen;
	uint8_t		ifam_version;
	uint8_t		ifam_type;
	uint16_t	ifam_index;
	uint16_t	ifam_pad0;
	int32_t		ifam_flags;
	int32_t		ifam_addrs;
	int32_t		ifam_metric;
	int32_t		ifam_pad1;
};
_Static_assert(sizeof(struct dfly_ifa_msghdr) == 24, "dfly_ifa_msghdr size");

struct dfly_sockaddr_dl {
	uint8_t		sdl_len;
	uint8_t		sdl_family;
	uint16_t	sdl_index;
	uint8_t		sdl_type;
	uint8_t		sdl_nlen;
	uint8_t		sdl_alen;
	uint8_t		sdl_slen;
	uint8_t		sdl_data[46];
};

#define NL_ALIGN4(n)		(((size_t)(n) + 3ULL) & ~3ULL)
#define DFLY_RT_ROUNDUP(len)	((len) > 0 ? (((size_t)(len) + 7ULL) & ~7ULL) : 8ULL)
#define NL_MAX_SOCKETS		32
#define NL_RESP_CAP		(64 * 1024)
#define NL_MAX_IFACES		64

struct nl_entry {
	int		in_use;
	int		fd;
	int		proto;
	int		nonblock;
	uint32_t	pid;
	uint32_t	groups;
	uint8_t		*resp_buf;
	size_t		resp_cap;
	size_t		resp_len;
	size_t		resp_pos;
};

static struct nl_entry g_nl_sockets[NL_MAX_SOCKETS];
static volatile int g_nl_lock = 0;
static int g_nl_count = 0;

static void nl_lock(void) { while (__atomic_test_and_set(&g_nl_lock, __ATOMIC_ACQUIRE)) ; }
static void nl_unlock(void) { __atomic_clear(&g_nl_lock, __ATOMIC_RELEASE); }

static struct nl_entry *
nl_find_locked(int fd)
{
	for (int i = 0; i < NL_MAX_SOCKETS; i++) {
		if (g_nl_sockets[i].in_use && g_nl_sockets[i].fd == fd)
			return &g_nl_sockets[i];
	}
	return NULL;
}

static uint32_t
nl_alloc_pid_locked(struct nl_entry *nl)
{
	if (nl->pid != 0)
		return nl->pid;
	uint32_t base = (uint32_t)dfly_syscall0(DFLY_SYS_getpid);
	if (base == 0)
		base = 1;
	int collision = 0;
	for (int i = 0; i < NL_MAX_SOCKETS; i++) {
		if (g_nl_sockets[i].in_use && &g_nl_sockets[i] != nl &&
		    g_nl_sockets[i].pid == base) {
			collision = 1;
			break;
		}
	}
	if (!collision) {
		nl->pid = base;
	} else {
		uint32_t slot = (uint32_t)(nl - g_nl_sockets) + 1U;
		nl->pid = (base & 0x000fffffU) | (slot << 20);
	}
	return nl->pid;
}

static uint32_t
dfly_ifflags_to_linux(int32_t dflags)
{
	uint32_t lf = 0;
	if (dflags & DFLY_IFF_UP)          lf |= L_IFF_UP;
	if (dflags & DFLY_IFF_BROADCAST)   lf |= L_IFF_BROADCAST;
	if (dflags & DFLY_IFF_LOOPBACK)    lf |= L_IFF_LOOPBACK;
	if (dflags & DFLY_IFF_POINTOPOINT) lf |= L_IFF_POINTOPOINT;
	if (dflags & DFLY_IFF_RUNNING)     lf |= L_IFF_RUNNING | L_IFF_LOWER_UP;
	if (dflags & DFLY_IFF_MULTICAST)   lf |= L_IFF_MULTICAST;
	return lf;
}

static uint8_t
nl_mask_to_prefixlen(const uint8_t *bytes, size_t nbytes)
{
	uint8_t bits = 0;
	for (size_t i = 0; i < nbytes; i++) {
		uint8_t b = bytes[i];
		if (b == 0xff) {
			bits += 8;
		} else {
			while (b & 0x80) {
				bits++;
				b <<= 1;
			}
			break;
		}
	}
	return bits;
}

static int
nl_buf_append(struct nl_entry *nl, const void *data, size_t n)
{
	if (nl->resp_len + n > nl->resp_cap)
		return -1;
	if (n > 0)
		k_memcpy(nl->resp_buf + nl->resp_len, data, n);
	nl->resp_len += n;
	return 0;
}

static int
nl_buf_append_zero(struct nl_entry *nl, size_t n)
{
	if (nl->resp_len + n > nl->resp_cap)
		return -1;
	if (n > 0)
		k_bzero(nl->resp_buf + nl->resp_len, n);
	nl->resp_len += n;
	return 0;
}

static int
nl_append_rta(struct nl_entry *nl, uint16_t type, const void *payload,
    size_t plen)
{
	size_t rta_len = sizeof(struct linux_rtattr) + plen;
	size_t aligned = NL_ALIGN4(rta_len);
	if (nl->resp_len + aligned > nl->resp_cap)
		return -1;
	struct linux_rtattr rta;
	rta.rta_len = (uint16_t)rta_len;
	rta.rta_type = type;
	k_memcpy(nl->resp_buf + nl->resp_len, &rta, sizeof(rta));
	nl->resp_len += sizeof(rta);
	if (plen > 0) {
		k_memcpy(nl->resp_buf + nl->resp_len, payload, plen);
		nl->resp_len += plen;
	}
	if (aligned > rta_len)
		nl_buf_append_zero(nl, aligned - rta_len);
	return 0;
}

static void
nl_append_done(struct nl_entry *nl, uint32_t seq, uint32_t pid)
{
	struct linux_nlmsghdr hdr;
	int32_t err = 0;
	hdr.nlmsg_len = (uint32_t)(sizeof(hdr) + sizeof(err));
	hdr.nlmsg_type = L_NLMSG_DONE;
	hdr.nlmsg_flags = L_NLM_F_MULTI;
	hdr.nlmsg_seq = seq;
	hdr.nlmsg_pid = pid;
	if (nl->resp_len + sizeof(hdr) + sizeof(err) <= nl->resp_cap) {
		nl_buf_append(nl, &hdr, sizeof(hdr));
		nl_buf_append(nl, &err, sizeof(err));
	}
}

static void
nl_append_error(struct nl_entry *nl, const struct linux_nlmsghdr *req,
    int32_t errcode, uint32_t pid)
{
	struct linux_nlmsghdr hdr;
	struct linux_nlmsgerr body;
	hdr.nlmsg_len = (uint32_t)(sizeof(hdr) + sizeof(body));
	hdr.nlmsg_type = L_NLMSG_ERROR;
	hdr.nlmsg_flags = 0;
	hdr.nlmsg_seq = req->nlmsg_seq;
	hdr.nlmsg_pid = pid;
	body.error = errcode;
	body.msg = *req;
	if (nl->resp_len + sizeof(hdr) + sizeof(body) <= nl->resp_cap) {
		nl_buf_append(nl, &hdr, sizeof(hdr));
		nl_buf_append(nl, &body, sizeof(body));
	}
}

struct nl_ifcache_item {
	uint16_t	index;
	int32_t		flags;
	char		name[32];
};

static int
nl_fetch_iflist(uint8_t *stack_buf, size_t stack_cap, uint8_t **out_buf,
    size_t *out_len, size_t *out_mmap_cap)
{
	int32_t mib[6] = { DFLY_CTL_NET, DFLY_PF_ROUTE, 0, 0, DFLY_NET_RT_IFLIST, 0 };
	size_t need = 0;
	*out_buf = NULL;
	*out_len = 0;
	*out_mmap_cap = 0;

	int64_t r = dfly_syscall6(DFLY_SYS___sysctl, (uint64_t)(uintptr_t)mib,
	    6, 0, (uint64_t)(uintptr_t)&need, 0, 0);
	if (r < 0)
		return (int)bsd_neg_to_linux(r);
	if (need == 0)
		return 0;

	/* Add headroom in case an interface changes between size query and fetch */
	size_t alloc_len = need + 2048;
	uint8_t *buf = stack_buf;
	size_t cap = stack_cap;
	if (alloc_len > stack_cap) {
		size_t map_len = (alloc_len + 4095ULL) & ~4095ULL;
		int64_t mp = dfly_syscall7(DFLY_SYS_mmap, 0, map_len,
		    0x3 /* RW */, DFLY_MAP_PRIVATE | DFLY_MAP_ANON,
		    (uint64_t)-1, 0, 0);
		if (mp < 0)
			return (int)bsd_neg_to_linux(mp);
		buf = (uint8_t *)(uintptr_t)mp;
		cap = map_len;
		*out_mmap_cap = map_len;
	}

	size_t got = cap;
	r = dfly_syscall6(DFLY_SYS___sysctl, (uint64_t)(uintptr_t)mib, 6,
	    (uint64_t)(uintptr_t)buf, (uint64_t)(uintptr_t)&got, 0, 0);
	if (r < 0) {
		if (*out_mmap_cap > 0) {
			dfly_syscall2(DFLY_SYS_munmap,
			    (uint64_t)(uintptr_t)buf, *out_mmap_cap);
			*out_mmap_cap = 0;
		}
		return (int)bsd_neg_to_linux(r);
	}
	*out_buf = buf;
	*out_len = got;
	return 0;
}

static void
nl_build_getlink(struct nl_entry *nl, uint32_t seq, uint32_t pid,
    const uint8_t *rtbuf, size_t rtlen)
{
	size_t off = 0;
	while (off + sizeof(struct dfly_if_msghdr) <= rtlen) {
		struct dfly_if_msghdr ifm;
		k_memcpy(&ifm, rtbuf + off, sizeof(ifm));
		if (ifm.ifm_msglen < sizeof(uint32_t) ||
		    off + ifm.ifm_msglen > rtlen)
			break;
		if (ifm.ifm_type == DFLY_RTM_IFINFO &&
		    ifm.ifm_msglen >= sizeof(ifm) + 8) {
			const uint8_t *sdl_p = rtbuf + off + sizeof(ifm);
			size_t sdl_avail = ifm.ifm_msglen - sizeof(ifm);
			uint8_t sdl_fam = sdl_p[1];
			uint8_t sdl_nlen = sdl_p[5];
			uint8_t sdl_alen = sdl_p[6];
			if (sdl_fam == DFLY_AF_LINK &&
			    (size_t)(8 + sdl_nlen + sdl_alen) <= sdl_avail) {
				size_t msg_start = nl->resp_len;
				struct linux_nlmsghdr hdr;
				k_bzero(&hdr, sizeof(hdr));
				hdr.nlmsg_type = L_RTM_NEWLINK;
				hdr.nlmsg_flags = L_NLM_F_MULTI;
				hdr.nlmsg_seq = seq;
				hdr.nlmsg_pid = pid;

				struct linux_ifinfomsg ifi;
				k_bzero(&ifi, sizeof(ifi));
				ifi.ifi_family = L_AF_UNSPEC;
				ifi.ifi_type = (ifm.ifm_flags & DFLY_IFF_LOOPBACK) ?
				    L_ARPHRD_LOOPBACK : L_ARPHRD_ETHER;
				ifi.ifi_index = (int32_t)ifm.ifm_index;
				ifi.ifi_flags = dfly_ifflags_to_linux(ifm.ifm_flags);
				ifi.ifi_change = 0;

				int ok = 0;
				if (nl_buf_append(nl, &hdr, sizeof(hdr)) == 0 &&
				    nl_buf_append(nl, &ifi, sizeof(ifi)) == 0) {
					ok = 1;
					char name[32];
					size_t nlen = sdl_nlen;
					if (nlen >= sizeof(name))
						nlen = sizeof(name) - 1;
					k_memcpy(name, sdl_p + 8, nlen);
					name[nlen] = 0;
					if (nl_append_rta(nl, L_IFLA_IFNAME,
					    name, nlen + 1) < 0)
						ok = 0;

					uint32_t mtu = (ifm.ifi_mtu > 0 &&
					    ifm.ifi_mtu <= 0xffffffffULL) ?
					    (uint32_t)ifm.ifi_mtu : 1500U;
					if (ok && nl_append_rta(nl, L_IFLA_MTU,
					    &mtu, sizeof(mtu)) < 0)
						ok = 0;

					if (ok && sdl_alen > 0) {
						if (nl_append_rta(nl, L_IFLA_ADDRESS,
						    sdl_p + 8 + sdl_nlen,
						    sdl_alen) < 0)
							ok = 0;
					}
				}
				if (ok) {
					size_t mlen = nl->resp_len - msg_start;
					size_t aligned = NL_ALIGN4(mlen);
					if (aligned > mlen)
						nl_buf_append_zero(nl, aligned - mlen);
					uint32_t mlen32 = (uint32_t)mlen;
					k_memcpy(nl->resp_buf + msg_start,
					    &mlen32, sizeof(mlen32));
				} else {
					nl->resp_len = msg_start;
				}
			}
		}
		off += ifm.ifm_msglen;
	}
	nl_append_done(nl, seq, pid);
}

static void
nl_build_getaddr(struct nl_entry *nl, uint32_t seq, uint32_t pid,
    uint8_t req_fam, const uint8_t *rtbuf, size_t rtlen)
{
	struct nl_ifcache_item ifcache[NL_MAX_IFACES];
	int nif = 0;

	size_t off = 0;
	while (off + 4 <= rtlen) {
		uint16_t msglen = 0;
		k_memcpy(&msglen, rtbuf + off, 2);
		uint8_t mtype = rtbuf[off + 3];
		if (msglen < 4 || off + msglen > rtlen)
			break;

		if (mtype == DFLY_RTM_IFINFO &&
		    msglen >= sizeof(struct dfly_if_msghdr) + 8) {
			struct dfly_if_msghdr ifm;
			k_memcpy(&ifm, rtbuf + off, sizeof(ifm));
			const uint8_t *sdl_p = rtbuf + off + sizeof(ifm);
			size_t sdl_avail = msglen - sizeof(ifm);
			uint8_t sdl_fam = sdl_p[1];
			uint8_t sdl_nlen = sdl_p[5];
			if (sdl_fam == DFLY_AF_LINK &&
			    (size_t)(8 + sdl_nlen) <= sdl_avail &&
			    nif < NL_MAX_IFACES) {
				ifcache[nif].index = ifm.ifm_index;
				ifcache[nif].flags = ifm.ifm_flags;
				size_t nlen = sdl_nlen;
				if (nlen >= sizeof(ifcache[nif].name))
					nlen = sizeof(ifcache[nif].name) - 1;
				k_memcpy(ifcache[nif].name, sdl_p + 8, nlen);
				ifcache[nif].name[nlen] = 0;
				nif++;
			}
		} else if (mtype == DFLY_RTM_NEWADDR &&
		    msglen >= sizeof(struct dfly_ifa_msghdr)) {
			struct dfly_ifa_msghdr ifam;
			k_memcpy(&ifam, rtbuf + off, sizeof(ifam));

			const uint8_t *p = rtbuf + off + sizeof(ifam);
			const uint8_t *end = rtbuf + off + msglen;
			const uint8_t *sa_mask = NULL;
			const uint8_t *sa_ifa = NULL;
			const uint8_t *sa_brd = NULL;

			for (int bit = 0; bit < DFLY_RTAX_MAX && p + 2 <= end; bit++) {
				if (!(ifam.ifam_addrs & (1 << bit)))
					continue;
				uint8_t salen = p[0];
				size_t step = DFLY_RT_ROUNDUP(salen);
				if (p + step > end && p + salen > end)
					break;
				if (bit == DFLY_RTAX_NETMASK)
					sa_mask = p;
				else if (bit == DFLY_RTAX_IFA)
					sa_ifa = p;
				else if (bit == DFLY_RTAX_BRD)
					sa_brd = p;
				if (p + step > end)
					break;
				p += step;
			}

			if (sa_ifa == NULL) {
				off += msglen;
				continue;
			}
			uint8_t daf = sa_ifa[1];
			uint8_t ifa_salen = sa_ifa[0];

			const struct nl_ifcache_item *ic = NULL;
			for (int i = 0; i < nif; i++) {
				if (ifcache[i].index == ifam.ifam_index) {
					ic = &ifcache[i];
					break;
				}
			}

			if (daf == DFLY_AF_INET && ifa_salen >= 8 &&
			    (req_fam == L_AF_UNSPEC || req_fam == L_AF_INET)) {
				uint8_t ip4[4];
				k_memcpy(ip4, sa_ifa + 4, 4);

				uint8_t mask4[4];
				k_bzero(mask4, sizeof(mask4));
				uint8_t pfx = 32;
				if (sa_mask != NULL) {
					uint8_t mlen = sa_mask[0];
					if (mlen > 4) {
						size_t c = (size_t)mlen - 4;
						if (c > 4)
							c = 4;
						k_memcpy(mask4, sa_mask + 4, c);
					}
					pfx = nl_mask_to_prefixlen(mask4, 4);
				}

				uint8_t scope = L_RT_SCOPE_UNIVERSE;
				if (ip4[0] == 127 ||
				    (ic != NULL && (ic->flags & DFLY_IFF_LOOPBACK)))
					scope = L_RT_SCOPE_HOST;
				else if (ip4[0] == 169 && ip4[1] == 254)
					scope = L_RT_SCOPE_LINK;

				size_t msg_start = nl->resp_len;
				struct linux_nlmsghdr hdr;
				k_bzero(&hdr, sizeof(hdr));
				hdr.nlmsg_type = L_RTM_NEWADDR;
				hdr.nlmsg_flags = L_NLM_F_MULTI;
				hdr.nlmsg_seq = seq;
				hdr.nlmsg_pid = pid;

				struct linux_ifaddrmsg ifa;
				ifa.ifa_family = L_AF_INET;
				ifa.ifa_prefixlen = pfx;
				ifa.ifa_flags = L_IFA_F_PERMANENT;
				ifa.ifa_scope = scope;
				ifa.ifa_index = (uint32_t)ifam.ifam_index;

				int ok = 0;
				if (nl_buf_append(nl, &hdr, sizeof(hdr)) == 0 &&
				    nl_buf_append(nl, &ifa, sizeof(ifa)) == 0) {
					ok = 1;
					if (nl_append_rta(nl, L_IFA_ADDRESS, ip4, 4) < 0)
						ok = 0;
					if (ok && nl_append_rta(nl, L_IFA_LOCAL, ip4, 4) < 0)
						ok = 0;
					if (ok && sa_brd != NULL && sa_brd[0] >= 8 &&
					    sa_brd[1] == DFLY_AF_INET &&
					    (ic == NULL || !(ic->flags & DFLY_IFF_LOOPBACK))) {
						uint8_t brd4[4];
						k_memcpy(brd4, sa_brd + 4, 4);
						if ((brd4[0] | brd4[1] | brd4[2] | brd4[3]) != 0) {
							if (nl_append_rta(nl, L_IFA_BROADCAST,
							    brd4, 4) < 0)
								ok = 0;
						}
					}
					if (ok && ic != NULL && ic->name[0] != 0) {
						size_t nl_len = k_strlen(ic->name) + 1;
						if (nl_append_rta(nl, L_IFA_LABEL,
						    ic->name, nl_len) < 0)
							ok = 0;
					}
				}
				if (ok) {
					size_t mlen = nl->resp_len - msg_start;
					size_t aligned = NL_ALIGN4(mlen);
					if (aligned > mlen)
						nl_buf_append_zero(nl, aligned - mlen);
					uint32_t mlen32 = (uint32_t)mlen;
					k_memcpy(nl->resp_buf + msg_start,
					    &mlen32, sizeof(mlen32));
				} else {
					nl->resp_len = msg_start;
				}
			} else if (daf == DFLY_AF_INET6 && ifa_salen >= 24 &&
			    (req_fam == L_AF_UNSPEC || req_fam == L_AF_INET6)) {
				uint8_t ip6[16];
				k_memcpy(ip6, sa_ifa + 8, 16);
				/* Strip KAME BSD embedded scope ID from link-local / ll-multicast */
				if ((ip6[0] == 0xfe && (ip6[1] & 0xc0) == 0x80) ||
				    (ip6[0] == 0xff &&
				    ((ip6[1] & 0x0f) == 0x01 || (ip6[1] & 0x0f) == 0x02))) {
					ip6[2] = 0;
					ip6[3] = 0;
				}

				uint8_t mask6[16];
				k_bzero(mask6, sizeof(mask6));
				uint8_t pfx = 128;
				if (sa_mask != NULL) {
					uint8_t mlen = sa_mask[0];
					if (mlen > 8) {
						size_t c = (size_t)mlen - 8;
						if (c > 16)
							c = 16;
						k_memcpy(mask6, sa_mask + 8, c);
					}
					pfx = nl_mask_to_prefixlen(mask6, 16);
				}

				uint8_t scope = L_RT_SCOPE_UNIVERSE;
				int is_loop6 = 1;
				for (int i = 0; i < 15; i++) {
					if (ip6[i] != 0) {
						is_loop6 = 0;
						break;
					}
				}
				if (is_loop6 && ip6[15] == 1)
					scope = L_RT_SCOPE_HOST;
				else if (ip6[0] == 0xfe && (ip6[1] & 0xc0) == 0x80)
					scope = L_RT_SCOPE_LINK;

				size_t msg_start = nl->resp_len;
				struct linux_nlmsghdr hdr;
				k_bzero(&hdr, sizeof(hdr));
				hdr.nlmsg_type = L_RTM_NEWADDR;
				hdr.nlmsg_flags = L_NLM_F_MULTI;
				hdr.nlmsg_seq = seq;
				hdr.nlmsg_pid = pid;

				struct linux_ifaddrmsg ifa;
				ifa.ifa_family = L_AF_INET6;
				ifa.ifa_prefixlen = pfx;
				ifa.ifa_flags = L_IFA_F_PERMANENT;
				ifa.ifa_scope = scope;
				ifa.ifa_index = (uint32_t)ifam.ifam_index;

				int ok = 0;
				if (nl_buf_append(nl, &hdr, sizeof(hdr)) == 0 &&
				    nl_buf_append(nl, &ifa, sizeof(ifa)) == 0) {
					ok = 1;
					if (nl_append_rta(nl, L_IFA_ADDRESS, ip6, 16) < 0)
						ok = 0;
				}
				if (ok) {
					size_t mlen = nl->resp_len - msg_start;
					size_t aligned = NL_ALIGN4(mlen);
					if (aligned > mlen)
						nl_buf_append_zero(nl, aligned - mlen);
					uint32_t mlen32 = (uint32_t)mlen;
					k_memcpy(nl->resp_buf + msg_start,
					    &mlen32, sizeof(mlen32));
				} else {
					nl->resp_len = msg_start;
				}
			}
		}
		off += msglen;
	}
	nl_append_done(nl, seq, pid);
}

static int64_t
nl_process_request_locked(struct nl_entry *nl, const uint8_t *req_buf,
    size_t req_len)
{
	if (req_len < sizeof(struct linux_nlmsghdr))
		return -L_EINVAL;

	if (nl->resp_buf == NULL) {
		int64_t mp = dfly_syscall7(DFLY_SYS_mmap, 0, NL_RESP_CAP,
		    0x3 /* RW */, DFLY_MAP_PRIVATE | DFLY_MAP_ANON,
		    (uint64_t)-1, 0, 0);
		if (mp < 0)
			return bsd_neg_to_linux(mp);
		nl->resp_buf = (uint8_t *)(uintptr_t)mp;
		nl->resp_cap = NL_RESP_CAP;
	}

	uint32_t pid = nl_alloc_pid_locked(nl);
	nl->resp_len = 0;
	nl->resp_pos = 0;

	struct linux_nlmsghdr req;
	k_memcpy(&req, req_buf, sizeof(req));
	uint8_t req_fam = (req_len > sizeof(req)) ? req_buf[sizeof(req)] : 0;

	if (req.nlmsg_type == L_RTM_GETLINK || req.nlmsg_type == L_RTM_GETADDR) {
		uint8_t stack_rt[8192];
		uint8_t *rtbuf = NULL;
		size_t rtlen = 0;
		size_t mmap_cap = 0;
		int err = nl_fetch_iflist(stack_rt, sizeof(stack_rt),
		    &rtbuf, &rtlen, &mmap_cap);
		if (err < 0)
			return (int64_t)err;
		if (req.nlmsg_type == L_RTM_GETLINK)
			nl_build_getlink(nl, req.nlmsg_seq, pid, rtbuf, rtlen);
		else
			nl_build_getaddr(nl, req.nlmsg_seq, pid, req_fam,
			    rtbuf, rtlen);
		if (mmap_cap > 0 && rtbuf != NULL) {
			dfly_syscall2(DFLY_SYS_munmap,
			    (uint64_t)(uintptr_t)rtbuf, mmap_cap);
		}
	} else if (req.nlmsg_type == L_RTM_GETROUTE) {
		nl_append_done(nl, req.nlmsg_seq, pid);
	} else if (req.nlmsg_flags & L_NLM_F_ACK) {
		nl_append_error(nl, &req, -L_EOPNOTSUPP, pid);
	} else {
		nl_append_done(nl, req.nlmsg_seq, pid);
	}

	return (int64_t)req_len;
}

static int64_t
nl_recv_locked(struct nl_entry *nl, uint8_t *dst, size_t dst_len,
    uint64_t lflags, void *src_ptr, uint32_t *addrlen_ptr,
    int32_t *out_msg_flags)
{
	if (out_msg_flags != NULL)
		*out_msg_flags = 0;
	if (nl->resp_buf == NULL || nl->resp_pos >= nl->resp_len) {
		if (nl->nonblock || (lflags & L_MSG_DONTWAIT))
			return -L_EAGAIN;
		return 0;
	}

	size_t avail = nl->resp_len - nl->resp_pos;
	const uint8_t *base = nl->resp_buf + nl->resp_pos;

	/* Pack as many complete nlmsghdr messages as fit in dst_len */
	size_t pack = 0;
	size_t pos = 0;
	while (pos + sizeof(struct linux_nlmsghdr) <= avail) {
		struct linux_nlmsghdr h;
		k_memcpy(&h, base + pos, sizeof(h));
		size_t step = NL_ALIGN4(h.nlmsg_len);
		if (step < sizeof(struct linux_nlmsghdr) || pos + step > avail)
			break;
		if (pack + step > dst_len)
			break;
		pack += step;
		pos += step;
	}

	size_t full_chunk = pack;
	size_t copy_len = pack;
	int truncated = 0;
	if (pack == 0) {
		/* First message alone exceeds dst_len */
		struct linux_nlmsghdr h;
		if (avail >= sizeof(h)) {
			k_memcpy(&h, base, sizeof(h));
			full_chunk = NL_ALIGN4(h.nlmsg_len);
			if (full_chunk < sizeof(h) || full_chunk > avail)
				full_chunk = avail;
		} else {
			full_chunk = avail;
		}
		copy_len = (dst_len < full_chunk) ? dst_len : full_chunk;
		if (copy_len < full_chunk)
			truncated = 1;
	}

	if (copy_len > 0 && dst != NULL)
		k_memcpy(dst, base, copy_len);

	if (!(lflags & L_MSG_PEEK))
		nl->resp_pos += full_chunk;

	if (src_ptr != NULL && addrlen_ptr != NULL) {
		struct linux_sockaddr_nl kaddr;
		k_bzero(&kaddr, sizeof(kaddr));
		kaddr.nl_family = L_AF_NETLINK;
		uint32_t maxl = *addrlen_ptr;
		uint32_t cpl = (maxl < sizeof(kaddr)) ? maxl : (uint32_t)sizeof(kaddr);
		if (cpl > 0)
			k_memcpy(src_ptr, &kaddr, cpl);
		*addrlen_ptr = (uint32_t)sizeof(kaddr);
	}

	if (truncated && out_msg_flags != NULL)
		*out_msg_flags |= L_MSG_TRUNC;

	if (lflags & L_MSG_TRUNC)
		return (int64_t)full_chunk;
	return (int64_t)copy_len;
}

static int64_t
nl_socket_create(uint64_t ltype, uint64_t proto)
{
	uint64_t stype = ltype & 0xfULL;
	if (stype != L_SOCK_RAW && stype != L_SOCK_DGRAM)
		return -L_EPROTONOSUPPORT;
	if (proto != L_NETLINK_ROUTE)
		return -L_EPROTONOSUPPORT;

	uint64_t dflags = 0;
	if (ltype & L_SOCK_NONBLOCK)
		dflags |= DFLY_SOCK_NONBLOCK;
	if (ltype & L_SOCK_CLOEXEC)
		dflags |= DFLY_SOCK_CLOEXEC;

	int64_t fd = dfly_syscall3(DFLY_SYS_socket, DFLY_AF_UNIX,
	    2ULL /* SOCK_DGRAM */ | dflags, 0);
	if (fd < 0)
		return bsd_neg_to_linux(fd);

	nl_lock();
	struct nl_entry *slot = NULL;
	for (int i = 0; i < NL_MAX_SOCKETS; i++) {
		if (!g_nl_sockets[i].in_use) {
			slot = &g_nl_sockets[i];
			break;
		}
	}
	if (slot == NULL) {
		nl_unlock();
		dfly_syscall1(DFLY_SYS_close, (uint64_t)fd);
		return -L_EMFILE;
	}
	k_bzero(slot, sizeof(*slot));
	slot->in_use = 1;
	slot->fd = (int)fd;
	slot->proto = (int)proto;
	slot->nonblock = (ltype & L_SOCK_NONBLOCK) ? 1 : 0;
	__atomic_add_fetch(&g_nl_count, 1, __ATOMIC_RELEASE);
	nl_unlock();
	return fd;
}

void
nl_close_fd(int fd)
{
	if (__atomic_load_n(&g_nl_count, __ATOMIC_ACQUIRE) <= 0)
		return;
	uint8_t *buf = NULL;
	size_t cap = 0;
	nl_lock();
	struct nl_entry *nl = nl_find_locked(fd);
	if (nl != NULL) {
		buf = nl->resp_buf;
		cap = nl->resp_cap;
		nl->resp_buf = NULL;
		nl->resp_cap = 0;
		nl->in_use = 0;
		__atomic_sub_fetch(&g_nl_count, 1, __ATOMIC_RELEASE);
	}
	nl_unlock();
	if (buf != NULL && cap > 0)
		dfly_syscall2(DFLY_SYS_munmap, (uint64_t)(uintptr_t)buf, cap);
}

int
nl_try_read_fd(int fd, uint64_t buf, uint64_t count, int64_t *out_ret)
{
	if (__atomic_load_n(&g_nl_count, __ATOMIC_ACQUIRE) <= 0)
		return 0;
	nl_lock();
	struct nl_entry *nl = nl_find_locked(fd);
	if (nl == NULL) {
		nl_unlock();
		return 0;
	}
	if (buf == 0 && count > 0) {
		nl_unlock();
		*out_ret = -L_EFAULT;
		return 1;
	}
	*out_ret = nl_recv_locked(nl, (uint8_t *)(uintptr_t)buf,
	    (size_t)count, 0, NULL, NULL, NULL);
	nl_unlock();
	return 1;
}

int
nl_try_write_fd(int fd, uint64_t buf, uint64_t count, int64_t *out_ret)
{
	if (__atomic_load_n(&g_nl_count, __ATOMIC_ACQUIRE) <= 0)
		return 0;
	nl_lock();
	struct nl_entry *nl = nl_find_locked(fd);
	if (nl == NULL) {
		nl_unlock();
		return 0;
	}
	if (buf == 0 && count > 0) {
		nl_unlock();
		*out_ret = -L_EFAULT;
		return 1;
	}
	*out_ret = nl_process_request_locked(nl,
	    (const uint8_t *)(uintptr_t)buf, (size_t)count);
	nl_unlock();
	return 1;
}

int64_t
handle_socket(uint64_t domain, uint64_t ltype, uint64_t proto)
{
	if ((int)domain == L_AF_NETLINK)
		return nl_socket_create(ltype, proto);
	int daf = 0;
	int err = linux_af_to_dfly((int)domain, &daf);
	if (err < 0)
		return err;
	uint64_t dtype = linux_socktype_to_dfly(ltype);
	return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_socket,
	    (uint64_t)daf, dtype, proto));
}

int64_t
handle_socketpair(uint64_t domain, uint64_t ltype, uint64_t proto, uint64_t sv_ptr)
{
	if (sv_ptr == 0)
		return -L_EFAULT;
	int daf = 0;
	int err = linux_af_to_dfly((int)domain, &daf);
	if (err < 0)
		return err;
	uint64_t dtype = linux_socktype_to_dfly(ltype);
	return bsd_neg_to_linux(dfly_syscall4(DFLY_SYS_socketpair,
	    (uint64_t)daf, dtype, proto, sv_ptr));
}

int64_t
handle_bind_connect(uint64_t dfly_sys, uint64_t fd, uint64_t addr_ptr,
    uint64_t addrlen)
{
	if (__atomic_load_n(&g_nl_count, __ATOMIC_ACQUIRE) > 0) {
		nl_lock();
		struct nl_entry *nl = nl_find_locked((int)fd);
		if (nl != NULL) {
			if (addr_ptr == 0) {
				nl_unlock();
				return -L_EFAULT;
			}
			if (addrlen < sizeof(struct linux_sockaddr_nl)) {
				nl_unlock();
				return -L_EINVAL;
			}
			struct linux_sockaddr_nl sa;
			k_memcpy(&sa, (const void *)(uintptr_t)addr_ptr, sizeof(sa));
			if (sa.nl_family != L_AF_NETLINK) {
				nl_unlock();
				return -L_EAFNOSUPPORT;
			}
			if (dfly_sys == DFLY_SYS_bind) {
				if (sa.nl_pid != 0)
					nl->pid = sa.nl_pid;
				else
					nl_alloc_pid_locked(nl);
				nl->groups = sa.nl_groups;
			}
			nl_unlock();
			return 0;
		}
		nl_unlock();
	}
	uint8_t dbuf[128];
	uint32_t dlen = 0;
	int64_t err = linux_sockaddr_to_dfly((const void *)(uintptr_t)addr_ptr,
	    (uint32_t)addrlen, dbuf, &dlen, dfly_sys != DFLY_SYS_bind);
	if (err < 0)
		return err;
	return bsd_neg_to_linux(dfly_syscall3(dfly_sys, fd,
	    (uint64_t)(uintptr_t)dbuf, (uint64_t)dlen));
}

int64_t
handle_accept4(uint64_t fd, uint64_t addr_ptr, uint64_t addrlen_ptr,
    uint64_t lflags)
{
	uint64_t dflags = 0;
	if (lflags & L_SOCK_NONBLOCK)
		dflags |= DFLY_SOCK_NONBLOCK;
	if (lflags & L_SOCK_CLOEXEC)
		dflags |= DFLY_SOCK_CLOEXEC;
	if (addr_ptr == 0) {
		int64_t r = dflags ?
		    dfly_syscall4(DFLY_SYS_accept4, fd, 0, 0, dflags) :
		    dfly_syscall3(DFLY_SYS_accept, fd, 0, 0);
		return bsd_neg_to_linux(r);
	}
	if (addrlen_ptr == 0)
		return -L_EFAULT;
	uint32_t guest_maxlen = *(const uint32_t *)(uintptr_t)addrlen_ptr;
	uint8_t dbuf[128];
	k_bzero(dbuf, sizeof(dbuf));
	int32_t dlen = (int32_t)sizeof(dbuf);
	int64_t r = dflags ?
	    dfly_syscall4(DFLY_SYS_accept4, fd, (uint64_t)(uintptr_t)dbuf,
	        (uint64_t)(uintptr_t)&dlen, dflags) :
	    dfly_syscall3(DFLY_SYS_accept, fd, (uint64_t)(uintptr_t)dbuf,
	        (uint64_t)(uintptr_t)&dlen);
	if (r < 0)
		return bsd_neg_to_linux(r);
	uint32_t out_len = 0;
	dfly_sockaddr_to_linux(dbuf, (uint32_t)dlen,
	    (void *)(uintptr_t)addr_ptr, guest_maxlen, &out_len);
	*(uint32_t *)(uintptr_t)addrlen_ptr = out_len;
	return r;
}

int64_t
handle_sockname_peername(uint64_t dfly_sys, uint64_t fd, uint64_t addr_ptr,
    uint64_t addrlen_ptr)
{
	if (addr_ptr == 0 || addrlen_ptr == 0)
		return -L_EFAULT;
	if (__atomic_load_n(&g_nl_count, __ATOMIC_ACQUIRE) > 0) {
		nl_lock();
		struct nl_entry *nl = nl_find_locked((int)fd);
		if (nl != NULL) {
			struct linux_sockaddr_nl sa;
			k_bzero(&sa, sizeof(sa));
			sa.nl_family = L_AF_NETLINK;
			if (dfly_sys == DFLY_SYS_getsockname) {
				sa.nl_pid = nl_alloc_pid_locked(nl);
				sa.nl_groups = nl->groups;
			}
			uint32_t maxl = *(const uint32_t *)(uintptr_t)addrlen_ptr;
			uint32_t cpl = (maxl < sizeof(sa)) ? maxl : (uint32_t)sizeof(sa);
			if (cpl > 0)
				k_memcpy((void *)(uintptr_t)addr_ptr, &sa, cpl);
			*(uint32_t *)(uintptr_t)addrlen_ptr = (uint32_t)sizeof(sa);
			nl_unlock();
			return 0;
		}
		nl_unlock();
	}
	uint32_t guest_maxlen = *(const uint32_t *)(uintptr_t)addrlen_ptr;
	uint8_t dbuf[128];
	k_bzero(dbuf, sizeof(dbuf));
	int32_t dlen = (int32_t)sizeof(dbuf);
	int64_t r = dfly_syscall3(dfly_sys, fd, (uint64_t)(uintptr_t)dbuf,
	    (uint64_t)(uintptr_t)&dlen);
	if (r < 0)
		return bsd_neg_to_linux(r);
	uint32_t out_len = 0;
	dfly_sockaddr_to_linux(dbuf, (uint32_t)dlen,
	    (void *)(uintptr_t)addr_ptr, guest_maxlen, &out_len);
	*(uint32_t *)(uintptr_t)addrlen_ptr = out_len;
	return 0;
}

int64_t
handle_sendto(uint64_t fd, uint64_t buf, uint64_t len, uint64_t lflags,
    uint64_t dest_ptr, uint64_t addrlen)
{
	if (__atomic_load_n(&g_nl_count, __ATOMIC_ACQUIRE) > 0) {
		nl_lock();
		struct nl_entry *nl = nl_find_locked((int)fd);
		if (nl != NULL) {
			if (buf == 0 && len > 0) {
				nl_unlock();
				return -L_EFAULT;
			}
			int64_t nr = nl_process_request_locked(nl,
			    (const uint8_t *)(uintptr_t)buf, (size_t)len);
			nl_unlock();
			return nr;
		}
		nl_unlock();
	}
	uint64_t dflags = linux_msgflags_to_dfly(lflags);
	if (dest_ptr == 0) {
		return bsd_neg_to_linux(dfly_syscall6(DFLY_SYS_sendto, fd,
		    buf, len, dflags, 0, 0));
	}
	uint8_t dbuf[128];
	uint32_t dlen = 0;
	int64_t err = linux_sockaddr_to_dfly((const void *)(uintptr_t)dest_ptr,
	    (uint32_t)addrlen, dbuf, &dlen, 1);
	if (err < 0)
		return err;
	return bsd_neg_to_linux(dfly_syscall6(DFLY_SYS_sendto, fd, buf, len,
	    dflags, (uint64_t)(uintptr_t)dbuf, (uint64_t)dlen));
}

int64_t
handle_recvfrom(uint64_t fd, uint64_t buf, uint64_t len, uint64_t lflags,
    uint64_t src_ptr, uint64_t addrlen_ptr)
{
	if (__atomic_load_n(&g_nl_count, __ATOMIC_ACQUIRE) > 0) {
		nl_lock();
		struct nl_entry *nl = nl_find_locked((int)fd);
		if (nl != NULL) {
			if (buf == 0 && len > 0) {
				nl_unlock();
				return -L_EFAULT;
			}
			if (src_ptr != 0 && addrlen_ptr == 0) {
				nl_unlock();
				return -L_EFAULT;
			}
			int64_t nr = nl_recv_locked(nl,
			    (uint8_t *)(uintptr_t)buf, (size_t)len, lflags,
			    (void *)(uintptr_t)src_ptr,
			    (uint32_t *)(uintptr_t)addrlen_ptr, NULL);
			nl_unlock();
			return nr;
		}
		nl_unlock();
	}
	uint64_t dflags = linux_msgflags_to_dfly(lflags);
	if (src_ptr == 0) {
		return bsd_neg_to_linux(dfly_syscall6(DFLY_SYS_recvfrom, fd,
		    buf, len, dflags, 0, 0));
	}
	if (addrlen_ptr == 0)
		return -L_EFAULT;
	uint32_t guest_maxlen = *(const uint32_t *)(uintptr_t)addrlen_ptr;
	uint8_t dbuf[128];
	k_bzero(dbuf, sizeof(dbuf));
	int32_t dlen = (int32_t)sizeof(dbuf);
	int64_t r = dfly_syscall6(DFLY_SYS_recvfrom, fd, buf, len, dflags,
	    (uint64_t)(uintptr_t)dbuf, (uint64_t)(uintptr_t)&dlen);
	if (r < 0)
		return bsd_neg_to_linux(r);
	uint32_t out_len = 0;
	dfly_sockaddr_to_linux(dbuf, (uint32_t)dlen,
	    (void *)(uintptr_t)src_ptr, guest_maxlen, &out_len);
	*(uint32_t *)(uintptr_t)addrlen_ptr = out_len;
	return r;
}

int64_t
handle_setsockopt(uint64_t fd, uint64_t llevel, uint64_t lopt, uint64_t val,
    uint64_t optlen)
{
	if ((int)llevel == L_SOL_NETLINK &&
	    __atomic_load_n(&g_nl_count, __ATOMIC_ACQUIRE) > 0) {
		nl_lock();
		struct nl_entry *nl = nl_find_locked((int)fd);
		nl_unlock();
		if (nl != NULL)
			return 0;
	}
	if (((int)llevel == L_IPPROTO_IP && (int)lopt == L_IP_RECVERR) ||
	    ((int)llevel == L_IPPROTO_IPV6 && (int)lopt == L_IPV6_RECVERR))
		return 0;
	int dlevel = 0, dopt = 0;
	int err = linux_sockopt_to_dfly((int)llevel, (int)lopt, &dlevel, &dopt);
	if (err < 0)
		return err;
	return bsd_neg_to_linux(dfly_syscall5(DFLY_SYS_setsockopt, fd,
	    (uint64_t)dlevel, (uint64_t)dopt, val, optlen));
}

int64_t
handle_getsockopt(uint64_t fd, uint64_t llevel, uint64_t lopt, uint64_t val,
    uint64_t optlen_ptr)
{
	int dlevel = 0, dopt = 0;
	int err = linux_sockopt_to_dfly((int)llevel, (int)lopt, &dlevel, &dopt);
	if (err < 0)
		return err;
	int64_t r = dfly_syscall5(DFLY_SYS_getsockopt, fd,
	    (uint64_t)dlevel, (uint64_t)dopt, val, optlen_ptr);
	if (r < 0)
		return bsd_neg_to_linux(r);
	if ((int)llevel == L_SOL_SOCKET && (int)lopt == L_SO_ERROR &&
	    val != 0 && optlen_ptr != 0 &&
	    *(const uint32_t *)(uintptr_t)optlen_ptr >= 4) {
		int berr = *(const int *)(uintptr_t)val;
		int lerr = (berr > 0) ? (int)(-bsd_neg_to_linux(-(int64_t)berr)) : 0;
		*(int *)(uintptr_t)val = lerr;
	}
	return r;
}

int64_t
handle_sendmsg(uint64_t fd, uint64_t msg_ptr, uint64_t lflags)
{
	if (msg_ptr == 0)
		return -L_EFAULT;
	struct linux_msghdr lm;
	k_memcpy(&lm, (const void *)(uintptr_t)msg_ptr, sizeof(lm));
	if (lm.msg_iovlen > 1024)
		return -L_EINVAL;
	if (__atomic_load_n(&g_nl_count, __ATOMIC_ACQUIRE) > 0) {
		nl_lock();
		struct nl_entry *nl = nl_find_locked((int)fd);
		if (nl != NULL) {
			uint8_t reqbuf[2048];
			size_t total = 0;
			const struct linux_iovec *iov =
			    (const struct linux_iovec *)lm.msg_iov;
			for (uint64_t i = 0; i < lm.msg_iovlen; i++) {
				if (iov[i].iov_len == 0)
					continue;
				if (total + iov[i].iov_len > sizeof(reqbuf)) {
					nl_unlock();
					return -L_EINVAL;
				}
				k_memcpy(reqbuf + total, iov[i].iov_base,
				    (size_t)iov[i].iov_len);
				total += (size_t)iov[i].iov_len;
			}
			int64_t nr = nl_process_request_locked(nl, reqbuf, total);
			nl_unlock();
			return nr;
		}
		nl_unlock();
	}

	struct dfly_msghdr dm;
	k_bzero(&dm, sizeof(dm));
	uint8_t namebuf[128];
	if (lm.msg_name != NULL && lm.msg_namelen > 0) {
		uint32_t dlen = 0;
		int64_t err = linux_sockaddr_to_dfly(lm.msg_name,
		    lm.msg_namelen, namebuf, &dlen, 1);
		if (err < 0)
			return err;
		dm.msg_name = namebuf;
		dm.msg_namelen = dlen;
	}
	dm.msg_iov = lm.msg_iov;
	dm.msg_iovlen = (int32_t)lm.msg_iovlen;

	uint8_t cbuf[1024];
	uint8_t dcbuf[1536];
	if (lm.msg_control != NULL && lm.msg_controllen > 0) {
		if (lm.msg_controllen > sizeof(cbuf))
			return -L_EINVAL;
		k_memcpy(cbuf, lm.msg_control, (size_t)lm.msg_controllen);
		k_bzero(dcbuf, sizeof(dcbuf));
		size_t pos = 0;
		size_t dpos = 0;
		size_t tot = (size_t)lm.msg_controllen;
		while (pos + sizeof(struct linux_cmsghdr) <= tot) {
			struct linux_cmsghdr lc;
			k_memcpy(&lc, cbuf + pos, sizeof(lc));
			if (lc.cmsg_len < 16 || pos + lc.cmsg_len > tot)
				return -L_EINVAL;
			if (lc.cmsg_level == L_SOL_SOCKET &&
			    lc.cmsg_type == L_SCM_CREDENTIALS) {
				size_t out_len = 16 + sizeof(struct dfly_cmsgcred);
				size_t out_spc = (out_len + 7U) & ~7U;
				if (dpos + out_spc > sizeof(dcbuf))
					return -L_EINVAL;
				struct dfly_cmsghdr dc;
				dc.cmsg_len = (uint32_t)out_len;
				dc.cmsg_level = DFLY_SOL_SOCKET;
				dc.cmsg_type = DFLY_SCM_CREDS;
				k_memcpy(dcbuf + dpos, &dc, sizeof(dc));
				dpos += out_spc;
			} else {
				size_t out_len = (size_t)lc.cmsg_len;
				size_t out_spc = (out_len + 7U) & ~7U;
				if (dpos + out_spc > sizeof(dcbuf))
					return -L_EINVAL;
				struct dfly_cmsghdr dc;
				dc.cmsg_len = (uint32_t)lc.cmsg_len;
				dc.cmsg_level = (lc.cmsg_level == L_SOL_SOCKET) ?
				    DFLY_SOL_SOCKET : lc.cmsg_level;
				dc.cmsg_type = lc.cmsg_type;
				k_memcpy(dcbuf + dpos, &dc, sizeof(dc));
				if (out_len > 16) {
					k_memcpy(dcbuf + dpos + 16,
					    cbuf + pos + 16, out_len - 16);
				}
				dpos += out_spc;
			}
			pos += (size_t)((lc.cmsg_len + 7ULL) & ~7ULL);
		}
		dm.msg_control = dcbuf;
		dm.msg_controllen = (uint32_t)dpos;
	}

	return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_sendmsg, fd,
	    (uint64_t)(uintptr_t)&dm, linux_msgflags_to_dfly(lflags)));
}

int64_t
handle_sendmmsg(uint64_t fd, uint64_t msgvec_ptr, uint64_t vlen,
    uint64_t lflags)
{
	if (vlen == 0)
		return 0;
	if (msgvec_ptr == 0)
		return -L_EFAULT;
	if (vlen > 1024)
		vlen = 1024;

	struct linux_mmsghdr *vec =
	    (struct linux_mmsghdr *)(uintptr_t)msgvec_ptr;
	uint64_t sent = 0;
	for (uint64_t i = 0; i < vlen; i++) {
		int64_t r = handle_sendmsg(fd,
		    (uint64_t)(uintptr_t)&vec[i].msg_hdr, lflags);
		if (r < 0)
			return (sent > 0) ? (int64_t)sent : r;
		vec[i].msg_len = (uint32_t)r;
		sent++;
	}
	return (int64_t)sent;
}

int64_t
handle_recvmsg(uint64_t fd, uint64_t msg_ptr, uint64_t lflags)
{
	if (msg_ptr == 0)
		return -L_EFAULT;
	struct linux_msghdr lm;
	k_memcpy(&lm, (const void *)(uintptr_t)msg_ptr, sizeof(lm));
	if (lm.msg_iovlen > 1024)
		return -L_EINVAL;
	if (__atomic_load_n(&g_nl_count, __ATOMIC_ACQUIRE) > 0) {
		nl_lock();
		struct nl_entry *nl = nl_find_locked((int)fd);
		if (nl != NULL) {
			uint8_t *dst = NULL;
			size_t dst_len = 0;
			const struct linux_iovec *iov =
			    (const struct linux_iovec *)lm.msg_iov;
			if (lm.msg_iovlen == 1 && iov != NULL) {
				dst = (uint8_t *)iov[0].iov_base;
				dst_len = (size_t)iov[0].iov_len;
			} else if (lm.msg_iovlen > 1 && iov != NULL) {
				for (uint64_t i = 0; i < lm.msg_iovlen; i++)
					dst_len += (size_t)iov[i].iov_len;
			}
			int32_t mflags = 0;
			uint32_t namelen = lm.msg_namelen;
			int64_t nr;
			if (lm.msg_iovlen <= 1) {
				nr = nl_recv_locked(nl, dst, dst_len, lflags,
				    lm.msg_name,
				    lm.msg_name != NULL ? &namelen : NULL,
				    &mflags);
			} else {
				uint8_t tmp[8192];
				size_t cap = (dst_len < sizeof(tmp)) ? dst_len : sizeof(tmp);
				nr = nl_recv_locked(nl, tmp, cap, lflags,
				    lm.msg_name,
				    lm.msg_name != NULL ? &namelen : NULL,
				    &mflags);
				if (nr > 0) {
					size_t rem = (size_t)nr;
					if (rem > cap)
						rem = cap;
					size_t off = 0;
					for (uint64_t i = 0; i < lm.msg_iovlen && rem > 0; i++) {
						size_t c = (size_t)iov[i].iov_len;
						if (c > rem)
							c = rem;
						if (c > 0)
							k_memcpy(iov[i].iov_base, tmp + off, c);
						off += c;
						rem -= c;
					}
				}
			}
			nl_unlock();
			if (nr < 0)
				return nr;
			if (lm.msg_name != NULL)
				lm.msg_namelen = namelen;
			lm.msg_controllen = 0;
			lm.msg_flags = mflags;
			k_memcpy((void *)(uintptr_t)msg_ptr, &lm, sizeof(lm));
			return nr;
		}
		nl_unlock();
	}

	struct dfly_msghdr dm;
	k_bzero(&dm, sizeof(dm));
	uint8_t namebuf[128];
	uint32_t guest_namelen = lm.msg_namelen;
	if (lm.msg_name != NULL && lm.msg_namelen > 0) {
		k_bzero(namebuf, sizeof(namebuf));
		dm.msg_name = namebuf;
		dm.msg_namelen = sizeof(namebuf);
	}
	dm.msg_iov = lm.msg_iov;
	dm.msg_iovlen = (int32_t)lm.msg_iovlen;

	uint8_t cbuf[1024];
	uint64_t guest_ctrllen = lm.msg_controllen;
	if (lm.msg_control != NULL && lm.msg_controllen > 0) {
		k_bzero(cbuf, sizeof(cbuf));
		dm.msg_control = cbuf;
		dm.msg_controllen = (uint32_t)sizeof(cbuf);
	}

	int64_t r = dfly_syscall3(DFLY_SYS_recvmsg, fd,
	    (uint64_t)(uintptr_t)&dm, linux_msgflags_to_dfly(lflags));
	if (r < 0)
		return bsd_neg_to_linux(r);

	if (lm.msg_name != NULL && guest_namelen > 0) {
		uint32_t out_len = 0;
		dfly_sockaddr_to_linux(namebuf, dm.msg_namelen,
		    lm.msg_name, guest_namelen, &out_len);
		lm.msg_namelen = out_len;
	}
	uint32_t lflags_out = dfly_msgflags_to_linux((uint32_t)dm.msg_flags);
	if (lm.msg_control != NULL && guest_ctrllen > 0) {
		uint8_t lcbuf[1024];
		k_bzero(lcbuf, sizeof(lcbuf));
		size_t tot = (size_t)dm.msg_controllen;
		size_t pos = 0;
		size_t lpos = 0;
		while (pos + 16 <= tot) {
			struct dfly_cmsghdr dc;
			k_memcpy(&dc, cbuf + pos, sizeof(dc));
			if (dc.cmsg_len < 16 || pos + dc.cmsg_len > tot)
				break;
			if (dc.cmsg_level == DFLY_SOL_SOCKET &&
			    dc.cmsg_type == DFLY_SCM_CREDS &&
			    dc.cmsg_len >= 16 + 16) {
				struct dfly_cmsgcred cr;
				k_bzero(&cr, sizeof(cr));
				size_t copy_cr = (dc.cmsg_len - 16 < sizeof(cr)) ?
				    (dc.cmsg_len - 16) : sizeof(cr);
				k_memcpy(&cr, cbuf + pos + 16, copy_cr);
				struct linux_ucred lu;
				lu.pid = cr.cmcred_pid;
				lu.uid = (g_fake_root && cr.cmcred_euid == g_host_uid) ?
				    0 : cr.cmcred_euid;
				lu.gid = (g_fake_root && cr.cmcred_gid == g_host_gid) ?
				    0 : cr.cmcred_gid;
				size_t out_len = 16 + sizeof(lu);
				size_t out_spc = (out_len + 7U) & ~7U;
				if (lpos + out_spc > sizeof(lcbuf))
					break;
				struct linux_cmsghdr lc;
				lc.cmsg_len = (uint64_t)out_len;
				lc.cmsg_level = L_SOL_SOCKET;
				lc.cmsg_type = L_SCM_CREDENTIALS;
				k_memcpy(lcbuf + lpos, &lc, sizeof(lc));
				k_memcpy(lcbuf + lpos + 16, &lu, sizeof(lu));
				lpos += out_spc;
			} else {
				size_t out_len = (size_t)dc.cmsg_len;
				size_t out_spc = (out_len + 7U) & ~7U;
				if (lpos + out_spc > sizeof(lcbuf))
					break;
				struct linux_cmsghdr lc;
				lc.cmsg_len = (uint64_t)dc.cmsg_len;
				lc.cmsg_level = (dc.cmsg_level == DFLY_SOL_SOCKET) ?
				    L_SOL_SOCKET : dc.cmsg_level;
				lc.cmsg_type = dc.cmsg_type;
				k_memcpy(lcbuf + lpos, &lc, sizeof(lc));
				if (out_len > 16) {
					k_memcpy(lcbuf + lpos + 16,
					    cbuf + pos + 16, out_len - 16);
				}
				lpos += out_spc;
			}
			pos += (size_t)((dc.cmsg_len + 7U) & ~7U);
		}
		if (lpos > guest_ctrllen)
			lflags_out |= L_MSG_CTRUNC;
		size_t out_tot = (lpos > guest_ctrllen) ?
		    (size_t)guest_ctrllen : lpos;
		if (out_tot > 0)
			k_memcpy(lm.msg_control, lcbuf, out_tot);
		lm.msg_controllen = (uint64_t)out_tot;
	} else {
		lm.msg_controllen = 0;
	}
	lm.msg_flags = (int32_t)lflags_out;
	k_memcpy((void *)(uintptr_t)msg_ptr, &lm, sizeof(lm));
	return r;
}

int64_t
handle_recvmmsg(uint64_t fd, uint64_t msgvec_ptr, uint64_t vlen,
    uint64_t lflags, uint64_t ts_ptr)
{
	if (vlen == 0)
		return 0;
	if (msgvec_ptr == 0)
		return -L_EFAULT;
	if (vlen > 1024)
		vlen = 1024;

	int64_t timeout_ms = -1;
	if (ts_ptr != 0) {
		struct linux_timespec ts;
		k_memcpy(&ts, (const void *)(uintptr_t)ts_ptr, sizeof(ts));
		if (ts.tv_sec < 0 || ts.tv_nsec < 0 ||
		    ts.tv_nsec >= 1000000000LL)
			return -L_EINVAL;
		timeout_ms = ts.tv_sec * 1000LL +
		    (ts.tv_nsec + 999999LL) / 1000000LL;
		if (timeout_ms > 0x7fffffffLL)
			timeout_ms = 0x7fffffffLL;
	}

	if (!(lflags & L_MSG_DONTWAIT) && timeout_ms >= 0) {
		struct dfly_pollfd pfd;
		pfd.fd = (int32_t)fd;
		pfd.events = DFLY_POLLIN;
		pfd.revents = 0;
		int64_t pr = handle_poll((uint64_t)(uintptr_t)&pfd, 1,
		    (uint64_t)timeout_ms);
		if (pr <= 0)
			return pr;
	}

	struct linux_mmsghdr *vec =
	    (struct linux_mmsghdr *)(uintptr_t)msgvec_ptr;
	uint64_t base_flags = lflags & ~(uint64_t)L_MSG_WAITFORONE;
	uint64_t recvd = 0;
	for (uint64_t i = 0; i < vlen; i++) {
		uint64_t mf = base_flags | ((i > 0) ? L_MSG_DONTWAIT : 0);
		int64_t r = handle_recvmsg(fd,
		    (uint64_t)(uintptr_t)&vec[i].msg_hdr, mf);
		if (r < 0)
			return (recvd > 0) ? (int64_t)recvd : r;
		vec[i].msg_len = (uint32_t)r;
		recvd++;
	}
	return (int64_t)recvd;
}

int
net_list_ifaces(struct compat_net_iface *out, int max_out)
{
	if (out == NULL || max_out <= 0)
		return 0;
	uint8_t sbuf[4096];
	uint8_t *rtbuf = NULL;
	size_t rtlen = 0, mmap_cap = 0;
	if (nl_fetch_iflist(sbuf, sizeof(sbuf), &rtbuf, &rtlen, &mmap_cap) != 0)
		return 0;
	int count = 0;
	size_t off = 0;
	while (off + sizeof(struct dfly_if_msghdr) <= rtlen && count < max_out) {
		struct dfly_if_msghdr ifm;
		k_memcpy(&ifm, rtbuf + off, sizeof(ifm));
		if (ifm.ifm_msglen < sizeof(uint32_t) ||
		    off + ifm.ifm_msglen > rtlen)
			break;
		if (ifm.ifm_type == DFLY_RTM_IFINFO &&
		    ifm.ifm_msglen >= sizeof(ifm) + 8) {
			const uint8_t *sdl_p = rtbuf + off + sizeof(ifm);
			size_t sdl_avail = ifm.ifm_msglen - sizeof(ifm);
			uint8_t sdl_fam = sdl_p[1];
			uint8_t sdl_nlen = sdl_p[5];
			uint8_t sdl_alen = sdl_p[6];
			if (sdl_fam == DFLY_AF_LINK &&
			    (size_t)(8 + sdl_nlen + sdl_alen) <= sdl_avail &&
			    sdl_nlen > 0) {
				struct compat_net_iface *ifc = &out[count];
				k_bzero(ifc, sizeof(*ifc));
				size_t nlen = sdl_nlen;
				if (nlen >= sizeof(ifc->name))
					nlen = sizeof(ifc->name) - 1;
				k_memcpy(ifc->name, sdl_p + 8, nlen);
				ifc->name[nlen] = 0;
				ifc->index = (uint32_t)ifm.ifm_index;
				ifc->flags = dfly_ifflags_to_linux(ifm.ifm_flags);
				ifc->mtu = (ifm.ifi_mtu > 0 &&
				    ifm.ifi_mtu <= 0xffffffffULL) ?
				    (uint32_t)ifm.ifi_mtu : 1500U;
				ifc->type = (ifm.ifm_flags & DFLY_IFF_LOOPBACK) ?
				    L_ARPHRD_LOOPBACK : L_ARPHRD_ETHER;
				uint8_t alen = (sdl_alen > 8) ? 8 : sdl_alen;
				ifc->addr_len = alen;
				if (alen > 0)
					k_memcpy(ifc->addr,
					    sdl_p + 8 + sdl_nlen, alen);
				count++;
			}
		}
		off += ifm.ifm_msglen;
	}
	if (mmap_cap > 0)
		dfly_syscall2(DFLY_SYS_munmap,
		    (uint64_t)(uintptr_t)rtbuf, mmap_cap);
	return count;
}

void
nl_reset_lock_after_fork(void)
{
	g_nl_lock = 0;
}
