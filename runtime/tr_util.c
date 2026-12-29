#include "translator.h"

uint64_t g_brk_base = 0;
uint64_t g_brk_cur = 0;
uint64_t g_brk_limit = 0;
int g_trace_syscalls = 0;
char g_guest_exe_path[512];
char g_guest_cmdline[2048];
size_t g_guest_cmdline_len = 0;
char g_loader_path[512];
char g_linux_root[512];
int g_chroot_mode = 0;
int g_fake_root = 0;
uint32_t g_host_uid = 0;
uint32_t g_host_gid = 0;
uint32_t g_fake_ruid = 0, g_fake_euid = 0, g_fake_suid = 0;
uint32_t g_fake_rgid = 0, g_fake_egid = 0, g_fake_sgid = 0;
uint32_t g_fake_groups[32];
int g_fake_ngroups = -1;
uint64_t g_excl_lo = 0;
uint64_t g_excl_hi = 0;
uint64_t g_vdso_base = 0;
uint64_t g_vdso_size = 0;
uint64_t g_stack_lo = 0;
uint64_t g_stack_hi = 0;
static volatile int g_brk_lock = 0;

void
k_bzero(void *dst, size_t n)
{
	uint8_t *p = (uint8_t *)dst;
	while (n--)
		*p++ = 0;
}

void
k_memcpy(void *dst, const void *src, size_t n)
{
	uint8_t *d = (uint8_t *)dst;
	const uint8_t *s = (const uint8_t *)src;
	while (n--)
		*d++ = *s++;
}

size_t
k_strlen(const char *s)
{
	size_t n = 0;
	while (s[n] != 0)
		n++;
	return n;
}

int
k_streq(const char *a, const char *b)
{
	while (*a != 0 && *a == *b) {
		a++;
		b++;
	}
	return (*a == 0 && *b == 0);
}

void
k_strlcpy(char *dst, const char *src, size_t sz)
{
	size_t i = 0;
	if (sz == 0)
		return;
	while (i + 1 < sz && src[i] != 0) {
		dst[i] = src[i];
		i++;
	}
	dst[i] = 0;
}

void
fb_ch(struct fmt_buf *fb, char c)
{
	if (fb->len + 1 < sizeof(fb->buf))
		fb->buf[fb->len++] = c;
}

void
fb_str(struct fmt_buf *fb, const char *s)
{
	while (*s != 0 && fb->len + 1 < sizeof(fb->buf))
		fb->buf[fb->len++] = *s++;
}

void
fb_u64(struct fmt_buf *fb, uint64_t v)
{
	char tmp[24];
	int i = 0;
	if (v == 0) {
		fb_ch(fb, '0');
		return;
	}
	while (v > 0 && i < 24) {
		tmp[i++] = (char)('0' + (v % 10));
		v /= 10;
	}
	while (i > 0)
		fb_ch(fb, tmp[--i]);
}

void
fb_i64(struct fmt_buf *fb, int64_t v)
{
	if (v < 0) {
		fb_ch(fb, '-');
		fb_u64(fb, (uint64_t)(-(v + 1)) + 1ULL);
	} else {
		fb_u64(fb, (uint64_t)v);
	}
}

void
fb_hex(struct fmt_buf *fb, uint64_t v)
{
	char tmp[20];
	int i = 0;
	fb_ch(fb, '0');
	fb_ch(fb, 'x');
	if (v == 0) {
		fb_ch(fb, '0');
		return;
	}
	while (v > 0 && i < 20) {
		int d = (int)(v & 0xf);
		tmp[i++] = (char)(d < 10 ? ('0' + d) : ('a' + d - 10));
		v >>= 4;
	}
	while (i > 0)
		fb_ch(fb, tmp[--i]);
}

void
fb_flush(int fd, struct fmt_buf *fb)
{
	dfly_syscall3(DFLY_SYS_write, (uint64_t)fd,
	    (uint64_t)(uintptr_t)fb->buf, fb->len);
}

int64_t
bsd_neg_to_linux(int64_t ret)
{
	if (ret >= 0)
		return ret;
	int64_t e = -ret;
	switch (e) {
	case 11: return -35;		/* BSD EDEADLK -> Linux EDEADLK */
	case 35: return -L_EAGAIN;	/* BSD EAGAIN -> Linux EAGAIN */
	case 36: return -L_EINPROGRESS;
	case 37: return -L_EALREADY;
	case 38: return -L_ENOTSOCK;
	case 39: return -L_EDESTADDRREQ;
	case 40: return -L_EMSGSIZE;
	case 41: return -L_EPROTOTYPE;
	case 42: return -L_ENOPROTOOPT;
	case 43: return -L_EPROTONOSUPPORT;
	case 45: return -L_EOPNOTSUPP;
	case 47: return -L_EAFNOSUPPORT;
	case 48: return -L_EADDRINUSE;
	case 49: return -L_EADDRNOTAVAIL;
	case 50: return -L_ENETDOWN;
	case 51: return -L_ENETUNREACH;
	case 53: return -103;		/* ECONNABORTED */
	case 54: return -104;		/* ECONNRESET */
	case 55: return -L_ENOBUFS;
	case 56: return -L_EISCONN;
	case 57: return -L_ENOTCONN;
	case 58: return -L_ESHUTDOWN;
	case 60: return -L_ETIMEDOUT;
	case 61: return -111;		/* ECONNREFUSED */
	case 62: return -L_ELOOP;
	case 63: return -36;		/* ENAMETOOLONG */
	case 65: return -L_EHOSTUNREACH;
	case 66: return -L_ENOTEMPTY;
	case 78: return -L_ENOSYS;
	case 82: return -43;		/* BSD EIDRM -> Linux EIDRM */
	case 83: return -42;		/* BSD ENOMSG -> Linux ENOMSG */
	case 84: return -75;		/* EOVERFLOW */
	default: return -e;
	}
}

int
linux_sig_to_dfly(int lsig)
{
	if (lsig == 0)
		return 0;
	if (lsig < 0 || lsig > 31)
		return -1;
	switch (lsig) {
	case 7:  return 10;	/* SIGBUS */
	case 10: return 30;	/* SIGUSR1 */
	case 12: return 31;	/* SIGUSR2 */
	case 16: return -1;	/* SIGSTKFLT (unused on DragonFly) */
	case 17: return 20;	/* SIGCHLD */
	case 18: return 19;	/* SIGCONT */
	case 19: return 17;	/* SIGSTOP */
	case 20: return 18;	/* SIGTSTP */
	case 23: return 16;	/* SIGURG */
	case 29: return 23;	/* SIGIO */
	case 30: return -1;	/* SIGPWR (unused on DragonFly) */
	case 31: return 12;	/* SIGSYS */
	default: return lsig;
	}
}

int
dfly_sig_to_linux(int dsig)
{
	switch (dsig) {
	case 7:  return -1;	/* SIGEMT */
	case 10: return 7;	/* SIGBUS */
	case 12: return 31;	/* SIGSYS */
	case 16: return 23;	/* SIGURG */
	case 17: return 19;	/* SIGSTOP */
	case 18: return 20;	/* SIGTSTP */
	case 19: return 18;	/* SIGCONT */
	case 20: return 17;	/* SIGCHLD */
	case 23: return 29;	/* SIGIO */
	case 29: return -1;	/* SIGINFO */
	case 30: return 10;	/* SIGUSR1 */
	case 31: return 12;	/* SIGUSR2 */
	default: return (dsig >= 1 && dsig <= 31) ? dsig : -1;
	}
}

int
k_memmem(const uint8_t *hay, size_t hlen, const char *needle, size_t nlen)
{
	if (nlen == 0 || hlen < nlen)
		return 0;
	for (size_t i = 0; i <= hlen - nlen; i++) {
		size_t j = 0;
		while (j < nlen && hay[i + j] == (uint8_t)needle[j])
			j++;
		if (j == nlen)
			return 1;
	}
	return 0;
}

uint64_t
trans_dirfd(int64_t dfd)
{
	if ((int32_t)dfd == L_AT_FDCWD)
		return (uint64_t)DFLY_AT_FDCWD;
	return (uint64_t)(int32_t)dfd;
}

uint64_t
linux_oflags_to_dfly(uint64_t lflags)
{
	uint64_t d = lflags & L_O_ACCMODE;
	if (lflags & L_O_CREAT) d |= DFLY_O_CREAT;
	if (lflags & L_O_EXCL) d |= DFLY_O_EXCL;
	if (lflags & L_O_NOCTTY) d |= DFLY_O_NOCTTY;
	if (lflags & L_O_TRUNC) d |= DFLY_O_TRUNC;
	if (lflags & L_O_APPEND) d |= DFLY_O_APPEND;
	if (lflags & L_O_NONBLOCK) d |= DFLY_O_NONBLOCK;
	if (lflags & (L_O_DSYNC | L_O_SYNC)) d |= DFLY_O_SYNC;
	if (lflags & L_O_DIRECT) d |= DFLY_O_DIRECT;
	if (lflags & L_O_DIRECTORY) d |= DFLY_O_DIRECTORY;
	if (lflags & L_O_NOFOLLOW) d |= DFLY_O_NOFOLLOW;
	if (lflags & L_O_CLOEXEC) d |= DFLY_O_CLOEXEC;
	return d;
}

uint64_t
dfly_oflags_to_linux(uint64_t dflags)
{
	uint64_t l = dflags & DFLY_O_ACCMODE;
	if (dflags & DFLY_O_NONBLOCK) l |= L_O_NONBLOCK;
	if (dflags & DFLY_O_APPEND) l |= L_O_APPEND;
	if (dflags & DFLY_O_SYNC) l |= L_O_SYNC;
	if (dflags & DFLY_O_NOFOLLOW) l |= L_O_NOFOLLOW;
	if (dflags & DFLY_O_CREAT) l |= L_O_CREAT;
	if (dflags & DFLY_O_TRUNC) l |= L_O_TRUNC;
	if (dflags & DFLY_O_EXCL) l |= L_O_EXCL;
	if (dflags & DFLY_O_NOCTTY) l |= L_O_NOCTTY;
	if (dflags & DFLY_O_DIRECT) l |= L_O_DIRECT;
	if (dflags & DFLY_O_CLOEXEC) l |= L_O_CLOEXEC;
	if (dflags & DFLY_O_DIRECTORY) l |= L_O_DIRECTORY;
	return l;
}

void
dfly_stat_to_linux(const struct dfly_stat *ds, struct linux_stat *ls)
{
	k_bzero(ls, sizeof(*ls));
	ls->st_dev = (uint64_t)ds->st_dev;
	ls->st_ino = ds->st_ino;
	ls->st_nlink = (uint64_t)ds->st_nlink;
	ls->st_mode = (uint32_t)ds->st_mode;
	ls->st_uid = (g_fake_root && ds->st_uid == g_host_uid) ? 0 : ds->st_uid;
	ls->st_gid = (g_fake_root && ds->st_gid == g_host_gid) ? 0 : ds->st_gid;
	ls->st_rdev = (uint64_t)ds->st_rdev;
	if ((ds->st_mode & 0170000) == 0020000 &&
	    ((ds->st_rdev >> 8) & 0xffU) == 34U) {
		/* Map DragonFly DRM char device major 34 -> Linux major 226 */
		ls->st_rdev = (226ULL << 8) | (uint64_t)(ds->st_rdev & 0xffU);
	}
	ls->st_size = ds->st_size;
	ls->st_blksize = ds->st_blksize;
	ls->st_blocks = ds->st_blocks;
	ls->st_atime = ds->st_atim_sec;
	ls->st_atime_nsec = ds->st_atim_nsec;
	ls->st_mtime = ds->st_mtim_sec;
	ls->st_mtime_nsec = ds->st_mtim_nsec;
	ls->st_ctime = ds->st_ctim_sec;
	ls->st_ctime_nsec = ds->st_ctim_nsec;
}

int64_t
handle_uname(uint64_t buf_ptr)
{
	struct linux_utsname *u = (struct linux_utsname *)(uintptr_t)buf_ptr;
	if (u == NULL)
		return -L_EFAULT;
	k_bzero(u, sizeof(*u));
	k_strlcpy(u->sysname, "Linux", sizeof(u->sysname));
	k_strlcpy(u->nodename, "compat-linux", sizeof(u->nodename));
	k_strlcpy(u->release, "6.18.0-compat-linux", sizeof(u->release));
	k_strlcpy(u->version, "#1 SMP DragonFly-Compat", sizeof(u->version));
	k_strlcpy(u->machine, "x86_64", sizeof(u->machine));
	k_strlcpy(u->domainname, "(none)", sizeof(u->domainname));
	return 0;
}

struct shared_mmap_entry {
	int		in_use;
	int		fd;
	uint64_t	addr;
	uint64_t	len;
	uint64_t	prot;
	uint64_t	dflags;
	uint64_t	off;
};

#define SHARED_MMAP_MAX 64
static struct shared_mmap_entry g_shared_mmaps[SHARED_MMAP_MAX];
static volatile int g_shm_lock = 0;
static int g_shm_count = 0;

static void
shm_lock(void)
{
	while (__atomic_test_and_set(&g_shm_lock, __ATOMIC_ACQUIRE))
		;
}

static void
shm_unlock(void)
{
	__atomic_clear(&g_shm_lock, __ATOMIC_RELEASE);
}

int g_sud_per_lwp_stack = 0;

int64_t
handle_mmap(uint64_t addr, uint64_t len, uint64_t prot, uint64_t lflags,
    int64_t fd, uint64_t off)
{
	uint64_t dflags = 0;
	if (!(lflags & (L_MAP_FIXED | L_MAP_FIXED_NOREPLACE)) &&
	    addr >= 0x7000000000ULL) {
		addr = 0;
	}
	if (lflags & L_MAP_SHARED)
		dflags |= DFLY_MAP_SHARED;
	if (lflags & L_MAP_PRIVATE)
		dflags |= DFLY_MAP_PRIVATE;
	if (lflags & L_MAP_FIXED_NOREPLACE) {
		if ((addr & 4095ULL) != 0)
			return -L_EINVAL;
		if (addr == 0)
			return -L_EEXIST;
		dflags |= DFLY_MAP_TRYFIXED;
	} else if (lflags & L_MAP_FIXED) {
		dflags |= DFLY_MAP_FIXED;
	}
	if (lflags & L_MAP_ANONYMOUS) {
		dflags |= DFLY_MAP_ANON;
		fd = -1;
	}

	if (prot & 0x6ULL) /* x86_64 Linux: PROT_WRITE/PROT_EXEC imply PROT_READ */
		prot |= 0x1ULL;

	int64_t r = dfly_syscall7(DFLY_SYS_mmap, addr, len, prot, dflags,
	    (uint64_t)fd, 0, off);
	if (lflags & L_MAP_FIXED_NOREPLACE) {
		if (r == -12) /* DragonFly ENOMEM (KERN_NO_SPACE) */
			return -L_EEXIST;
		if (r >= 0 && (uint64_t)r != addr) {
			dfly_syscall2(DFLY_SYS_munmap, (uint64_t)r, len);
			return -L_EEXIST;
		}
	}
	if (r >= 0 && (lflags & L_MAP_SHARED) && !(lflags & L_MAP_ANONYMOUS) &&
	    fd >= 0) {
		uint64_t pg_len = (len + 4095ULL) & ~4095ULL;
		shm_lock();
		for (int i = 0; i < SHARED_MMAP_MAX; i++) {
			if (!g_shared_mmaps[i].in_use) {
				g_shared_mmaps[i].in_use = 1;
				g_shared_mmaps[i].fd = (int)fd;
				g_shared_mmaps[i].addr = (uint64_t)r;
				g_shared_mmaps[i].len = pg_len;
				g_shared_mmaps[i].prot = prot;
				g_shared_mmaps[i].dflags = dflags & ~(uint64_t)DFLY_MAP_FIXED;
				g_shared_mmaps[i].off = off;
				__atomic_add_fetch(&g_shm_count, 1, __ATOMIC_RELEASE);
				break;
			}
		}
		shm_unlock();
	}
	return bsd_neg_to_linux(r);
}

int64_t
handle_munmap(uint64_t addr, uint64_t len)
{
	int64_t r = bsd_neg_to_linux(dfly_syscall2(DFLY_SYS_munmap, addr, len));
	if (r == 0 && __atomic_load_n(&g_shm_count, __ATOMIC_ACQUIRE) > 0) {
		shm_lock();
		for (int i = 0; i < SHARED_MMAP_MAX; i++) {
			if (g_shared_mmaps[i].in_use &&
			    g_shared_mmaps[i].addr == addr) {
				g_shared_mmaps[i].in_use = 0;
				__atomic_sub_fetch(&g_shm_count, 1, __ATOMIC_RELEASE);
			}
		}
		shm_unlock();
	}
	return r;
}

static uint64_t
parse_hex_tok(const char *s)
{
	uint64_t v = 0;
	if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X'))
		s += 2;
	while (*s != 0) {
		char c = *s++;
		if (c >= '0' && c <= '9')
			v = (v << 4) | (uint64_t)(c - '0');
		else if (c >= 'a' && c <= 'f')
			v = (v << 4) | (uint64_t)(c - 'a' + 10);
		else if (c >= 'A' && c <= 'F')
			v = (v << 4) | (uint64_t)(c - 'A' + 10);
		else
			break;
	}
	return v;
}

static int64_t
parse_dec_tok(const char *s)
{
	int64_t v = 0;
	int neg = 0;
	if (*s == '-') {
		neg = 1;
		s++;
	}
	while (*s >= '0' && *s <= '9')
		v = v * 10 + (int64_t)(*s++ - '0');
	return neg ? -v : v;
}

struct madv_range {
	uint64_t	start;
	uint64_t	len;
	uint32_t	prot;
	int		is_priv_anon;
};

static void
madv_parse_map_line(char *line, uint64_t req_lo, uint64_t req_hi,
    struct madv_range *out, int *nout, int max_out)
{
	if (*nout >= max_out)
		return;
	char *toks[12];
	int nt = 0;
	char *p = line;
	while (*p != 0 && nt < 12) {
		while (*p == ' ' || *p == '\t')
			p++;
		if (*p == 0)
			break;
		toks[nt++] = p;
		while (*p != 0 && *p != ' ' && *p != '\t')
			p++;
		if (*p != 0)
			*p++ = 0;
	}
	if (nt < 12)
		return;
	uint64_t e_start = parse_hex_tok(toks[0]);
	uint64_t e_end = parse_hex_tok(toks[1]);
	if (e_end <= e_start)
		return;
	uint64_t ov_lo = (e_start > req_lo) ? e_start : req_lo;
	uint64_t ov_hi = (e_end < req_hi) ? e_end : req_hi;
	if (ov_hi <= ov_lo)
		return;
	uint32_t prot = 0;
	if (toks[5][0] == 'r') prot |= 1;
	if (toks[5][1] == 'w') prot |= 2;
	if (toks[5][2] == 'x') prot |= 4;
	const char *type = toks[11];
	/*
	 * DragonFly coalesces adjacent MAP_PRIVATE|MAP_ANON entries split by
	 * mprotect into a single OBJT_DEFAULT object with ref_count > 1 (e.g.
	 * jemalloc's MADV_DONTNEED probe page next to translator mappings).
	 * Real MAP_SHARED regions are filtered by g_shared_mmaps[] above.
	 */
	(void)parse_dec_tok;
	int is_priv_anon = k_streq(type, "default") ||
	    k_streq(type, "swap") || k_streq(type, "none");
	out[*nout].start = ov_lo;
	out[*nout].len = ov_hi - ov_lo;
	out[*nout].prot = prot;
	out[*nout].is_priv_anon = is_priv_anon;
	(*nout)++;
}

int64_t
handle_madvise(uint64_t addr, uint64_t len, int32_t adv)
{
	if ((addr & 4095ULL) != 0)
		return -L_EINVAL;
	if (len == 0)
		return 0;
	uint64_t rlen = (len + 4095ULL) & ~4095ULL;
	if (rlen < len || addr + rlen < addr)
		return -L_EINVAL;

	switch (adv) {
	case 0:  /* MADV_NORMAL */
	case 1:  /* MADV_RANDOM */
	case 2:  /* MADV_SEQUENTIAL */
	case 3:  /* MADV_WILLNEED */
	case 12: /* MADV_MERGEABLE */
	case 13: /* MADV_UNMERGEABLE */
	case 14: /* MADV_HUGEPAGE */
	case 15: /* MADV_NOHUGEPAGE */
	case 16: /* MADV_DONTDUMP */
	case 17: /* MADV_DODUMP */
		return 0;
	case 8:  /* MADV_FREE */
		return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_madvise,
		    addr, rlen, 5 /* DFLY MADV_FREE */));
	case 4: { /* MADV_DONTNEED */
		uint64_t end = addr + rlen;
		int overlaps_shared = 0;
		if (__atomic_load_n(&g_shm_count, __ATOMIC_ACQUIRE) > 0) {
			shm_lock();
			for (int i = 0; i < SHARED_MMAP_MAX; i++) {
				if (!g_shared_mmaps[i].in_use)
					continue;
				uint64_t s = g_shared_mmaps[i].addr;
				uint64_t e = s + g_shared_mmaps[i].len;
				if (addr < e && s < end) {
					overlaps_shared = 1;
					break;
				}
			}
			shm_unlock();
		}
		if (overlaps_shared) {
			dfly_syscall3(DFLY_SYS_madvise, addr, rlen, 4);
			return 0;
		}
		int64_t mfd = dfly_syscall3(DFLY_SYS_open,
		    (uint64_t)(uintptr_t)"/proc/curproc/map",
		    DFLY_O_RDONLY | DFLY_O_CLOEXEC, 0);
		if (mfd < 0) {
			dfly_syscall3(DFLY_SYS_madvise, addr, rlen, 4);
			return 0;
		}
		struct madv_range ranges[64];
		int nranges = 0;
		char rbuf[2048];
		char line[512];
		size_t lpos = 0;
		int overflow = 0;
		for (;;) {
			int64_t n = dfly_syscall3(DFLY_SYS_read, (uint64_t)mfd,
			    (uint64_t)(uintptr_t)rbuf, sizeof(rbuf));
			if (n <= 0)
				break;
			for (int64_t i = 0; i < n; i++) {
				char c = rbuf[i];
				if (c == '\n') {
					line[lpos] = 0;
					madv_parse_map_line(line, addr, end,
					    ranges, &nranges, 64);
					lpos = 0;
					if (nranges >= 64) {
						overflow = 1;
						break;
					}
				} else if (lpos + 1 < sizeof(line)) {
					line[lpos++] = c;
				}
			}
			if (overflow)
				break;
		}
		if (!overflow && lpos > 0) {
			line[lpos] = 0;
			madv_parse_map_line(line, addr, end,
			    ranges, &nranges, 64);
		}
		dfly_syscall1(DFLY_SYS_close, (uint64_t)mfd);
		for (int i = 0; i < nranges; i++) {
			if (ranges[i].is_priv_anon) {
				dfly_syscall7(DFLY_SYS_mmap, ranges[i].start,
				    ranges[i].len, ranges[i].prot,
				    DFLY_MAP_PRIVATE | DFLY_MAP_ANON |
				    DFLY_MAP_FIXED, (uint64_t)-1, 0, 0);
			} else {
				dfly_syscall3(DFLY_SYS_madvise, ranges[i].start,
				    ranges[i].len, 4);
			}
		}
		return 0;
	}
	default:
		return -L_ENOSYS;
	}
}

void
tr_mmap_on_close(int fd)
{
	if (fd < 0 || __atomic_load_n(&g_shm_count, __ATOMIC_ACQUIRE) == 0)
		return;
	shm_lock();
	for (int i = 0; i < SHARED_MMAP_MAX; i++) {
		if (g_shared_mmaps[i].in_use && g_shared_mmaps[i].fd == fd)
			g_shared_mmaps[i].fd = -1;
	}
	shm_unlock();
}

int64_t
handle_mremap(uint64_t old_addr, uint64_t old_size, uint64_t new_size,
    uint64_t flags)
{
	if ((old_addr & 4095ULL) != 0 || new_size == 0 ||
	    (flags & ~(uint64_t)(L_MREMAP_MAYMOVE | L_MREMAP_FIXED |
	    L_MREMAP_DONTUNMAP)) != 0)
		return -L_EINVAL;

	uint64_t old_pg = (old_size + 4095ULL) & ~4095ULL;
	uint64_t new_pg = (new_size + 4095ULL) & ~4095ULL;

	/* Shrink in place. */
	if (!(flags & L_MREMAP_FIXED) && new_size <= old_size) {
		if (old_pg > new_pg) {
			dfly_syscall2(DFLY_SYS_munmap,
			    old_addr + new_pg, old_pg - new_pg);
		}
		if (__atomic_load_n(&g_shm_count, __ATOMIC_ACQUIRE) > 0) {
			shm_lock();
			for (int i = 0; i < SHARED_MMAP_MAX; i++) {
				if (g_shared_mmaps[i].in_use &&
				    g_shared_mmaps[i].addr == old_addr) {
					g_shared_mmaps[i].len = new_pg;
					break;
				}
			}
			shm_unlock();
		}
		return (int64_t)old_addr;
	}

	if (flags & L_MREMAP_FIXED)
		return -L_ENOSYS;
	if (!(flags & L_MREMAP_MAYMOVE))
		return -L_ENOMEM;

	/* Grow a tracked file-backed MAP_SHARED mapping by remapping its fd. */
	if (__atomic_load_n(&g_shm_count, __ATOMIC_ACQUIRE) > 0) {
		int found = 0;
		struct shared_mmap_entry ent;
		k_bzero(&ent, sizeof(ent));
		shm_lock();
		for (int i = 0; i < SHARED_MMAP_MAX; i++) {
			if (g_shared_mmaps[i].in_use &&
			    g_shared_mmaps[i].addr == old_addr) {
				ent = g_shared_mmaps[i];
				found = 1;
				break;
			}
		}
		shm_unlock();
		if (found) {
			if (ent.fd < 0)
				return -L_ENOMEM;
			int64_t nr = dfly_syscall7(DFLY_SYS_mmap, 0, new_pg,
			    ent.prot, ent.dflags, (uint64_t)ent.fd, 0, ent.off);
			if (nr < 0)
				return -L_ENOMEM;
			dfly_syscall2(DFLY_SYS_munmap, old_addr, old_pg);
			shm_lock();
			for (int i = 0; i < SHARED_MMAP_MAX; i++) {
				if (g_shared_mmaps[i].in_use &&
				    g_shared_mmaps[i].addr == old_addr) {
					g_shared_mmaps[i].addr = (uint64_t)nr;
					g_shared_mmaps[i].len = new_pg;
					break;
				}
			}
			shm_unlock();
			return nr;
		}
	}

	/* Grow an anonymous or MAP_PRIVATE mapping via mmap + memcpy + munmap. */
	int64_t nr = dfly_syscall7(DFLY_SYS_mmap, 0, new_pg, 0x3 /* RW */,
	    DFLY_MAP_PRIVATE | DFLY_MAP_ANON, (uint64_t)-1, 0, 0);
	if (nr < 0)
		return bsd_neg_to_linux(nr);
	k_memcpy((void *)(uintptr_t)nr, (const void *)(uintptr_t)old_addr,
	    (size_t)old_size);
	dfly_syscall2(DFLY_SYS_munmap, old_addr, old_pg);
	return nr;
}

int64_t
handle_brk(uint64_t req)
{
	while (__atomic_test_and_set(&g_brk_lock, __ATOMIC_ACQUIRE))
		;
	if (req == 0 || req < g_brk_base) {
		uint64_t cur = g_brk_cur;
		__atomic_clear(&g_brk_lock, __ATOMIC_RELEASE);
		return (int64_t)cur;
	}
	uint64_t cur_pg = (g_brk_cur + 4095ULL) & ~4095ULL;
	uint64_t req_pg = (req + 4095ULL) & ~4095ULL;
	if (g_brk_limit != 0 && req_pg > g_brk_limit) {
		uint64_t cur = g_brk_cur;
		__atomic_clear(&g_brk_lock, __ATOMIC_RELEASE);
		return (int64_t)cur;
	}
	if (req_pg > cur_pg) {
		int64_t r = dfly_syscall7(DFLY_SYS_mmap, cur_pg,
		    req_pg - cur_pg, 0x3 /* RW */,
		    DFLY_MAP_PRIVATE | DFLY_MAP_ANON | DFLY_MAP_FIXED,
		    (uint64_t)-1, 0, 0);
		if (r < 0) {
			uint64_t cur = g_brk_cur;
			__atomic_clear(&g_brk_lock, __ATOMIC_RELEASE);
			return (int64_t)cur;
		}
	}
	g_brk_cur = req;
	uint64_t ret = g_brk_cur;
	__atomic_clear(&g_brk_lock, __ATOMIC_RELEASE);
	return (int64_t)ret;
}

struct linux_sysinfo {
	int64_t		uptime;
	uint64_t	loads[3];
	uint64_t	totalram;
	uint64_t	freeram;
	uint64_t	sharedram;
	uint64_t	bufferram;
	uint64_t	totalswap;
	uint64_t	freeswap;
	uint16_t	procs;
	uint16_t	pad;
	uint32_t	pad2;
	uint64_t	totalhigh;
	uint64_t	freehigh;
	uint32_t	mem_unit;
	uint32_t	pad3;
};
_Static_assert(sizeof(struct linux_sysinfo) == 112, "linux_sysinfo size");

int64_t
handle_sysinfo(uint64_t ptr)
{
	if (ptr == 0)
		return -L_EFAULT;
	struct linux_sysinfo si;
	k_bzero(&si, sizeof(si));
	struct linux_timespec ts;
	k_bzero(&ts, sizeof(ts));
	if (dfly_syscall2(DFLY_SYS_clock_gettime, DFLY_CLOCK_MONOTONIC,
	    (uint64_t)(uintptr_t)&ts) == 0)
		si.uptime = ts.tv_sec;
	si.totalram = 8ULL << 30;
	si.freeram = 4ULL << 30;
	si.bufferram = 256ULL << 20;
	si.procs = 64;
	si.mem_unit = 1;
	k_memcpy((void *)(uintptr_t)ptr, &si, sizeof(si));
	return 0;
}

int64_t
handle_arch_prctl(uint64_t code, uint64_t addr)
{
	struct host_tls *htls = cur_htls();

	switch (code) {
	case L_ARCH_SET_FS: {
		int64_t r = dfly_set_tls_area(0, (void *)(uintptr_t)addr, -1);
		if (r == 0)
			htls->guest_fsbase = addr;
		return bsd_neg_to_linux(r);
	}
	case L_ARCH_GET_FS: {
		if (addr == 0)
			return -L_EFAULT;
		*(uint64_t *)(uintptr_t)addr = htls->guest_fsbase;
		return 0;
	}
	case L_ARCH_SET_GS: {
		if (g_sud_per_lwp_stack) {
			int64_t r = dfly_set_tls_area(1,
			    (void *)(uintptr_t)addr, -1);
			if (r != 0)
				return bsd_neg_to_linux(r);
		}
		htls->guest_gsbase = addr;
		return 0;
	}
	case L_ARCH_GET_GS: {
		if (addr == 0)
			return -L_EFAULT;
		*(uint64_t *)(uintptr_t)addr = htls->guest_gsbase;
		return 0;
	}
	default:
		return -L_EINVAL;
	}
}

int64_t
linux_clock_to_dfly(uint64_t lclk, uint64_t *out)
{
	switch (lclk) {
	case 0: *out = DFLY_CLOCK_REALTIME; return 0;
	case 1: *out = DFLY_CLOCK_MONOTONIC; return 0;
	case 2: *out = DFLY_CLOCK_PROCESS_CPUTIME_ID; return 0;
	case 3: *out = DFLY_CLOCK_THREAD_CPUTIME_ID; return 0;
	case 4: *out = DFLY_CLOCK_MONOTONIC; return 0;
	case 5: *out = DFLY_CLOCK_REALTIME_FAST; return 0;
	case 6: *out = DFLY_CLOCK_MONOTONIC_FAST; return 0;
	case 7: *out = DFLY_CLOCK_UPTIME; return 0;
	default: return -L_EINVAL;
	}
}

int64_t
handle_clock_gettime(uint64_t lclk, uint64_t tp)
{
	uint64_t dclk = 0;
	int64_t err = linux_clock_to_dfly(lclk, &dclk);
	if (err < 0)
		return err;
	return bsd_neg_to_linux(
	    dfly_syscall2(DFLY_SYS_clock_gettime, dclk, tp));
}

int64_t
handle_clock_getres(uint64_t lclk, uint64_t res)
{
	uint64_t dclk = 0;
	int64_t err = linux_clock_to_dfly(lclk, &dclk);
	if (err < 0)
		return err;
	if (res == 0)
		return 0;
	return bsd_neg_to_linux(
	    dfly_syscall2(DFLY_SYS_clock_getres, dclk, res));
}

int64_t
handle_clock_nanosleep(uint64_t lclk, uint64_t flags, uint64_t req_ptr,
    uint64_t rem_ptr)
{
	uint64_t dclk = 0;
	int64_t err = linux_clock_to_dfly(lclk, &dclk);
	if (err < 0)
		return err;
	if (flags & ~(uint64_t)L_TIMER_ABSTIME)
		return -L_EINVAL;
	if (req_ptr == 0)
		return -L_EFAULT;
	struct linux_timespec req;
	k_memcpy(&req, (const void *)(uintptr_t)req_ptr, sizeof(req));
	if (req.tv_sec < 0 || req.tv_nsec < 0 || req.tv_nsec >= 1000000000LL)
		return -L_EINVAL;
	if ((flags & L_TIMER_ABSTIME) == 0) {
		return bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_nanosleep, req_ptr, rem_ptr));
	}
	struct linux_timespec now;
	k_bzero(&now, sizeof(now));
	int64_t r = dfly_syscall2(DFLY_SYS_clock_gettime, dclk,
	    (uint64_t)(uintptr_t)&now);
	if (r < 0)
		return bsd_neg_to_linux(r);
	struct linux_timespec delta;
	delta.tv_sec = req.tv_sec - now.tv_sec;
	delta.tv_nsec = req.tv_nsec - now.tv_nsec;
	if (delta.tv_nsec < 0) {
		delta.tv_sec--;
		delta.tv_nsec += 1000000000LL;
	}
	if (delta.tv_sec < 0 || (delta.tv_sec == 0 && delta.tv_nsec <= 0))
		return 0;
	return bsd_neg_to_linux(
	    dfly_syscall2(DFLY_SYS_nanosleep, (uint64_t)(uintptr_t)&delta, 0));
}


int
k_starts_with(const char *s, const char *pfx)
{
	if (s == NULL || pfx == NULL)
		return 0;
	while (*pfx != 0) {
		if (*s != *pfx)
			return 0;
		s++;
		pfx++;
	}
	return 1;
}

void
tr_brk_reset_lock(void)
{
	g_brk_lock = 0;
	g_shm_lock = 0;
}
