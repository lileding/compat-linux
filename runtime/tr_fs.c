#include "translator.h"

int
is_proc_self_exe(const char *path)
{
	if (k_streq(path, "/proc/self/exe") ||
	    k_streq(path, "/proc/thread-self/exe"))
		return 1;
	if (path[0] == '/' && path[1] == 'p' && path[2] == 'r' &&
	    path[3] == 'o' && path[4] == 'c' && path[5] == '/') {
		int64_t pid = dfly_syscall0(DFLY_SYS_getpid);
		char buf[48];
		char num[24];
		int ni = 0;
		uint64_t u = (uint64_t)pid;
		if (pid <= 0)
			return 0;
		while (u > 0 && ni < 20) {
			num[ni++] = (char)('0' + (u % 10));
			u /= 10;
		}
		int bi = 0;
		const char *pfx = "/proc/";
		while (*pfx)
			buf[bi++] = *pfx++;
		while (ni > 0)
			buf[bi++] = num[--ni];
		const char *sfx = "/exe";
		while (*sfx)
			buf[bi++] = *sfx++;
		buf[bi] = 0;
		if (k_streq(path, buf))
			return 1;
	}
	return 0;
}

int
parse_proc_self_fd(const char *path, uint64_t *out_fd)
{
	if (path == NULL)
		return 0;
	const char *p = NULL;
	const char *p1 = "/proc/self/fd/";
	const char *p2 = "/proc/thread-self/fd/";
	size_t i = 0;
	for (i = 0; p1[i] != 0 && path[i] == p1[i]; i++)
		;
	if (p1[i] == 0) {
		p = path + i;
	} else {
		for (i = 0; p2[i] != 0 && path[i] == p2[i]; i++)
			;
		if (p2[i] == 0)
			p = path + i;
	}
	if (p == NULL || *p < '0' || *p > '9')
		return 0;
	uint64_t target_fd = 0;
	while (*p >= '0' && *p <= '9') {
		target_fd = target_fd * 10 + (uint64_t)(*p - '0');
		if (target_fd > 0x7fffffffULL)
			return 0;
		p++;
	}
	if (*p != 0)
		return 0;
	*out_fd = target_fd;
	return 1;
}

int
try_open_proc_self_fd(const char *path, uint64_t lflags, int64_t *out_fd)
{
	uint64_t target_fd = 0;
	if (!parse_proc_self_fd(path, &target_fd))
		return 0;
	uint64_t cmd = (lflags & L_O_CLOEXEC) ?
	    DFLY_F_DUPFD_CLOEXEC : DFLY_F_DUPFD;
	*out_fd = bsd_neg_to_linux(
	    dfly_syscall3(DFLY_SYS_fcntl, target_fd, cmd, 0));
	return 1;
}

static int
path_in_tree(const char *p, const char *dir)
{
	size_t dlen = k_strlen(dir);
	return k_starts_with(p, dir) && (p[dlen] == 0 || p[dlen] == '/');
}

static int
is_host_only_etc(const char *p)
{
	return k_streq(p, "/etc/resolv.conf") ||
	       k_streq(p, "/etc/hosts") ||
	       k_streq(p, "/etc/passwd") ||
	       k_streq(p, "/etc/group") ||
	       k_streq(p, "/etc/localtime");
}

int
is_linux_state_path(const char *p)
{
	if (p == NULL || p[0] != '/')
		return 0;
	if (g_linux_root[0] != 0 && path_in_tree(p, g_linux_root))
		return 0;
	return path_in_tree(p, "/var/lib/dpkg") ||
	       path_in_tree(p, "/var/lib/apt") ||
	       path_in_tree(p, "/var/cache/apt") ||
	       path_in_tree(p, "/var/log/apt") ||
	       k_streq(p, "/var/log/dpkg.log") ||
	       k_streq(p, "/var/log/alternatives.log") ||
	       path_in_tree(p, "/dev/shm");
}

static int
is_strict_linux_sysroot_path(const char *p)
{
	return path_in_tree(p, "/lib") ||
	       path_in_tree(p, "/lib64") ||
	       path_in_tree(p, "/usr/lib") ||
	       path_in_tree(p, "/usr/lib64") ||
	       path_in_tree(p, "/usr/include") ||
	       path_in_tree(p, "/usr/local/lib") ||
	       path_in_tree(p, "/usr/local/lib64") ||
	       path_in_tree(p, "/usr/local/include") ||
	       is_linux_state_path(p);
}

static int
is_linux_sysroot_path(const char *p)
{
	if (p == NULL || p[0] != '/')
		return 0;
	if (g_linux_root[0] != 0 && path_in_tree(p, g_linux_root))
		return 0;
	if (is_host_only_etc(p))
		return 0;

	return is_strict_linux_sysroot_path(p) ||
	       path_in_tree(p, "/usr/libexec") ||
	       path_in_tree(p, "/etc") ||
	       path_in_tree(p, "/usr/share");
}

const char *
resolve_linux_state_path(const char *path, char *buf, size_t bufsz)
{
	if (g_linux_root[0] == 0 || path == NULL || path[0] != '/' ||
	    !is_linux_state_path(path))
		return path;
	size_t rlen = k_strlen(g_linux_root);
	size_t plen = k_strlen(path);
	if (rlen == 0 || rlen + plen + 1 > bufsz)
		return path;
	k_memcpy(buf, g_linux_root, rlen);
	k_memcpy(buf + rlen, path, plen + 1);
	return buf;
}

const char *
resolve_linux_path(const char *path, char *buf, size_t bufsz, int nofollow)
{
	if (g_linux_root[0] == 0 || path == NULL || path[0] != '/' ||
	    !is_linux_sysroot_path(path))
		return path;
	size_t rlen = k_strlen(g_linux_root);
	size_t plen = k_strlen(path);
	if (rlen == 0 || rlen + plen + 1 > bufsz)
		return path;
	k_memcpy(buf, g_linux_root, rlen);
	k_memcpy(buf + rlen, path, plen + 1);
	if (!nofollow) {
		char linkbuf[512];
		for (int hops = 0; hops < 8; hops++) {
			int64_t lr = dfly_syscall3(DFLY_SYS_readlink,
			    (uint64_t)(uintptr_t)buf,
			    (uint64_t)(uintptr_t)linkbuf, sizeof(linkbuf) - 1);
			if (lr <= 0 || linkbuf[0] != '/')
				break;
			linkbuf[lr] = 0;
			if (!is_linux_sysroot_path(linkbuf))
				break;
			size_t llen = (size_t)lr;
			if (rlen + llen + 1 > bufsz)
				break;
			k_memcpy(buf, g_linux_root, rlen);
			k_memcpy(buf + rlen, linkbuf, llen + 1);
		}
	}
	if (is_strict_linux_sysroot_path(path))
		return buf;
	struct dfly_stat st;
	uint64_t df = nofollow ? DFLY_AT_SYMLINK_NOFOLLOW : 0;
	int64_t r = dfly_syscall4(DFLY_SYS_fstatat, DFLY_AT_FDCWD,
	    (uint64_t)(uintptr_t)buf, (uint64_t)(uintptr_t)&st, df);
	if (r == 0)
		return buf;
	return path;
}

static int
is_host_dev_passthrough(const char *p)
{
	return k_streq(p, "/dev/null") ||
	       k_streq(p, "/dev/zero") ||
	       k_streq(p, "/dev/full") ||
	       k_streq(p, "/dev/random") ||
	       k_streq(p, "/dev/urandom") ||
	       k_streq(p, "/dev/tty") ||
	       k_streq(p, "/dev/ptmx") ||
	       k_streq(p, "/dev/stdin") ||
	       k_streq(p, "/dev/stdout") ||
	       k_streq(p, "/dev/stderr") ||
	       path_in_tree(p, "/dev/pts") ||
	       path_in_tree(p, "/dev/dri") ||
	       path_in_tree(p, "/dev/fd");
}

int
strip_chroot_prefix(const char *host_path, char *out, size_t outsz)
{
	if (host_path == NULL || out == NULL || outsz < 2)
		return 0;
	if (g_linux_root[0] == 0 || k_streq(g_linux_root, "/")) {
		k_strlcpy(out, host_path, outsz);
		return 1;
	}
	size_t rlen = k_strlen(g_linux_root);
	if (!k_starts_with(host_path, g_linux_root))
		return 0;
	if (host_path[rlen] == 0) {
		out[0] = '/';
		out[1] = 0;
		return 1;
	}
	if (host_path[rlen] == '/') {
		k_strlcpy(out, host_path + rlen, outsz);
		return 1;
	}
	return 0;
}

static int
join_path2(char *dst, size_t dstsz, const char *a, const char *b)
{
	size_t alen = k_strlen(a);
	size_t blen = k_strlen(b);
	if (alen + blen + 1 > dstsz)
		return -1;
	k_memcpy(dst, a, alen);
	k_memcpy(dst + alen, b, blen + 1);
	return 0;
}

static void
pop_component(char *res)
{
	size_t len = k_strlen(res);
	while (len > 0 && res[len - 1] != '/')
		len--;
	if (len > 0)
		len--;
	res[len] = 0;
}

/*
 * Non-symlink intermediate directory prefix cache for virtual chroot (-C).
 * Entries are invalidated on unlink/rmdir/rename/symlink/link via generation
 * bump. Only verified non-symlink directories (readlink -> -EINVAL) are stored.
 */
#define DIRCACHE_SIZE		64
#define DIRCACHE_PATH_MAX	128

struct dircache_entry {
	uint64_t	gen;
	uint32_t	hash;
	uint16_t	len;
	char		path[DIRCACHE_PATH_MAX];
};

static struct dircache_entry g_dircache[DIRCACHE_SIZE];
static volatile int g_dc_lock = 0;
static uint64_t g_dircache_gen = 1;

static void dc_lock(void) { while (__atomic_test_and_set(&g_dc_lock, __ATOMIC_ACQUIRE)) ; }
static void dc_unlock(void) { __atomic_clear(&g_dc_lock, __ATOMIC_RELEASE); }

static uint32_t
dc_hash(const char *s, size_t len)
{
	uint32_t h = 2166136261U;
	for (size_t i = 0; i < len; i++) {
		h ^= (uint8_t)s[i];
		h *= 16777619U;
	}
	return h;
}

static int
dc_eq(const char *a, const char *b, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		if (a[i] != b[i])
			return 0;
	}
	return 1;
}

void
tr_dircache_invalidate(void)
{
	__atomic_add_fetch(&g_dircache_gen, 1, __ATOMIC_RELEASE);
}

void
tr_dircache_reset_after_fork(void)
{
	g_dc_lock = 0;
	__atomic_add_fetch(&g_dircache_gen, 1, __ATOMIC_RELEASE);
}

static int
dircache_lookup(const char *path, size_t len)
{
	if (len == 0 || len >= DIRCACHE_PATH_MAX)
		return 0;
	uint64_t gen = __atomic_load_n(&g_dircache_gen, __ATOMIC_ACQUIRE);
	uint32_t h = dc_hash(path, len);
	struct dircache_entry *e = &g_dircache[h & (DIRCACHE_SIZE - 1)];
	int hit = 0;
	dc_lock();
	if (e->gen == gen && e->hash == h && e->len == (uint16_t)len &&
	    dc_eq(e->path, path, len))
		hit = 1;
	dc_unlock();
	return hit;
}

static void
dircache_insert(const char *path, size_t len)
{
	if (len == 0 || len >= DIRCACHE_PATH_MAX)
		return;
	uint64_t gen = __atomic_load_n(&g_dircache_gen, __ATOMIC_ACQUIRE);
	uint32_t h = dc_hash(path, len);
	struct dircache_entry *e = &g_dircache[h & (DIRCACHE_SIZE - 1)];
	dc_lock();
	e->gen = gen;
	e->hash = h;
	e->len = (uint16_t)len;
	k_memcpy(e->path, path, len);
	e->path[len] = 0;
	dc_unlock();
}

static int
is_clean_abs_chroot_path(const char *path, size_t *out_len)
{
	if (path == NULL || path[0] != '/')
		return 0;
	size_t len = 0;
	int prev_slash = 0;
	while (path[len] != 0) {
		char c = path[len];
		if (c == '/') {
			if (prev_slash)
				return 0; /* "//" */
			prev_slash = 1;
			if (path[len + 1] == '.') {
				char c2 = path[len + 2];
				if (c2 == 0 || c2 == '/')
					return 0; /* "/." */
				if (c2 == '.' &&
				    (path[len + 3] == 0 || path[len + 3] == '/'))
					return 0; /* "/.." */
			}
		} else {
			prev_slash = 0;
		}
		len++;
	}
	if (len > 1 && path[len - 1] == '/')
		return 0;
	if (path_in_tree(path, "/proc") ||
	    path_in_tree(path, "/sys") ||
	    path_in_tree(path, "/dev") ||
	    k_streq(path, "/etc/resolv.conf"))
		return 0;
	*out_len = len;
	return 1;
}

static int
check_chroot_intermediates_nonsymlink(const char *path, size_t len)
{
	size_t rlen = k_strlen(g_linux_root);
	char hostbuf[512];
	char linkbuf[16];
	for (size_t i = 1; i < len; i++) {
		if (path[i] != '/')
			continue;
		if (dircache_lookup(path, i))
			continue;
		if (rlen + i + 1 > sizeof(hostbuf))
			return 0;
		k_memcpy(hostbuf, g_linux_root, rlen);
		k_memcpy(hostbuf + rlen, path, i);
		hostbuf[rlen + i] = 0;
		int64_t rl = dfly_syscall3(DFLY_SYS_readlink,
		    (uint64_t)(uintptr_t)hostbuf,
		    (uint64_t)(uintptr_t)linkbuf, sizeof(linkbuf));
		if (rl == -22 /* -EINVAL: exists, not a symlink */) {
			dircache_insert(path, i);
		} else {
			return 0;
		}
	}
	return 1;
}

static int
build_chroot_host_path(const char *path, size_t len, char *out, size_t outsz)
{
	size_t rlen = k_strlen(g_linux_root);
	if (rlen + len + 1 > outsz)
		return 0;
	k_memcpy(out, g_linux_root, rlen);
	k_memcpy(out + rlen, path, len + 1);
	return 1;
}

int
resolve_chroot_stat_fast(const char *path, int nofollow,
    struct dfly_stat *ds_out, int64_t *err_out)
{
	if (!g_chroot_mode || g_linux_root[0] == 0 ||
	    k_streq(g_linux_root, "/"))
		return 0;
	size_t len = 0;
	if (!is_clean_abs_chroot_path(path, &len))
		return 0;
	if (!check_chroot_intermediates_nonsymlink(path, len))
		return 0;
	char hostbuf[512];
	if (!build_chroot_host_path(path, len, hostbuf, sizeof(hostbuf)))
		return 0;
	int64_t r = dfly_syscall4(DFLY_SYS_fstatat, DFLY_AT_FDCWD,
	    (uint64_t)(uintptr_t)hostbuf, (uint64_t)(uintptr_t)ds_out,
	    DFLY_AT_SYMLINK_NOFOLLOW);
	if (r < 0) {
		*err_out = bsd_neg_to_linux(r);
		return 1;
	}
	if (nofollow || (ds_out->st_mode & 0170000) != 0120000) {
		*err_out = 0;
		return 1;
	}
	return 0;
}

static int
try_open_chroot_fast(const char *path, uint64_t lflags, uint64_t mode,
    int64_t *out_fd)
{
	if (!g_chroot_mode || g_linux_root[0] == 0 ||
	    k_streq(g_linux_root, "/") || (lflags & L_O_CREAT))
		return 0;
	size_t len = 0;
	if (!is_clean_abs_chroot_path(path, &len))
		return 0;
	if (!check_chroot_intermediates_nonsymlink(path, len))
		return 0;
	char hostbuf[512];
	if (!build_chroot_host_path(path, len, hostbuf, sizeof(hostbuf)))
		return 0;
	int64_t r = dfly_syscall3(DFLY_SYS_open,
	    (uint64_t)(uintptr_t)hostbuf,
	    linux_oflags_to_dfly(lflags) | DFLY_O_NOFOLLOW, mode);
	if (r >= 0) {
		*out_fd = r;
		return 1;
	}
	if (r == -31 /* EMLINK */ || r == -62 /* ELOOP */)
		return 0;
	*out_fd = bsd_neg_to_linux(r);
	return 1;
}

static int
resolve_chroot_path(int64_t dfd, const char *path, char *out, size_t outsz,
    int follow_last, int allow_host_dev, const char **result, int *resolved_abs)
{
	*result = path;
	if (resolved_abs != NULL)
		*resolved_abs = 0;
	if (path == NULL || path[0] == 0)
		return 0;
	if (g_linux_root[0] == 0 || k_streq(g_linux_root, "/"))
		return 0;

	size_t orig_len = k_strlen(path);
	if (orig_len > 1 && path[orig_len - 1] == '/')
		follow_last = 1;

	char res[512];
	char rem[512];
	char tmp[512];
	res[0] = 0;

	const char *cur;
	if (path[0] == '/') {
		cur = path + 1;
	} else {
		char dirbuf[512];
		int64_t dr;
		if ((int32_t)dfd == L_AT_FDCWD) {
			dr = dfly_syscall2(DFLY_SYS___getcwd,
			    (uint64_t)(uintptr_t)dirbuf, sizeof(dirbuf));
		} else {
			dr = dfly_syscall3(DFLY_SYS_fcntl,
			    (uint64_t)(int32_t)dfd, DFLY_F_GETPATH,
			    (uint64_t)(uintptr_t)dirbuf);
		}
		if (dr != 0 || !strip_chroot_prefix(dirbuf, res, sizeof(res)))
			return 0;
		if (k_streq(res, "/"))
			res[0] = 0;
		cur = path;
	}

	int depth = 0;
	while (cur[0] != 0) {
		size_t i = 0;
		while (cur[i] == '/')
			i++;
		if (cur[i] == 0)
			break;
		size_t start = i;
		while (cur[i] != 0 && cur[i] != '/')
			i++;
		size_t clen = i - start;
		if (clen >= 256)
			return -L_EINVAL;
		char comp[256];
		k_memcpy(comp, cur + start, clen);
		comp[clen] = 0;

		const char *rest = cur + i;
		const char *next = rest;
		while (*next == '/')
			next++;
		int is_last = (*next == 0);

		if (clen == 1 && comp[0] == '.') {
			cur = rest;
			continue;
		}
		if (clen == 2 && comp[0] == '.' && comp[1] == '.') {
			pop_component(res);
			cur = rest;
			continue;
		}

		size_t prev_len = k_strlen(res);
		if (prev_len + 1 + clen + 1 > sizeof(res))
			return -L_EINVAL;
		res[prev_len] = '/';
		k_memcpy(res + prev_len + 1, comp, clen + 1);
		size_t new_len = prev_len + 1 + clen;

		if (new_len == 5 && k_streq(res, "/proc")) {
			if (rest[0] != 0) {
				if (join_path2(out, outsz, "/proc", rest) < 0)
					return -L_EINVAL;
			} else {
				k_strlcpy(out, "/proc", outsz);
			}
			*result = out;
			if (resolved_abs != NULL)
				*resolved_abs = 1;
			return 0;
		}
		if (k_streq(res, "/sys") || k_starts_with(res, "/sys/")) {
			if (rest[0] != 0) {
				if (join_path2(out, outsz, res, rest) < 0)
					return -L_EINVAL;
			} else {
				k_strlcpy(out, res, outsz);
			}
			*result = out;
			if (resolved_abs != NULL)
				*resolved_abs = 1;
			return 0;
		}

		if (!is_last || follow_last) {
			if (!is_last && dircache_lookup(res, new_len)) {
				cur = rest;
				continue;
			}
			char hostbuf[512];
			if (join_path2(hostbuf, sizeof(hostbuf),
			    g_linux_root, res) < 0)
				return -L_EINVAL;
			char linkbuf[256];
			int64_t rl = dfly_syscall3(DFLY_SYS_readlink,
			    (uint64_t)(uintptr_t)hostbuf,
			    (uint64_t)(uintptr_t)linkbuf,
			    sizeof(linkbuf) - 1);
			if (rl > 0) {
				if (++depth > 40)
					return -L_ELOOP;
				linkbuf[rl] = 0;
				const char *lsrc = linkbuf;
				if (linkbuf[0] == '/') {
					res[0] = 0;
					lsrc = linkbuf + 1;
				} else {
					res[prev_len] = 0;
				}
				if (join_path2(tmp, sizeof(tmp), lsrc, rest) < 0)
					return -L_EINVAL;
				k_strlcpy(rem, tmp, sizeof(rem));
				cur = rem;
				continue;
			} else if (!is_last && rl == -22 /* -EINVAL */) {
				dircache_insert(res, new_len);
			}
		}

		cur = rest;
	}

	const char *gpath = (res[0] != 0) ? res : "/";
	if (allow_host_dev && is_host_dev_passthrough(gpath)) {
		k_strlcpy(out, gpath, outsz);
		*result = out;
		if (resolved_abs != NULL)
			*resolved_abs = 1;
		return 0;
	}
	if (allow_host_dev && k_streq(gpath, "/etc/resolv.conf")) {
		char rcbuf[512];
		struct dfly_stat st;
		if (join_path2(rcbuf, sizeof(rcbuf), g_linux_root,
		    "/etc/resolv.conf") == 0 &&
		    dfly_syscall4(DFLY_SYS_fstatat, DFLY_AT_FDCWD,
		    (uint64_t)(uintptr_t)rcbuf, (uint64_t)(uintptr_t)&st,
		    0) != 0) {
			k_strlcpy(out, "/etc/resolv.conf", outsz);
			*result = out;
			if (resolved_abs != NULL)
				*resolved_abs = 1;
			return 0;
		}
	}

	if (join_path2(out, outsz, g_linux_root, res) < 0)
		return -L_EINVAL;
	*result = out;
	if (resolved_abs != NULL)
		*resolved_abs = 1;
	return 0;
}

int
resolve_guest_path(int64_t dfd, const char *path, char *buf, size_t bufsz,
    int flags, const char **out_path, int *resolved_abs)
{
	if (resolved_abs != NULL)
		*resolved_abs = 0;
	*out_path = path;
	if (path == NULL)
		return 0;
	if (g_chroot_mode) {
		return resolve_chroot_path(dfd, path, buf, bufsz,
		    (flags & RGP_NOFOLLOW) ? 0 : 1,
		    (flags & RGP_WRITE) ? 0 : 1,
		    out_path, resolved_abs);
	}
	if (path[0] != '/')
		return 0;
	if (flags & RGP_WRITE)
		*out_path = resolve_linux_state_path(path, buf, bufsz);
	else
		*out_path = resolve_linux_path(path, buf, bufsz,
		    (flags & RGP_NOFOLLOW) ? 1 : 0);
	return 0;
}

int64_t
handle_open(uint64_t path_ptr, uint64_t lflags, uint64_t mode)
{
	const char *path = (const char *)(uintptr_t)path_ptr;
	if (path == NULL)
		return -L_EFAULT;
	int64_t pfd = 0;
	if (try_open_proc_self_fd(path, lflags, &pfd))
		return pfd;
	if (try_open_proc_virtual(path, lflags, &pfd))
		return pfd;
	char rbuf[512];
	if (g_chroot_mode) {
		int64_t fast_fd = 0;
		if (try_open_chroot_fast(path, lflags, mode, &fast_fd))
			return fast_fd;
		int rflags = (lflags & L_O_NOFOLLOW) ? RGP_NOFOLLOW : 0;
		if ((lflags & (L_O_CREAT | L_O_EXCL)) == (L_O_CREAT | L_O_EXCL))
			rflags |= RGP_WRITE | RGP_NOFOLLOW;
		int rerr = resolve_guest_path(L_AT_FDCWD, path, rbuf,
		    sizeof(rbuf), rflags, &path, NULL);
		if (rerr < 0)
			return rerr;
		if (try_open_proc_self_fd(path, lflags, &pfd))
			return pfd;
		if (try_open_proc_virtual(path, lflags, &pfd))
			return pfd;
	} else if ((!(lflags & L_O_CREAT) || is_linux_state_path(path)) &&
	    path[0] == '/') {
		path = resolve_linux_path(path, rbuf, sizeof(rbuf), 0);
	}
	int64_t r = dfly_syscall3(DFLY_SYS_open,
	    (uint64_t)(uintptr_t)path,
	    linux_oflags_to_dfly(lflags), mode);
	if ((lflags & L_O_NOFOLLOW) && r == -31 /* EMLINK */)
		return (lflags & L_O_PATH) ? -L_EOPNOTSUPP : -L_ELOOP;
	return bsd_neg_to_linux(r);
}

static const char *
resolve_dfd_proc_sys(int64_t dfd, const char *path, char out[512])
{
	if (path == NULL || path[0] == '/' || (int32_t)dfd == L_AT_FDCWD ||
	    (int32_t)dfd < 0)
		return path;
	char dbuf[512];
	if (dfly_syscall3(DFLY_SYS_fcntl, (uint64_t)(int32_t)dfd,
	    DFLY_F_GETPATH, (uint64_t)(uintptr_t)dbuf) != 0)
		return path;
	if (!k_starts_with(dbuf, "/proc/") && !k_streq(dbuf, "/proc"))
		return path;
	size_t dlen = k_strlen(dbuf);
	size_t plen = k_strlen(path);
	if (dlen + 1 + plen + 1 > 512)
		return path;
	k_memcpy(out, dbuf, dlen);
	out[dlen] = '/';
	k_memcpy(out + dlen + 1, path, plen + 1);
	return out;
}

int64_t
handle_openat(uint64_t dfd, uint64_t path_ptr, uint64_t lflags, uint64_t mode)
{
	const char *path = (const char *)(uintptr_t)path_ptr;
	if (path == NULL)
		return -L_EFAULT;
	int64_t pfd = 0;
	char psbuf[512];
	const char *pspath = resolve_dfd_proc_sys((int64_t)dfd, path, psbuf);
	if (try_open_proc_self_fd(pspath, lflags, &pfd))
		return pfd;
	if (try_open_proc_virtual(pspath, lflags, &pfd))
		return pfd;
	char rbuf[512];
	uint64_t ddfd = trans_dirfd((int64_t)dfd);
	if (g_chroot_mode) {
		int64_t fast_fd = 0;
		if (try_open_chroot_fast(path, lflags, mode, &fast_fd))
			return fast_fd;
		int rflags = (lflags & L_O_NOFOLLOW) ? RGP_NOFOLLOW : 0;
		if ((lflags & (L_O_CREAT | L_O_EXCL)) == (L_O_CREAT | L_O_EXCL))
			rflags |= RGP_WRITE | RGP_NOFOLLOW;
		int rabs = 0;
		int rerr = resolve_guest_path((int64_t)dfd, path, rbuf,
		    sizeof(rbuf), rflags, &path, &rabs);
		if (rerr < 0)
			return rerr;
		if (rabs)
			ddfd = DFLY_AT_FDCWD;
		if (try_open_proc_self_fd(path, lflags, &pfd))
			return pfd;
		if (try_open_proc_virtual(path, lflags, &pfd))
			return pfd;
	} else if ((!(lflags & L_O_CREAT) || is_linux_state_path(path)) &&
	    path[0] == '/') {
		path = resolve_linux_path(path, rbuf, sizeof(rbuf), 0);
	}
	int64_t r = dfly_syscall4(DFLY_SYS_openat,
	    ddfd, (uint64_t)(uintptr_t)path,
	    linux_oflags_to_dfly(lflags), mode);
	if ((lflags & L_O_NOFOLLOW) && r == -31 /* EMLINK */)
		return (lflags & L_O_PATH) ? -L_EOPNOTSUPP : -L_ELOOP;
	return bsd_neg_to_linux(r);
}

static void
dfly_statfs_to_linux(const struct dfly_statfs *ds, struct linux_statfs *ls)
{
	k_bzero(ls, sizeof(*ls));
	if (k_streq(ds->f_fstypename, "tmpfs"))
		ls->f_type = 0x01021994LL;
	else if (k_streq(ds->f_fstypename, "procfs"))
		ls->f_type = 0x9fa0LL;
	else if (k_streq(ds->f_fstypename, "devfs"))
		ls->f_type = 0x1cd1LL;
	else if (k_streq(ds->f_fstypename, "nfs"))
		ls->f_type = 0x6969LL;
	else
		ls->f_type = 0xEF53LL;

	ls->f_bsize = ds->f_bsize;
	ls->f_blocks = (uint64_t)ds->f_blocks;
	ls->f_bfree = (uint64_t)ds->f_bfree;
	ls->f_bavail = (ds->f_bavail > 0) ? (uint64_t)ds->f_bavail : 0;
	ls->f_files = (uint64_t)ds->f_files;
	ls->f_ffree = (uint64_t)ds->f_ffree;
	ls->f_fsid[0] = ds->f_fsid[0];
	ls->f_fsid[1] = ds->f_fsid[1];
	ls->f_namelen = 255;
	ls->f_frsize = ds->f_bsize;
	ls->f_flags = 0;
}

int64_t
handle_statfs(uint64_t path_ptr, uint64_t buf_ptr)
{
	if (path_ptr == 0 || buf_ptr == 0)
		return -L_EFAULT;
	const char *path = (const char *)(uintptr_t)path_ptr;
	char rbuf[512];
	int rerr = resolve_guest_path(L_AT_FDCWD, path, rbuf, sizeof(rbuf),
	    RGP_READ, &path, NULL);
	if (rerr < 0)
		return rerr;
	struct dfly_statfs ds;
	int64_t r = dfly_syscall2(DFLY_SYS_statfs,
	    (uint64_t)(uintptr_t)path, (uint64_t)(uintptr_t)&ds);
	if (r < 0)
		return bsd_neg_to_linux(r);
	dfly_statfs_to_linux(&ds, (struct linux_statfs *)(uintptr_t)buf_ptr);
	return 0;
}

int64_t
handle_fstatfs(uint64_t fd, uint64_t buf_ptr)
{
	if (buf_ptr == 0)
		return -L_EFAULT;
	struct dfly_statfs ds;
	int64_t r = dfly_syscall2(DFLY_SYS_fstatfs, fd,
	    (uint64_t)(uintptr_t)&ds);
	if (r < 0)
		return bsd_neg_to_linux(r);
	dfly_statfs_to_linux(&ds, (struct linux_statfs *)(uintptr_t)buf_ptr);
	return 0;
}

int64_t
handle_getdents(uint64_t fd, uint64_t buf_ptr, uint64_t count)
{
	int64_t vret = 0;
	if (tr_procfs_try_getdents((int)fd, buf_ptr, count, 0, &vret))
		return vret;
	if (buf_ptr == 0)
		return -L_EFAULT;
	if (count < 24)
		return -L_EINVAL;

	uint8_t kbuf[4096];
	size_t read_sz = (size_t)((count * 3ULL) / 4ULL);
	if (read_sz > sizeof(kbuf))
		read_sz = sizeof(kbuf);
	if (read_sz < 64)
		read_sz = 64;

	int64_t r = dfly_syscall3(DFLY_SYS_getdents, fd,
	    (uint64_t)(uintptr_t)kbuf, (uint64_t)read_sz);
	if (r <= 0)
		return bsd_neg_to_linux(r);

	uint8_t *out = (uint8_t *)(uintptr_t)buf_ptr;
	size_t in_pos = 0;
	size_t out_pos = 0;
	int64_t seq = 1;

	while (in_pos + 16 <= (size_t)r) {
		const struct dfly_dirent *dd =
		    (const struct dfly_dirent *)(kbuf + in_pos);
		size_t namlen = (size_t)dd->d_namlen;
		if (namlen > 255)
			break;
		size_t d_reclen = (16 + namlen + 1 + 7) & ~(size_t)7;
		if (in_pos + d_reclen > (size_t)r)
			break;

		size_t l_reclen = (18 + namlen + 2 + 7) & ~(size_t)7;
		if (out_pos + l_reclen > (size_t)count)
			break;

		uint8_t *dst = out + out_pos;
		k_bzero(dst, l_reclen);
		uint64_t ino = dd->d_ino;
		uint64_t doff = (uint64_t)(seq++);
		uint16_t lr16 = (uint16_t)l_reclen;
		uint8_t dtype = dd->d_type;
		if (dtype == 15)
			dtype = 0;
		k_memcpy(dst + 0, &ino, 8);
		k_memcpy(dst + 8, &doff, 8);
		k_memcpy(dst + 16, &lr16, 2);
		k_memcpy(dst + 18, dd->d_name, namlen);
		dst[18 + namlen] = 0;
		dst[l_reclen - 1] = dtype;

		in_pos += d_reclen;
		out_pos += l_reclen;
	}

	if (out_pos == 0 && r > 0)
		return -L_EINVAL;
	return (int64_t)out_pos;
}

int64_t
handle_getdents64(uint64_t fd, uint64_t buf_ptr, uint64_t count)
{
	int64_t vret = 0;
	if (tr_procfs_try_getdents((int)fd, buf_ptr, count, 1, &vret))
		return vret;
	if (buf_ptr == 0)
		return -L_EFAULT;
	if (count < 24)
		return -L_EINVAL;

	uint8_t kbuf[4096];
	size_t read_sz = (size_t)((count * 3ULL) / 4ULL);
	if (read_sz > sizeof(kbuf))
		read_sz = sizeof(kbuf);
	if (read_sz < 64)
		read_sz = 64;

	int64_t r = dfly_syscall3(DFLY_SYS_getdents, fd,
	    (uint64_t)(uintptr_t)kbuf, (uint64_t)read_sz);
	if (r <= 0)
		return bsd_neg_to_linux(r);

	uint8_t *out = (uint8_t *)(uintptr_t)buf_ptr;
	size_t in_pos = 0;
	size_t out_pos = 0;
	int64_t seq = 1;

	while (in_pos + 16 <= (size_t)r) {
		const struct dfly_dirent *dd =
		    (const struct dfly_dirent *)(kbuf + in_pos);
		size_t namlen = (size_t)dd->d_namlen;
		if (namlen > 255)
			break;
		size_t d_reclen = (16 + namlen + 1 + 7) & ~(size_t)7;
		if (in_pos + d_reclen > (size_t)r)
			break;

		size_t l_reclen = (19 + namlen + 1 + 7) & ~(size_t)7;
		if (out_pos + l_reclen > (size_t)count)
			break;

		uint8_t *dst = out + out_pos;
		k_bzero(dst, l_reclen);
		uint64_t ino = dd->d_ino;
		int64_t doff = seq++;
		uint16_t lr16 = (uint16_t)l_reclen;
		uint8_t dtype = dd->d_type;
		if (dtype == 15)
			dtype = 0;
		k_memcpy(dst + 0, &ino, 8);
		k_memcpy(dst + 8, &doff, 8);
		k_memcpy(dst + 16, &lr16, 2);
		dst[18] = dtype;
		k_memcpy(dst + 19, dd->d_name, namlen);
		dst[19 + namlen] = 0;

		in_pos += d_reclen;
		out_pos += l_reclen;
	}

	if (out_pos == 0 && r > 0)
		return -L_EINVAL;
	return (int64_t)out_pos;
}

static int64_t
utimes_common(uint64_t dfd, uint64_t path_ptr, uint64_t tv_ptr)
{
	if (path_ptr == 0)
		return -L_EFAULT;
	if (tv_ptr == 0)
		return handle_utimensat(dfd, path_ptr, 0, 0);
	struct linux_timeval tv[2];
	k_memcpy(tv, (const void *)(uintptr_t)tv_ptr, sizeof(tv));
	struct linux_timespec ts[2];
	for (int i = 0; i < 2; i++) {
		if (tv[i].tv_usec < 0 || tv[i].tv_usec >= 1000000LL)
			return -L_EINVAL;
		ts[i].tv_sec = tv[i].tv_sec;
		ts[i].tv_nsec = tv[i].tv_usec * 1000LL;
	}
	return handle_utimensat(dfd, path_ptr, (uint64_t)(uintptr_t)ts, 0);
}

int64_t
handle_utime(uint64_t path_ptr, uint64_t times_ptr)
{
	if (path_ptr == 0)
		return -L_EFAULT;
	if (times_ptr == 0)
		return handle_utimensat(L_AT_FDCWD, path_ptr, 0, 0);
	struct linux_utimbuf ub;
	k_memcpy(&ub, (const void *)(uintptr_t)times_ptr, sizeof(ub));
	struct linux_timespec ts[2];
	ts[0].tv_sec = ub.actime;
	ts[0].tv_nsec = 0;
	ts[1].tv_sec = ub.modtime;
	ts[1].tv_nsec = 0;
	return handle_utimensat(L_AT_FDCWD, path_ptr,
	    (uint64_t)(uintptr_t)ts, 0);
}

int64_t
handle_utimes(uint64_t path_ptr, uint64_t tv_ptr)
{
	return utimes_common(L_AT_FDCWD, path_ptr, tv_ptr);
}

int64_t
handle_futimesat(uint64_t dfd, uint64_t path_ptr, uint64_t tv_ptr)
{
	return utimes_common(dfd, path_ptr, tv_ptr);
}

int64_t
handle_fchmodat2(uint64_t dfd, uint64_t path_ptr, uint64_t mode,
    uint64_t lflags)
{
	if (lflags & ~(uint64_t)(L_AT_SYMLINK_NOFOLLOW | L_AT_EMPTY_PATH))
		return -L_EINVAL;
	const char *cp = (const char *)(uintptr_t)path_ptr;
	if (cp == NULL)
		return -L_EFAULT;
	if ((lflags & L_AT_EMPTY_PATH) && cp[0] == 0) {
		int64_t r = dfly_syscall2(DFLY_SYS_fchmod, dfd, mode);
		if (g_fake_root && r == -1 /* EPERM */ && (mode & 06000)) {
			r = dfly_syscall2(DFLY_SYS_fchmod, dfd,
			    mode & ~06000ULL);
		}
		return bsd_neg_to_linux(r);
	}
	uint64_t dflags = 0;
	int nofollow = (lflags & L_AT_SYMLINK_NOFOLLOW) ? 1 : 0;
	if (nofollow)
		dflags |= DFLY_AT_SYMLINK_NOFOLLOW;
	char rbuf[512];
	uint64_t ddfd = trans_dirfd((int64_t)dfd);
	int rabs = 0;
	int rerr = resolve_guest_path((int64_t)dfd, cp, rbuf, sizeof(rbuf),
	    RGP_WRITE | (nofollow ? RGP_NOFOLLOW : 0), &cp, &rabs);
	if (rerr < 0)
		return rerr;
	if (rabs)
		ddfd = DFLY_AT_FDCWD;
	int64_t r = dfly_syscall4(DFLY_SYS_fchmodat,
	    ddfd, (uint64_t)(uintptr_t)cp, mode, dflags);
	if (g_fake_root && r == -1 /* EPERM */ && (mode & 06000)) {
		r = dfly_syscall4(DFLY_SYS_fchmodat,
		    ddfd, (uint64_t)(uintptr_t)cp,
		    mode & ~06000ULL, dflags);
	}
	if (nofollow && (r == -31 /* EMLINK */ || r == -79 /* EFTYPE */))
		return -L_EOPNOTSUPP;
	return bsd_neg_to_linux(r);
}

int64_t
handle_openat2(uint64_t dfd, uint64_t path_ptr, uint64_t how_ptr,
    uint64_t size)
{
	if (how_ptr == 0 || path_ptr == 0)
		return -L_EFAULT;
	if (size < sizeof(struct linux_open_how))
		return -L_EINVAL;
	if (size > 4096)
		return -L_E2BIG;
	const uint8_t *raw = (const uint8_t *)(uintptr_t)how_ptr;
	for (uint64_t i = sizeof(struct linux_open_how); i < size; i++) {
		if (raw[i] != 0)
			return -L_E2BIG;
	}
	struct linux_open_how how;
	k_memcpy(&how, raw, sizeof(how));
	if (how.resolve & ~0x3fULL)
		return -L_EINVAL;
	if (how.mode != 0 && (how.flags & (L_O_CREAT | 0x410000ULL)) == 0)
		return -L_EINVAL;
	if (how.mode & ~07777ULL)
		return -L_EINVAL;
	if (how.resolve & ~L_RESOLVE_NO_MAGICLINKS)
		return -L_ENOSYS;
	if (how.resolve & L_RESOLVE_NO_MAGICLINKS) {
		const char *p = (const char *)(uintptr_t)path_ptr;
		uint64_t tmp = 0;
		if (is_proc_self_exe(p) || parse_proc_self_fd(p, &tmp))
			return -L_ELOOP;
	}
	return handle_openat(dfd, path_ptr, how.flags, how.mode);
}

int64_t
handle_utimensat(uint64_t dfd, uint64_t path_ptr, uint64_t ts_ptr,
    uint64_t lflags)
{
	struct linux_timespec dts[2];
	uint64_t arg_ts = 0;
	if (ts_ptr != 0) {
		k_memcpy(dts, (const void *)(uintptr_t)ts_ptr, sizeof(dts));
		for (int i = 0; i < 2; i++) {
			if (dts[i].tv_nsec == L_UTIME_NOW)
				dts[i].tv_nsec = DFLY_UTIME_NOW;
			else if (dts[i].tv_nsec == L_UTIME_OMIT)
				dts[i].tv_nsec = DFLY_UTIME_OMIT;
		}
		arg_ts = (uint64_t)(uintptr_t)dts;
	}
	if (path_ptr == 0) {
		return bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_futimens, dfd, arg_ts));
	}
	uint64_t dflags = 0;
	int nofollow = (lflags & L_AT_SYMLINK_NOFOLLOW) ? 1 : 0;
	if (nofollow)
		dflags |= DFLY_AT_SYMLINK_NOFOLLOW;
	const char *up = (const char *)(uintptr_t)path_ptr;
	char rbuf[512];
	uint64_t ddfd = trans_dirfd((int64_t)dfd);
	int rabs = 0;
	int rerr = resolve_guest_path((int64_t)dfd, up, rbuf, sizeof(rbuf),
	    RGP_WRITE | (nofollow ? RGP_NOFOLLOW : 0), &up, &rabs);
	if (rerr < 0)
		return rerr;
	if (rabs)
		ddfd = DFLY_AT_FDCWD;
	return bsd_neg_to_linux(dfly_syscall4(DFLY_SYS_utimensat,
	    ddfd, (uint64_t)(uintptr_t)up, arg_ts, dflags));
}

int64_t
handle_stat_common(uint64_t dfly_sys, uint64_t a1, uint64_t a2,
    uint64_t linux_buf, uint64_t a4, int has_4)
{
	struct dfly_stat ds;
	if (linux_buf == 0)
		return -L_EFAULT;
	int64_t r = has_4 ?
	    dfly_syscall4(dfly_sys, a1, a2, (uint64_t)(uintptr_t)&ds, a4) :
	    dfly_syscall2(dfly_sys, a1, (uint64_t)(uintptr_t)&ds);
	if (r < 0)
		return bsd_neg_to_linux(r);
	dfly_stat_to_linux(&ds, (struct linux_stat *)(uintptr_t)linux_buf);
	return 0;
}

int64_t
handle_newfstatat(uint64_t dfd, uint64_t path_ptr, uint64_t buf_ptr,
    uint64_t lflags)
{
	const char *path = (const char *)(uintptr_t)path_ptr;
	if (path == NULL || buf_ptr == 0)
		return -L_EFAULT;
	if ((lflags & L_AT_EMPTY_PATH) && path[0] == 0) {
		return handle_stat_common(DFLY_SYS_fstat,
		    (uint64_t)(int32_t)dfd, 0, buf_ptr, 0, 0);
	}
	int nofollow = (lflags & L_AT_SYMLINK_NOFOLLOW) ? 1 : 0;
	char psbuf[512];
	const char *pspath = resolve_dfd_proc_sys((int64_t)dfd, path, psbuf);
	int vs = try_stat_proc_virtual_nf(pspath,
	    (struct linux_stat *)(uintptr_t)buf_ptr, nofollow);
	if (vs < 0)
		return vs;
	if (vs > 0)
		return 0;
	uint64_t dflags = 0;
	if (nofollow)
		dflags |= DFLY_AT_SYMLINK_NOFOLLOW;
	if (g_chroot_mode) {
		struct dfly_stat fds;
		int64_t ferr = 0;
		if (resolve_chroot_stat_fast(path, nofollow, &fds, &ferr)) {
			if (ferr < 0)
				return ferr;
			dfly_stat_to_linux(&fds,
			    (struct linux_stat *)(uintptr_t)buf_ptr);
			return 0;
		}
	}
	char rbuf[512];
	uint64_t ddfd = trans_dirfd((int64_t)dfd);
	int rabs = 0;
	int rerr = resolve_guest_path((int64_t)dfd, path, rbuf, sizeof(rbuf),
	    RGP_READ | (nofollow ? RGP_NOFOLLOW : 0), &path, &rabs);
	if (rerr < 0)
		return rerr;
	if (rabs)
		ddfd = DFLY_AT_FDCWD;
	return handle_stat_common(DFLY_SYS_fstatat, ddfd,
	    (uint64_t)(uintptr_t)path, buf_ptr, dflags, 1);
}

int64_t
handle_statx(uint64_t dfd, uint64_t path_ptr, uint64_t lflags,
    uint64_t mask, uint64_t buf_ptr)
{
	(void)mask;
	const char *path = (const char *)(uintptr_t)path_ptr;
	if (path == NULL || buf_ptr == 0)
		return -L_EFAULT;

	struct dfly_stat ds;
	int64_t r;
	if ((lflags & L_AT_EMPTY_PATH) && path[0] == 0) {
		r = dfly_syscall2(DFLY_SYS_fstat, (uint64_t)(int32_t)dfd,
		    (uint64_t)(uintptr_t)&ds);
	} else {
		char psbuf[512];
		const char *pspath = resolve_dfd_proc_sys((int64_t)dfd, path,
		    psbuf);
		int nofollow = (lflags & L_AT_SYMLINK_NOFOLLOW) ? 1 : 0;
		struct linux_stat vls;
		int vs = try_stat_proc_virtual_nf(pspath, &vls, nofollow);
		if (vs < 0)
			return vs;
		if (vs > 0) {
			struct linux_statx sx;
			k_bzero(&sx, sizeof(sx));
			sx.stx_mask = L_STATX_BASIC_STATS;
			sx.stx_blksize = 4096;
			sx.stx_nlink = (uint32_t)vls.st_nlink;
			sx.stx_mode = (uint16_t)vls.st_mode;
			sx.stx_ino = vls.st_ino;
			k_memcpy((void *)(uintptr_t)buf_ptr, &sx, sizeof(sx));
			return 0;
		}
		uint64_t dflags = 0;
		if (nofollow)
			dflags |= DFLY_AT_SYMLINK_NOFOLLOW;
		int fast_done = 0;
		if (g_chroot_mode) {
			int64_t ferr = 0;
			if (resolve_chroot_stat_fast(path, nofollow, &ds,
			    &ferr)) {
				if (ferr < 0)
					return ferr;
				r = 0;
				fast_done = 1;
			}
		}
		if (!fast_done) {
			char rbuf[512];
			uint64_t ddfd = trans_dirfd((int64_t)dfd);
			int rabs = 0;
			int rerr = resolve_guest_path((int64_t)dfd, path, rbuf,
			    sizeof(rbuf),
			    RGP_READ | (nofollow ? RGP_NOFOLLOW : 0),
			    &path, &rabs);
			if (rerr < 0)
				return rerr;
			if (rabs)
				ddfd = DFLY_AT_FDCWD;
			r = dfly_syscall4(DFLY_SYS_fstatat, ddfd,
			    (uint64_t)(uintptr_t)path,
			    (uint64_t)(uintptr_t)&ds, dflags);
		}
	}
	if (r < 0)
		return bsd_neg_to_linux(r);

	struct linux_statx sx;
	k_bzero(&sx, sizeof(sx));
	sx.stx_mask = L_STATX_BASIC_STATS;
	sx.stx_blksize = (uint32_t)ds.st_blksize;
	sx.stx_nlink = (uint32_t)ds.st_nlink;
	sx.stx_uid = (g_fake_root && ds.st_uid == g_host_uid) ? 0 : ds.st_uid;
	sx.stx_gid = (g_fake_root && ds.st_gid == g_host_gid) ? 0 : ds.st_gid;
	sx.stx_mode = (uint16_t)ds.st_mode;
	sx.stx_ino = ds.st_ino;
	sx.stx_size = (uint64_t)ds.st_size;
	sx.stx_blocks = (uint64_t)ds.st_blocks;
	sx.stx_atime.tv_sec = ds.st_atim_sec;
	sx.stx_atime.tv_nsec = (uint32_t)ds.st_atim_nsec;
	sx.stx_mtime.tv_sec = ds.st_mtim_sec;
	sx.stx_mtime.tv_nsec = (uint32_t)ds.st_mtim_nsec;
	sx.stx_ctime.tv_sec = ds.st_ctim_sec;
	sx.stx_ctime.tv_nsec = (uint32_t)ds.st_ctim_nsec;
	sx.stx_dev_major = (uint32_t)((ds.st_dev >> 8) & 0xffU);
	sx.stx_dev_minor = (uint32_t)(ds.st_dev & 0xffU);
	sx.stx_rdev_major = (uint32_t)((ds.st_rdev >> 8) & 0xffU);
	sx.stx_rdev_minor = (uint32_t)(ds.st_rdev & 0xffU);
	if ((ds.st_mode & 0170000) == 0020000 && sx.stx_rdev_major == 34U)
		sx.stx_rdev_major = 226U;
	k_memcpy((void *)(uintptr_t)buf_ptr, &sx, sizeof(sx));
	return 0;
}

static int64_t
copy_proc_self_exe(char *buf, uint64_t bufsiz)
{
	const char *src = g_guest_exe_path;
	char stripped[512];
	if (g_chroot_mode && strip_chroot_prefix(src, stripped, sizeof(stripped)))
		src = stripped;
	size_t n = k_strlen(src);
	if (n > bufsiz)
		n = bufsiz;
	for (size_t i = 0; i < n; i++)
		buf[i] = src[i];
	return (int64_t)n;
}

int64_t
handle_readlink(uint64_t path_ptr, uint64_t buf_ptr, uint64_t bufsiz)
{
	const char *path = (const char *)(uintptr_t)path_ptr;
	char *buf = (char *)(uintptr_t)buf_ptr;
	if (path == NULL || buf == NULL)
		return -L_EFAULT;
	if (is_proc_self_exe(path))
		return copy_proc_self_exe(buf, bufsiz);
	int64_t vret = 0;
	if (try_readlink_proc_virtual(path, buf, bufsiz, &vret))
		return vret;
	char rbuf[512];
	int rerr = resolve_guest_path(L_AT_FDCWD, path, rbuf, sizeof(rbuf),
	    RGP_READ | RGP_NOFOLLOW, &path, NULL);
	if (rerr < 0)
		return rerr;
	return bsd_neg_to_linux(
	    dfly_syscall3(DFLY_SYS_readlink, (uint64_t)(uintptr_t)path,
	    buf_ptr, bufsiz));
}

int64_t
handle_readlinkat(uint64_t dfd, uint64_t path_ptr, uint64_t buf_ptr,
    uint64_t bufsiz)
{
	const char *path = (const char *)(uintptr_t)path_ptr;
	char *buf = (char *)(uintptr_t)buf_ptr;
	if (path == NULL || buf == NULL)
		return -L_EFAULT;
	if (is_proc_self_exe(path))
		return copy_proc_self_exe(buf, bufsiz);
	char psbuf[512];
	const char *pspath = resolve_dfd_proc_sys((int64_t)dfd, path, psbuf);
	int64_t vret = 0;
	if (try_readlink_proc_virtual(pspath, buf, bufsiz, &vret))
		return vret;
	char rbuf[512];
	uint64_t ddfd = trans_dirfd((int64_t)dfd);
	int rabs = 0;
	int rerr = resolve_guest_path((int64_t)dfd, path, rbuf, sizeof(rbuf),
	    RGP_READ | RGP_NOFOLLOW, &path, &rabs);
	if (rerr < 0)
		return rerr;
	if (rabs)
		ddfd = DFLY_AT_FDCWD;
	return bsd_neg_to_linux(dfly_syscall4(DFLY_SYS_readlinkat,
	    ddfd, (uint64_t)(uintptr_t)path, buf_ptr, bufsiz));
}

static void
dfly_termios_to_linux(const struct dfly_termios *dt, struct linux_termios *lt)
{
	k_bzero(lt, sizeof(*lt));
	if (dt->c_iflag & 0x0100U) lt->c_iflag |= 0x0100U; /* ICRNL */
	if (dt->c_iflag & 0x0200U) lt->c_iflag |= 0x0400U; /* IXON */
	if (dt->c_oflag & 0x0001U) lt->c_oflag |= 0x0001U; /* OPOST */
	if (dt->c_oflag & 0x0002U) lt->c_oflag |= 0x0004U; /* ONLCR */
	lt->c_cflag = 0x0030U | 0x0080U | 0x000fU; /* CS8 | CREAD | B38400 */
	if (dt->c_lflag & 0x0080U) lt->c_lflag |= 0x0001U; /* ISIG */
	if (dt->c_lflag & 0x0100U) lt->c_lflag |= 0x0002U; /* ICANON */
	if (dt->c_lflag & 0x0008U) lt->c_lflag |= 0x0008U; /* ECHO */
	if (dt->c_lflag & 0x0400U) lt->c_lflag |= 0x8000U; /* IEXTEN */
	lt->c_cc[0]  = dt->c_cc[8];  /* VINTR */
	lt->c_cc[1]  = dt->c_cc[9];  /* VQUIT */
	lt->c_cc[2]  = dt->c_cc[3];  /* VERASE */
	lt->c_cc[3]  = dt->c_cc[5];  /* VKILL */
	lt->c_cc[4]  = dt->c_cc[0];  /* VEOF */
	lt->c_cc[5]  = dt->c_cc[17]; /* VTIME */
	lt->c_cc[6]  = dt->c_cc[16]; /* VMIN */
	lt->c_cc[8]  = dt->c_cc[12]; /* VSTART */
	lt->c_cc[9]  = dt->c_cc[13]; /* VSTOP */
	lt->c_cc[10] = dt->c_cc[10]; /* VSUSP */
}

static void
linux_termios_to_dfly(const struct linux_termios *lt, struct dfly_termios *dt)
{
	dt->c_iflag &= ~(uint32_t)(0x0100U | 0x0200U);
	if (lt->c_iflag & 0x0100U) dt->c_iflag |= 0x0100U;
	if (lt->c_iflag & 0x0400U) dt->c_iflag |= 0x0200U;
	dt->c_oflag &= ~(uint32_t)(0x0001U | 0x0002U);
	if (lt->c_oflag & 0x0001U) dt->c_oflag |= 0x0001U;
	if (lt->c_oflag & 0x0004U) dt->c_oflag |= 0x0002U;
	dt->c_lflag &= ~(uint32_t)(0x0080U | 0x0100U | 0x0008U | 0x0400U);
	if (lt->c_lflag & 0x0001U) dt->c_lflag |= 0x0080U;
	if (lt->c_lflag & 0x0002U) dt->c_lflag |= 0x0100U;
	if (lt->c_lflag & 0x0008U) dt->c_lflag |= 0x0008U;
	if (lt->c_lflag & 0x8000U) dt->c_lflag |= 0x0400U;
	dt->c_cc[8]  = lt->c_cc[0];
	dt->c_cc[9]  = lt->c_cc[1];
	dt->c_cc[3]  = lt->c_cc[2];
	dt->c_cc[5]  = lt->c_cc[3];
	dt->c_cc[0]  = lt->c_cc[4];
	dt->c_cc[17] = lt->c_cc[5];
	dt->c_cc[16] = lt->c_cc[6];
	dt->c_cc[12] = lt->c_cc[8];
	dt->c_cc[13] = lt->c_cc[9];
	dt->c_cc[10] = lt->c_cc[10];
}

int64_t
handle_ioctl(uint64_t fd, uint64_t req, uint64_t arg)
{
	uint64_t cmd = (uint64_t)(uint32_t)req;
	switch (cmd) {
	case L_FIONBIO: {
		if (arg == 0)
			return -L_EFAULT;
		int val = *(const int *)(uintptr_t)arg;
		int64_t fl = handle_fcntl(fd, L_F_GETFL, 0);
		if (fl < 0)
			return fl;
		uint64_t nfl = val ? ((uint64_t)fl | L_O_NONBLOCK) :
		    ((uint64_t)fl & ~(uint64_t)L_O_NONBLOCK);
		return handle_fcntl(fd, L_F_SETFL, nfl);
	}
	case L_FIOCLEX:
		return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_fcntl, fd,
		    DFLY_F_SETFD, DFLY_FD_CLOEXEC));
	case L_FIONCLEX:
		return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_fcntl, fd,
		    DFLY_F_SETFD, 0));
	case L_FIONREAD:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_FIONREAD, arg));
	case L_FIOASYNC:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_FIOASYNC, arg));
	case L_FIOSETOWN:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_FIOSETOWN, arg));
	case L_FIOGETOWN:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_FIOGETOWN, arg));
	case L_SIOCSPGRP:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_SIOCSPGRP, arg));
	case L_SIOCGPGRP:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_SIOCGPGRP, arg));
	case L_TIOCGWINSZ:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_TIOCGWINSZ, arg));
	case L_TIOCSWINSZ:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_TIOCSWINSZ, arg));
	case L_TIOCGPGRP:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_TIOCGPGRP, arg));
	case L_TIOCSPGRP:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_TIOCSPGRP, arg));
	case L_TIOCSCTTY:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_TIOCSCTTY, 0));
	case L_TIOCNOTTY:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_TIOCNOTTY, 0));
	case L_TIOCSPTLCK:
		return bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_ioctl, fd, DFLY_TIOCISPTMASTER));
	case L_TIOCGPTLCK: {
		if (arg == 0)
			return -L_EFAULT;
		int64_t r = dfly_syscall2(DFLY_SYS_ioctl, fd, DFLY_TIOCISPTMASTER);
		if (r < 0)
			return bsd_neg_to_linux(r);
		*(int32_t *)(uintptr_t)arg = 0;
		return 0;
	}
	case L_TIOCGPTN: {
		if (arg == 0)
			return -L_EFAULT;
		int64_t r = dfly_syscall2(DFLY_SYS_ioctl, fd, DFLY_TIOCISPTMASTER);
		if (r < 0)
			return bsd_neg_to_linux(r);
		char namebuf[64];
		k_bzero(namebuf, sizeof(namebuf));
		struct dfly_fiodname_args fa;
		fa.name = namebuf;
		fa.len = (unsigned int)sizeof(namebuf);
		fa.pad = 0;
		r = dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_FIODNAME,
		    (uint64_t)(uintptr_t)&fa);
		if (r < 0)
			return bsd_neg_to_linux(r);
		namebuf[sizeof(namebuf) - 1] = 0;
		const char *slash = NULL;
		for (const char *p = namebuf; *p != 0; p++) {
			if (*p == '/')
				slash = p;
		}
		const char *digits = (slash != NULL) ? (slash + 1) : namebuf;
		if (digits[0] < '0' || digits[0] > '9')
			return -L_ENOTTY;
		uint32_t ptn = 0;
		for (const char *p = digits; *p != 0; p++) {
			if (*p < '0' || *p > '9')
				return -L_ENOTTY;
			ptn = ptn * 10U + (uint32_t)(*p - '0');
		}
		*(uint32_t *)(uintptr_t)arg = ptn;
		return 0;
	}
	case L_TCGETS: {
		if (arg == 0)
			return -L_EFAULT;
		struct dfly_termios dt;
		int64_t r = dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_TIOCGETA,
		    (uint64_t)(uintptr_t)&dt);
		if (r < 0)
			return bsd_neg_to_linux(r);
		struct linux_termios lt;
		dfly_termios_to_linux(&dt, &lt);
		k_memcpy((void *)(uintptr_t)arg, &lt, sizeof(lt));
		return 0;
	}
	case L_TCSETS:
	case L_TCSETSW:
	case L_TCSETSF: {
		if (arg == 0)
			return -L_EFAULT;
		struct dfly_termios dt;
		int64_t r = dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_TIOCGETA,
		    (uint64_t)(uintptr_t)&dt);
		if (r < 0)
			return bsd_neg_to_linux(r);
		struct linux_termios lt;
		k_memcpy(&lt, (const void *)(uintptr_t)arg, sizeof(lt));
		linux_termios_to_dfly(&lt, &dt);
		uint64_t dreq = (cmd == L_TCSETS) ? DFLY_TIOCSETA :
		    ((cmd == L_TCSETSW) ? DFLY_TIOCSETAW : DFLY_TIOCSETAF);
		return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_ioctl, fd,
		    dreq, (uint64_t)(uintptr_t)&dt));
	}
	default: {
		/* Translate Linux DRM ('d'), dma-buf ('b'), and sync_file ('>') ioctls. */
		uint32_t ioc_type = (uint32_t)((cmd >> 8) & 0xffU);
		uint32_t ioc_nr = (uint32_t)(cmd & 0xffU);
		uint32_t ioc_sz = (uint32_t)((cmd >> 16) & 0x1fffU);
		if (ioc_type == 'd' || ioc_type == 'b' || ioc_type == '>') {
			if (ioc_type == 'd' && ioc_nr == 0x2d && ioc_sz == 12) {
				/* DRM_IOCTL_PRIME_HANDLE_TO_FD: translate DRM_CLOEXEC */
				if (arg == 0)
					return -L_EFAULT;
				struct {
					uint32_t handle;
					uint32_t flags;
					int32_t  fd;
				} ph, kph;
				k_memcpy(&ph, (const void *)(uintptr_t)arg,
				    sizeof(ph));
				kph.handle = ph.handle;
				kph.flags = (ph.flags & 0x2U) |
				    ((ph.flags & 0x80000U) ? 0x20000U : 0U);
				kph.fd = -1;
				int64_t r = dfly_syscall3(DFLY_SYS_ioctl, fd,
				    0xc00c642dUL, (uint64_t)(uintptr_t)&kph);
				if (r < 0)
					return bsd_neg_to_linux(r);
				ph.fd = kph.fd;
				k_memcpy((void *)(uintptr_t)arg, &ph,
				    sizeof(ph));
				return 0;
			}
			uint32_t ldir = (uint32_t)((cmd >> 30) & 0x3U);
			uint64_t ddir = 0;
			if (ldir == 0)      ddir = 0x20000000ULL; /* IOC_VOID */
			else if (ldir == 1) ddir = 0x80000000ULL; /* IOC_IN */
			else if (ldir == 2) ddir = 0x40000000ULL; /* IOC_OUT */
			else                ddir = 0xc0000000ULL; /* IOC_INOUT */
			uint64_t dcmd = ddir | ((uint64_t)ioc_sz << 16) |
			    ((uint64_t)ioc_type << 8) | (uint64_t)ioc_nr;
			return bsd_neg_to_linux(
			    dfly_syscall3(DFLY_SYS_ioctl, fd, dcmd, arg));
		}
		return -L_ENOTTY;
	}
	}
}

int64_t
handle_copy_file_range(int64_t fd_in, uint64_t off_in_ptr, int64_t fd_out,
    uint64_t off_out_ptr, uint64_t len, uint64_t flags)
{
	if (flags != 0)
		return -L_EINVAL;
	if (len == 0)
		return 0;

	int64_t *off_in = (int64_t *)(uintptr_t)off_in_ptr;
	int64_t *off_out = (int64_t *)(uintptr_t)off_out_ptr;
	if ((off_in != NULL && *off_in < 0) ||
	    (off_out != NULL && *off_out < 0))
		return -L_EINVAL;

	uint8_t buf[4096];
	uint64_t total = 0;
	while (total < len) {
		size_t chunk = (len - total > sizeof(buf)) ?
		    sizeof(buf) : (size_t)(len - total);
		int64_t nr;
		if (off_in != NULL) {
			nr = dfly_syscall5(DFLY_SYS_extpread, (uint64_t)fd_in,
			    (uint64_t)(uintptr_t)buf, chunk, 0,
			    (uint64_t)*off_in);
		} else {
			nr = dfly_syscall3(DFLY_SYS_read, (uint64_t)fd_in,
			    (uint64_t)(uintptr_t)buf, chunk);
		}
		if (nr < 0)
			return (total > 0) ? (int64_t)total : bsd_neg_to_linux(nr);
		if (nr == 0)
			break;

		int64_t written = 0;
		while (written < nr) {
			int64_t nw;
			if (off_out != NULL) {
				nw = dfly_syscall5(DFLY_SYS_extpwrite,
				    (uint64_t)fd_out,
				    (uint64_t)(uintptr_t)(buf + written),
				    (uint64_t)(nr - written), 0,
				    (uint64_t)(*off_out + written));
			} else {
				nw = dfly_syscall3(DFLY_SYS_write,
				    (uint64_t)fd_out,
				    (uint64_t)(uintptr_t)(buf + written),
				    (uint64_t)(nr - written));
			}
			if (nw <= 0) {
				if (off_in != NULL)
					*off_in += written;
				if (off_out != NULL)
					*off_out += written;
				total += (uint64_t)written;
				if (total > 0)
					return (int64_t)total;
				return (nw < 0) ? bsd_neg_to_linux(nw) : 0;
			}
			written += nw;
		}
		if (off_in != NULL)
			*off_in += written;
		if (off_out != NULL)
			*off_out += written;
		total += (uint64_t)written;
	}
	return (int64_t)total;
}

int64_t
handle_close_range(uint32_t first, uint32_t last, uint32_t flags)
{
	if (first > last)
		return -L_EINVAL;
	if (flags & ~(L_CLOSE_RANGE_UNSHARE | L_CLOSE_RANGE_CLOEXEC))
		return -L_EINVAL;
	if (flags & L_CLOSE_RANGE_UNSHARE)
		return -L_ENOSYS;
	if (flags == 0 && last >= 0x7fffffffU)
		return bsd_neg_to_linux(dfly_syscall1(DFLY_SYS_closefrom,
		    (uint64_t)first));
	if (last - first > 4096U)
		return -L_ENOSYS;
	if (flags == 0) {
		for (uint32_t fd = first; ; fd++) {
			dfly_syscall1(DFLY_SYS_close, (uint64_t)fd);
			if (fd == last)
				break;
		}
		return 0;
	}
	for (uint32_t fd = first; ; fd++) {
		dfly_syscall3(DFLY_SYS_fcntl, (uint64_t)fd, DFLY_F_SETFD, 1);
		if (fd == last)
			break;
	}
	return 0;
}

int64_t
handle_preadv(uint64_t fd, uint64_t iov_ptr, int64_t iovcnt, int64_t off)
{
	if (iovcnt < 0 || iovcnt > 1024 || off < 0)
		return -L_EINVAL;
	if (iovcnt == 0)
		return 0;
	if (iov_ptr == 0)
		return -L_EFAULT;
	const struct linux_iovec *iov =
	    (const struct linux_iovec *)(uintptr_t)iov_ptr;
	int64_t total = 0;
	for (int64_t i = 0; i < iovcnt; i++) {
		if (iov[i].iov_len == 0)
			continue;
		int64_t r = dfly_syscall5(DFLY_SYS_extpread, fd,
		    (uint64_t)(uintptr_t)iov[i].iov_base, iov[i].iov_len, 0,
		    (uint64_t)(off + total));
		if (r < 0)
			return (total > 0) ? total : bsd_neg_to_linux(r);
		total += r;
		if ((uint64_t)r < iov[i].iov_len)
			break;
	}
	return total;
}

int64_t
handle_pwritev(uint64_t fd, uint64_t iov_ptr, int64_t iovcnt, int64_t off)
{
	if (iovcnt < 0 || iovcnt > 1024 || off < 0)
		return -L_EINVAL;
	if (iovcnt == 0)
		return 0;
	if (iov_ptr == 0)
		return -L_EFAULT;
	const struct linux_iovec *iov =
	    (const struct linux_iovec *)(uintptr_t)iov_ptr;
	int64_t total = 0;
	for (int64_t i = 0; i < iovcnt; i++) {
		if (iov[i].iov_len == 0)
			continue;
		int64_t r = dfly_syscall5(DFLY_SYS_extpwrite, fd,
		    (uint64_t)(uintptr_t)iov[i].iov_base, iov[i].iov_len, 0,
		    (uint64_t)(off + total));
		if (r < 0)
			return (total > 0) ? total : bsd_neg_to_linux(r);
		total += r;
		if ((uint64_t)r < iov[i].iov_len)
			break;
	}
	return total;
}

int64_t
handle_preadv2(uint64_t fd, uint64_t iov_ptr, int64_t iovcnt, int64_t off,
    uint64_t flags)
{
	uint64_t known = L_RWF_HIPRI | L_RWF_DSYNC | L_RWF_SYNC |
	    L_RWF_NOWAIT | L_RWF_APPEND;
	if (flags & ~known)
		return -L_EOPNOTSUPP;
	if (flags & (L_RWF_NOWAIT | L_RWF_APPEND))
		return -L_EOPNOTSUPP;
	if (off == -1)
		return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_readv, fd,
		    iov_ptr, (uint64_t)iovcnt));
	if (off < -1)
		return -L_EINVAL;
	return handle_preadv(fd, iov_ptr, iovcnt, off);
}

int64_t
handle_pwritev2(uint64_t fd, uint64_t iov_ptr, int64_t iovcnt, int64_t off,
    uint64_t flags)
{
	uint64_t known = L_RWF_HIPRI | L_RWF_DSYNC | L_RWF_SYNC |
	    L_RWF_NOWAIT | L_RWF_APPEND;
	if (flags & ~known)
		return -L_EOPNOTSUPP;
	if (flags & (L_RWF_NOWAIT | L_RWF_APPEND))
		return -L_EOPNOTSUPP;
	int64_t r;
	if (off == -1)
		r = bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_writev, fd,
		    iov_ptr, (uint64_t)iovcnt));
	else if (off < -1)
		return -L_EINVAL;
	else
		r = handle_pwritev(fd, iov_ptr, iovcnt, off);
	if (r >= 0) {
		if (flags & L_RWF_SYNC)
			dfly_syscall1(DFLY_SYS_fsync, fd);
		else if (flags & L_RWF_DSYNC)
			dfly_syscall1(DFLY_SYS_fdatasync, fd);
	}
	return r;
}
