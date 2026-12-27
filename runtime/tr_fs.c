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
	       k_streq(p, "/var/log/alternatives.log");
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
	if ((!(lflags & L_O_CREAT) || is_linux_state_path(path)) && path[0] == '/')
		path = resolve_linux_path(path, rbuf, sizeof(rbuf), 0);
	int64_t r = dfly_syscall3(DFLY_SYS_open,
	    (uint64_t)(uintptr_t)path,
	    linux_oflags_to_dfly(lflags), mode);
	if ((lflags & L_O_NOFOLLOW) && r == -31 /* EMLINK */)
		return (lflags & L_O_PATH) ? -L_EOPNOTSUPP : -L_ELOOP;
	return bsd_neg_to_linux(r);
}

int64_t
handle_openat(uint64_t dfd, uint64_t path_ptr, uint64_t lflags, uint64_t mode)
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
	if ((!(lflags & L_O_CREAT) || is_linux_state_path(path)) && path[0] == '/')
		path = resolve_linux_path(path, rbuf, sizeof(rbuf), 0);
	int64_t r = dfly_syscall4(DFLY_SYS_openat,
	    trans_dirfd((int64_t)dfd), (uint64_t)(uintptr_t)path,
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
	if (path[0] == '/')
		path = resolve_linux_path(path, rbuf, sizeof(rbuf), 0);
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
handle_getdents64(uint64_t fd, uint64_t buf_ptr, uint64_t count)
{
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
	if (lflags & L_AT_SYMLINK_NOFOLLOW)
		dflags |= DFLY_AT_SYMLINK_NOFOLLOW;
	const char *up = (const char *)(uintptr_t)path_ptr;
	char rbuf[512];
	if (up[0] == '/')
		up = resolve_linux_state_path(up, rbuf, sizeof(rbuf));
	return bsd_neg_to_linux(dfly_syscall4(DFLY_SYS_utimensat,
	    trans_dirfd((int64_t)dfd), (uint64_t)(uintptr_t)up,
	    arg_ts, dflags));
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
	uint64_t dflags = 0;
	int nofollow = (lflags & L_AT_SYMLINK_NOFOLLOW) ? 1 : 0;
	if (nofollow)
		dflags |= DFLY_AT_SYMLINK_NOFOLLOW;
	char rbuf[512];
	if (path[0] == '/')
		path = resolve_linux_path(path, rbuf, sizeof(rbuf), nofollow);
	return handle_stat_common(DFLY_SYS_fstatat, trans_dirfd((int64_t)dfd),
	    (uint64_t)(uintptr_t)path, buf_ptr, dflags, 1);
}

int64_t
handle_readlink(uint64_t path_ptr, uint64_t buf_ptr, uint64_t bufsiz)
{
	const char *path = (const char *)(uintptr_t)path_ptr;
	char *buf = (char *)(uintptr_t)buf_ptr;
	if (path == NULL || buf == NULL)
		return -L_EFAULT;
	if (is_proc_self_exe(path)) {
		size_t n = k_strlen(g_guest_exe_path);
		if (n > bufsiz)
			n = bufsiz;
		for (size_t i = 0; i < n; i++)
			buf[i] = g_guest_exe_path[i];
		return (int64_t)n;
	}
	char rbuf[512];
	if (path[0] == '/')
		path = resolve_linux_path(path, rbuf, sizeof(rbuf), 1);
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
	if (is_proc_self_exe(path)) {
		size_t n = k_strlen(g_guest_exe_path);
		if (n > bufsiz)
			n = bufsiz;
		for (size_t i = 0; i < n; i++)
			buf[i] = g_guest_exe_path[i];
		return (int64_t)n;
	}
	char rbuf[512];
	if (path[0] == '/')
		path = resolve_linux_path(path, rbuf, sizeof(rbuf), 1);
	return bsd_neg_to_linux(dfly_syscall4(DFLY_SYS_readlinkat,
	    trans_dirfd((int64_t)dfd), (uint64_t)(uintptr_t)path,
	    buf_ptr, bufsiz));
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
	default:
		return -L_ENOTTY;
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
