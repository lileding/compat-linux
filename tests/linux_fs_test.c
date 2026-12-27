#include <stdint.h>
#include <stddef.h>

/* Linux x86_64 syscall numbers */
#define L_SYS_read		0
#define L_SYS_write		1
#define L_SYS_close		3
#define L_SYS_fstat		5
#define L_SYS_lseek		8
#define L_SYS_ioctl		16
#define L_SYS_fcntl		72
#define L_SYS_flock		73
#define L_SYS_fsync		74
#define L_SYS_fdatasync		75
#define L_SYS_ftruncate		77
#define L_SYS_getcwd		79
#define L_SYS_chdir		80
#define L_SYS_fchdir		81
#define L_SYS_rename		82
#define L_SYS_mkdir		83
#define L_SYS_rmdir		84
#define L_SYS_link		86
#define L_SYS_unlink		87
#define L_SYS_symlink		88
#define L_SYS_readlink		89
#define L_SYS_chmod		90
#define L_SYS_fchmod		91
#define L_SYS_umask		95
#define L_SYS_statfs		137
#define L_SYS_fstatfs		138
#define L_SYS_getdents64	217
#define L_SYS_exit_group	231
#define L_SYS_openat		257
#define L_SYS_mkdirat		258
#define L_SYS_newfstatat	262
#define L_SYS_unlinkat		263
#define L_SYS_renameat		264
#define L_SYS_utimensat		280

#define AT_FDCWD		(-100)
#define AT_REMOVEDIR		0x0200
#define AT_SYMLINK_NOFOLLOW	0x0100

#define O_RDONLY		0
#define O_RDWR			2
#define O_CREAT			0x0040
#define O_TRUNC			0x0200
#define O_DIRECTORY		0x10000
#define O_CLOEXEC		0x80000

#define SEEK_SET		0
#define LOCK_SH			1
#define LOCK_EX			2
#define LOCK_NB			4
#define LOCK_UN			8

#define F_GETLK			5
#define F_SETLK			6
#define F_RDLCK			0
#define F_WRLCK			1
#define F_UNLCK			2

#define UTIME_NOW		0x3fffffffLL
#define UTIME_OMIT		0x3ffffffeLL

#define TCGETS			0x5401
#define TIOCGWINSZ		0x5413
#define ENOTTY			25

struct linux_stat {
	uint64_t st_dev;
	uint64_t st_ino;
	uint64_t st_nlink;
	uint32_t st_mode;
	uint32_t st_uid;
	uint32_t st_gid;
	uint32_t __pad0;
	uint64_t st_rdev;
	int64_t  st_size;
	int64_t  st_blksize;
	int64_t  st_blocks;
	int64_t  st_atime;
	int64_t  st_atime_nsec;
	int64_t  st_mtime;
	int64_t  st_mtime_nsec;
	int64_t  st_ctime;
	int64_t  st_ctime_nsec;
	int64_t  st_unused[3];
};

struct linux_statfs {
	int64_t  f_type;
	int64_t  f_bsize;
	uint64_t f_blocks;
	uint64_t f_bfree;
	uint64_t f_bavail;
	uint64_t f_files;
	uint64_t f_ffree;
	int32_t  f_fsid[2];
	int64_t  f_namelen;
	int64_t  f_frsize;
	int64_t  f_flags;
	int64_t  f_spare[4];
};

struct linux_flock {
	int16_t  l_type;
	int16_t  l_whence;
	int32_t  pad0;
	int64_t  l_start;
	int64_t  l_len;
	int32_t  l_pid;
	int32_t  pad1;
};

struct linux_timespec {
	int64_t tv_sec;
	int64_t tv_nsec;
};

struct linux_termios {
	uint32_t c_iflag;
	uint32_t c_oflag;
	uint32_t c_cflag;
	uint32_t c_lflag;
	uint8_t  c_line;
	uint8_t  c_cc[19];
};

struct linux_winsize {
	uint16_t ws_row;
	uint16_t ws_col;
	uint16_t ws_xpixel;
	uint16_t ws_ypixel;
};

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

static void
zero_mem(void *p, size_t n)
{
	uint8_t *b = (uint8_t *)p;
	while (n--)
		*b++ = 0;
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
s_eq(const char *a, const char *b)
{
	while (*a && *a == *b) {
		a++;
		b++;
	}
	return (*a == 0 && *b == 0);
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
	wr_str("[linux_fs_test] FAIL: ");
	wr_str(msg);
	wr_str(" val=");
	wr_i64(val);
	wr_str("\n");
	return 1;
}

#define CHECK(cond, name, val) do { \
	if (!(cond)) return fail_at((name), (int64_t)(val)); \
} while (0)

int
run_tests(void)
{
	int64_t r;

	/* Cleanup any stale dir just in case */
	sc1(L_SYS_unlink, (uint64_t)(uintptr_t)"/tmp/fs_test/a.txt");
	sc1(L_SYS_unlink, (uint64_t)(uintptr_t)"/tmp/fs_test/a.lnk");
	sc1(L_SYS_unlink, (uint64_t)(uintptr_t)"/tmp/fs_test/b.txt");
	sc1(L_SYS_unlink, (uint64_t)(uintptr_t)"/tmp/fs_test/b2.txt");
	sc1(L_SYS_rmdir, (uint64_t)(uintptr_t)"/tmp/fs_test/sub");
	sc1(L_SYS_rmdir, (uint64_t)(uintptr_t)"/tmp/fs_test");

	/* 1. statfs & fstatfs */
	struct linux_statfs sfs;
	zero_mem(&sfs, sizeof(sfs));
	r = sc2(L_SYS_statfs, (uint64_t)(uintptr_t)"/tmp", (uint64_t)(uintptr_t)&sfs);
	CHECK(r == 0, "statfs(/tmp)", r);
	CHECK(sfs.f_bsize > 0 && sfs.f_namelen == 255 && sfs.f_type == 0x01021994LL,
	    "statfs(/tmp) fields", sfs.f_type);

	/* 2. mkdir, mkdirat, chdir, getcwd, open dir, fchdir */
	r = sc2(L_SYS_mkdir, (uint64_t)(uintptr_t)"/tmp/fs_test", 0755);
	CHECK(r == 0, "mkdir", r);
	r = sc3(L_SYS_mkdirat, (uint64_t)AT_FDCWD, (uint64_t)(uintptr_t)"/tmp/fs_test/sub", 0755);
	CHECK(r == 0, "mkdirat", r);

	int64_t dfd = sc4(L_SYS_openat, (uint64_t)AT_FDCWD,
	    (uint64_t)(uintptr_t)"/tmp/fs_test", O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0);
	CHECK(dfd >= 0, "openat dir", dfd);

	zero_mem(&sfs, sizeof(sfs));
	r = sc2(L_SYS_fstatfs, (uint64_t)dfd, (uint64_t)(uintptr_t)&sfs);
	CHECK(r == 0 && sfs.f_type == 0x01021994LL, "fstatfs", r);

	r = sc1(L_SYS_chdir, (uint64_t)(uintptr_t)"/tmp/fs_test/sub");
	CHECK(r == 0, "chdir", r);
	char cwdbuf[128];
	zero_mem(cwdbuf, sizeof(cwdbuf));
	r = sc2(L_SYS_getcwd, (uint64_t)(uintptr_t)cwdbuf, sizeof(cwdbuf));
	CHECK(r > 0 && s_eq(cwdbuf, "/tmp/fs_test/sub"), "getcwd", r);
	r = sc1(L_SYS_fchdir, (uint64_t)dfd);
	CHECK(r == 0, "fchdir", r);

	/* 3. openat, write, ftruncate, fstat, fsync, fdatasync, utimensat */
	int64_t fd = sc4(L_SYS_openat, (uint64_t)dfd,
	    (uint64_t)(uintptr_t)"a.txt", O_RDWR | O_CREAT | O_TRUNC, 0644);
	CHECK(fd >= 0, "openat a.txt", fd);
	r = sc3(L_SYS_write, (uint64_t)fd, (uint64_t)(uintptr_t)"hello_world!", 12);
	CHECK(r == 12, "write", r);
	r = sc2(L_SYS_ftruncate, (uint64_t)fd, 5);
	CHECK(r == 0, "ftruncate", r);

	struct linux_stat st;
	zero_mem(&st, sizeof(st));
	r = sc2(L_SYS_fstat, (uint64_t)fd, (uint64_t)(uintptr_t)&st);
	CHECK(r == 0 && st.st_size == 5, "fstat size", st.st_size);

	CHECK(sc1(L_SYS_fsync, (uint64_t)fd) == 0, "fsync", -1);
	CHECK(sc1(L_SYS_fdatasync, (uint64_t)fd) == 0, "fdatasync", -1);

	struct linux_timespec ts[2];
	ts[0].tv_sec = 0; ts[0].tv_nsec = UTIME_NOW;
	ts[1].tv_sec = 1700000000LL; ts[1].tv_nsec = 0;
	r = sc4(L_SYS_utimensat, (uint64_t)dfd, (uint64_t)(uintptr_t)"a.txt",
	    (uint64_t)(uintptr_t)ts, 0);
	CHECK(r == 0, "utimensat", r);
	zero_mem(&st, sizeof(st));
	r = sc4(L_SYS_newfstatat, (uint64_t)dfd, (uint64_t)(uintptr_t)"a.txt",
	    (uint64_t)(uintptr_t)&st, 0);
	CHECK(r == 0 && st.st_mtime == 1700000000LL, "utimensat mtime", st.st_mtime);

	/* 4. symlink, readlink, /proc/self/exe, /proc/self/fd/<N> */
	r = sc2(L_SYS_symlink, (uint64_t)(uintptr_t)"/tmp/fs_test/a.txt",
	    (uint64_t)(uintptr_t)"/tmp/fs_test/a.lnk");
	CHECK(r == 0, "symlink", r);
	char rlbuf[256];
	zero_mem(rlbuf, sizeof(rlbuf));
	r = sc3(L_SYS_readlink, (uint64_t)(uintptr_t)"/tmp/fs_test/a.lnk",
	    (uint64_t)(uintptr_t)rlbuf, sizeof(rlbuf) - 1);
	CHECK(r > 0 && s_eq(rlbuf, "/tmp/fs_test/a.txt"), "readlink symlink", r);

	zero_mem(rlbuf, sizeof(rlbuf));
	r = sc3(L_SYS_readlink, (uint64_t)(uintptr_t)"/proc/self/exe",
	    (uint64_t)(uintptr_t)rlbuf, sizeof(rlbuf) - 1);
	CHECK(r > 0 && rlbuf[0] == '/', "readlink /proc/self/exe", r);

	/* Build /proc/self/fd/<fd> */
	char pfdpath[64];
	const char *pfx = "/proc/self/fd/";
	int pi = 0;
	while (pfx[pi]) { pfdpath[pi] = pfx[pi]; pi++; }
	char num[16];
	int ni = 0;
	int64_t tmpfd = fd;
	if (tmpfd == 0) num[ni++] = '0';
	while (tmpfd > 0) { num[ni++] = (char)('0' + (tmpfd % 10)); tmpfd /= 10; }
	while (ni > 0) pfdpath[pi++] = num[--ni];
	pfdpath[pi] = 0;

	int64_t fd2 = sc4(L_SYS_openat, (uint64_t)AT_FDCWD,
	    (uint64_t)(uintptr_t)pfdpath, O_RDONLY, 0);
	CHECK(fd2 >= 0, "open /proc/self/fd/N", fd2);
	sc3(L_SYS_lseek, (uint64_t)fd2, 0, SEEK_SET);
	char rbuf[16];
	zero_mem(rbuf, sizeof(rbuf));
	r = sc3(L_SYS_read, (uint64_t)fd2, (uint64_t)(uintptr_t)rbuf, 10);
	CHECK(r == 5 && s_eq(rbuf, "hello"), "read /proc/self/fd/N", r);
	sc1(L_SYS_close, (uint64_t)fd2);

	/* 5. link, rename, renameat, chmod, fchmod, umask */
	r = sc2(L_SYS_link, (uint64_t)(uintptr_t)"/tmp/fs_test/a.txt",
	    (uint64_t)(uintptr_t)"/tmp/fs_test/b.txt");
	CHECK(r == 0, "link", r);
	r = sc2(L_SYS_rename, (uint64_t)(uintptr_t)"/tmp/fs_test/b.txt",
	    (uint64_t)(uintptr_t)"/tmp/fs_test/b1.txt");
	CHECK(r == 0, "rename", r);
	r = sc4(L_SYS_renameat, (uint64_t)dfd, (uint64_t)(uintptr_t)"b1.txt",
	    (uint64_t)dfd, (uint64_t)(uintptr_t)"b2.txt");
	CHECK(r == 0, "renameat", r);
	CHECK(sc2(L_SYS_chmod, (uint64_t)(uintptr_t)"/tmp/fs_test/b2.txt", 0600) == 0, "chmod", -1);
	CHECK(sc2(L_SYS_fchmod, (uint64_t)fd, 0640) == 0, "fchmod", -1);
	uint64_t oldmask = (uint64_t)sc1(L_SYS_umask, 027);
	sc1(L_SYS_umask, oldmask);

	/* 6. getdents64 */
	sc3(L_SYS_lseek, (uint64_t)dfd, 0, SEEK_SET);
	uint8_t dbuf[2048];
	int seen_dot = 0, seen_sub = 0, seen_a = 0, seen_lnk = 0, seen_b2 = 0;
	for (;;) {
		r = sc3(L_SYS_getdents64, (uint64_t)dfd, (uint64_t)(uintptr_t)dbuf, sizeof(dbuf));
		CHECK(r >= 0, "getdents64", r);
		if (r == 0)
			break;
		size_t pos = 0;
		while (pos < (size_t)r) {
			uint16_t reclen = *(uint16_t *)(dbuf + pos + 16);
			const char *name = (const char *)(dbuf + pos + 19);
			if (s_eq(name, ".")) seen_dot = 1;
			else if (s_eq(name, "sub")) seen_sub = 1;
			else if (s_eq(name, "a.txt")) seen_a = 1;
			else if (s_eq(name, "a.lnk")) seen_lnk = 1;
			else if (s_eq(name, "b2.txt")) seen_b2 = 1;
			pos += reclen;
		}
	}
	CHECK(seen_dot && seen_sub && seen_a && seen_lnk && seen_b2,
	    "getdents64 entries", seen_dot + seen_sub + seen_a + seen_lnk + seen_b2);

	/* 7. flock & fcntl locking */
	CHECK(sc2(L_SYS_flock, (uint64_t)fd, LOCK_EX | LOCK_NB) == 0, "flock EX", -1);
	CHECK(sc2(L_SYS_flock, (uint64_t)fd, LOCK_UN) == 0, "flock UN", -1);
	struct linux_flock fl;
	zero_mem(&fl, sizeof(fl));
	fl.l_type = F_WRLCK;
	fl.l_whence = SEEK_SET;
	fl.l_start = 0;
	fl.l_len = 0;
	CHECK(sc3(L_SYS_fcntl, (uint64_t)fd, F_SETLK, (uint64_t)(uintptr_t)&fl) == 0, "fcntl F_SETLK", -1);
	fl.l_type = F_WRLCK;
	CHECK(sc3(L_SYS_fcntl, (uint64_t)fd, F_GETLK, (uint64_t)(uintptr_t)&fl) == 0, "fcntl F_GETLK", -1);
	CHECK(fl.l_type == F_UNLCK, "fcntl F_GETLK F_UNLCK", fl.l_type);
	fl.l_type = F_UNLCK;
	CHECK(sc3(L_SYS_fcntl, (uint64_t)fd, F_SETLK, (uint64_t)(uintptr_t)&fl) == 0, "fcntl F_UNLCK", -1);

	/* 8. TTY ioctl (console fd 1) & non-tty file ioctl */
	struct linux_termios lt;
	zero_mem(&lt, sizeof(lt));
	r = sc3(L_SYS_ioctl, 1, TCGETS, (uint64_t)(uintptr_t)&lt);
	CHECK(r == 0, "ioctl(1, TCGETS)", r);
	struct linux_winsize ws;
	zero_mem(&ws, sizeof(ws));
	r = sc3(L_SYS_ioctl, 1, TIOCGWINSZ, (uint64_t)(uintptr_t)&ws);
	CHECK(r == 0, "ioctl(1, TIOCGWINSZ)", r);
	r = sc3(L_SYS_ioctl, (uint64_t)fd, TCGETS, (uint64_t)(uintptr_t)&lt);
	CHECK(r == -ENOTTY, "ioctl(file, TCGETS) -> -ENOTTY", r);

	/* 9. cleanup */
	sc1(L_SYS_close, (uint64_t)fd);
	CHECK(sc3(L_SYS_unlinkat, (uint64_t)dfd, (uint64_t)(uintptr_t)"a.txt", 0) == 0, "unlinkat a.txt", -1);
	CHECK(sc3(L_SYS_unlinkat, (uint64_t)dfd, (uint64_t)(uintptr_t)"a.lnk", 0) == 0, "unlinkat a.lnk", -1);
	CHECK(sc3(L_SYS_unlinkat, (uint64_t)dfd, (uint64_t)(uintptr_t)"b2.txt", 0) == 0, "unlinkat b2.txt", -1);
	CHECK(sc3(L_SYS_unlinkat, (uint64_t)dfd, (uint64_t)(uintptr_t)"sub", AT_REMOVEDIR) == 0, "unlinkat sub", -1);
	sc1(L_SYS_close, (uint64_t)dfd);
	sc1(L_SYS_chdir, (uint64_t)(uintptr_t)"/");
	CHECK(sc1(L_SYS_rmdir, (uint64_t)(uintptr_t)"/tmp/fs_test") == 0, "rmdir /tmp/fs_test", -1);

	wr_str("[linux_fs_test] ALL PASS\n");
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
