#include "translator.h"

#define DFLY_CTL_HW		6
#define DFLY_HW_MODEL		2
#define DFLY_HW_NCPU		3
#define DFLY_HW_PHYSMEM		5
#define DFLY_HW_USERMEM		6

static uint64_t g_tmp_seq = 0;

static int64_t
write_all(int64_t fd, const char *buf, size_t len)
{
	size_t off = 0;
	while (off < len) {
		int64_t n = dfly_syscall3(DFLY_SYS_write, (uint64_t)fd,
		    (uint64_t)(uintptr_t)(buf + off), len - off);
		if (n <= 0)
			return n;
		off += (size_t)n;
	}
	return (int64_t)off;
}

static void
fb_flush_fd(int64_t fd, struct fmt_buf *fb)
{
	if (fb->len > 0) {
		write_all(fd, fb->buf, fb->len);
		fb->len = 0;
	}
}

int64_t
create_mem_tmpfile(const char *tag, uint64_t lflags)
{
	uint64_t seq = __atomic_add_fetch(&g_tmp_seq, 1, __ATOMIC_RELAXED);
	int64_t pid = dfly_syscall0(DFLY_SYS_getpid);

	struct fmt_buf fb;
	fb.len = 0;
	fb_str(&fb, "/tmp/.cl-");
	fb_str(&fb, tag);
	fb_ch(&fb, '-');
	fb_i64(&fb, pid);
	fb_ch(&fb, '-');
	fb_u64(&fb, seq);
	fb_ch(&fb, '\0');

	uint64_t dflags = DFLY_O_RDWR | DFLY_O_CREAT | DFLY_O_EXCL;
	if (lflags & L_O_CLOEXEC)
		dflags |= DFLY_O_CLOEXEC;
	int64_t fd = dfly_syscall3(DFLY_SYS_open,
	    (uint64_t)(uintptr_t)fb.buf, dflags, 0600);
	if (fd < 0)
		return bsd_neg_to_linux(fd);
	dfly_syscall1(DFLY_SYS_unlink, (uint64_t)(uintptr_t)fb.buf);
	return fd;
}

int64_t
handle_memfd_create(uint64_t name_ptr, uint64_t flags)
{
	if (name_ptr == 0)
		return -L_EFAULT;
	if (flags & ~(uint64_t)(L_MFD_CLOEXEC | L_MFD_ALLOW_SEALING))
		return -L_EINVAL;
	return create_mem_tmpfile("mfd", (flags & L_MFD_CLOEXEC) ? L_O_CLOEXEC : 0);
}

static int
sysctl_read(int mib0, int mib1, void *buf, size_t *lenp)
{
	int mib[2] = { mib0, mib1 };
	int64_t r = dfly_syscall6(DFLY_SYS___sysctl,
	    (uint64_t)(uintptr_t)mib, 2,
	    (uint64_t)(uintptr_t)buf, (uint64_t)(uintptr_t)lenp, 0, 0);
	return (r == 0) ? 0 : -1;
}

static uint64_t
sysctl_u64(int mib0, int mib1, uint64_t fallback)
{
	uint8_t raw[8];
	k_bzero(raw, sizeof(raw));
	size_t len = sizeof(raw);
	if (sysctl_read(mib0, mib1, raw, &len) != 0)
		return fallback;
	if (len == 8) {
		uint64_t v = 0;
		k_memcpy(&v, raw, 8);
		return v;
	}
	if (len == 4) {
		uint32_t v = 0;
		k_memcpy(&v, raw, 4);
		return (uint64_t)v;
	}
	return fallback;
}

static int
match_proc_self_file(const char *path, const char *name)
{
	if (k_starts_with(path, "/proc/self/") && k_streq(path + 11, name))
		return 1;
	if (k_starts_with(path, "/proc/")) {
		const char *p = path + 6;
		int64_t pid = dfly_syscall0(DFLY_SYS_getpid);
		struct fmt_buf fb;
		fb.len = 0;
		fb_i64(&fb, pid);
		fb_ch(&fb, '/');
		fb_str(&fb, name);
		fb.buf[fb.len] = '\0';
		if (k_streq(p, fb.buf))
			return 1;
	}
	return 0;
}

static const char *
exe_basename(void)
{
	const char *p = g_guest_exe_path;
	const char *last = p;
	while (*p != 0) {
		if (*p == '/')
			last = p + 1;
		p++;
	}
	return (*last != 0) ? last : "linux";
}

static void
emit_cpuinfo(int64_t fd)
{
	int32_t ncpu = (int32_t)sysctl_u64(DFLY_CTL_HW, DFLY_HW_NCPU, 4);
	if (ncpu < 1)
		ncpu = 1;
	if (ncpu > 128)
		ncpu = 128;

	char model[128];
	k_bzero(model, sizeof(model));
	size_t mlen = sizeof(model) - 1;
	if (sysctl_read(DFLY_CTL_HW, DFLY_HW_MODEL, model, &mlen) != 0 ||
	    model[0] == 0)
		k_strlcpy(model, "x86_64 CPU", sizeof(model));
	else
		model[sizeof(model) - 1] = '\0';

	struct fmt_buf fb;
	for (int32_t i = 0; i < ncpu; i++) {
		fb.len = 0;
		fb_str(&fb, "processor\t: ");
		fb_i64(&fb, i);
		fb_str(&fb, "\nvendor_id\t: GenuineIntel\nmodel name\t: ");
		fb_flush_fd(fd, &fb);
		write_all(fd, model, k_strlen(model));
		fb.len = 0;
		fb_str(&fb, "\ncpu MHz\t\t: 2400.000\n"
		    "flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic "
		    "sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse "
		    "sse2 syscall nx lm sse4_1 sse4_2 x2apic\n\n");
		fb_flush_fd(fd, &fb);
	}
}

static void
emit_meminfo(int64_t fd)
{
	uint64_t total = sysctl_u64(DFLY_CTL_HW, DFLY_HW_PHYSMEM, 8ULL << 30);
	uint64_t user = sysctl_u64(DFLY_CTL_HW, DFLY_HW_USERMEM, total / 2);
	uint64_t tot_kb = total >> 10;
	uint64_t avail_kb = (user > total ? total / 2 : user) >> 10;
	uint64_t free_kb = avail_kb / 2;
	uint64_t cached_kb = avail_kb - free_kb;

	struct fmt_buf fb;
	fb.len = 0;
	fb_str(&fb, "MemTotal:\t"); fb_u64(&fb, tot_kb); fb_str(&fb, " kB\n");
	fb_str(&fb, "MemFree:\t"); fb_u64(&fb, free_kb); fb_str(&fb, " kB\n");
	fb_str(&fb, "MemAvailable:\t"); fb_u64(&fb, avail_kb); fb_str(&fb, " kB\n");
	fb_str(&fb, "Buffers:\t0 kB\n");
	fb_str(&fb, "Cached:\t\t"); fb_u64(&fb, cached_kb); fb_str(&fb, " kB\n");
	fb_str(&fb, "SwapTotal:\t0 kB\n");
	fb_str(&fb, "SwapFree:\t0 kB\n");
	fb_flush_fd(fd, &fb);
}

static void
emit_status(int64_t fd)
{
	int64_t pid = dfly_syscall0(DFLY_SYS_getpid);
	int64_t ppid = dfly_syscall0(DFLY_SYS_getppid);
	int64_t ruid = g_fake_root ? (int64_t)g_fake_ruid : dfly_syscall0(DFLY_SYS_getuid);
	int64_t euid = g_fake_root ? (int64_t)g_fake_euid : dfly_syscall0(DFLY_SYS_geteuid);
	int64_t suid = g_fake_root ? (int64_t)g_fake_suid : euid;
	int64_t rgid = g_fake_root ? (int64_t)g_fake_rgid : dfly_syscall0(DFLY_SYS_getgid);
	int64_t egid = g_fake_root ? (int64_t)g_fake_egid : dfly_syscall0(DFLY_SYS_getegid);
	int64_t sgid = g_fake_root ? (int64_t)g_fake_sgid : egid;

	struct fmt_buf fb;
	fb.len = 0;
	fb_str(&fb, "Name:\t"); fb_str(&fb, exe_basename()); fb_ch(&fb, '\n');
	fb_str(&fb, "State:\tR (running)\n");
	fb_str(&fb, "Tgid:\t"); fb_i64(&fb, pid); fb_ch(&fb, '\n');
	fb_str(&fb, "Pid:\t"); fb_i64(&fb, pid); fb_ch(&fb, '\n');
	fb_str(&fb, "PPid:\t"); fb_i64(&fb, ppid); fb_ch(&fb, '\n');
	fb_str(&fb, "Uid:\t"); fb_i64(&fb, ruid); fb_ch(&fb, '\t');
	fb_i64(&fb, euid); fb_ch(&fb, '\t'); fb_i64(&fb, suid); fb_ch(&fb, '\t');
	fb_i64(&fb, euid); fb_ch(&fb, '\n');
	fb_str(&fb, "Gid:\t"); fb_i64(&fb, rgid); fb_ch(&fb, '\t');
	fb_i64(&fb, egid); fb_ch(&fb, '\t'); fb_i64(&fb, sgid); fb_ch(&fb, '\t');
	fb_i64(&fb, egid); fb_ch(&fb, '\n');
	fb_str(&fb, "Threads:\t1\n");
	fb_flush_fd(fd, &fb);
}

static void
emit_stat(int64_t fd)
{
	int64_t pid = dfly_syscall0(DFLY_SYS_getpid);
	int64_t ppid = dfly_syscall0(DFLY_SYS_getppid);
	int64_t pgrp = dfly_syscall0(DFLY_SYS_getpgrp);
	int64_t sid = dfly_syscall1(DFLY_SYS_getsid, 0);
	if (sid < 0)
		sid = pgrp;

	struct fmt_buf fb;
	fb.len = 0;
	fb_i64(&fb, pid);
	fb_str(&fb, " (");
	fb_str(&fb, exe_basename());
	fb_str(&fb, ") R ");
	fb_i64(&fb, ppid); fb_ch(&fb, ' ');
	fb_i64(&fb, pgrp); fb_ch(&fb, ' ');
	fb_i64(&fb, sid);
	fb_str(&fb, " 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 1 0 0\n");
	fb_flush_fd(fd, &fb);
}

int
try_open_proc_virtual(const char *path, uint64_t lflags, int64_t *out_fd)
{
	if (path == NULL || !k_starts_with(path, "/proc/"))
		return 0;

	int kind = 0;
	if (k_streq(path, "/proc/cpuinfo"))
		kind = 1;
	else if (k_streq(path, "/proc/meminfo"))
		kind = 2;
	else if (match_proc_self_file(path, "cmdline"))
		kind = 3;
	else if (match_proc_self_file(path, "status"))
		kind = 4;
	else if (match_proc_self_file(path, "stat"))
		kind = 5;
	else if (k_streq(path, "/proc/filesystems"))
		kind = 6;
	else if (k_streq(path, "/proc/mounts") ||
	    match_proc_self_file(path, "mounts"))
		kind = 7;
	else
		return 0;

	int64_t fd = create_mem_tmpfile("proc", lflags);
	if (fd < 0) {
		*out_fd = fd;
		return 1;
	}

	switch (kind) {
	case 1: emit_cpuinfo(fd); break;
	case 2: emit_meminfo(fd); break;
	case 3:
		if (g_guest_cmdline_len > 0)
			write_all(fd, g_guest_cmdline, g_guest_cmdline_len);
		break;
	case 4: emit_status(fd); break;
	case 5: emit_stat(fd); break;
	case 6: {
		static const char fs_txt[] =
		    "nodev\tproc\nnodev\ttmpfs\n\text4\n";
		write_all(fd, fs_txt, sizeof(fs_txt) - 1);
		break;
	}
	case 7: {
		static const char mnt_txt[] =
		    "/dev/root / ext4 rw 0 0\nproc /proc proc rw 0 0\n";
		write_all(fd, mnt_txt, sizeof(mnt_txt) - 1);
		break;
	}
	}

	dfly_syscall4(DFLY_SYS_lseek, (uint64_t)fd, 0, 0, 0 /* SEEK_SET */);
	*out_fd = fd;
	return 1;
}
