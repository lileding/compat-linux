#include "translator.h"

#define DFLY_CTL_KERN		1
#define DFLY_CTL_VM		2
#define DFLY_CTL_HW		6
#define DFLY_KERN_PROC		14
#define DFLY_KERN_PROC_ALL	0
#define DFLY_KERN_PROC_PID	1
#define DFLY_KERN_PROC_ARGS	7
#define DFLY_KERN_PROC_PATHNAME	9
#define DFLY_VM_LOADAVG		2
#define DFLY_HW_MODEL		2
#define DFLY_HW_NCPU		3
#define DFLY_HW_PHYSMEM		5
#define DFLY_HW_USERMEM		6

#define DFLY_KINFO_PROC_SZ	1048
#define DFLY_SSTOP		3
#define DFLY_SZOMB		4
#define DFLY_LSRUN		1
#define DFLY_LSSTOP		2

#define L_IFF_UP		0x1U
#define L_IFF_RUNNING		0x40U
#define L_ARPHRD_LOOPBACK	772

#define VDIR_MAX		16
#define VDIR_MAX_ENTS		64

struct dfly_loadavg {
	uint64_t	ldavg[3];
	int64_t		fscale;
};
_Static_assert(sizeof(struct dfly_loadavg) == 32, "dfly_loadavg size");

struct vdir_entry {
	int		in_use;
	int		fd;
	int		count;
	int		pos;
	char		names[VDIR_MAX_ENTS][32];
	uint8_t		types[VDIR_MAX_ENTS];
};

static struct vdir_entry g_vdirs[VDIR_MAX];
static volatile int g_vdir_lock = 0;
static int g_vdir_count = 0;
static uint64_t g_tmp_seq = 0;

static void vdir_lock(void) { while (__atomic_test_and_set(&g_vdir_lock, __ATOMIC_ACQUIRE)) ; }
static void vdir_unlock(void) { __atomic_clear(&g_vdir_lock, __ATOMIC_RELEASE); }

void
tr_procfs_reset_after_fork(void)
{
	g_vdir_lock = 0;
}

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

static void
fb_hex_raw(struct fmt_buf *fb, uint64_t v)
{
	char tmp[20];
	int i = 0;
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

static void
fb_hex2(struct fmt_buf *fb, uint8_t b)
{
	static const char hex[] = "0123456789abcdef";
	fb_ch(fb, hex[(b >> 4) & 0xf]);
	fb_ch(fb, hex[b & 0xf]);
}

static int32_t
kp_i32(const uint8_t *kp, size_t off)
{
	int32_t v = 0;
	k_memcpy(&v, kp + off, 4);
	return v;
}

static uint32_t
kp_u32(const uint8_t *kp, size_t off)
{
	uint32_t v = 0;
	k_memcpy(&v, kp + off, 4);
	return v;
}

static int64_t
kp_i64(const uint8_t *kp, size_t off)
{
	int64_t v = 0;
	k_memcpy(&v, kp + off, 8);
	return v;
}

static uint64_t
kp_u64(const uint8_t *kp, size_t off)
{
	uint64_t v = 0;
	k_memcpy(&v, kp + off, 8);
	return v;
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
	uint32_t f32 = (uint32_t)flags;
	if (f32 & ~(uint32_t)(L_MFD_CLOEXEC | L_MFD_ALLOW_SEALING |
	    L_MFD_NOEXEC_SEAL | L_MFD_EXEC))
		return -L_EINVAL;
	return create_mem_tmpfile("mfd", (f32 & L_MFD_CLOEXEC) ? L_O_CLOEXEC : 0);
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
fetch_kinfo_proc(int32_t pid, uint8_t kp[DFLY_KINFO_PROC_SZ])
{
	int mib[4] = { DFLY_CTL_KERN, DFLY_KERN_PROC, DFLY_KERN_PROC_PID, pid };
	size_t len = DFLY_KINFO_PROC_SZ;
	k_bzero(kp, DFLY_KINFO_PROC_SZ);
	int64_t r = dfly_syscall6(DFLY_SYS___sysctl,
	    (uint64_t)(uintptr_t)mib, 4,
	    (uint64_t)(uintptr_t)kp, (uint64_t)(uintptr_t)&len, 0, 0);
	if (r < 0 || len < DFLY_KINFO_PROC_SZ)
		return -L_ENOENT;
	return 0;
}

static int32_t
count_all_procs(void)
{
	int mib[3] = { DFLY_CTL_KERN, DFLY_KERN_PROC, DFLY_KERN_PROC_ALL };
	size_t need = 0;
	int64_t r = dfly_syscall6(DFLY_SYS___sysctl,
	    (uint64_t)(uintptr_t)mib, 3, 0, (uint64_t)(uintptr_t)&need, 0, 0);
	if (r < 0 || need < DFLY_KINFO_PROC_SZ)
		return 1;
	return (int32_t)(need / DFLY_KINFO_PROC_SZ);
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

static char
kp_state_char(const uint8_t *kp, int is_self)
{
	if (is_self)
		return 'R';
	int32_t pstat = kp_i32(kp, 12);
	int32_t lstat = kp_i32(kp, 676);
	if (pstat == DFLY_SZOMB)
		return 'Z';
	if (pstat == DFLY_SSTOP || lstat == DFLY_LSSTOP)
		return 'T';
	if (lstat == DFLY_LSRUN)
		return 'R';
	return 'S';
}

static const char *
state_desc(char st)
{
	switch (st) {
	case 'R': return "R (running)";
	case 'Z': return "Z (zombie)";
	case 'T': return "T (stopped)";
	default:  return "S (sleeping)";
	}
}

static int
parse_proc_pid_path(const char *path, int32_t *out_pid, int *out_is_self,
    const char **out_sub)
{
	if (!k_starts_with(path, "/proc/"))
		return 0;
	const char *p = path + 6;
	int64_t self_pid = dfly_syscall0(DFLY_SYS_getpid);

	if (k_starts_with(p, "self/")) {
		*out_pid = (int32_t)self_pid;
		*out_is_self = 1;
		*out_sub = p + 5;
		return 1;
	}
	if (k_starts_with(p, "thread-self/")) {
		*out_pid = (int32_t)self_pid;
		*out_is_self = 1;
		*out_sub = p + 12;
		return 1;
	}
	if (*p < '0' || *p > '9')
		return 0;
	int64_t pid = 0;
	while (*p >= '0' && *p <= '9') {
		pid = pid * 10 + (int64_t)(*p - '0');
		if (pid > 0x7fffffffLL)
			return 0;
		p++;
	}
	if (*p != '/' || p[1] == 0)
		return 0;
	*out_pid = (int32_t)pid;
	*out_is_self = (pid == self_pid) ? 1 : 0;
	*out_sub = p + 1;
	return 1;
}

static int
parse_net_sys_path(const char *path, char ifname[32], const char **out_attr)
{
	*out_attr = NULL;
	ifname[0] = 0;
	if (!k_starts_with(path, "/sys/class/net/"))
		return 0;
	const char *p = path + 15;
	if (*p == 0)
		return 0;
	size_t n = 0;
	while (*p != 0 && *p != '/' && n + 1 < 32)
		ifname[n++] = *p++;
	ifname[n] = 0;
	if (n == 0)
		return 0;
	if (*p == 0) {
		*out_attr = "";
		return 1;
	}
	if (*p == '/') {
		if (p[1] == 0) {
			*out_attr = "";
			return 1;
		}
		*out_attr = p + 1;
		return 1;
	}
	return 0;
}

struct drm_pci_info {
	int		probed;
	int		present;
	uint16_t	vendor;
	uint16_t	device;
	uint16_t	subvendor;
	uint16_t	subdevice;
	uint32_t	pci_class;
	uint32_t	bus;
	uint32_t	slot;
	uint32_t	func;
	char		driver[32];
	char		pci_addr[24]; /* e.g. "0000:08:00.0" */
};

static struct drm_pci_info g_drm_pci;

static int
sysctl_by_name_str(const char *name, char *out, size_t outsz)
{
	int name2oid[2] = { 0 /* CTL_SYSCTL */, 3 /* CTL_SYSCTL_NAME2OID */ };
	int oid[16];
	size_t oidlen = sizeof(oid);
	int64_t r = dfly_syscall6(DFLY_SYS___sysctl,
	    (uint64_t)(uintptr_t)name2oid, 2,
	    (uint64_t)(uintptr_t)oid, (uint64_t)(uintptr_t)&oidlen,
	    (uint64_t)(uintptr_t)name, k_strlen(name));
	if (r < 0 || oidlen < sizeof(int))
		return -1;
	size_t olen = outsz - 1;
	r = dfly_syscall6(DFLY_SYS___sysctl,
	    (uint64_t)(uintptr_t)oid, oidlen / sizeof(int),
	    (uint64_t)(uintptr_t)out, (uint64_t)(uintptr_t)&olen, 0, 0);
	if (r < 0)
		return -1;
	if (olen >= outsz)
		olen = outsz - 1;
	out[olen] = 0;
	return 0;
}

static uint64_t
parse_hex_after_key(const char *s, const char *key)
{
	size_t klen = k_strlen(key);
	for (const char *p = s; *p != 0; p++) {
		if ((p == s || p[-1] == ' ' || p[-1] == '\t') &&
		    k_starts_with(p, key)) {
			p += klen;
			if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
				p += 2;
			uint64_t v = 0;
			for (;;) {
				char c = *p++;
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
	}
	return 0;
}

static uint32_t
parse_dec_after_key(const char *s, const char *key)
{
	size_t klen = k_strlen(key);
	for (const char *p = s; *p != 0; p++) {
		if ((p == s || p[-1] == ' ' || p[-1] == '\t') &&
		    k_starts_with(p, key)) {
			p += klen;
			uint32_t v = 0;
			while (*p >= '0' && *p <= '9')
				v = v * 10U + (uint32_t)(*p++ - '0');
			return v;
		}
	}
	return 0;
}

static void
drm_probe_pci_info(void)
{
	if (__atomic_load_n(&g_drm_pci.probed, __ATOMIC_ACQUIRE))
		return;
	struct drm_pci_info info;
	k_bzero(&info, sizeof(info));
	info.probed = 1;

	char drm_parent[64];
	if (sysctl_by_name_str("dev.drm.0.%parent", drm_parent,
	    sizeof(drm_parent)) < 0 || drm_parent[0] == 0) {
		g_drm_pci = info;
		__atomic_store_n(&g_drm_pci.probed, 1, __ATOMIC_RELEASE);
		return;
	}
	/* Map e.g. "vgapci0" -> unit '0' */
	char unit[16];
	size_t ulen = 0;
	for (const char *p = drm_parent; *p != 0; p++) {
		if (*p >= '0' && *p <= '9' && ulen + 1 < sizeof(unit))
			unit[ulen++] = *p;
	}
	if (ulen == 0) {
		unit[0] = '0';
		ulen = 1;
	}
	unit[ulen] = 0;

	char key[64], val[256];
	struct fmt_buf fb;
	fb.len = 0;
	fb_str(&fb, "dev.vgapci."); fb_str(&fb, unit); fb_str(&fb, ".%pnpinfo");
	fb_ch(&fb, 0);
	k_strlcpy(key, fb.buf, sizeof(key));
	if (sysctl_by_name_str(key, val, sizeof(val)) == 0) {
		info.vendor = (uint16_t)parse_hex_after_key(val, "vendor=");
		info.device = (uint16_t)parse_hex_after_key(val, "device=");
		info.subvendor = (uint16_t)parse_hex_after_key(val, "subvendor=");
		info.subdevice = (uint16_t)parse_hex_after_key(val, "subdevice=");
		info.pci_class = (uint32_t)parse_hex_after_key(val, "class=");
	}

	fb.len = 0;
	fb_str(&fb, "dev.vgapci."); fb_str(&fb, unit); fb_str(&fb, ".%location");
	fb_ch(&fb, 0);
	k_strlcpy(key, fb.buf, sizeof(key));
	if (sysctl_by_name_str(key, val, sizeof(val)) == 0) {
		info.slot = parse_dec_after_key(val, "slot=");
		info.func = parse_dec_after_key(val, "function=");
	}

	fb.len = 0;
	fb_str(&fb, "dev.vgapci."); fb_str(&fb, unit); fb_str(&fb, ".%parent");
	fb_ch(&fb, 0);
	k_strlcpy(key, fb.buf, sizeof(key));
	if (sysctl_by_name_str(key, val, sizeof(val)) == 0 &&
	    k_starts_with(val, "pci")) {
		uint32_t bus = 0;
		for (const char *p = val + 3; *p >= '0' && *p <= '9'; p++)
			bus = bus * 10U + (uint32_t)(*p - '0');
		info.bus = bus;
	}

	fb.len = 0;
	fb_str(&fb, "0000:");
	fb_hex2(&fb, (uint8_t)info.bus);
	fb_ch(&fb, ':');
	fb_hex2(&fb, (uint8_t)info.slot);
	fb_ch(&fb, '.');
	fb_i64(&fb, info.func);
	fb_ch(&fb, 0);
	k_strlcpy(info.pci_addr, fb.buf, sizeof(info.pci_addr));

	if (info.vendor == 0x1002)
		k_strlcpy(info.driver, "amdgpu", sizeof(info.driver));
	else if (info.vendor == 0x8086)
		k_strlcpy(info.driver, "i915", sizeof(info.driver));
	else
		k_strlcpy(info.driver, "drm", sizeof(info.driver));

	info.present = (info.vendor != 0);
	g_drm_pci = info;
	__atomic_store_n(&g_drm_pci.probed, 1, __ATOMIC_RELEASE);
}

static void
fb_hex4(struct fmt_buf *fb, uint16_t v)
{
	fb_hex2(fb, (uint8_t)(v >> 8));
	fb_hex2(fb, (uint8_t)(v & 0xff));
}

static void
fb_hex6(struct fmt_buf *fb, uint32_t v)
{
	fb_hex2(fb, (uint8_t)(v >> 16));
	fb_hex2(fb, (uint8_t)(v >> 8));
	fb_hex2(fb, (uint8_t)(v & 0xff));
}

static void
fb_hex4_upper(struct fmt_buf *fb, uint16_t v)
{
	static const char hex[] = "0123456789ABCDEF";
	fb_ch(fb, hex[(v >> 12) & 0xf]);
	fb_ch(fb, hex[(v >> 8) & 0xf]);
	fb_ch(fb, hex[(v >> 4) & 0xf]);
	fb_ch(fb, hex[v & 0xf]);
}

static int
parse_drm_pci_attr(const char *path, const char **attr_out, int *minor_out)
{
	drm_probe_pci_info();
	if (!g_drm_pci.present)
		return 0;
	if (minor_out != NULL)
		*minor_out = -1;

	/* /sys/dev/char/226:{0,128}[/...] */
	if (k_starts_with(path, "/sys/dev/char/226:")) {
		const char *p = path + 18;
		int minor = -1;
		if (p[0] == '0' && (p[1] == 0 || p[1] == '/')) {
			minor = 0; p += 1;
		} else if (k_starts_with(p, "128") && (p[3] == 0 || p[3] == '/')) {
			minor = 128; p += 3;
		} else {
			return 0;
		}
		if (minor_out != NULL)
			*minor_out = minor;
		if (*p == 0) {
			*attr_out = "@minor_link";
			return 1;
		}
		if (k_streq(p, "/uevent")) {
			*attr_out = "@minor_uevent";
			return 1;
		}
		if (k_streq(p, "/subsystem")) {
			*attr_out = "@class_drm_link";
			return 1;
		}
		if (k_streq(p, "/device")) {
			*attr_out = "@device_link";
			return 1;
		}
		if (k_starts_with(p, "/device/")) {
			const char *sub = p + 8;
			if (k_streq(sub, "subsystem"))
				*attr_out = "@subsystem_link";
			else if (k_streq(sub, "drm"))
				*attr_out = "@drm_dir";
			else
				*attr_out = sub;
			return 1;
		}
		return 0;
	}

	/* /sys/class/drm/{card0,renderD128}[/...] */
	if (k_starts_with(path, "/sys/class/drm/")) {
		const char *p = path + 15;
		int minor = -1;
		if (k_starts_with(p, "card0") && (p[5] == 0 || p[5] == '/')) {
			minor = 0; p += 5;
		} else if (k_starts_with(p, "renderD128") &&
		    (p[10] == 0 || p[10] == '/')) {
			minor = 128; p += 10;
		} else {
			return 0;
		}
		if (minor_out != NULL)
			*minor_out = minor;
		if (*p == 0) {
			*attr_out = "@minor_link";
			return 1;
		}
		if (k_streq(p, "/uevent")) {
			*attr_out = "@minor_uevent";
			return 1;
		}
		if (k_streq(p, "/subsystem")) {
			*attr_out = "@class_drm_link";
			return 1;
		}
		if (k_streq(p, "/device")) {
			*attr_out = "@device_link";
			return 1;
		}
		if (k_starts_with(p, "/device/")) {
			const char *sub = p + 8;
			if (k_streq(sub, "subsystem"))
				*attr_out = "@subsystem_link";
			else if (k_streq(sub, "drm"))
				*attr_out = "@drm_dir";
			else
				*attr_out = sub;
			return 1;
		}
		return 0;
	}

	/* /sys/devices/pci0000:00/<pci_addr>[/...] */
	const char *pfx = "/sys/devices/pci0000:00/";
	if (k_starts_with(path, pfx)) {
		const char *p = path + k_strlen(pfx);
		size_t alen = k_strlen(g_drm_pci.pci_addr);
		if (!k_starts_with(p, g_drm_pci.pci_addr))
			return 0;
		p += alen;
		if (*p == 0) {
			*attr_out = "@pci_dir";
			return 1;
		}
		if (*p != '/')
			return 0;
		p++;
		if (k_streq(p, "drm")) {
			*attr_out = "@drm_dir";
			return 1;
		}
		if (k_streq(p, "drm/card0")) {
			if (minor_out != NULL) *minor_out = 0;
			*attr_out = "@minor_dir";
			return 1;
		}
		if (k_streq(p, "drm/renderD128")) {
			if (minor_out != NULL) *minor_out = 128;
			*attr_out = "@minor_dir";
			return 1;
		}
		if (k_streq(p, "drm/card0/uevent")) {
			if (minor_out != NULL) *minor_out = 0;
			*attr_out = "@minor_uevent";
			return 1;
		}
		if (k_streq(p, "drm/renderD128/uevent")) {
			if (minor_out != NULL) *minor_out = 128;
			*attr_out = "@minor_uevent";
			return 1;
		}
		if (k_streq(p, "drm/card0/device")) {
			if (minor_out != NULL) *minor_out = 0;
			*attr_out = "@device_link";
			return 1;
		}
		if (k_streq(p, "drm/renderD128/device")) {
			if (minor_out != NULL) *minor_out = 128;
			*attr_out = "@device_link";
			return 1;
		}
		if (k_streq(p, "subsystem")) {
			*attr_out = "@subsystem_link";
			return 1;
		}
		*attr_out = p;
		return 1;
	}
	return 0;
}

static int
is_known_pci_file_attr(const char *attr)
{
	return k_streq(attr, "vendor") ||
	       k_streq(attr, "device") ||
	       k_streq(attr, "subsystem_vendor") ||
	       k_streq(attr, "subsystem_device") ||
	       k_streq(attr, "class") ||
	       k_streq(attr, "revision") ||
	       k_streq(attr, "config") ||
	       k_streq(attr, "uevent") ||
	       k_streq(attr, "@minor_uevent");
}

static void
emit_pci_attr(int64_t fd, const char *attr, int minor)
{
	struct fmt_buf fb;
	fb.len = 0;
	if (k_streq(attr, "vendor")) {
		fb_str(&fb, "0x"); fb_hex4(&fb, g_drm_pci.vendor); fb_ch(&fb, '\n');
	} else if (k_streq(attr, "device")) {
		fb_str(&fb, "0x"); fb_hex4(&fb, g_drm_pci.device); fb_ch(&fb, '\n');
	} else if (k_streq(attr, "subsystem_vendor")) {
		fb_str(&fb, "0x"); fb_hex4(&fb, g_drm_pci.subvendor); fb_ch(&fb, '\n');
	} else if (k_streq(attr, "subsystem_device")) {
		fb_str(&fb, "0x"); fb_hex4(&fb, g_drm_pci.subdevice); fb_ch(&fb, '\n');
	} else if (k_streq(attr, "class")) {
		fb_str(&fb, "0x"); fb_hex6(&fb, g_drm_pci.pci_class); fb_ch(&fb, '\n');
	} else if (k_streq(attr, "revision")) {
		fb_str(&fb, "0x00\n");
	} else if (k_streq(attr, "config")) {
		uint8_t cfg[256];
		k_bzero(cfg, sizeof(cfg));
		cfg[0x00] = (uint8_t)(g_drm_pci.vendor & 0xff);
		cfg[0x01] = (uint8_t)(g_drm_pci.vendor >> 8);
		cfg[0x02] = (uint8_t)(g_drm_pci.device & 0xff);
		cfg[0x03] = (uint8_t)(g_drm_pci.device >> 8);
		cfg[0x08] = 0x00; /* revision */
		cfg[0x09] = (uint8_t)(g_drm_pci.pci_class & 0xff);
		cfg[0x0a] = (uint8_t)((g_drm_pci.pci_class >> 8) & 0xff);
		cfg[0x0b] = (uint8_t)((g_drm_pci.pci_class >> 16) & 0xff);
		cfg[0x2c] = (uint8_t)(g_drm_pci.subvendor & 0xff);
		cfg[0x2d] = (uint8_t)(g_drm_pci.subvendor >> 8);
		cfg[0x2e] = (uint8_t)(g_drm_pci.subdevice & 0xff);
		cfg[0x2f] = (uint8_t)(g_drm_pci.subdevice >> 8);
		write_all(fd, (const char *)cfg, sizeof(cfg));
		return;
	} else if (k_streq(attr, "uevent")) {
		fb_str(&fb, "DRIVER="); fb_str(&fb, g_drm_pci.driver); fb_ch(&fb, '\n');
		fb_str(&fb, "PCI_CLASS="); fb_hex_raw(&fb, g_drm_pci.pci_class); fb_ch(&fb, '\n');
		fb_str(&fb, "PCI_ID="); fb_hex4_upper(&fb, g_drm_pci.vendor);
		fb_ch(&fb, ':'); fb_hex4_upper(&fb, g_drm_pci.device); fb_ch(&fb, '\n');
		fb_str(&fb, "PCI_SUBSYS_ID="); fb_hex4_upper(&fb, g_drm_pci.subvendor);
		fb_ch(&fb, ':'); fb_hex4_upper(&fb, g_drm_pci.subdevice); fb_ch(&fb, '\n');
		fb_str(&fb, "PCI_SLOT_NAME="); fb_str(&fb, g_drm_pci.pci_addr); fb_ch(&fb, '\n');
	} else if (k_streq(attr, "@minor_uevent")) {
		fb_str(&fb, "MAJOR=226\nMINOR=");
		fb_i64(&fb, minor);
		fb_str(&fb, "\nDEVNAME=dri/");
		fb_str(&fb, (minor == 128) ? "renderD128" : "card0");
		fb_str(&fb, "\nDEVTYPE=drm_minor\n");
	}
	fb_flush_fd(fd, &fb);
}

int
is_virtual_sys_path(const char *path)
{
	if (path == NULL)
		return 0;
	return k_streq(path, "/sys") ||
	       k_streq(path, "/sys/class") ||
	       k_streq(path, "/sys/class/net") ||
	       k_starts_with(path, "/sys/class/net/") ||
	       k_streq(path, "/sys/class/drm") ||
	       k_starts_with(path, "/sys/class/drm/") ||
	       k_streq(path, "/sys/bus") ||
	       k_streq(path, "/sys/bus/pci") ||
	       k_streq(path, "/sys/bus/pci/devices") ||
	       k_streq(path, "/sys/dev") ||
	       k_streq(path, "/sys/dev/char") ||
	       k_starts_with(path, "/sys/dev/char/") ||
	       k_streq(path, "/sys/fs") ||
	       k_streq(path, "/sys/fs/cgroup") ||
	       k_starts_with(path, "/sys/fs/cgroup/") ||
	       k_streq(path, "/sys/devices") ||
	       k_streq(path, "/sys/devices/system") ||
	       k_streq(path, "/sys/devices/system/cpu") ||
	       k_starts_with(path, "/sys/devices/system/cpu/") ||
	       k_streq(path, "/sys/devices/pci0000:00") ||
	       k_starts_with(path, "/sys/devices/pci0000:00/");
}

static int
find_net_iface(const char *name, struct compat_net_iface *out)
{
	struct compat_net_iface ifs[32];
	int n = net_list_ifaces(ifs, 32);
	for (int i = 0; i < n; i++) {
		if (k_streq(ifs[i].name, name)) {
			*out = ifs[i];
			return 0;
		}
	}
	return -L_ENOENT;
}

static int
is_known_net_attr(const char *attr)
{
	return k_streq(attr, "ifindex") ||
	       k_streq(attr, "mtu") ||
	       k_streq(attr, "type") ||
	       k_streq(attr, "flags") ||
	       k_streq(attr, "operstate") ||
	       k_streq(attr, "carrier") ||
	       k_streq(attr, "address");
}

static const char *
static_proc_sys_text(const char *path)
{
	if (k_streq(path, "/proc/version"))
		return "Linux version 6.18.0-compat-linux (compat-linux@dragonfly) (gcc) #1 SMP DragonFly-Compat\n";
	if (k_streq(path, "/proc/filesystems"))
		return "nodev\tproc\nnodev\tsysfs\nnodev\tcgroup2\nnodev\ttmpfs\n\text4\n";
	if (k_streq(path, "/proc/mounts"))
		return "/dev/root / ext4 rw,relatime 0 0\n"
		       "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
		       "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n"
		       "cgroup2 /sys/fs/cgroup cgroup2 rw,nosuid,nodev,noexec,relatime 0 0\n";
	if (k_streq(path, "/proc/sys/kernel/pid_max"))
		return "999999\n";
	if (k_streq(path, "/proc/sys/kernel/osrelease"))
		return "6.18.0-compat-linux\n";
	if (k_streq(path, "/proc/sys/kernel/ostype"))
		return "Linux\n";
	if (k_streq(path, "/proc/sys/kernel/threads-max"))
		return "65536\n";
	if (k_streq(path, "/proc/sys/vm/overcommit_memory"))
		return "0\n";
	if (k_streq(path, "/proc/sys/net/core/somaxconn"))
		return "128\n";
	if (k_streq(path, "/sys/devices/system/cpu/kernel_max"))
		return "127\n";
	if (k_streq(path, "/sys/fs/cgroup/cgroup.controllers"))
		return "cpu memory pids\n";
	if (k_streq(path, "/sys/fs/cgroup/cpu.max"))
		return "max 100000\n";
	if (k_streq(path, "/sys/fs/cgroup/memory.max"))
		return "max\n";
	if (k_streq(path, "/sys/fs/cgroup/memory.current"))
		return "0\n";
	if (k_streq(path, "/sys/fs/cgroup/pids.max"))
		return "max\n";
	return NULL;
}

static void
emit_cpuinfo(int64_t fd)
{
	int32_t ncpu = (int32_t)sysctl_u64(DFLY_CTL_HW, DFLY_HW_NCPU, 4);
	if (ncpu < 1) ncpu = 1;
	if (ncpu > 128) ncpu = 128;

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
emit_loadavg(int64_t fd)
{
	struct dfly_loadavg la;
	k_bzero(&la, sizeof(la));
	size_t len = sizeof(la);
	if (sysctl_read(DFLY_CTL_VM, DFLY_VM_LOADAVG, &la, &len) != 0 ||
	    la.fscale <= 0) {
		la.fscale = 2048;
	}
	struct fmt_buf fb;
	fb.len = 0;
	for (int i = 0; i < 3; i++) {
		if (i > 0) fb_ch(&fb, ' ');
		uint64_t fs = (uint64_t)la.fscale;
		uint64_t scaled = (la.ldavg[i] * 100ULL + fs / 2ULL) / fs;
		uint64_t whole = scaled / 100ULL;
		uint64_t frac = scaled % 100ULL;
		fb_u64(&fb, whole);
		fb_ch(&fb, '.');
		if (frac < 10) fb_ch(&fb, '0');
		fb_u64(&fb, frac);
	}
	int32_t nprocs = count_all_procs();
	int64_t curpid = dfly_syscall0(DFLY_SYS_getpid);
	fb_str(&fb, " 1/");
	fb_i64(&fb, nprocs);
	fb_ch(&fb, ' ');
	fb_i64(&fb, curpid);
	fb_ch(&fb, '\n');
	fb_flush_fd(fd, &fb);
}

static void
emit_uptime(int64_t fd)
{
	struct linux_timespec ts;
	k_bzero(&ts, sizeof(ts));
	dfly_syscall2(DFLY_SYS_clock_gettime, DFLY_CLOCK_UPTIME,
	    (uint64_t)(uintptr_t)&ts);
	if (ts.tv_sec < 0)
		ts.tv_sec = 0;
	int64_t cs = ts.tv_nsec / 10000000LL;
	if (cs < 0 || cs > 99)
		cs = 0;
	struct fmt_buf fb;
	fb.len = 0;
	fb_i64(&fb, ts.tv_sec); fb_ch(&fb, '.');
	if (cs < 10) fb_ch(&fb, '0');
	fb_i64(&fb, cs); fb_ch(&fb, ' ');
	fb_i64(&fb, ts.tv_sec); fb_ch(&fb, '.');
	if (cs < 10) fb_ch(&fb, '0');
	fb_i64(&fb, cs); fb_ch(&fb, '\n');
	fb_flush_fd(fd, &fb);
}

static void
emit_proc_stat(int64_t fd)
{
	int32_t ncpu = (int32_t)sysctl_u64(DFLY_CTL_HW, DFLY_HW_NCPU, 4);
	if (ncpu < 1) ncpu = 1;
	if (ncpu > 128) ncpu = 128;

	struct linux_timespec rt, up;
	k_bzero(&rt, sizeof(rt));
	k_bzero(&up, sizeof(up));
	dfly_syscall2(DFLY_SYS_clock_gettime, DFLY_CLOCK_REALTIME,
	    (uint64_t)(uintptr_t)&rt);
	dfly_syscall2(DFLY_SYS_clock_gettime, DFLY_CLOCK_UPTIME,
	    (uint64_t)(uintptr_t)&up);
	int64_t btime = rt.tv_sec - up.tv_sec;
	if (btime < 0) btime = 0;

	struct fmt_buf fb;
	fb.len = 0;
	fb_str(&fb, "cpu  0 0 0 0 0 0 0 0 0 0\n");
	fb_flush_fd(fd, &fb);
	for (int32_t i = 0; i < ncpu; i++) {
		fb.len = 0;
		fb_str(&fb, "cpu");
		fb_i64(&fb, i);
		fb_str(&fb, " 0 0 0 0 0 0 0 0 0 0\n");
		fb_flush_fd(fd, &fb);
	}
	fb.len = 0;
	fb_str(&fb, "btime "); fb_i64(&fb, btime);
	fb_str(&fb, "\nprocesses "); fb_i64(&fb, count_all_procs());
	fb_str(&fb, "\nprocs_running 1\nprocs_blocked 0\n");
	fb_flush_fd(fd, &fb);
}

static void
emit_sys_cpu_range(int64_t fd)
{
	int32_t ncpu = (int32_t)sysctl_u64(DFLY_CTL_HW, DFLY_HW_NCPU, 4);
	if (ncpu < 1) ncpu = 1;
	if (ncpu > 128) ncpu = 128;
	struct fmt_buf fb;
	fb.len = 0;
	if (ncpu == 1) {
		fb_str(&fb, "0\n");
	} else {
		fb_str(&fb, "0-");
		fb_i64(&fb, ncpu - 1);
		fb_ch(&fb, '\n');
	}
	fb_flush_fd(fd, &fb);
}

static void
emit_pid_status(int64_t fd, int32_t pid, int is_self, const uint8_t *kp)
{
	char comm[32];
	if (is_self) {
		k_strlcpy(comm, exe_basename(), sizeof(comm));
	} else {
		k_memcpy(comm, kp + 112, 17);
		comm[16] = 0;
	}
	char st = kp_state_char(kp, is_self);
	int32_t ppid = is_self ? (int32_t)dfly_syscall0(DFLY_SYS_getppid) :
	    kp_i32(kp, 224);
	int64_t ruid = is_self && g_fake_root ? (int64_t)g_fake_ruid :
	    (int64_t)kp_u32(kp, 204);
	int64_t euid = is_self && g_fake_root ? (int64_t)g_fake_euid :
	    (int64_t)kp_u32(kp, 132);
	int64_t suid = is_self && g_fake_root ? (int64_t)g_fake_suid :
	    (int64_t)kp_u32(kp, 208);
	int64_t rgid = is_self && g_fake_root ? (int64_t)g_fake_rgid :
	    (int64_t)kp_u32(kp, 212);
	int64_t egid = is_self && g_fake_root ? (int64_t)g_fake_egid :
	    (int64_t)kp_u32(kp, 140);
	int64_t sgid = is_self && g_fake_root ? (int64_t)g_fake_sgid : egid;
	uint64_t vmsize_kb = kp_u64(kp, 312) >> 10;
	int64_t rss_pages = kp_i64(kp, 320);
	if (rss_pages < 0) rss_pages = 0;
	uint64_t vmrss_kb = (uint64_t)rss_pages * 4ULL;
	int32_t nthr = kp_i32(kp, 296);
	if (nthr < 1) nthr = 1;

	struct fmt_buf fb;
	fb.len = 0;
	fb_str(&fb, "Name:\t"); fb_str(&fb, comm); fb_ch(&fb, '\n');
	fb_str(&fb, "State:\t"); fb_str(&fb, state_desc(st)); fb_ch(&fb, '\n');
	fb_str(&fb, "Tgid:\t"); fb_i64(&fb, pid); fb_ch(&fb, '\n');
	fb_str(&fb, "Pid:\t"); fb_i64(&fb, pid); fb_ch(&fb, '\n');
	fb_str(&fb, "PPid:\t"); fb_i64(&fb, ppid); fb_ch(&fb, '\n');
	fb_str(&fb, "Uid:\t"); fb_i64(&fb, ruid); fb_ch(&fb, '\t');
	fb_i64(&fb, euid); fb_ch(&fb, '\t'); fb_i64(&fb, suid); fb_ch(&fb, '\t');
	fb_i64(&fb, euid); fb_ch(&fb, '\n');
	fb_str(&fb, "Gid:\t"); fb_i64(&fb, rgid); fb_ch(&fb, '\t');
	fb_i64(&fb, egid); fb_ch(&fb, '\t'); fb_i64(&fb, sgid); fb_ch(&fb, '\t');
	fb_i64(&fb, egid); fb_ch(&fb, '\n');
	fb_flush_fd(fd, &fb);
	fb.len = 0;
	fb_str(&fb, "VmSize:\t"); fb_u64(&fb, vmsize_kb); fb_str(&fb, " kB\n");
	fb_str(&fb, "VmRSS:\t"); fb_u64(&fb, vmrss_kb); fb_str(&fb, " kB\n");
	fb_str(&fb, "Threads:\t"); fb_i64(&fb, nthr); fb_ch(&fb, '\n');
	fb_flush_fd(fd, &fb);
}

static void
emit_pid_stat(int64_t fd, int32_t pid, int is_self, const uint8_t *kp)
{
	char comm[32];
	if (is_self) {
		k_strlcpy(comm, exe_basename(), sizeof(comm));
	} else {
		k_memcpy(comm, kp + 112, 17);
		comm[16] = 0;
	}
	char st = kp_state_char(kp, is_self);
	int32_t ppid = is_self ? (int32_t)dfly_syscall0(DFLY_SYS_getppid) :
	    kp_i32(kp, 224);
	int32_t pgrp = is_self ? (int32_t)dfly_syscall0(DFLY_SYS_getpgrp) :
	    kp_i32(kp, 228);
	int32_t sid = is_self ? (int32_t)dfly_syscall1(DFLY_SYS_getsid, 0) :
	    kp_i32(kp, 236);
	if (sid < 0) sid = pgrp;
	uint64_t utime = kp_u64(kp, 704) / 10000ULL;
	uint64_t stime = kp_u64(kp, 712) / 10000ULL;
	int32_t nthr = kp_i32(kp, 296);
	if (nthr < 1) nthr = 1;
	uint64_t vsize = kp_u64(kp, 312);
	int64_t rss = kp_i64(kp, 320);
	if (rss < 0) rss = 0;

	struct linux_timespec rt, up;
	k_bzero(&rt, sizeof(rt));
	k_bzero(&up, sizeof(up));
	dfly_syscall2(DFLY_SYS_clock_gettime, DFLY_CLOCK_REALTIME,
	    (uint64_t)(uintptr_t)&rt);
	dfly_syscall2(DFLY_SYS_clock_gettime, DFLY_CLOCK_UPTIME,
	    (uint64_t)(uintptr_t)&up);
	int64_t btime = rt.tv_sec - up.tv_sec;
	int64_t start_sec = kp_i64(kp, 96);
	uint64_t starttime = (start_sec > btime) ?
	    (uint64_t)(start_sec - btime) * 100ULL : 1ULL;

	struct fmt_buf fb;
	fb.len = 0;
	fb_i64(&fb, pid);
	fb_str(&fb, " ("); fb_str(&fb, comm); fb_str(&fb, ") ");
	fb_ch(&fb, st); fb_ch(&fb, ' ');
	fb_i64(&fb, ppid); fb_ch(&fb, ' ');
	fb_i64(&fb, pgrp); fb_ch(&fb, ' ');
	fb_i64(&fb, sid);
	fb_str(&fb, " 0 -1 0 0 0 0 0 ");
	fb_u64(&fb, utime); fb_ch(&fb, ' ');
	fb_u64(&fb, stime);
	fb_str(&fb, " 0 0 20 0 ");
	fb_flush_fd(fd, &fb);
	fb.len = 0;
	fb_i64(&fb, nthr);
	fb_str(&fb, " 0 ");
	fb_u64(&fb, starttime); fb_ch(&fb, ' ');
	fb_u64(&fb, vsize); fb_ch(&fb, ' ');
	fb_i64(&fb, rss);
	fb_str(&fb, " 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n");
	fb_flush_fd(fd, &fb);
}

static void
emit_pid_statm(int64_t fd, const uint8_t *kp)
{
	uint64_t vsize_pg = kp_u64(kp, 312) >> 12;
	int64_t rss = kp_i64(kp, 320);
	if (rss < 0) rss = 0;
	struct fmt_buf fb;
	fb.len = 0;
	fb_u64(&fb, vsize_pg); fb_ch(&fb, ' ');
	fb_i64(&fb, rss);
	fb_str(&fb, " 0 0 0 0 0\n");
	fb_flush_fd(fd, &fb);
}

static void
emit_pid_cmdline(int64_t fd, int32_t pid, int is_self, const uint8_t *kp)
{
	if (is_self) {
		if (g_guest_cmdline_len > 0)
			write_all(fd, g_guest_cmdline, g_guest_cmdline_len);
		return;
	}
	int mib[4] = { DFLY_CTL_KERN, DFLY_KERN_PROC, DFLY_KERN_PROC_ARGS, pid };
	char buf[2048];
	size_t len = sizeof(buf);
	int64_t r = dfly_syscall6(DFLY_SYS___sysctl,
	    (uint64_t)(uintptr_t)mib, 4,
	    (uint64_t)(uintptr_t)buf, (uint64_t)(uintptr_t)&len, 0, 0);
	if (r == 0 && len > 0) {
		write_all(fd, buf, len);
		return;
	}
	char comm[17];
	k_memcpy(comm, kp + 112, 17);
	comm[16] = 0;
	size_t clen = k_strlen(comm);
	if (clen > 0)
		write_all(fd, comm, clen + 1);
}

static void
emit_pid_comm(int64_t fd, int is_self, const uint8_t *kp)
{
	char comm[32];
	if (is_self) {
		k_strlcpy(comm, exe_basename(), sizeof(comm));
	} else {
		k_memcpy(comm, kp + 112, 17);
		comm[16] = 0;
	}
	write_all(fd, comm, k_strlen(comm));
	write_all(fd, "\n", 1);
}

static uint64_t
parse_hex_str(const char *s)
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

static void
emit_maps_fallback(int64_t fd)
{
	struct fmt_buf fb;
	if (g_brk_base != 0 && g_brk_cur >= g_brk_base) {
		uint64_t end = (g_brk_cur > g_brk_base) ?
		    g_brk_cur : (g_brk_base + 4096ULL);
		fb.len = 0;
		fb_hex_raw(&fb, g_brk_base); fb_ch(&fb, '-');
		fb_hex_raw(&fb, end);
		fb_str(&fb, " rw-p 00000000 00:00 0 [heap]\n");
		fb_flush_fd(fd, &fb);
	}
	if (g_vdso_base != 0 && g_vdso_size != 0) {
		fb.len = 0;
		fb_hex_raw(&fb, g_vdso_base); fb_ch(&fb, '-');
		fb_hex_raw(&fb, g_vdso_base + g_vdso_size);
		fb_str(&fb, " r-xp 00000000 00:00 0 [vdso]\n");
		fb_flush_fd(fd, &fb);
	}
	if (g_stack_lo != 0 && g_stack_hi > g_stack_lo) {
		fb.len = 0;
		fb_hex_raw(&fb, g_stack_lo); fb_ch(&fb, '-');
		fb_hex_raw(&fb, g_stack_hi);
		fb_str(&fb, " rw-p 00000000 00:00 0 [stack]\n");
		fb_flush_fd(fd, &fb);
	}
}

static void
emit_map_line(int64_t fd, char *line, int is_self)
{
	char *toks[13];
	int nt = 0;
	char *p = line;
	while (*p != 0 && nt < 13) {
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
	uint64_t s = parse_hex_str(toks[0]);
	uint64_t e = parse_hex_str(toks[1]);
	if (e <= s)
		return;

	struct fmt_buf fb;
	fb.len = 0;
	fb_hex_raw(&fb, s);
	fb_ch(&fb, '-');
	fb_hex_raw(&fb, e);
	fb_ch(&fb, ' ');
	fb_ch(&fb, (toks[5][0] == 'r') ? 'r' : '-');
	fb_ch(&fb, (toks[5][1] == 'w') ? 'w' : '-');
	fb_ch(&fb, (toks[5][2] == 'x') ? 'x' : '-');
	fb_str(&fb, "p 00000000 00:00 0 ");

	const char *label = NULL;
	char stripped[512];
	if (is_self && g_brk_base != 0 && s >= g_brk_base &&
	    s < ((g_brk_cur > g_brk_base) ? g_brk_cur : (g_brk_base + 4096ULL))) {
		label = "[heap]";
	} else if (is_self && g_vdso_base != 0 && s >= g_vdso_base &&
	    s < g_vdso_base + g_vdso_size) {
		label = "[vdso]";
	} else if (is_self && g_stack_lo != 0 && s >= g_stack_lo &&
	    s < g_stack_hi) {
		label = "[stack]";
	} else if (nt >= 13 && k_streq(toks[11], "vnode") &&
	    !k_streq(toks[12], "-")) {
		if (g_chroot_mode &&
		    strip_chroot_prefix(toks[12], stripped, sizeof(stripped)))
			label = stripped;
		else
			label = toks[12];
	}
	fb_flush_fd(fd, &fb);
	if (label != NULL)
		write_all(fd, label, k_strlen(label));
	write_all(fd, "\n", 1);
}

static void
emit_pid_maps(int64_t fd, int32_t pid, int is_self)
{
	char mpath[48];
	if (is_self) {
		k_strlcpy(mpath, "/proc/curproc/map", sizeof(mpath));
	} else {
		struct fmt_buf fb;
		fb.len = 0;
		fb_str(&fb, "/proc/");
		fb_i64(&fb, pid);
		fb_str(&fb, "/map");
		fb_ch(&fb, 0);
		k_strlcpy(mpath, fb.buf, sizeof(mpath));
	}
	int64_t mfd = dfly_syscall3(DFLY_SYS_open,
	    (uint64_t)(uintptr_t)mpath, DFLY_O_RDONLY | DFLY_O_CLOEXEC, 0);
	if (mfd < 0) {
		if (is_self)
			emit_maps_fallback(fd);
		return;
	}
	char rbuf[2048];
	char line[512];
	size_t lpos = 0;
	int saw_heap = 0, saw_vdso = 0, saw_stack = 0;
	for (;;) {
		int64_t n = dfly_syscall3(DFLY_SYS_read, (uint64_t)mfd,
		    (uint64_t)(uintptr_t)rbuf, sizeof(rbuf));
		if (n <= 0)
			break;
		for (int64_t i = 0; i < n; i++) {
			char c = rbuf[i];
			if (c == '\n') {
				line[lpos] = 0;
				if (is_self) {
					uint64_t s = parse_hex_str(line);
					if (g_brk_base != 0 && s >= g_brk_base &&
					    s < ((g_brk_cur > g_brk_base) ?
					    g_brk_cur : (g_brk_base + 4096ULL)))
						saw_heap = 1;
					if (g_vdso_base != 0 && s >= g_vdso_base &&
					    s < g_vdso_base + g_vdso_size)
						saw_vdso = 1;
					if (g_stack_lo != 0 && s >= g_stack_lo &&
					    s < g_stack_hi)
						saw_stack = 1;
				}
				emit_map_line(fd, line, is_self);
				lpos = 0;
			} else if (lpos + 1 < sizeof(line)) {
				line[lpos++] = c;
			}
		}
	}
	if (lpos > 0) {
		line[lpos] = 0;
		emit_map_line(fd, line, is_self);
	}
	dfly_syscall1(DFLY_SYS_close, (uint64_t)mfd);
	if (is_self) {
		struct fmt_buf fb;
		if (!saw_heap && g_brk_base != 0 && g_brk_cur >= g_brk_base) {
			uint64_t end = (g_brk_cur > g_brk_base) ?
			    g_brk_cur : (g_brk_base + 4096ULL);
			fb.len = 0;
			fb_hex_raw(&fb, g_brk_base); fb_ch(&fb, '-');
			fb_hex_raw(&fb, end);
			fb_str(&fb, " rw-p 00000000 00:00 0 [heap]\n");
			fb_flush_fd(fd, &fb);
		}
		if (!saw_vdso && g_vdso_base != 0 && g_vdso_size != 0) {
			fb.len = 0;
			fb_hex_raw(&fb, g_vdso_base); fb_ch(&fb, '-');
			fb_hex_raw(&fb, g_vdso_base + g_vdso_size);
			fb_str(&fb, " r-xp 00000000 00:00 0 [vdso]\n");
			fb_flush_fd(fd, &fb);
		}
		if (!saw_stack && g_stack_lo != 0 && g_stack_hi > g_stack_lo) {
			fb.len = 0;
			fb_hex_raw(&fb, g_stack_lo); fb_ch(&fb, '-');
			fb_hex_raw(&fb, g_stack_hi);
			fb_str(&fb, " rw-p 00000000 00:00 0 [stack]\n");
			fb_flush_fd(fd, &fb);
		}
	}
}

static void
emit_limit_row(int64_t fd, const char *name, uint64_t dres, const char *unit)
{
	uint64_t rl[2] = { 0, 0 };
	dfly_syscall2(DFLY_SYS_getrlimit, dres, (uint64_t)(uintptr_t)rl);
	struct fmt_buf fb;
	fb.len = 0;
	fb_str(&fb, name);
	size_t pad = (k_strlen(name) < 26) ? (26 - k_strlen(name)) : 1;
	for (size_t i = 0; i < pad; i++) fb_ch(&fb, ' ');
	if (rl[0] == 0x7fffffffffffffffULL || rl[0] == 0xffffffffffffffffULL)
		fb_str(&fb, "unlimited            ");
	else {
		fb_u64(&fb, rl[0]);
		fb_str(&fb, "  ");
	}
	if (rl[1] == 0x7fffffffffffffffULL || rl[1] == 0xffffffffffffffffULL)
		fb_str(&fb, "unlimited            ");
	else {
		fb_u64(&fb, rl[1]);
		fb_str(&fb, "  ");
	}
	fb_str(&fb, unit);
	fb_ch(&fb, '\n');
	fb_flush_fd(fd, &fb);
}

static void
emit_limits(int64_t fd)
{
	static const char hdr[] =
	    "Limit                     Soft Limit           Hard Limit           Units\n";
	write_all(fd, hdr, sizeof(hdr) - 1);
	emit_limit_row(fd, "Max cpu time", DFLY_RLIMIT_CPU, "seconds");
	emit_limit_row(fd, "Max file size", DFLY_RLIMIT_FSIZE, "bytes");
	emit_limit_row(fd, "Max data size", DFLY_RLIMIT_DATA, "bytes");
	emit_limit_row(fd, "Max stack size", DFLY_RLIMIT_STACK, "bytes");
	emit_limit_row(fd, "Max core file size", DFLY_RLIMIT_CORE, "bytes");
	emit_limit_row(fd, "Max resident set", DFLY_RLIMIT_RSS, "bytes");
	emit_limit_row(fd, "Max processes", DFLY_RLIMIT_NPROC, "processes");
	emit_limit_row(fd, "Max open files", DFLY_RLIMIT_NOFILE, "files");
	emit_limit_row(fd, "Max locked memory", DFLY_RLIMIT_MEMLOCK, "bytes");
	emit_limit_row(fd, "Max address space", DFLY_RLIMIT_AS, "bytes");
}

static void
emit_net_attr(int64_t fd, const struct compat_net_iface *ifc, const char *attr)
{
	struct fmt_buf fb;
	fb.len = 0;
	if (k_streq(attr, "ifindex")) {
		fb_u64(&fb, ifc->index);
	} else if (k_streq(attr, "mtu")) {
		fb_u64(&fb, ifc->mtu);
	} else if (k_streq(attr, "type")) {
		fb_u64(&fb, ifc->type);
	} else if (k_streq(attr, "flags")) {
		fb_str(&fb, "0x");
		fb_hex_raw(&fb, ifc->flags);
	} else if (k_streq(attr, "operstate")) {
		if (ifc->type == L_ARPHRD_LOOPBACK && (ifc->flags & L_IFF_UP))
			fb_str(&fb, "unknown");
		else if ((ifc->flags & (L_IFF_UP | L_IFF_RUNNING)) ==
		    (L_IFF_UP | L_IFF_RUNNING))
			fb_str(&fb, "up");
		else
			fb_str(&fb, "down");
	} else if (k_streq(attr, "carrier")) {
		fb_str(&fb, (ifc->flags & L_IFF_UP) ? "1" : "0");
	} else if (k_streq(attr, "address")) {
		if (ifc->addr_len < 6) {
			fb_str(&fb, "00:00:00:00:00:00");
		} else {
			for (int i = 0; i < 6; i++) {
				if (i > 0) fb_ch(&fb, ':');
				fb_hex2(&fb, ifc->addr[i]);
			}
		}
	}
	fb_ch(&fb, '\n');
	fb_flush_fd(fd, &fb);
}

static void
vdir_add(struct vdir_entry *vd, const char *name, uint8_t dtype)
{
	if (vd->count >= VDIR_MAX_ENTS)
		return;
	k_strlcpy(vd->names[vd->count], name, sizeof(vd->names[0]));
	vd->types[vd->count] = dtype;
	vd->count++;
}

static int
open_virtual_dir(const char *path, uint64_t lflags, int64_t *out_fd)
{
	uint64_t dflags = DFLY_O_RDONLY | DFLY_O_DIRECTORY;
	if (lflags & L_O_CLOEXEC)
		dflags |= DFLY_O_CLOEXEC;
	int64_t fd = dfly_syscall3(DFLY_SYS_open,
	    (uint64_t)(uintptr_t)"/", dflags, 0);
	if (fd < 0) {
		*out_fd = bsd_neg_to_linux(fd);
		return 1;
	}

	struct vdir_entry vd;
	k_bzero(&vd, sizeof(vd));
	vd.in_use = 1;
	vd.fd = (int)fd;
	vdir_add(&vd, ".", 4 /* DT_DIR */);
	vdir_add(&vd, "..", 4 /* DT_DIR */);

	char ifname[32];
	const char *attr = NULL;
	int32_t pid = 0;
	int is_self = 0;
	const char *sub = NULL;

	if (k_streq(path, "/sys")) {
		vdir_add(&vd, "bus", 4);
		vdir_add(&vd, "class", 4);
		vdir_add(&vd, "dev", 4);
		vdir_add(&vd, "devices", 4);
		vdir_add(&vd, "fs", 4);
	} else if (k_streq(path, "/sys/bus")) {
		vdir_add(&vd, "pci", 4);
	} else if (k_streq(path, "/sys/bus/pci")) {
		vdir_add(&vd, "devices", 4);
	} else if (k_streq(path, "/sys/bus/pci/devices")) {
		drm_probe_pci_info();
		if (g_drm_pci.present)
			vdir_add(&vd, g_drm_pci.pci_addr, 10);
	} else if (k_streq(path, "/sys/class")) {
		vdir_add(&vd, "net", 4);
		drm_probe_pci_info();
		if (g_drm_pci.present)
			vdir_add(&vd, "drm", 4);
	} else if (k_streq(path, "/sys/class/drm")) {
		drm_probe_pci_info();
		if (g_drm_pci.present) {
			vdir_add(&vd, "card0", 10);
			vdir_add(&vd, "renderD128", 10);
		}
	} else if (k_streq(path, "/sys/dev")) {
		vdir_add(&vd, "char", 4);
	} else if (k_streq(path, "/sys/dev/char")) {
		drm_probe_pci_info();
		if (g_drm_pci.present) {
			vdir_add(&vd, "226:0", 10);
			vdir_add(&vd, "226:128", 10);
		}
	} else if (k_streq(path, "/sys/devices")) {
		vdir_add(&vd, "system", 4);
		drm_probe_pci_info();
		if (g_drm_pci.present)
			vdir_add(&vd, "pci0000:00", 4);
	} else if (k_streq(path, "/sys/devices/pci0000:00")) {
		drm_probe_pci_info();
		if (g_drm_pci.present)
			vdir_add(&vd, g_drm_pci.pci_addr, 4);
	} else if (k_streq(path, "/sys/class/net")) {
		struct compat_net_iface ifs[32];
		int n = net_list_ifaces(ifs, 32);
		for (int i = 0; i < n; i++)
			vdir_add(&vd, ifs[i].name, 4);
	} else if (parse_net_sys_path(path, ifname, &attr) && attr[0] == 0) {
		struct compat_net_iface ifc;
		if (find_net_iface(ifname, &ifc) < 0) {
			dfly_syscall1(DFLY_SYS_close, (uint64_t)fd);
			*out_fd = -L_ENOENT;
			return 1;
		}
		vdir_add(&vd, "ifindex", 8);
		vdir_add(&vd, "mtu", 8);
		vdir_add(&vd, "type", 8);
		vdir_add(&vd, "flags", 8);
		vdir_add(&vd, "operstate", 8);
		vdir_add(&vd, "carrier", 8);
		vdir_add(&vd, "address", 8);
	} else if (k_streq(path, "/sys/fs")) {
		vdir_add(&vd, "cgroup", 4);
	} else if (k_streq(path, "/sys/fs/cgroup")) {
		vdir_add(&vd, "cgroup.controllers", 8);
		vdir_add(&vd, "cpu.max", 8);
		vdir_add(&vd, "memory.max", 8);
		vdir_add(&vd, "memory.current", 8);
		vdir_add(&vd, "pids.max", 8);
	} else if (k_streq(path, "/sys/devices/system")) {
		vdir_add(&vd, "cpu", 4);
	} else if (k_streq(path, "/sys/devices/system/cpu")) {
		vdir_add(&vd, "online", 8);
		vdir_add(&vd, "possible", 8);
		vdir_add(&vd, "present", 8);
		vdir_add(&vd, "kernel_max", 8);
	} else if (k_streq(path, "/proc/sys")) {
		vdir_add(&vd, "kernel", 4);
		vdir_add(&vd, "vm", 4);
		vdir_add(&vd, "net", 4);
	} else if (k_streq(path, "/proc/sys/kernel")) {
		vdir_add(&vd, "pid_max", 8);
		vdir_add(&vd, "osrelease", 8);
		vdir_add(&vd, "ostype", 8);
		vdir_add(&vd, "threads-max", 8);
	} else if (k_streq(path, "/proc/sys/vm")) {
		vdir_add(&vd, "overcommit_memory", 8);
	} else if (k_streq(path, "/proc/sys/net")) {
		vdir_add(&vd, "core", 4);
	} else if (k_streq(path, "/proc/sys/net/core")) {
		vdir_add(&vd, "somaxconn", 8);
	} else if (parse_proc_pid_path(path, &pid, &is_self, &sub) &&
	    is_self && k_streq(sub, "fd")) {
		for (int i = 0; i < 256 && vd.count < VDIR_MAX_ENTS; i++) {
			if (i == (int)fd)
				continue;
			if (dfly_syscall3(DFLY_SYS_fcntl, (uint64_t)i,
			    DFLY_F_GETFD, 0) >= 0) {
				struct fmt_buf fb;
				fb.len = 0;
				fb_i64(&fb, i);
				fb_ch(&fb, 0);
				vdir_add(&vd, fb.buf, 10 /* DT_LNK */);
			}
		}
	} else {
		dfly_syscall1(DFLY_SYS_close, (uint64_t)fd);
		return 0;
	}

	vdir_lock();
	int slot = -1;
	for (int i = 0; i < VDIR_MAX; i++) {
		if (!g_vdirs[i].in_use) {
			slot = i;
			break;
		}
	}
	if (slot < 0) {
		vdir_unlock();
		dfly_syscall1(DFLY_SYS_close, (uint64_t)fd);
		*out_fd = -L_EMFILE;
		return 1;
	}
	g_vdirs[slot] = vd;
	__atomic_add_fetch(&g_vdir_count, 1, __ATOMIC_RELEASE);
	vdir_unlock();
	*out_fd = fd;
	return 1;
}

static int
is_vdir_path(const char *path, int32_t pid, int is_self, const char *sub)
{
	if (k_streq(path, "/sys") || k_streq(path, "/sys/bus") ||
	    k_streq(path, "/sys/bus/pci") ||
	    k_streq(path, "/sys/bus/pci/devices") ||
	    k_streq(path, "/sys/class") ||
	    k_streq(path, "/sys/class/net") || k_streq(path, "/sys/class/drm") ||
	    k_streq(path, "/sys/dev") || k_streq(path, "/sys/dev/char") ||
	    k_streq(path, "/sys/fs") || k_streq(path, "/sys/fs/cgroup") ||
	    k_streq(path, "/sys/devices") ||
	    k_streq(path, "/sys/devices/pci0000:00") ||
	    k_streq(path, "/sys/devices/system") ||
	    k_streq(path, "/sys/devices/system/cpu") ||
	    k_streq(path, "/proc/sys") || k_streq(path, "/proc/sys/kernel") ||
	    k_streq(path, "/proc/sys/vm") || k_streq(path, "/proc/sys/net") ||
	    k_streq(path, "/proc/sys/net/core"))
		return 1;
	(void)pid;
	if (is_self && k_streq(sub, "fd"))
		return 1;
	return 0;
}

int
try_open_proc_virtual(const char *path, uint64_t lflags, int64_t *out_fd)
{
	if (path == NULL)
		return 0;
	if (!k_starts_with(path, "/proc/") && !is_virtual_sys_path(path))
		return 0;

	/* Trim single trailing slash (except root) */
	char nbuf[256];
	size_t plen = k_strlen(path);
	if (plen > 1 && path[plen - 1] == '/' && plen < sizeof(nbuf)) {
		k_memcpy(nbuf, path, plen - 1);
		nbuf[plen - 1] = 0;
		path = nbuf;
	}

	int32_t pid = 0;
	int is_self = 0;
	const char *sub = NULL;
	int is_pid = parse_proc_pid_path(path, &pid, &is_self, &sub);

	if (is_vdir_path(path, pid, is_self, sub))
		return open_virtual_dir(path, lflags, out_fd);

	char ifname[32];
	const char *attr = NULL;
	if (parse_net_sys_path(path, ifname, &attr)) {
		if (attr[0] == 0)
			return open_virtual_dir(path, lflags, out_fd);
		if (!is_known_net_attr(attr))
			return 0;
		struct compat_net_iface ifc;
		int err = find_net_iface(ifname, &ifc);
		if (err < 0) {
			*out_fd = err;
			return 1;
		}
		int64_t fd = create_mem_tmpfile("sys", lflags);
		if (fd < 0) {
			*out_fd = fd;
			return 1;
		}
		emit_net_attr(fd, &ifc, attr);
		dfly_syscall4(DFLY_SYS_lseek, (uint64_t)fd, 0, 0, 0);
		*out_fd = fd;
		return 1;
	}

	const char *stxt = static_proc_sys_text(path);
	if (stxt != NULL) {
		int64_t fd = create_mem_tmpfile("proc", lflags);
		if (fd < 0) {
			*out_fd = fd;
			return 1;
		}
		write_all(fd, stxt, k_strlen(stxt));
		dfly_syscall4(DFLY_SYS_lseek, (uint64_t)fd, 0, 0, 0);
		*out_fd = fd;
		return 1;
	}

	if (k_streq(path, "/proc/cpuinfo") || k_streq(path, "/proc/meminfo") ||
	    k_streq(path, "/proc/loadavg") || k_streq(path, "/proc/uptime") ||
	    k_streq(path, "/proc/stat") ||
	    k_streq(path, "/sys/devices/system/cpu/online") ||
	    k_streq(path, "/sys/devices/system/cpu/possible") ||
	    k_streq(path, "/sys/devices/system/cpu/present")) {
		int64_t fd = create_mem_tmpfile("proc", lflags);
		if (fd < 0) {
			*out_fd = fd;
			return 1;
		}
		if (k_streq(path, "/proc/cpuinfo")) emit_cpuinfo(fd);
		else if (k_streq(path, "/proc/meminfo")) emit_meminfo(fd);
		else if (k_streq(path, "/proc/loadavg")) emit_loadavg(fd);
		else if (k_streq(path, "/proc/uptime")) emit_uptime(fd);
		else if (k_streq(path, "/proc/stat")) emit_proc_stat(fd);
		else emit_sys_cpu_range(fd);
		dfly_syscall4(DFLY_SYS_lseek, (uint64_t)fd, 0, 0, 0);
		*out_fd = fd;
		return 1;
	}

	const char *pci_attr = NULL;
	int drm_minor = -1;
	if (parse_drm_pci_attr(path, &pci_attr, &drm_minor)) {
		if (is_known_pci_file_attr(pci_attr)) {
			int64_t fd = create_mem_tmpfile("drm", lflags);
			if (fd < 0) {
				*out_fd = fd;
				return 1;
			}
			emit_pci_attr(fd, pci_attr, drm_minor);
			dfly_syscall4(DFLY_SYS_lseek, (uint64_t)fd, 0, 0, 0);
			*out_fd = fd;
			return 1;
		}
		if (k_streq(pci_attr, "@pci_dir") ||
		    k_streq(pci_attr, "@drm_dir") ||
		    k_streq(pci_attr, "@minor_dir") ||
		    k_streq(pci_attr, "@minor_link") ||
		    k_streq(pci_attr, "@device_link") ||
		    k_streq(pci_attr, "@subsystem_link") ||
		    k_streq(pci_attr, "@class_drm_link")) {
			int64_t fd = dfly_syscall3(DFLY_SYS_open,
			    (uint64_t)(uintptr_t)"/",
			    DFLY_O_RDONLY | DFLY_O_DIRECTORY | DFLY_O_CLOEXEC, 0);
			*out_fd = bsd_neg_to_linux(fd);
			return 1;
		}
		return 0;
	}

	if (!is_pid)
		return 0;

	if (k_streq(sub, "mounts") || k_streq(sub, "cgroup") ||
	    k_streq(sub, "limits")) {
		uint8_t kp[DFLY_KINFO_PROC_SZ];
		if (!is_self && fetch_kinfo_proc(pid, kp) < 0) {
			*out_fd = -L_ENOENT;
			return 1;
		}
		int64_t fd = create_mem_tmpfile("proc", lflags);
		if (fd < 0) {
			*out_fd = fd;
			return 1;
		}
		if (k_streq(sub, "mounts")) {
			const char *m = static_proc_sys_text("/proc/mounts");
			write_all(fd, m, k_strlen(m));
		} else if (k_streq(sub, "cgroup")) {
			write_all(fd, "0::/\n", 5);
		} else {
			emit_limits(fd);
		}
		dfly_syscall4(DFLY_SYS_lseek, (uint64_t)fd, 0, 0, 0);
		*out_fd = fd;
		return 1;
	}

	if (k_streq(sub, "cmdline") || k_streq(sub, "status") ||
	    k_streq(sub, "stat") || k_streq(sub, "statm") ||
	    k_streq(sub, "comm") || k_streq(sub, "maps")) {
		uint8_t kp[DFLY_KINFO_PROC_SZ];
		if (fetch_kinfo_proc(pid, kp) < 0) {
			*out_fd = -L_ENOENT;
			return 1;
		}
		int64_t fd = create_mem_tmpfile("proc", lflags);
		if (fd < 0) {
			*out_fd = fd;
			return 1;
		}
		if (k_streq(sub, "cmdline")) emit_pid_cmdline(fd, pid, is_self, kp);
		else if (k_streq(sub, "status")) emit_pid_status(fd, pid, is_self, kp);
		else if (k_streq(sub, "stat")) emit_pid_stat(fd, pid, is_self, kp);
		else if (k_streq(sub, "statm")) emit_pid_statm(fd, kp);
		else if (k_streq(sub, "comm")) emit_pid_comm(fd, is_self, kp);
		else emit_pid_maps(fd, pid, is_self);
		dfly_syscall4(DFLY_SYS_lseek, (uint64_t)fd, 0, 0, 0);
		*out_fd = fd;
		return 1;
	}

	return 0;
}

static void
fill_vstat(struct linux_stat *ls, uint32_t mode, uint64_t ino)
{
	k_bzero(ls, sizeof(*ls));
	ls->st_dev = 1;
	ls->st_ino = ino;
	ls->st_nlink = (mode & 0040000U) ? 2 : 1;
	ls->st_mode = mode;
	ls->st_blksize = 4096;
}

int
try_stat_proc_virtual_nf(const char *path, struct linux_stat *ls, int nofollow)
{
	if (path == NULL || ls == NULL)
		return 0;
	if (!k_starts_with(path, "/proc/") && !is_virtual_sys_path(path))
		return 0;

	char nbuf[256];
	size_t plen = k_strlen(path);
	if (plen < sizeof(nbuf)) {
		k_memcpy(nbuf, path, plen + 1);
		while (plen > 1 && nbuf[plen - 1] == '/')
			nbuf[--plen] = 0;
		if (plen > 2 && nbuf[plen - 2] == '/' && nbuf[plen - 1] == '.') {
			plen -= 2;
			nbuf[plen] = 0;
		} else if (plen > 3 && nbuf[plen - 3] == '/' &&
		    nbuf[plen - 2] == '.' && nbuf[plen - 1] == '.') {
			plen -= 3;
			while (plen > 1 && nbuf[plen - 1] != '/')
				plen--;
			if (plen > 1)
				plen--;
			nbuf[plen] = 0;
		}
		path = nbuf;
	}

	if (k_streq(path, "/proc/self")) {
		fill_vstat(ls, nofollow ? 0120777U : 0040555U, 0x70005ULL);
		return 1;
	}

	int32_t pid = 0;
	int is_self = 0;
	const char *sub = NULL;
	int is_pid = parse_proc_pid_path(path, &pid, &is_self, &sub);

	if (is_vdir_path(path, pid, is_self, sub)) {
		fill_vstat(ls, 0040555U, 0x70001ULL);
		return 1;
	}

	const char *pci_attr = NULL;
	int drm_minor = -1;
	if (parse_drm_pci_attr(path, &pci_attr, &drm_minor)) {
		if (k_streq(pci_attr, "@minor_link") ||
		    k_streq(pci_attr, "@device_link") ||
		    k_streq(pci_attr, "@subsystem_link") ||
		    k_streq(pci_attr, "@class_drm_link")) {
			fill_vstat(ls, nofollow ? 0120777U : 0040555U,
			    0x74000ULL + (uint64_t)(drm_minor > 0 ? drm_minor : 0));
			return 1;
		}
		if (k_streq(pci_attr, "@pci_dir") ||
		    k_streq(pci_attr, "@drm_dir") ||
		    k_streq(pci_attr, "@minor_dir")) {
			fill_vstat(ls, 0040555U, 0x74100ULL);
			return 1;
		}
		if (is_known_pci_file_attr(pci_attr)) {
			fill_vstat(ls, 0100444U, 0x74200ULL);
			if (k_streq(pci_attr, "config"))
				ls->st_size = 256;
			return 1;
		}
		return 0;
	}

	char ifname[32];
	const char *attr = NULL;
	if (parse_net_sys_path(path, ifname, &attr)) {
		struct compat_net_iface ifc;
		if (find_net_iface(ifname, &ifc) < 0)
			return -L_ENOENT;
		if (attr[0] == 0) {
			fill_vstat(ls, 0040555U, 0x71000ULL + ifc.index);
			return 1;
		}
		if (is_known_net_attr(attr)) {
			fill_vstat(ls, 0100444U, 0x72000ULL + ifc.index);
			return 1;
		}
		return 0;
	}

	if (static_proc_sys_text(path) != NULL ||
	    k_streq(path, "/proc/cpuinfo") || k_streq(path, "/proc/meminfo") ||
	    k_streq(path, "/proc/loadavg") || k_streq(path, "/proc/uptime") ||
	    k_streq(path, "/proc/stat") ||
	    k_streq(path, "/sys/devices/system/cpu/online") ||
	    k_streq(path, "/sys/devices/system/cpu/possible") ||
	    k_streq(path, "/sys/devices/system/cpu/present")) {
		fill_vstat(ls, 0100444U, 0x70002ULL);
		return 1;
	}

	if (is_pid) {
		if (k_streq(sub, "exe")) {
			fill_vstat(ls, 0120777U, 0x70003ULL);
			return 1;
		}
		if (is_self && k_starts_with(sub, "fd/")) {
			uint64_t tfd = 0;
			if (parse_proc_self_fd(path, &tfd)) {
				if (dfly_syscall3(DFLY_SYS_fcntl, tfd,
				    DFLY_F_GETFD, 0) < 0)
					return -L_ENOENT;
				fill_vstat(ls, 0120777U, 0x73000ULL + tfd);
				return 1;
			}
		}
		if (k_streq(sub, "cmdline") || k_streq(sub, "status") ||
		    k_streq(sub, "stat") || k_streq(sub, "statm") ||
		    k_streq(sub, "comm") || k_streq(sub, "maps") ||
		    k_streq(sub, "mounts") || k_streq(sub, "cgroup") ||
		    k_streq(sub, "limits")) {
			uint8_t kp[DFLY_KINFO_PROC_SZ];
			if (!is_self && fetch_kinfo_proc(pid, kp) < 0)
				return -L_ENOENT;
			fill_vstat(ls, 0100444U, 0x70004ULL);
			return 1;
		}
	}
	return 0;
}

int
try_stat_proc_virtual(const char *path, struct linux_stat *ls)
{
	return try_stat_proc_virtual_nf(path, ls, 0);
}

int
try_readlink_proc_virtual(const char *path, char *buf, uint64_t bufsiz,
    int64_t *out_ret)
{
	if (path == NULL || buf == NULL)
		return 0;
	if (is_virtual_sys_path(path)) {
		const char *pci_attr = NULL;
		int drm_minor = -1;
		if (parse_drm_pci_attr(path, &pci_attr, &drm_minor)) {
			struct fmt_buf fb;
			fb.len = 0;
			if (k_streq(pci_attr, "@minor_link")) {
				fb_str(&fb, "../../devices/pci0000:00/");
				fb_str(&fb, g_drm_pci.pci_addr);
				fb_str(&fb, "/drm/");
				fb_str(&fb, (drm_minor == 128) ?
				    "renderD128" : "card0");
			} else if (k_streq(pci_attr, "@device_link")) {
				fb_str(&fb, "../../../");
				fb_str(&fb, g_drm_pci.pci_addr);
			} else if (k_streq(pci_attr, "@subsystem_link")) {
				fb_str(&fb, "../../../bus/pci");
			} else if (k_streq(pci_attr, "@class_drm_link")) {
				fb_str(&fb, "../../../../class/drm");
			} else {
				return 0;
			}
			size_t n = fb.len;
			if (n > bufsiz)
				n = bufsiz;
			k_memcpy(buf, fb.buf, n);
			*out_ret = (int64_t)n;
			return 1;
		}
		return 0;
	}
	if (k_streq(path, "/proc/self")) {
		int64_t self_pid = dfly_syscall0(DFLY_SYS_getpid);
		struct fmt_buf fb;
		fb.len = 0;
		fb_i64(&fb, self_pid);
		size_t n = fb.len;
		if (n > bufsiz)
			n = bufsiz;
		k_memcpy(buf, fb.buf, n);
		*out_ret = (int64_t)n;
		return 1;
	}
	if (k_starts_with(path, "/proc/") && path[6] >= '0' && path[6] <= '9') {
		const char *p = path + 6;
		int64_t pidnum = 0;
		while (*p >= '0' && *p <= '9') {
			pidnum = pidnum * 10 + (int64_t)(*p - '0');
			p++;
		}
		if (*p == 0 && pidnum == dfly_syscall0(DFLY_SYS_getpid)) {
			*out_ret = -L_EINVAL;
			return 1;
		}
	}
	int32_t pid = 0;
	int is_self = 0;
	const char *sub = NULL;
	if (!parse_proc_pid_path(path, &pid, &is_self, &sub))
		return 0;

	if (k_streq(sub, "exe")) {
		char target[512];
		target[0] = 0;
		if (is_self || pid == (int32_t)dfly_syscall0(DFLY_SYS_getpid)) {
			k_strlcpy(target, g_guest_exe_path, sizeof(target));
		} else {
			int mib[4] = { DFLY_CTL_KERN, DFLY_KERN_PROC,
			    DFLY_KERN_PROC_PATHNAME, pid };
			size_t len = sizeof(target) - 1;
			int64_t r = dfly_syscall6(DFLY_SYS___sysctl,
			    (uint64_t)(uintptr_t)mib, 4,
			    (uint64_t)(uintptr_t)target,
			    (uint64_t)(uintptr_t)&len, 0, 0);
			if (r < 0 || target[0] == 0)
				return 0;
			target[sizeof(target) - 1] = 0;
		}
		char stripped[512];
		const char *src = target;
		if (g_chroot_mode &&
		    strip_chroot_prefix(src, stripped, sizeof(stripped)))
			src = stripped;
		size_t n = k_strlen(src);
		if (n > bufsiz)
			n = bufsiz;
		k_memcpy(buf, src, n);
		*out_ret = (int64_t)n;
		return 1;
	}

	if (is_self && k_starts_with(sub, "fd/")) {
		uint64_t tfd = 0;
		if (parse_proc_self_fd(path, &tfd)) {
			char fpath[512];
			int64_t r = dfly_syscall3(DFLY_SYS_fcntl, tfd,
			    DFLY_F_GETPATH, (uint64_t)(uintptr_t)fpath);
			if (r < 0) {
				*out_ret = bsd_neg_to_linux(r);
				return 1;
			}
			char stripped[512];
			const char *src = fpath;
			if (g_chroot_mode &&
			    strip_chroot_prefix(src, stripped, sizeof(stripped)))
				src = stripped;
			size_t n = k_strlen(src);
			if (n > bufsiz)
				n = bufsiz;
			k_memcpy(buf, src, n);
			*out_ret = (int64_t)n;
			return 1;
		}
	}
	return 0;
}

int
tr_procfs_try_getdents(int fd, uint64_t buf_ptr, uint64_t count, int is64,
    int64_t *out_ret)
{
	if (__atomic_load_n(&g_vdir_count, __ATOMIC_ACQUIRE) <= 0)
		return 0;
	vdir_lock();
	int slot = -1;
	for (int i = 0; i < VDIR_MAX; i++) {
		if (g_vdirs[i].in_use && g_vdirs[i].fd == fd) {
			slot = i;
			break;
		}
	}
	if (slot < 0) {
		vdir_unlock();
		return 0;
	}
	if (buf_ptr == 0) {
		vdir_unlock();
		*out_ret = -L_EFAULT;
		return 1;
	}
	struct vdir_entry *vd = &g_vdirs[slot];
	uint8_t *out = (uint8_t *)(uintptr_t)buf_ptr;
	size_t out_pos = 0;
	while (vd->pos < vd->count) {
		const char *nm = vd->names[vd->pos];
		size_t namlen = k_strlen(nm);
		size_t l_reclen = is64 ?
		    ((19 + namlen + 1 + 7) & ~(size_t)7) :
		    ((18 + namlen + 2 + 7) & ~(size_t)7);
		if (out_pos + l_reclen > (size_t)count)
			break;
		uint8_t *dst = out + out_pos;
		k_bzero(dst, l_reclen);
		uint64_t ino = (uint64_t)(vd->pos + 1);
		uint64_t doff = (uint64_t)(vd->pos + 1);
		uint16_t lr16 = (uint16_t)l_reclen;
		uint8_t dtype = vd->types[vd->pos];
		k_memcpy(dst + 0, &ino, 8);
		k_memcpy(dst + 8, &doff, 8);
		k_memcpy(dst + 16, &lr16, 2);
		if (is64) {
			dst[18] = dtype;
			k_memcpy(dst + 19, nm, namlen);
			dst[19 + namlen] = 0;
		} else {
			k_memcpy(dst + 18, nm, namlen);
			dst[18 + namlen] = 0;
			dst[l_reclen - 1] = dtype;
		}
		out_pos += l_reclen;
		vd->pos++;
	}
	vdir_unlock();
	*out_ret = (int64_t)out_pos;
	return 1;
}

int
tr_procfs_try_lseek(int fd, int64_t off, int whence, int64_t *out_ret)
{
	if (__atomic_load_n(&g_vdir_count, __ATOMIC_ACQUIRE) <= 0)
		return 0;
	vdir_lock();
	int slot = -1;
	for (int i = 0; i < VDIR_MAX; i++) {
		if (g_vdirs[i].in_use && g_vdirs[i].fd == fd) {
			slot = i;
			break;
		}
	}
	if (slot < 0) {
		vdir_unlock();
		return 0;
	}
	if (whence == 0 /* SEEK_SET */ && off >= 0) {
		g_vdirs[slot].pos = (off > g_vdirs[slot].count) ?
		    g_vdirs[slot].count : (int)off;
		*out_ret = g_vdirs[slot].pos;
	} else {
		*out_ret = -L_EINVAL;
	}
	vdir_unlock();
	return 1;
}

void
tr_procfs_on_close(int fd)
{
	if (__atomic_load_n(&g_vdir_count, __ATOMIC_ACQUIRE) <= 0)
		return;
	vdir_lock();
	for (int i = 0; i < VDIR_MAX; i++) {
		if (g_vdirs[i].in_use && g_vdirs[i].fd == fd) {
			g_vdirs[i].in_use = 0;
			__atomic_sub_fetch(&g_vdir_count, 1, __ATOMIC_RELEASE);
		}
	}
	vdir_unlock();
}
