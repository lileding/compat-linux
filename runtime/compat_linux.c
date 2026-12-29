#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/sud.h>
#include <sys/upmap.h>
#include <unistd.h>

#include "dfly_syscall.h"

extern void sud_trampoline(void);
extern void enter_guest(uint64_t entry_rip, uint64_t guest_rsp)
    __attribute__((noreturn));
extern char __ehdr_start[];
extern char _end[];

extern uint64_t g_brk_base;
extern uint64_t g_brk_cur;
extern uint64_t g_brk_limit;
extern int g_trace_syscalls;
extern char g_guest_exe_path[512];
extern char g_guest_cmdline[2048];
extern size_t g_guest_cmdline_len;
extern char g_loader_path[512];
extern char g_linux_root[512];
extern int g_chroot_mode;
extern int g_fake_root;
extern uint32_t g_host_uid;
extern uint32_t g_host_gid;
extern uint64_t g_excl_lo;
extern uint64_t g_excl_hi;
extern uint64_t g_vdso_base;
extern uint64_t g_vdso_size;
extern uint64_t g_stack_lo;
extern uint64_t g_stack_hi;
extern int g_sud_per_lwp_stack;

_Static_assert(SUD_IOC_SET_STACK == DFLY_SUD_IOC_SET_STACK,
    "SUD_IOC_SET_STACK mismatch");

/* Linux auxv types */
#define L_AT_NULL	0
#define L_AT_PHDR	3
#define L_AT_PHENT	4
#define L_AT_PHNUM	5
#define L_AT_PAGESZ	6
#define L_AT_BASE	7
#define L_AT_FLAGS	8
#define L_AT_ENTRY	9
#define L_AT_UID	11
#define L_AT_EUID	12
#define L_AT_GID	13
#define L_AT_EGID	14
#define L_AT_PLATFORM	15
#define L_AT_HWCAP	16
#define L_AT_CLKTCK	17
#define L_AT_SECURE	23
#define L_AT_RANDOM	25
#define L_AT_EXECFN	31
#define L_AT_SYSINFO_EHDR 33

#define VDSO_DATA_MAGIC	0x5644534f44415441ULL

extern const uint8_t vdso_so_start[];
extern const uint8_t vdso_so_end[];

struct vdso_kpmap_data {
	uint64_t	magic;
	const void	*upticks;
	const void	*ts_uptime;
	const void	*ts_realtime;
	const void	*fast_gtod;
};

#define GUEST_STACK_SIZE	(8 * 1024 * 1024)
#define HOST_TRAMP_STACK_SIZE	(64 * 1024)
#define GUEST_BRK_ARENA_SIZE	(64ULL * 1024 * 1024)

struct loaded_elf {
	uint64_t	entry;
	uint64_t	base;
	uint64_t	phdr_vaddr;
	uint64_t	max_vaddr;
	uint64_t	brk_limit;
	uint16_t	phent;
	uint16_t	phnum;
	int		has_interp;
	char		interp[256];
};

static uint64_t
page_down(uint64_t v)
{
	return v & ~4095ULL;
}

static uint64_t
page_up(uint64_t v)
{
	return (v + 4095ULL) & ~4095ULL;
}

static int
elf_flags_to_prot(uint32_t p_flags)
{
	int prot = 0;
	if (p_flags & PF_R)
		prot |= PROT_READ;
	if (p_flags & PF_W)
		prot |= PROT_WRITE;
	if (p_flags & PF_X)
		prot |= PROT_EXEC;
	return prot;
}

static void
push_u64(uint64_t **sp, uint64_t val)
{
	*sp -= 1;
	**sp = val;
}

static uint64_t
push_bytes(uint64_t *sp_bytes, const void *data, size_t len)
{
	*sp_bytes -= len;
	memcpy((void *)(uintptr_t)*sp_bytes, data, len);
	return *sp_bytes;
}

static int
pread_all(int fd, void *buf, size_t len, off_t off)
{
	size_t done = 0;
	while (done < len) {
		ssize_t n = pread(fd, (char *)buf + done, len - done,
		    off + (off_t)done);
		if (n <= 0)
			return -1;
		done += (size_t)n;
	}
	return 0;
}

static int
load_elf_file(const char *path, uint64_t hint_addr, uint64_t brk_pad, struct loaded_elf *out)
{
	memset(out, 0, sizeof(*out));

	int fd = open(path, O_RDONLY);
	if (fd < 0 && strncmp(path, "/dev/fd/", 8) == 0 && path[8] != '\0') {
		char *end = NULL;
		long src_fd = strtol(path + 8, &end, 10);
		if (*end == '\0' && src_fd >= 0 && src_fd <= INT_MAX)
			fd = dup((int)src_fd);
	}
	if (fd < 0) {
		fprintf(stderr, "open %s: %s\n", path, strerror(errno));
		return -1;
	}

	Elf64_Ehdr eh;
	if (pread_all(fd, &eh, sizeof(eh), 0) != 0) {
		fprintf(stderr, "pread ehdr %s: %s\n", path, strerror(errno));
		close(fd);
		return -1;
	}

	if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
	    eh.e_ident[EI_CLASS] != ELFCLASS64 ||
	    eh.e_machine != EM_X86_64 ||
	    (eh.e_type != ET_EXEC && eh.e_type != ET_DYN)) {
		fprintf(stderr, "Unsupported ELF64 x86_64 binary: %s\n", path);
		close(fd);
		return -1;
	}

	if (eh.e_phnum == 0 || eh.e_phnum > 64 ||
	    eh.e_phentsize != sizeof(Elf64_Phdr)) {
		fprintf(stderr, "Invalid phdrs in %s (phnum=%u phent=%u)\n",
		    path, eh.e_phnum, eh.e_phentsize);
		close(fd);
		return -1;
	}

	Elf64_Phdr phdrs[64];
	size_t ph_bytes = (size_t)eh.e_phnum * sizeof(Elf64_Phdr);
	if (pread_all(fd, phdrs, ph_bytes, (off_t)eh.e_phoff) != 0) {
		fprintf(stderr, "pread phdrs %s: %s\n", path, strerror(errno));
		close(fd);
		return -1;
	}

	uint64_t min_vaddr = UINT64_MAX;
	uint64_t max_vaddr = 0;
	uint64_t pt_phdr_vaddr = 0;

	for (uint16_t i = 0; i < eh.e_phnum; i++) {
		Elf64_Phdr *ph = &phdrs[i];
		if (ph->p_type == PT_INTERP && ph->p_filesz > 0) {
			if (ph->p_filesz >= sizeof(out->interp)) {
				fprintf(stderr, "PT_INTERP too long in %s\n",
				    path);
				close(fd);
				return -1;
			}
			if (pread_all(fd, out->interp, ph->p_filesz,
			    (off_t)ph->p_offset) != 0) {
				perror("pread PT_INTERP");
				close(fd);
				return -1;
			}
			out->interp[ph->p_filesz] = 0;
			out->has_interp = 1;
		} else if (ph->p_type == PT_PHDR) {
			pt_phdr_vaddr = ph->p_vaddr;
		} else if (ph->p_type == PT_LOAD && ph->p_memsz > 0) {
			if (ph->p_vaddr < min_vaddr)
				min_vaddr = ph->p_vaddr;
			if (ph->p_vaddr + ph->p_memsz > max_vaddr)
				max_vaddr = ph->p_vaddr + ph->p_memsz;
		}
	}

	if (min_vaddr == UINT64_MAX || max_vaddr <= min_vaddr) {
		fprintf(stderr, "No valid PT_LOAD segments in %s\n", path);
		close(fd);
		return -1;
	}

	uint64_t load_bias = 0;
	uint64_t resv_end = 0;
	if (eh.e_type == ET_DYN) {
		uint64_t min_pg = page_down(min_vaddr);
		uint64_t max_pg = page_up(max_vaddr);
		size_t span = (size_t)(max_pg - min_pg);
		void *resv = mmap((void *)(uintptr_t)hint_addr, span + (size_t)brk_pad,
		    PROT_NONE, MAP_PRIVATE | MAP_ANON, -1, 0);
		if (resv == MAP_FAILED) {
			fprintf(stderr, "mmap reserve %s (0x%zx): %s\n",
			    path, span + (size_t)brk_pad, strerror(errno));
			close(fd);
			return -1;
		}
		load_bias = (uint64_t)(uintptr_t)resv - min_pg;
		if (brk_pad > 0)
			resv_end = (uint64_t)(uintptr_t)resv + span + brk_pad;
	}

	uint64_t phdr_vaddr = (pt_phdr_vaddr != 0) ?
	    (pt_phdr_vaddr + load_bias) : 0;
	uint64_t mapped_max = 0;

	for (uint16_t i = 0; i < eh.e_phnum; i++) {
		Elf64_Phdr *ph = &phdrs[i];
		if (ph->p_type != PT_LOAD || ph->p_memsz == 0)
			continue;

		uint64_t vaddr = ph->p_vaddr + load_bias;
		uint64_t seg_start = page_down(vaddr);
		uint64_t seg_end = page_up(vaddr + ph->p_memsz);
		size_t map_len = (size_t)(seg_end - seg_start);

		if (phdr_vaddr == 0 && ph->p_offset <= eh.e_phoff &&
		    eh.e_phoff < ph->p_offset + ph->p_filesz) {
			phdr_vaddr = vaddr + (eh.e_phoff - ph->p_offset);
		}
		if (seg_end > mapped_max)
			mapped_max = seg_end;

		int seg_prot = elf_flags_to_prot(ph->p_flags);
		if (ph->p_filesz > 0 &&
		    (vaddr & 4095ULL) == (ph->p_offset & 4095ULL)) {
			uint64_t file_end_raw = vaddr + ph->p_filesz;
			uint64_t file_end_pg = page_up(file_end_raw);
			size_t file_map_len = (size_t)(file_end_pg - seg_start);
			int needs_tail_zero = (ph->p_memsz > ph->p_filesz &&
			    file_end_raw < file_end_pg);
			int map_prot = needs_tail_zero ?
			    (PROT_READ | PROT_WRITE) : seg_prot;
			void *mapped = mmap((void *)(uintptr_t)seg_start,
			    file_map_len, map_prot, MAP_PRIVATE | MAP_FIXED,
			    fd, (off_t)page_down(ph->p_offset));
			if (mapped == MAP_FAILED) {
				fprintf(stderr,
				    "mmap file segment 0x%lx..0x%lx: %s\n",
				    (unsigned long)seg_start,
				    (unsigned long)file_end_pg,
				    strerror(errno));
				close(fd);
				return -1;
			}
			if (needs_tail_zero) {
				memset((void *)(uintptr_t)file_end_raw, 0,
				    (size_t)(file_end_pg - file_end_raw));
				if (map_prot != seg_prot &&
				    mprotect((void *)(uintptr_t)seg_start,
				    file_map_len, seg_prot) != 0) {
					perror("mprotect file segment");
					close(fd);
					return -1;
				}
			}
			if (seg_end > file_end_pg) {
				void *bss = mmap((void *)(uintptr_t)file_end_pg,
				    (size_t)(seg_end - file_end_pg), seg_prot,
				    MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
				if (bss == MAP_FAILED) {
					fprintf(stderr,
					    "mmap bss 0x%lx..0x%lx: %s\n",
					    (unsigned long)file_end_pg,
					    (unsigned long)seg_end,
					    strerror(errno));
					close(fd);
					return -1;
				}
			}
		} else {
			void *mapped = mmap((void *)(uintptr_t)seg_start,
			    map_len, PROT_READ | PROT_WRITE,
			    MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
			if (mapped == MAP_FAILED) {
				fprintf(stderr,
				    "mmap segment 0x%lx..0x%lx: %s\n",
				    (unsigned long)seg_start,
				    (unsigned long)seg_end, strerror(errno));
				close(fd);
				return -1;
			}
			if (ph->p_filesz > 0 &&
			    pread_all(fd, (void *)(uintptr_t)vaddr,
			    ph->p_filesz, (off_t)ph->p_offset) != 0) {
				perror("pread segment");
				close(fd);
				return -1;
			}
			if (mprotect((void *)(uintptr_t)seg_start, map_len,
			    seg_prot) != 0) {
				perror("mprotect segment");
				close(fd);
				return -1;
			}
		}
	}

	close(fd);

	if (eh.e_type == ET_EXEC && brk_pad > 0 &&
	    mapped_max + brk_pad < 0x3f000000ULL) {
		void *brk_resv = mmap((void *)(uintptr_t)mapped_max,
		    (size_t)brk_pad, PROT_NONE,
		    MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
		if (brk_resv != MAP_FAILED)
			resv_end = mapped_max + brk_pad;
	}

	out->entry = eh.e_entry + load_bias;
	out->base = load_bias;
	out->phdr_vaddr = phdr_vaddr;
	out->max_vaddr = mapped_max;
	out->brk_limit = resv_end;
	out->phent = eh.e_phentsize;
	out->phnum = eh.e_phnum;
	return 0;
}

static const char *
resolve_interp_path(const char *interp, char *out, size_t outsz)
{
	if (g_linux_root[0] == 0 || interp == NULL || interp[0] != '/')
		return interp;

	char cand[PATH_MAX];
	if (snprintf(cand, sizeof(cand), "%s%s", g_linux_root, interp) >=
	    (int)sizeof(cand))
		return interp;

	for (int hop = 0; hop < 16; hop++) {
		char target[PATH_MAX];
		ssize_t rl = readlink(cand, target, sizeof(target) - 1);
		if (rl <= 0)
			break;
		target[rl] = 0;
		char next[PATH_MAX];
		if (target[0] == '/') {
			if (snprintf(next, sizeof(next), "%s%s",
			    g_linux_root, target) >= (int)sizeof(next))
				break;
		} else {
			char *slash = strrchr(cand, '/');
			if (slash == NULL)
				break;
			size_t dirlen = (size_t)(slash - cand + 1);
			if (dirlen + (size_t)rl >= sizeof(next))
				break;
			memcpy(next, cand, dirlen);
			memcpy(next + dirlen, target, (size_t)rl + 1);
		}
		snprintf(cand, sizeof(cand), "%s", next);
	}

	if (access(cand, R_OK) == 0 && strlen(cand) < outsz) {
		snprintf(out, outsz, "%s", cand);
		return out;
	}
	return interp;
}

static int
setup_vdso(uint64_t *out_base, uint64_t *out_size)
{
	*out_base = 0;
	*out_size = 0;

	size_t blob_sz = (size_t)(vdso_so_end - vdso_so_start);
	if (blob_sz < sizeof(Elf64_Ehdr))
		return -1;

	const Elf64_Ehdr *eh = (const Elf64_Ehdr *)vdso_so_start;
	if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 ||
	    eh->e_ident[EI_CLASS] != ELFCLASS64 ||
	    eh->e_phentsize != sizeof(Elf64_Phdr) ||
	    eh->e_phnum == 0 ||
	    eh->e_phoff + (size_t)eh->e_phnum * sizeof(Elf64_Phdr) > blob_sz)
		return -1;

	const Elf64_Phdr *ph =
	    (const Elf64_Phdr *)(vdso_so_start + eh->e_phoff);
	uint64_t max_end = 0;
	for (uint16_t i = 0; i < eh->e_phnum; i++) {
		if (ph[i].p_type != PT_LOAD)
			continue;
		if (ph[i].p_offset + ph[i].p_filesz > blob_sz)
			return -1;
		uint64_t end = ph[i].p_vaddr + ph[i].p_memsz;
		if (end > max_end)
			max_end = end;
	}
	if (max_end == 0)
		return -1;
	uint64_t map_sz = page_up(max_end);

	uint8_t *base = mmap(NULL, (size_t)map_sz, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANON, -1, 0);
	if (base == MAP_FAILED)
		return -1;

	for (uint16_t i = 0; i < eh->e_phnum; i++) {
		if (ph[i].p_type != PT_LOAD || ph[i].p_filesz == 0)
			continue;
		memcpy(base + ph[i].p_vaddr, vdso_so_start + ph[i].p_offset,
		    (size_t)ph[i].p_filesz);
	}

	const void *k_upticks = NULL;
	const void *k_uptime = NULL;
	const void *k_realtime = NULL;
	const void *k_fast_gtod = NULL;
	int kfd = open("/dev/kpmap", O_RDONLY | O_CLOEXEC);
	if (kfd >= 0) {
		uint8_t *kp = mmap(NULL, KPMAP_MAPSIZE, PROT_READ,
		    MAP_SHARED, kfd, 0);
		close(kfd);
		if (kp != MAP_FAILED) {
			const ukpheader_t *head = (const ukpheader_t *)kp;
			for (int i = 0; i < 64 && head[i].type != 0; i++) {
				const void *ptr = kp + head[i].offset;
				if (head[i].type == KPTYPE_UPTICKS)
					k_upticks = ptr;
				else if (head[i].type == KPTYPE_TS_UPTIME)
					k_uptime = ptr;
				else if (head[i].type == KPTYPE_TS_REALTIME)
					k_realtime = ptr;
				else if (head[i].type == KPTYPE_FAST_GTOD)
					k_fast_gtod = ptr;
			}
		}
	}

	uint64_t data_off = 0;
	for (uint16_t i = 0; i < eh->e_phnum; i++) {
		if (ph[i].p_type != PT_LOAD)
			continue;
		uint64_t off = (ph[i].p_vaddr + 7ULL) & ~7ULL;
		uint64_t end = ph[i].p_vaddr + ph[i].p_filesz;
		for (; off + sizeof(struct vdso_kpmap_data) <= end; off += 8) {
			struct vdso_kpmap_data *vd =
			    (struct vdso_kpmap_data *)(base + off);
			if (vd->magic == VDSO_DATA_MAGIC) {
				vd->upticks = k_upticks;
				vd->ts_uptime = k_uptime;
				vd->ts_realtime = k_realtime;
				vd->fast_gtod = k_fast_gtod;
				data_off = off & ~4095ULL;
				break;
			}
		}
		if (data_off != 0)
			break;
	}

	if (data_off > 0 && data_off < map_sz) {
		if (mprotect(base, (size_t)data_off,
		    PROT_READ | PROT_EXEC) != 0 ||
		    mprotect(base + data_off, (size_t)(map_sz - data_off),
		    PROT_READ) != 0) {
			munmap(base, (size_t)map_sz);
			return -1;
		}
	} else {
		if (mprotect(base, (size_t)map_sz,
		    PROT_READ | PROT_EXEC) != 0) {
			munmap(base, (size_t)map_sz);
			return -1;
		}
	}

	*out_base = (uint64_t)(uintptr_t)base;
	*out_size = map_sz;
	return 0;
}

static void
usage(const char *prog, FILE *out)
{
	fprintf(out,
	    "Usage: %s [-r <sysroot> | -C <dir>] [-F] [-B <path>] [-a <argv0>] [-t] [-h] [--] <linux-elf64-binary> [args...]\n"
	    "\n"
	    "Options:\n"
	    "  -r, --root <dir>     Linux sysroot overlay (default: /linux)\n"
	    "  -C, --chroot <dir>   Run inside a virtual chroot directory\n"
	    "  -F, --fake-root      Emulate uid/gid 0 and root-only metadata ops\n"
	    "  -B, --binmisc <path> Load ELF from <path>, keeping trailing argv[0..] verbatim (for binmiscctl #a)\n"
	    "  -a, --argv0 <name>   Override guest argv[0]\n"
	    "  -t, --trace          Trace translated Linux syscalls to stderr\n"
	    "  -h, --help           Show this help and exit\n"
	    "\n"
	    "Environment (optional; CLI flags take precedence):\n"
	    "  COMPAT_LINUX_ROOT   Same as -r\n"
	    "  COMPAT_LINUX_TRACE  Same as -t when set\n",
	    prog);
}

int
main(int argc, char **argv, char **envp)
{
	g_host_uid = (uint32_t)getuid();
	g_host_gid = (uint32_t)getgid();

	if (getenv("COMPAT_LINUX_TRACE") != NULL ||
	    getenv("DFLY_LINUX_TRACE") != NULL)
		g_trace_syscalls = 1;

	const char *lroot = getenv("COMPAT_LINUX_ROOT");
	if (lroot == NULL)
		lroot = getenv("DFLY_LINUX_ROOT");
	if (lroot == NULL)
		lroot = "/linux";

	const char *argv0_override = NULL;
	const char *exec_path_override = NULL;
	int argi = 1;
	while (argi < argc && argv[argi][0] == '-' && argv[argi][1] != '\0') {
		const char *opt = argv[argi];
		if (strcmp(opt, "--") == 0) {
			argi++;
			break;
		} else if (strcmp(opt, "-h") == 0 ||
		    strcmp(opt, "--help") == 0) {
			usage(argv[0], stdout);
			return 0;
		} else if (strcmp(opt, "-t") == 0 ||
		    strcmp(opt, "--trace") == 0) {
			g_trace_syscalls = 1;
			argi++;
		} else if (strcmp(opt, "-B") == 0 ||
		    strcmp(opt, "--binmisc") == 0) {
			if (argi + 1 >= argc) {
				fprintf(stderr, "%s: %s requires an argument\n",
				    argv[0], opt);
				usage(argv[0], stderr);
				return 2;
			}
			exec_path_override = argv[argi + 1];
			argi += 2;
		} else if (strcmp(opt, "-a") == 0 ||
		    strcmp(opt, "--argv0") == 0) {
			if (argi + 1 >= argc) {
				fprintf(stderr, "%s: %s requires an argument\n",
				    argv[0], opt);
				usage(argv[0], stderr);
				return 2;
			}
			argv0_override = argv[argi + 1];
			argi += 2;
		} else if (strcmp(opt, "-r") == 0 ||
		    strcmp(opt, "--root") == 0) {
			if (argi + 1 >= argc) {
				fprintf(stderr, "%s: %s requires an argument\n",
				    argv[0], opt);
				usage(argv[0], stderr);
				return 2;
			}
			lroot = argv[argi + 1];
			g_chroot_mode = 0;
			argi += 2;
		} else if (strcmp(opt, "-C") == 0 ||
		    strcmp(opt, "--chroot") == 0) {
			if (argi + 1 >= argc) {
				fprintf(stderr, "%s: %s requires an argument\n",
				    argv[0], opt);
				usage(argv[0], stderr);
				return 2;
			}
			lroot = argv[argi + 1];
			g_chroot_mode = 1;
			argi += 2;
		} else if (strcmp(opt, "-F") == 0 ||
		    strcmp(opt, "--fake-root") == 0) {
			g_fake_root = 1;
			argi++;
		} else {
			fprintf(stderr, "%s: unknown option: %s\n",
			    argv[0], opt);
			usage(argv[0], stderr);
			return 2;
		}
	}

	if (argi >= argc && exec_path_override == NULL) {
		usage(argv[0], stderr);
		return 1;
	}

	if (g_chroot_mode) {
		char canon_root[PATH_MAX];
		if (realpath(lroot, canon_root) != NULL &&
		    strlen(canon_root) < sizeof(g_linux_root))
			memcpy(g_linux_root, canon_root,
			    strlen(canon_root) + 1);
		else
			snprintf(g_linux_root, sizeof(g_linux_root), "%s", lroot);
	} else {
		snprintf(g_linux_root, sizeof(g_linux_root), "%s", lroot);
	}
	size_t rlen = strlen(g_linux_root);
	while (rlen > 1 && g_linux_root[rlen - 1] == '/')
		g_linux_root[--rlen] = '\0';

	if (realpath(argv[0], g_loader_path) == NULL)
		snprintf(g_loader_path, sizeof(g_loader_path), "%s", argv[0]);

	if (g_chroot_mode && rlen > 1) {
		char cwd[PATH_MAX];
		if (getcwd(cwd, sizeof(cwd)) == NULL ||
		    !(strncmp(cwd, g_linux_root, rlen) == 0 &&
		    (cwd[rlen] == '\0' || cwd[rlen] == '/'))) {
			(void)chdir(g_linux_root);
		}
	}

	const char *elf_path = (exec_path_override != NULL) ?
	    exec_path_override : argv[argi];
	char chroot_elf[PATH_MAX];
	if (g_chroot_mode && elf_path[0] == '/' &&
	    !(rlen > 1 && strncmp(elf_path, g_linux_root, rlen) == 0 &&
	    (elf_path[rlen] == '\0' || elf_path[rlen] == '/'))) {
		elf_path = resolve_interp_path(elf_path, chroot_elf,
		    sizeof(chroot_elf));
	}
	char resolved_exe[PATH_MAX];
	if (realpath(elf_path, resolved_exe) != NULL &&
	    strlen(resolved_exe) < sizeof(g_guest_exe_path)) {
		snprintf(g_guest_exe_path, sizeof(g_guest_exe_path), "%s",
		    resolved_exe);
	} else {
		snprintf(g_guest_exe_path, sizeof(g_guest_exe_path), "%s",
		    elf_path);
	}

	struct loaded_elf main_elf;
	if (load_elf_file(elf_path, 0x04000000ULL, GUEST_BRK_ARENA_SIZE, &main_elf) != 0)
		return 1;

	uint64_t entry_rip = main_elf.entry;
	uint64_t at_base = 0;
	const char *interp_used = "(none)";
	char resolved_interp[PATH_MAX];

	if (main_elf.has_interp) {
		const char *ip = resolve_interp_path(main_elf.interp,
		    resolved_interp, sizeof(resolved_interp));
		struct loaded_elf interp_elf;
		if (load_elf_file(ip, 0, 0, &interp_elf) != 0)
			return 1;
		entry_rip = interp_elf.entry;
		at_base = interp_elf.base;
		interp_used = ip;
	}

	g_brk_base = main_elf.max_vaddr;
	g_brk_cur = main_elf.max_vaddr;
	g_brk_limit = main_elf.brk_limit;

	void *gstack_base = mmap(NULL, GUEST_STACK_SIZE,
	    PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
	if (gstack_base == MAP_FAILED) {
		perror("mmap guest stack");
		return 1;
	}
	uint64_t sp_bytes = (uint64_t)(uintptr_t)gstack_base + GUEST_STACK_SIZE;
	g_stack_lo = (uint64_t)(uintptr_t)gstack_base;
	g_stack_hi = sp_bytes;

	uint8_t rand16[16];
	arc4random_buf(rand16, sizeof(rand16));
	uint64_t at_random = push_bytes(&sp_bytes, rand16, sizeof(rand16));
	uint64_t at_platform = push_bytes(&sp_bytes, "x86_64", 7);
	uint64_t at_execfn = push_bytes(&sp_bytes, elf_path, strlen(elf_path) + 1);

	int guest_argc = (argi < argc) ? (argc - argi) : 1;
	g_guest_cmdline_len = 0;
	for (int i = 0; i < guest_argc; i++) {
		const char *s = (i == 0 && argv0_override != NULL) ?
		    argv0_override : ((argi + i < argc) ? argv[argi + i] : elf_path);
		size_t slen = strlen(s) + 1;
		if (g_guest_cmdline_len + slen <= sizeof(g_guest_cmdline)) {
			memcpy(g_guest_cmdline + g_guest_cmdline_len, s, slen);
			g_guest_cmdline_len += slen;
		}
	}
	uint64_t *guest_argv_ptrs = calloc((size_t)guest_argc + 1, sizeof(uint64_t));
	for (int i = guest_argc - 1; i >= 0; i--) {
		const char *s = (i == 0 && argv0_override != NULL) ?
		    argv0_override : ((argi + i < argc) ? argv[argi + i] : elf_path);
		guest_argv_ptrs[i] = push_bytes(&sp_bytes, s, strlen(s) + 1);
	}

	int envc = 0;
	while (envp[envc] != NULL)
		envc++;
	uint64_t *guest_env_ptrs = calloc((size_t)envc + 1, sizeof(uint64_t));
	for (int i = envc - 1; i >= 0; i--) {
		const char *s = envp[i];
		guest_env_ptrs[i] = push_bytes(&sp_bytes, s, strlen(s) + 1);
	}

	uint64_t vdso_base = 0;
	uint64_t vdso_size = 0;
	(void)setup_vdso(&vdso_base, &vdso_size);
	g_vdso_base = vdso_base;
	g_vdso_size = vdso_size;

	sp_bytes &= ~15ULL;
	size_t aux_pairs = 17 + ((vdso_base != 0) ? 1 : 0);
	size_t total_words = 1 + (size_t)guest_argc + 1 + (size_t)envc + 1 +
	    aux_pairs * 2;
	if (total_words & 1)
		sp_bytes -= 8;

	uint64_t *sp = (uint64_t *)(uintptr_t)sp_bytes;

	push_u64(&sp, 0); push_u64(&sp, L_AT_NULL);
	if (vdso_base != 0) {
		push_u64(&sp, vdso_base);
		push_u64(&sp, L_AT_SYSINFO_EHDR);
	}
	push_u64(&sp, at_execfn); push_u64(&sp, L_AT_EXECFN);
	push_u64(&sp, at_random); push_u64(&sp, L_AT_RANDOM);
	push_u64(&sp, 0); push_u64(&sp, L_AT_SECURE);
	push_u64(&sp, 100); push_u64(&sp, L_AT_CLKTCK);
	push_u64(&sp, 0x178bfbff); push_u64(&sp, L_AT_HWCAP);
	push_u64(&sp, at_platform); push_u64(&sp, L_AT_PLATFORM);
	push_u64(&sp, g_fake_root ? 0 : getegid()); push_u64(&sp, L_AT_EGID);
	push_u64(&sp, g_fake_root ? 0 : getgid()); push_u64(&sp, L_AT_GID);
	push_u64(&sp, g_fake_root ? 0 : geteuid()); push_u64(&sp, L_AT_EUID);
	push_u64(&sp, g_fake_root ? 0 : getuid()); push_u64(&sp, L_AT_UID);
	push_u64(&sp, main_elf.entry); push_u64(&sp, L_AT_ENTRY);
	push_u64(&sp, at_base); push_u64(&sp, L_AT_BASE);
	push_u64(&sp, 4096); push_u64(&sp, L_AT_PAGESZ);
	push_u64(&sp, main_elf.phnum); push_u64(&sp, L_AT_PHNUM);
	push_u64(&sp, main_elf.phent); push_u64(&sp, L_AT_PHENT);
	push_u64(&sp, main_elf.phdr_vaddr); push_u64(&sp, L_AT_PHDR);

	push_u64(&sp, 0);
	for (int i = envc - 1; i >= 0; i--)
		push_u64(&sp, guest_env_ptrs[i]);

	push_u64(&sp, 0);
	for (int i = guest_argc - 1; i >= 0; i--)
		push_u64(&sp, guest_argv_ptrs[i]);

	push_u64(&sp, (uint64_t)guest_argc);

	void *slab = mmap(NULL, HOST_SLAB_SIZE, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANON | (int)DFLY_MAP_SIZEALIGN, -1, 0);
	if (slab == MAP_FAILED) {
		perror("mmap host slab");
		return 1;
	}
	struct host_tls *htls = (struct host_tls *)slab;
	memset(htls, 0, sizeof(*htls));
	htls->host_stack_top = (uint64_t)(uintptr_t)slab + HOST_SLAB_SIZE;
	htls->in_translator = 0;
	htls->guest_ss_flags = 2; /* L_SS_DISABLE */

	stack_t host_ss;
	memset(&host_ss, 0, sizeof(host_ss));
	host_ss.ss_sp = (char *)slab + HOST_SIGALT_OFF;
	host_ss.ss_size = HOST_SIGALT_SIZE;
	host_ss.ss_flags = 0;
	if (sigaltstack(&host_ss, NULL) != 0) {
		perror("sigaltstack");
		return 1;
	}

	int sud_fd = open("/dev/sud", O_RDWR);
	if (sud_fd < 0) {
		perror("open /dev/sud (did you kldload sud.ko?)");
		return 1;
	}

	uint32_t ver = 0;
	if (ioctl(sud_fd, SUD_IOC_GET_VERSION, &ver) != 0 || ver < 1) {
		fprintf(stderr, "SUD version mismatch: got %u expected >= 1\n",
		    ver);
		return 1;
	}

	struct sud_config cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.handler_rip = (uint64_t)(uintptr_t)sud_trampoline;
	cfg.fallback_stack = htls->host_stack_top;
	if (ver >= 3) {
		g_sud_per_lwp_stack = 1;
		cfg.flags = SUD_FLAG_PER_LWP_STACK | SUD_FLAG_INHERIT_FORK |
		    SUD_FLAG_EXCLUDE_RANGES;
	} else {
		g_sud_per_lwp_stack = 0;
		if (dfly_set_tls_area(1, htls, -1) != 0) {
			fprintf(stderr, "dfly_set_tls_area(%%gs) failed\n");
			return 1;
		}
		cfg.stack_offset = offsetof(struct host_tls, host_stack_top);
		cfg.selector_offset = offsetof(struct host_tls, in_translator);
		cfg.flags = SUD_FLAG_CHECK_GS_SELECTOR |
		    SUD_FLAG_INHERIT_FORK | SUD_FLAG_EXCLUDE_RANGES;
	}
	cfg.nranges = 1;
	cfg.ranges[0].start = (uint64_t)(uintptr_t)__ehdr_start;
	cfg.ranges[0].end = page_up((uint64_t)(uintptr_t)_end);
	if (vdso_base != 0 && vdso_size != 0) {
		cfg.ranges[1].start = vdso_base;
		cfg.ranges[1].end = vdso_base + vdso_size;
		cfg.nranges = 2;
	}
	g_excl_lo = cfg.ranges[0].start;
	g_excl_hi = cfg.ranges[0].end;

	if (g_trace_syscalls) {
		fprintf(stderr,
		    "[compat-linux] entry=0x%lx rsp=0x%lx interp=%s "
		    "at_base=0x%lx excl=0x%lx..0x%lx vdso=0x%lx..0x%lx\n",
		    (unsigned long)entry_rip,
		    (unsigned long)(uintptr_t)sp,
		    interp_used,
		    (unsigned long)at_base,
		    (unsigned long)cfg.ranges[0].start,
		    (unsigned long)cfg.ranges[0].end,
		    (unsigned long)vdso_base,
		    (unsigned long)(vdso_base + vdso_size));
	}

	int64_t sret = dfly_syscall3(DFLY_SYS_ioctl, (uint64_t)sud_fd,
	    (uint64_t)SUD_IOC_ENABLE, (uint64_t)(uintptr_t)&cfg);
	if (sret < 0) {
		errno = (int)(-sret);
		perror("SUD_IOC_ENABLE");
		return 1;
	}
	dfly_syscall1(DFLY_SYS_close, (uint64_t)sud_fd);

	enter_guest(entry_rip, (uint64_t)(uintptr_t)sp);
}
