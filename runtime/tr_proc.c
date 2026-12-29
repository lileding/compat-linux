#include "translator.h"

int
linux_rlimit_to_dfly(uint64_t lres, uint64_t *dres)
{
	switch (lres) {
	case 0: *dres = DFLY_RLIMIT_CPU; return 0;
	case 1: *dres = DFLY_RLIMIT_FSIZE; return 0;
	case 2: *dres = DFLY_RLIMIT_DATA; return 0;
	case 3: *dres = DFLY_RLIMIT_STACK; return 0;
	case 4: *dres = DFLY_RLIMIT_CORE; return 0;
	case 5: *dres = DFLY_RLIMIT_RSS; return 0;
	case 6: *dres = DFLY_RLIMIT_NPROC; return 0;
	case 7: *dres = DFLY_RLIMIT_NOFILE; return 0;
	case 8: *dres = DFLY_RLIMIT_MEMLOCK; return 0;
	case 9: *dres = DFLY_RLIMIT_AS; return 0;
	default: return -L_EINVAL;
	}
}

int64_t
handle_prlimit64(uint64_t pid, uint64_t lres, uint64_t new_ptr, uint64_t old_ptr)
{
	if (pid != 0) {
		int64_t self_pid = dfly_syscall0(DFLY_SYS_getpid);
		if ((int64_t)(int32_t)pid != self_pid)
			return -L_ESRCH;
	}
	uint64_t dres = 0;
	if (linux_rlimit_to_dfly(lres, &dres) < 0)
		return -L_EINVAL;
	if (old_ptr != 0) {
		int64_t r = dfly_syscall2(DFLY_SYS_getrlimit, dres, old_ptr);
		if (r < 0)
			return bsd_neg_to_linux(r);
	}
	if (new_ptr != 0) {
		int64_t r = dfly_syscall2(DFLY_SYS_setrlimit, dres, new_ptr);
		if (r < 0)
			return bsd_neg_to_linux(r);
	}
	return 0;
}

int64_t
handle_prctl(uint64_t opt, uint64_t arg2, uint64_t arg3, uint64_t arg4,
    uint64_t arg5)
{
	switch (opt) {
	case L_PR_SET_PDEATHSIG:
	case L_PR_SET_DUMPABLE:
	case L_PR_SET_NAME:
	case L_PR_SET_NO_NEW_PRIVS:
	case L_PR_SET_VMA:
		return 0;
	case L_PR_GET_DUMPABLE:
		return 1;
	case L_PR_GET_NAME:
		if (arg2 == 0)
			return -L_EFAULT;
		k_strlcpy((char *)(uintptr_t)arg2, "antigravity", 16);
		return 0;
	case L_PR_SET_SYSCALL_USER_DISPATCH: {
		struct host_tls *htls = cur_htls();
		if (arg2 == L_PR_SYS_DISPATCH_OFF) {
			if (arg3 != 0 || arg4 != 0 || arg5 != 0)
				return -L_EINVAL;
			htls->sud_enabled = 0;
			htls->sud_off = 0;
			htls->sud_len = 0;
			htls->sud_selector = 0;
			return 0;
		}
		if (arg2 == L_PR_SYS_DISPATCH_ON) {
			if (arg4 > 0 && arg3 + arg4 < arg3)
				return -L_EINVAL;
			htls->sud_off = arg3;
			htls->sud_len = arg4;
			htls->sud_selector = arg5;
			htls->sud_enabled = 1;
			return 0;
		}
		return -L_EINVAL;
	}
	default:
		return -L_EINVAL;
	}
}

int64_t
handle_futex(uint64_t uaddr, uint64_t op, uint64_t val, uint64_t timeout_ptr,
    uint64_t uaddr2, uint64_t val3)
{
	if ((uaddr & 3ULL) != 0)
		return -L_EINVAL;

	uint64_t cmd = op & 0x7fULL;
	if (cmd == L_FUTEX_WAIT || cmd == L_FUTEX_WAIT_BITSET) {
		if (cmd == L_FUTEX_WAIT_BITSET && (uint32_t)val3 == 0)
			return -L_EINVAL;
		if (timeout_ptr == 0) {
			for (;;) {
				int64_t r = dfly_syscall3(DFLY_SYS_umtx_sleep,
				    uaddr, val, 0);
				if (r == 0)
					return 0;
				if (r == -16)
					return -L_EAGAIN;
				if (r == -35)
					continue;
				return bsd_neg_to_linux(r);
			}
		}

		struct linux_timespec ts;
		k_memcpy(&ts, (const void *)(uintptr_t)timeout_ptr, sizeof(ts));
		if (ts.tv_sec < 0 || ts.tv_nsec < 0 ||
		    ts.tv_nsec >= 1000000000LL)
			return -L_EINVAL;

		uint64_t dclk = (cmd == L_FUTEX_WAIT_BITSET &&
		    (op & L_FUTEX_CLOCK_REALTIME)) ?
		    DFLY_CLOCK_REALTIME : DFLY_CLOCK_MONOTONIC;
		struct linux_timespec now;
		int64_t deadline_ns;
		if (cmd == L_FUTEX_WAIT_BITSET) {
			if (ts.tv_sec > 8000000000LL)
				deadline_ns = 8000000000LL * 1000000000LL;
			else
				deadline_ns = ts.tv_sec * 1000000000LL +
				    ts.tv_nsec;
		} else {
			int64_t cr = dfly_syscall2(DFLY_SYS_clock_gettime, dclk,
			    (uint64_t)(uintptr_t)&now);
			if (cr < 0)
				return bsd_neg_to_linux(cr);
			int64_t now_ns = now.tv_sec * 1000000000LL +
			    now.tv_nsec;
			int64_t delta_ns;
			if (ts.tv_sec > 100000000LL)
				delta_ns = 100000000LL * 1000000000LL;
			else
				delta_ns = ts.tv_sec * 1000000000LL +
				    ts.tv_nsec;
			deadline_ns = now_ns + delta_ns;
		}

		for (;;) {
			int64_t cr = dfly_syscall2(DFLY_SYS_clock_gettime, dclk,
			    (uint64_t)(uintptr_t)&now);
			if (cr < 0)
				return bsd_neg_to_linux(cr);
			int64_t now_ns = now.tv_sec * 1000000000LL +
			    now.tv_nsec;
			int64_t rem_ns = deadline_ns - now_ns;
			if (rem_ns <= 0) {
				if (*(volatile int32_t *)(uintptr_t)uaddr !=
				    (int32_t)val)
					return -L_EAGAIN;
				return -L_ETIMEDOUT;
			}
			uint64_t us = (uint64_t)(rem_ns + 999LL) / 1000ULL;
			if (us > 1000000ULL)
				us = 1000000ULL;
			if (us == 0)
				us = 1;
			int64_t r = dfly_syscall3(DFLY_SYS_umtx_sleep,
			    uaddr, val, us);
			if (r == 0)
				return 0;
			if (r == -16)
				return -L_EAGAIN;
			if (r == -35)
				continue;
			return bsd_neg_to_linux(r);
		}
	} else if (cmd == L_FUTEX_WAKE || cmd == L_FUTEX_WAKE_BITSET) {
		if (cmd == L_FUTEX_WAKE_BITSET && (uint32_t)val3 == 0)
			return -L_EINVAL;
		if ((int32_t)val <= 0)
			return 0;
		int64_t r = dfly_syscall2(DFLY_SYS_umtx_wakeup, uaddr,
		    (val == 1) ? 1 : 0);
		if (r < 0)
			return bsd_neg_to_linux(r);
		return 0;
	} else if (cmd == L_FUTEX_REQUEUE || cmd == L_FUTEX_CMP_REQUEUE) {
		if ((uaddr2 & 3ULL) != 0)
			return -L_EINVAL;
		if ((int32_t)val < 0 || (int32_t)timeout_ptr < 0)
			return -L_EINVAL;
		if (cmd == L_FUTEX_CMP_REQUEUE &&
		    *(volatile int32_t *)(uintptr_t)uaddr != (int32_t)val3)
			return -L_EAGAIN;
		int64_t r = dfly_syscall2(DFLY_SYS_umtx_wakeup, uaddr, 0);
		if (r < 0)
			return bsd_neg_to_linux(r);
		return 0;
	} else if (cmd == L_FUTEX_WAKE_OP) {
		if ((uaddr2 & 3ULL) != 0)
			return -L_EINVAL;
		uint32_t v3 = (uint32_t)val3;
		uint32_t op_op = (v3 >> 28) & 0xfU;
		uint32_t cmp = (v3 >> 24) & 0xfU;
		int32_t oparg = (int32_t)((v3 & 0x00fff000U) << 8) >> 20;
		int32_t cmparg = (int32_t)((v3 & 0x00000fffU) << 20) >> 20;
		if (op_op & 8U)
			oparg = (int32_t)(1U << (oparg & 31));
		if ((op_op & 7U) > 4U || cmp > 5U)
			return -L_ENOSYS;

		volatile int32_t *p2 = (volatile int32_t *)(uintptr_t)uaddr2;
		int32_t oldval = __atomic_load_n(p2, __ATOMIC_RELAXED);
		for (;;) {
			int32_t newval = oldval;
			switch (op_op & 7U) {
			case 0: newval = oparg; break;
			case 1: newval = oldval + oparg; break;
			case 2: newval = oldval | oparg; break;
			case 3: newval = oldval & ~oparg; break;
			case 4: newval = oldval ^ oparg; break;
			}
			if (__atomic_compare_exchange_n(p2, &oldval, newval, 0,
			    __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
				break;
		}
		if ((int32_t)val > 0) {
			int64_t r = dfly_syscall2(DFLY_SYS_umtx_wakeup, uaddr,
			    (val == 1) ? 1 : 0);
			if (r < 0)
				return bsd_neg_to_linux(r);
		}
		int match = 0;
		switch (cmp) {
		case 0: match = (oldval == cmparg); break;
		case 1: match = (oldval != cmparg); break;
		case 2: match = (oldval < cmparg); break;
		case 3: match = (oldval <= cmparg); break;
		case 4: match = (oldval > cmparg); break;
		case 5: match = (oldval >= cmparg); break;
		}
		if (match && (int32_t)timeout_ptr > 0) {
			int64_t r = dfly_syscall2(DFLY_SYS_umtx_wakeup, uaddr2,
			    (timeout_ptr == 1) ? 1 : 0);
			if (r < 0)
				return bsd_neg_to_linux(r);
		}
		return 0;
	}
	return -L_ENOSYS;
}

static void
sud_register_lwp_stack(uint64_t stack_top)
{
	int64_t fd = dfly_syscall3(DFLY_SYS_open,
	    (uint64_t)(uintptr_t)"/dev/sud",
	    DFLY_O_RDWR | DFLY_O_CLOEXEC, 0);
	if (fd >= 0) {
		dfly_syscall3(DFLY_SYS_ioctl, (uint64_t)fd,
		    DFLY_SUD_IOC_SET_STACK, (uint64_t)(uintptr_t)&stack_top);
		dfly_syscall1(DFLY_SYS_close, (uint64_t)fd);
	}
}

static void
clone_child_entry(void *arg)
{
	struct clone_boot_ctx *ctx = (struct clone_boot_ctx *)arg;
	struct host_tls *htls = ctx->htls;

	htls->in_translator = 1;
	if (g_sud_per_lwp_stack) {
		sud_register_lwp_stack(htls->host_stack_top);
		if (htls->guest_gsbase != 0)
			dfly_set_tls_area(1,
			    (void *)(uintptr_t)htls->guest_gsbase, -1);
	} else {
		dfly_set_tls_area(1, htls, -1);
	}
	{
		struct dfly_stack_t hss;
		k_bzero(&hss, sizeof(hss));
		hss.ss_sp = (void *)((uintptr_t)htls + HOST_SIGALT_OFF);
		hss.ss_size = HOST_SIGALT_SIZE;
		hss.ss_flags = 0;
		dfly_syscall2(DFLY_SYS_sigaltstack, (uint64_t)(uintptr_t)&hss, 0);
	}

	if ((ctx->flags & L_CLONE_SETTLS) && ctx->newtls != 0) {
		dfly_set_tls_area(0, (void *)(uintptr_t)ctx->newtls, -1);
		htls->guest_fsbase = ctx->newtls;
	}
	if ((ctx->flags & L_CLONE_CHILD_SETTID) && ctx->child_tid_ptr != 0) {
		int32_t tid = (int32_t)dfly_syscall0(DFLY_SYS_lwp_gettid);
		*(volatile int32_t *)(uintptr_t)ctx->child_tid_ptr = tid;
	}
	if (ctx->flags & L_CLONE_CHILD_CLEARTID) {
		htls->clear_child_tid = ctx->child_tid_ptr;
	}

	sud_resume_uframe(&ctx->uf);
}

int64_t
handle_process_fork(struct sud_uframe *uf, uint64_t flags, uint64_t child_stack,
    uint64_t parent_tid, uint64_t child_tid, uint64_t newtls)
{
	int64_t pid = dfly_syscall0(DFLY_SYS_fork);
	if (pid < 0)
		return bsd_neg_to_linux(pid);
	if (pid > 0) {
		if ((flags & L_CLONE_PARENT_SETTID) && parent_tid != 0)
			*(int32_t *)(uintptr_t)parent_tid = (int32_t)pid;
		return pid;
	}
	/* Child process */
	tr_brk_reset_lock();
	tr_fd_reset_locks_after_fork();
	tr_timers_reset_after_fork();
	if (child_stack != 0)
		uf->rsp = child_stack;
	if ((flags & L_CLONE_SETTLS) && newtls != 0) {
		dfly_set_tls_area(0, (void *)(uintptr_t)newtls, -1);
		cur_htls()->guest_fsbase = newtls;
	}
	if ((flags & L_CLONE_CHILD_SETTID) && child_tid != 0) {
		int32_t cpid = (int32_t)dfly_syscall0(DFLY_SYS_getpid);
		*(int32_t *)(uintptr_t)child_tid = cpid;
	}
	if (flags & L_CLONE_CHILD_CLEARTID) {
		cur_htls()->clear_child_tid = child_tid;
	}
	return 0;
}

static int
is_linux_elf_binary(const char *path)
{
	int64_t fd = dfly_syscall3(DFLY_SYS_open, (uint64_t)(uintptr_t)path,
	    DFLY_O_RDONLY | DFLY_O_CLOEXEC, 0);
	if (fd < 0)
		return 0;

	uint8_t eh[64];
	int64_t n = dfly_syscall3(DFLY_SYS_read, (uint64_t)fd,
	    (uint64_t)(uintptr_t)eh, sizeof(eh));
	if (n != 64 || eh[0] != 0x7f || eh[1] != 'E' ||
	    eh[2] != 'L' || eh[3] != 'F' || eh[4] != 2) {
		dfly_syscall1(DFLY_SYS_close, (uint64_t)fd);
		return 0;
	}
	uint16_t e_machine = 0;
	k_memcpy(&e_machine, eh + 18, 2);
	if (e_machine != 62) {
		dfly_syscall1(DFLY_SYS_close, (uint64_t)fd);
		return 0;
	}
	if (eh[7] == 3) { /* ELFOSABI_LINUX */
		dfly_syscall1(DFLY_SYS_close, (uint64_t)fd);
		return 1;
	}
	if (eh[7] == 9) { /* ELFOSABI_FREEBSD */
		dfly_syscall1(DFLY_SYS_close, (uint64_t)fd);
		return 0;
	}

	uint64_t e_phoff = 0;
	uint16_t e_phentsize = 0;
	uint16_t e_phnum = 0;
	k_memcpy(&e_phoff, eh + 32, 8);
	k_memcpy(&e_phentsize, eh + 54, 2);
	k_memcpy(&e_phnum, eh + 56, 2);

	int is_linux = 1;
	if (e_phentsize == 56 && e_phnum > 0) {
		uint16_t nph = (e_phnum > 32) ? 32 : e_phnum;
		uint8_t phbuf[32 * 56];
		int64_t pr = dfly_syscall5(DFLY_SYS_extpread, (uint64_t)fd,
		    (uint64_t)(uintptr_t)phbuf, (uint64_t)nph * 56ULL,
		    0, e_phoff);
		if (pr > 0) {
			uint16_t got = (uint16_t)(pr / 56);
			for (uint16_t i = 0; i < got; i++) {
				const uint8_t *ph = phbuf + (size_t)i * 56;
				uint32_t ptype = 0;
				uint64_t poff = 0, pfilesz = 0;
				k_memcpy(&ptype, ph + 0, 4);
				k_memcpy(&poff, ph + 8, 8);
				k_memcpy(&pfilesz, ph + 32, 8);
				if (ptype == 3 && pfilesz > 0) { /* PT_INTERP */
					uint8_t ibuf[64];
					size_t rsz = (pfilesz > 64) ? 64 : (size_t)pfilesz;
					int64_t ir = dfly_syscall5(DFLY_SYS_extpread,
					    (uint64_t)fd, (uint64_t)(uintptr_t)ibuf,
					    rsz, 0, poff);
					if (ir > 0) {
						if (k_memmem(ibuf, (size_t)ir, "ld-elf", 6)) {
							is_linux = 0;
							break;
						}
						if (k_memmem(ibuf, (size_t)ir, "ld-linux", 8) ||
						    k_memmem(ibuf, (size_t)ir, "ld-musl", 7)) {
							is_linux = 1;
							break;
						}
					}
				} else if (ptype == 4 && pfilesz > 0) { /* PT_NOTE */
					uint8_t nbuf[256];
					size_t rsz = (pfilesz > 256) ? 256 : (size_t)pfilesz;
					int64_t nr = dfly_syscall5(DFLY_SYS_extpread,
					    (uint64_t)fd, (uint64_t)(uintptr_t)nbuf,
					    rsz, 0, poff);
					if (nr > 0 &&
					    k_memmem(nbuf, (size_t)nr, "DragonFly", 9)) {
						is_linux = 0;
						break;
					}
				}
			}
		}
	}
	dfly_syscall1(DFLY_SYS_close, (uint64_t)fd);
	return is_linux;
}

static int
append_loader_argv(const char **dst, int max, const char *argv0)
{
	int idx = 0;
	dst[idx++] = g_loader_path;
	if (g_chroot_mode && g_linux_root[0] != 0 && idx + 2 < max) {
		dst[idx++] = "-C";
		dst[idx++] = g_linux_root;
	} else if (g_linux_root[0] != 0 &&
	    !k_streq(g_linux_root, "/linux") && idx + 2 < max) {
		dst[idx++] = "-r";
		dst[idx++] = g_linux_root;
	}
	if (g_fake_root && idx + 1 < max)
		dst[idx++] = "-F";
	if (argv0 != NULL && argv0[0] != 0 && idx + 2 < max) {
		dst[idx++] = "-a";
		dst[idx++] = argv0;
	}
	if (g_trace_syscalls && idx + 1 < max)
		dst[idx++] = "-t";
	if (idx + 1 < max)
		dst[idx++] = "--";
	return idx;
}

static int64_t
exec_with_loader(const char *arg1, const char *arg2, const char *arg3,
    const char *argv0, uint64_t orig_argv_ptr, uint64_t envp_ptr)
{
	const char *const *orig = (const char *const *)(uintptr_t)orig_argv_ptr;
	size_t orig_extra = 0;
	if (orig != NULL && orig[0] != NULL) {
		while (orig[1 + orig_extra] != NULL)
			orig_extra++;
	}

	/* loader + optional "-C/-r root" + optional "-F" + optional "-a argv0" + optional "-t" + "--" + up to 3 prefix args + orig[1..] + NULL */
	size_t need = 9 + 3 + orig_extra + 1;
	const char *stack_argv[256];
	const char **new_argv = stack_argv;
	size_t map_sz = 0;

	if (need > 256) {
		map_sz = ((need * sizeof(const char *)) + 4095ULL) & ~4095ULL;
		int64_t mr = dfly_syscall7(DFLY_SYS_mmap, 0, map_sz,
		    0x3 /* RW */, DFLY_MAP_PRIVATE | DFLY_MAP_ANON,
		    (uint64_t)-1, 0, 0);
		if (mr < 0)
			return bsd_neg_to_linux(mr);
		new_argv = (const char **)(uintptr_t)mr;
	}

	int max = (map_sz > 0) ? (int)(map_sz / sizeof(const char *)) - 1 : 255;
	int idx = append_loader_argv(new_argv, max, argv0);
	if (arg1 != NULL && idx < max)
		new_argv[idx++] = arg1;
	if (arg2 != NULL && idx < max)
		new_argv[idx++] = arg2;
	if (arg3 != NULL && idx < max)
		new_argv[idx++] = arg3;
	for (size_t i = 0; i < orig_extra && idx < max; i++)
		new_argv[idx++] = orig[1 + i];
	new_argv[idx] = NULL;

	int64_t r = bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_execve,
	    (uint64_t)(uintptr_t)g_loader_path,
	    (uint64_t)(uintptr_t)new_argv, envp_ptr));
	if (map_sz > 0)
		dfly_syscall2(DFLY_SYS_munmap, (uint64_t)(uintptr_t)new_argv,
		    map_sz);
	return r;
}

static int
try_exec_linux_script(const char *path, const char *script_arg,
    uint64_t argv_ptr, uint64_t envp_ptr, int64_t *out_ret)
{
	if (g_linux_root[0] == 0 || g_loader_path[0] == 0)
		return 0;
	if (!g_chroot_mode && !k_starts_with(path, g_linux_root) &&
	    (k_starts_with(path, "/bin/") || k_starts_with(path, "/sbin/") ||
	     k_starts_with(path, "/usr/bin/") ||
	     k_starts_with(path, "/usr/sbin/") ||
	     k_starts_with(path, "/usr/local/")))
		return 0;

	int64_t fd = dfly_syscall3(DFLY_SYS_open,
	    (uint64_t)(uintptr_t)path, DFLY_O_RDONLY, 0);
	if (fd < 0)
		return 0;

	char hdr[128];
	int64_t n = dfly_syscall3(DFLY_SYS_read, (uint64_t)fd,
	    (uint64_t)(uintptr_t)hdr, sizeof(hdr) - 1);
	dfly_syscall1(DFLY_SYS_close, (uint64_t)fd);
	if (n < 3 || hdr[0] != '#' || hdr[1] != '!')
		return 0;
	hdr[n] = 0;

	size_t pos = 2;
	while (hdr[pos] == ' ' || hdr[pos] == '\t')
		pos++;

	char interp[256];
	size_t ilen = 0;
	while (hdr[pos] != 0 && hdr[pos] != '\n' && hdr[pos] != '\r' &&
	    hdr[pos] != ' ' && hdr[pos] != '\t' && ilen + 1 < sizeof(interp))
		interp[ilen++] = hdr[pos++];
	interp[ilen] = 0;
	if (interp[0] != '/')
		return 0;

	while (hdr[pos] == ' ' || hdr[pos] == '\t')
		pos++;
	char iarg[128];
	size_t alen = 0;
	while (hdr[pos] != 0 && hdr[pos] != '\n' && hdr[pos] != '\r' &&
	    alen + 1 < sizeof(iarg))
		iarg[alen++] = hdr[pos++];
	while (alen > 0 && (iarg[alen - 1] == ' ' || iarg[alen - 1] == '\t'))
		alen--;
	iarg[alen] = 0;

	const char *chosen = NULL;
	char cand[512];
	if (g_chroot_mode) {
		const char *rip = NULL;
		if (resolve_guest_path(L_AT_FDCWD, interp, cand, sizeof(cand),
		    RGP_READ, &rip, NULL) == 0 &&
		    is_linux_elf_binary(rip)) {
			chosen = rip;
		}
	} else if (is_linux_elf_binary(interp)) {
		chosen = interp;
	} else {
		size_t rlen = k_strlen(g_linux_root);
		if (rlen + ilen + 1 <= sizeof(cand)) {
			k_memcpy(cand, g_linux_root, rlen);
			k_memcpy(cand + rlen, interp, ilen + 1);
			if (is_linux_elf_binary(cand))
				chosen = cand;
		}
	}
	if (chosen == NULL)
		return 0;

	*out_ret = exec_with_loader(chosen, (iarg[0] != 0) ? iarg : NULL,
	    g_chroot_mode ? script_arg : path,
	    NULL, argv_ptr, envp_ptr);
	return 1;
}

static uint64_t
strip_linux_root_from_envp(uint64_t envp_ptr, const char *new_envp[256],
    char new_path[2048])
{
	if (envp_ptr == 0 || g_linux_root[0] == 0)
		return envp_ptr;

	size_t rlen = k_strlen(g_linux_root);
	const char *const *orig = (const char *const *)(uintptr_t)envp_ptr;
	int envc = 0;
	int path_idx = -1;
	while (orig[envc] != NULL) {
		if (envc >= 255)
			return envp_ptr;
		if (path_idx < 0 && k_starts_with(orig[envc], "PATH="))
			path_idx = envc;
		envc++;
	}
	if (path_idx < 0)
		return envp_ptr;

	const char *val = orig[path_idx] + 5;
	size_t out = 0;
	const char *prefix = "PATH=";
	for (size_t i = 0; prefix[i] != 0; i++)
		new_path[out++] = prefix[i];

	int stripped = 0;
	int any_kept = 0;
	const char *p = val;
	for (;;) {
		const char *colon = p;
		while (*colon != 0 && *colon != ':')
			colon++;
		size_t seglen = (size_t)(colon - p);
		int is_linux = (seglen >= rlen && k_starts_with(p, g_linux_root) &&
		    (seglen == rlen || p[rlen] == '/'));
		if (is_linux) {
			stripped = 1;
		} else {
			size_t need = (any_kept ? 1U : 0U) + seglen;
			if (out + need >= 2048U)
				return envp_ptr;
			if (any_kept)
				new_path[out++] = ':';
			if (seglen > 0) {
				k_memcpy(new_path + out, p, seglen);
				out += seglen;
			}
			any_kept = 1;
		}
		if (*colon == 0)
			break;
		p = colon + 1;
	}
	if (!stripped)
		return envp_ptr;

	if (!any_kept)
		k_strlcpy(new_path, "PATH=/usr/local/bin:/usr/bin:/bin", 2048);
	else
		new_path[out] = 0;

	for (int i = 0; i < envc; i++)
		new_envp[i] = orig[i];
	new_envp[path_idx] = new_path;
	new_envp[envc] = NULL;
	return (uint64_t)(uintptr_t)new_envp;
}

int64_t
handle_execve(uint64_t path_ptr, uint64_t argv_ptr, uint64_t envp_ptr)
{
	if (path_ptr == 0)
		return -L_EFAULT;
	const char *orig_path = (const char *)(uintptr_t)path_ptr;
	const char *path = orig_path;
	if (is_proc_self_exe(path))
		path = g_guest_exe_path;
	char rbuf[512];
	if (g_chroot_mode) {
		int rerr = resolve_guest_path(L_AT_FDCWD, path, rbuf,
		    sizeof(rbuf), RGP_READ, &path, NULL);
		if (rerr < 0)
			return rerr;
	} else if (path[0] == '/') {
		path = resolve_linux_path(path, rbuf, sizeof(rbuf), 0);
	}

	/* Keep /bin/sh (used by make/cmake/system()/popen()) inside SUD;
	 * under -F (e.g. debootstrap, which resets PATH to standard dirs),
	 * prefer Linux binaries in g_linux_root for standard system bin dirs. */
	char shbuf[512];
	if (!g_chroot_mode && g_linux_root[0] != 0) {
		const char *suffix = NULL;
		if (k_streq(path, "/bin/sh") || k_streq(path, "/usr/bin/sh"))
			suffix = "/bin/sh";
		else if (g_fake_root &&
		    (k_starts_with(path, "/bin/") ||
		     k_starts_with(path, "/sbin/") ||
		     k_starts_with(path, "/usr/bin/") ||
		     k_starts_with(path, "/usr/sbin/")))
			suffix = path;
		if (suffix != NULL) {
			size_t rlen = k_strlen(g_linux_root);
			size_t slen = k_strlen(suffix);
			if (rlen + slen + 1 <= sizeof(shbuf)) {
				k_memcpy(shbuf, g_linux_root, rlen);
				k_memcpy(shbuf + rlen, suffix, slen + 1);
				struct dfly_stat st;
				if (dfly_syscall4(DFLY_SYS_fstatat, DFLY_AT_FDCWD,
				    (uint64_t)(uintptr_t)shbuf,
				    (uint64_t)(uintptr_t)&st, 0) == 0)
					path = shbuf;
			}
		}
	}

	if (is_linux_elf_binary(path) && g_loader_path[0] != 0) {
		const char *const *orig = (const char *const *)(uintptr_t)argv_ptr;
		const char *argv0 = NULL;
		if (orig != NULL && orig[0] != NULL && !k_streq(orig[0], path))
			argv0 = orig[0];
		return exec_with_loader(path, NULL, NULL, argv0, argv_ptr,
		    envp_ptr);
	}

	int64_t sret = 0;
	if (try_exec_linux_script(path, orig_path, argv_ptr, envp_ptr, &sret))
		return sret;

	const char *native_envp[256];
	char native_path[2048];
	uint64_t clean_envp = strip_linux_root_from_envp(envp_ptr, native_envp,
	    native_path);

	return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_execve,
	    (uint64_t)(uintptr_t)path, argv_ptr, clean_envp));
}

int64_t
handle_wait4(uint64_t pid, uint64_t status_ptr, uint64_t lopts,
    uint64_t rusage_ptr)
{
	uint64_t dopts = 0;
	if (lopts & L_WNOHANG)    dopts |= DFLY_WNOHANG;
	if (lopts & L_WUNTRACED)  dopts |= DFLY_WUNTRACED;
	if (lopts & L_WCONTINUED) dopts |= DFLY_WCONTINUED;

	int64_t r = dfly_syscall4(DFLY_SYS_wait4, pid, status_ptr, dopts,
	    rusage_ptr);
	if (r > 0 && status_ptr != 0) {
		int st = *(const int *)(uintptr_t)status_ptr;
		int low = st & 0x7f;
		if (low != 0 && low != 0x7f) {
			int lsig = dfly_sig_to_linux(low);
			st = (st & ~0x7f) | (lsig & 0x7f);
			*(int *)(uintptr_t)status_ptr = st;
		} else if ((st & 0xff) == 0x7f) {
			int sig = (st >> 8) & 0xff;
			int lsig = dfly_sig_to_linux(sig);
			st = (st & ~0xff00) | ((lsig & 0xff) << 8);
			*(int *)(uintptr_t)status_ptr = st;
		}
	}
	return bsd_neg_to_linux(r);
}

static int64_t
handle_clone_common(struct sud_uframe *uf, uint64_t flags, uint64_t child_stack,
    uint64_t parent_tid, uint64_t child_tid, uint64_t newtls,
    uint64_t pidfd_ptr)
{
	if ((flags & (L_CLONE_VM | L_CLONE_THREAD)) !=
	    (L_CLONE_VM | L_CLONE_THREAD)) {
		if ((flags & L_CLONE_PIDFD) && pidfd_ptr == 0)
			return -L_EFAULT;
		int64_t pid = handle_process_fork(uf, flags, child_stack,
		    parent_tid, child_tid, newtls);
		if (pid > 0 && (flags & L_CLONE_PIDFD)) {
			int64_t pfd = handle_pidfd_open((uint64_t)pid, 0);
			if (pfd >= 0)
				*(int32_t *)(uintptr_t)pidfd_ptr = (int32_t)pfd;
		}
		return pid;
	}

	int64_t slab = dfly_syscall7(DFLY_SYS_mmap, 0, HOST_SLAB_SIZE,
	    0x3 /* RW */,
	    DFLY_MAP_PRIVATE | DFLY_MAP_ANON | DFLY_MAP_SIZEALIGN,
	    (uint64_t)-1, 0, 0);
	if (slab < 0)
		return bsd_neg_to_linux(slab);

	struct host_tls *parent_htls = cur_htls();
	struct host_tls *htls = (struct host_tls *)(uintptr_t)slab;
	k_bzero(htls, sizeof(*htls));
	htls->host_stack_top = (uint64_t)slab + HOST_SLAB_SIZE;
	htls->in_translator = 1;
	htls->guest_fsbase = parent_htls->guest_fsbase;
	htls->guest_gsbase = parent_htls->guest_gsbase;
	htls->guest_ss_flags = L_SS_DISABLE;

	struct clone_boot_ctx *ctx =
	    (struct clone_boot_ctx *)(uintptr_t)(slab + 256);
	k_memcpy(&ctx->uf, uf, sizeof(*uf));
	ctx->uf.rax = 0;
	if (child_stack != 0)
		ctx->uf.rsp = child_stack;
	ctx->htls = htls;
	ctx->flags = flags;
	ctx->child_tid_ptr = child_tid;
	ctx->newtls = newtls;

	int32_t new_tid = 0;
	struct dfly_lwp_params params;
	k_bzero(&params, sizeof(params));
	params.lwp_func = clone_child_entry;
	params.lwp_arg = ctx;
	params.lwp_stack = (void *)(uintptr_t)htls->host_stack_top;
	params.lwp_tid1 = &new_tid;
	if (flags & L_CLONE_PARENT_SETTID)
		params.lwp_tid2 = (int32_t *)(uintptr_t)parent_tid;

	int64_t r = dfly_syscall1(DFLY_SYS_lwp_create,
	    (uint64_t)(uintptr_t)&params);
	if (r < 0) {
		dfly_syscall2(DFLY_SYS_munmap, (uint64_t)slab, HOST_SLAB_SIZE);
		return bsd_neg_to_linux(r);
	}
	return (int64_t)new_tid;
}

int64_t
handle_clone(struct sud_uframe *uf)
{
	uint64_t flags = uf->rdi;
	uint64_t pidfd_ptr = (flags & L_CLONE_PIDFD) ? uf->rdx : 0;
	return handle_clone_common(uf, flags, uf->rsi, uf->rdx, uf->r10,
	    uf->r8, pidfd_ptr);
}

int64_t
handle_clone3(struct sud_uframe *uf)
{
	uint64_t uargs_ptr = uf->rdi;
	uint64_t size = uf->rsi;
	if (size < 64 || size > 4096)
		return -L_EINVAL;
	if (uargs_ptr == 0)
		return -L_EFAULT;

	struct linux_clone_args ca;
	k_bzero(&ca, sizeof(ca));
	size_t csz = (size < sizeof(ca)) ? (size_t)size : sizeof(ca);
	k_memcpy(&ca, (const void *)(uintptr_t)uargs_ptr, csz);

	if (ca.set_tid_size != 0)
		return -L_EPERM;
	if (ca.flags & L_CLONE_INTO_CGROUP)
		return -L_EPERM;
	if (ca.exit_signal > 64)
		return -L_EINVAL;
	if ((ca.flags & L_CLONE_PIDFD) &&
	    (ca.flags & (L_CLONE_DETACHED | L_CLONE_PARENT_SETTID |
	    L_CLONE_THREAD)))
		return -L_EINVAL;
	if (ca.stack != 0 && ca.stack_size == 0)
		return -L_EINVAL;

	uint64_t child_stack = (ca.stack != 0) ?
	    (ca.stack + ca.stack_size) : 0;
	return handle_clone_common(uf, ca.flags, child_stack, ca.parent_tid,
	    ca.child_tid, ca.tls, ca.pidfd);
}

int64_t
handle_tgkill(int64_t tgid, int64_t tid, int lsig)
{
	if (lsig >= 32)
		return 0;
	if (lsig < 0)
		return -L_EINVAL;
	int dsig = linux_sig_to_dfly(lsig);
	if (dsig < 0)
		return -L_EINVAL;
	return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_lwp_kill,
	    (uint64_t)tgid, (uint64_t)tid, (uint64_t)dsig));
}

int64_t
handle_kill(int64_t pid, int lsig)
{
	if (lsig >= 32)
		return 0;
	if (lsig < 0)
		return -L_EINVAL;
	int dsig = linux_sig_to_dfly(lsig);
	if (dsig < 0)
		return -L_EINVAL;
	return bsd_neg_to_linux(dfly_syscall2(DFLY_SYS_kill,
	    (uint64_t)pid, (uint64_t)dsig));
}

struct posix_timer_entry {
	int		in_use;
	int		is_real_alarm;
	uint64_t	dclk;
	struct linux_itimerspec last_its;
};

#define POSIX_TIMERS_MAX	16
static struct posix_timer_entry g_posix_timers[POSIX_TIMERS_MAX];
static volatile int g_timer_lock = 0;

static void timer_lock(void) { while (__atomic_test_and_set(&g_timer_lock, __ATOMIC_ACQUIRE)) ; }
static void timer_unlock(void) { __atomic_clear(&g_timer_lock, __ATOMIC_RELEASE); }

void
tr_timers_reset_after_fork(void)
{
	g_timer_lock = 0;
	for (int i = 0; i < POSIX_TIMERS_MAX; i++)
		g_posix_timers[i].in_use = 0;
}

struct dfly_timeval64 {
	int64_t tv_sec;
	int64_t tv_usec;
};

struct dfly_itimerval64 {
	struct dfly_timeval64 it_interval;
	struct dfly_timeval64 it_value;
};

static void
ts_to_tv_round_up(const struct linux_timespec *ts, struct dfly_timeval64 *tv)
{
	tv->tv_sec = ts->tv_sec;
	if (ts->tv_nsec <= 0) {
		tv->tv_usec = 0;
	} else {
		int64_t us = (ts->tv_nsec + 999LL) / 1000LL;
		if (us >= 1000000LL) {
			tv->tv_sec += 1;
			us -= 1000000LL;
		}
		tv->tv_usec = us;
	}
}

static void
tv_to_ts(const struct dfly_timeval64 *tv, struct linux_timespec *ts)
{
	ts->tv_sec = tv->tv_sec;
	ts->tv_nsec = tv->tv_usec * 1000LL;
}

int64_t
handle_timer_create(uint64_t clockid, uint64_t sevp_ptr, uint64_t timerid_ptr)
{
	uint64_t dclk = 0;
	int64_t err = linux_clock_to_dfly(clockid, &dclk);
	if (err < 0)
		return err;
	if (timerid_ptr == 0)
		return -L_EFAULT;

	int32_t signo = 14; /* SIGALRM */
	int32_t notify = 0; /* SIGEV_SIGNAL */
	if (sevp_ptr != 0) {
		k_memcpy(&signo, (const void *)(uintptr_t)(sevp_ptr + 8), 4);
		k_memcpy(&notify, (const void *)(uintptr_t)(sevp_ptr + 12), 4);
	}
	int is_real_alarm = 0;
	if (notify == 1 /* SIGEV_NONE */) {
		is_real_alarm = 0;
	} else if (notify == 0 /* SIGEV_SIGNAL */ && signo == 14) {
		is_real_alarm = 1;
	} else {
		return -L_EOPNOTSUPP;
	}

	timer_lock();
	int slot = -1;
	for (int i = 0; i < POSIX_TIMERS_MAX; i++) {
		if (!g_posix_timers[i].in_use) {
			slot = i;
			break;
		}
	}
	if (slot < 0) {
		timer_unlock();
		return -L_EAGAIN;
	}
	k_bzero(&g_posix_timers[slot], sizeof(g_posix_timers[slot]));
	g_posix_timers[slot].in_use = 1;
	g_posix_timers[slot].is_real_alarm = is_real_alarm;
	g_posix_timers[slot].dclk = dclk;
	timer_unlock();

	k_memcpy((void *)(uintptr_t)timerid_ptr, &slot, 4);
	return 0;
}

int64_t
handle_timer_settime(int32_t tid, uint64_t flags, uint64_t new_ptr,
    uint64_t old_ptr)
{
	if (tid < 0 || tid >= POSIX_TIMERS_MAX)
		return -L_EINVAL;
	if (new_ptr == 0)
		return -L_EFAULT;
	struct linux_itimerspec nits;
	k_memcpy(&nits, (const void *)(uintptr_t)new_ptr, sizeof(nits));
	if (nits.it_value.tv_sec < 0 || nits.it_value.tv_nsec < 0 ||
	    nits.it_value.tv_nsec >= 1000000000LL ||
	    nits.it_interval.tv_sec < 0 || nits.it_interval.tv_nsec < 0 ||
	    nits.it_interval.tv_nsec >= 1000000000LL)
		return -L_EINVAL;

	timer_lock();
	if (!g_posix_timers[tid].in_use) {
		timer_unlock();
		return -L_EINVAL;
	}
	int is_alarm = g_posix_timers[tid].is_real_alarm;
	uint64_t dclk = g_posix_timers[tid].dclk;
	struct linux_itimerspec prev = g_posix_timers[tid].last_its;
	g_posix_timers[tid].last_its = nits;
	timer_unlock();

	if ((flags & L_TIMER_ABSTIME) &&
	    (nits.it_value.tv_sec != 0 || nits.it_value.tv_nsec != 0)) {
		struct linux_timespec now;
		if (dfly_syscall2(DFLY_SYS_clock_gettime, dclk,
		    (uint64_t)(uintptr_t)&now) == 0) {
			nits.it_value.tv_sec -= now.tv_sec;
			nits.it_value.tv_nsec -= now.tv_nsec;
			if (nits.it_value.tv_nsec < 0) {
				nits.it_value.tv_sec -= 1;
				nits.it_value.tv_nsec += 1000000000LL;
			}
			if (nits.it_value.tv_sec < 0 ||
			    (nits.it_value.tv_sec == 0 &&
			     nits.it_value.tv_nsec == 0)) {
				nits.it_value.tv_sec = 0;
				nits.it_value.tv_nsec = 1000LL;
			}
		}
	}

	if (is_alarm) {
		struct dfly_itimerval64 nitv, oitv;
		k_bzero(&nitv, sizeof(nitv));
		k_bzero(&oitv, sizeof(oitv));
		ts_to_tv_round_up(&nits.it_interval, &nitv.it_interval);
		ts_to_tv_round_up(&nits.it_value, &nitv.it_value);
		int64_t r = dfly_syscall3(DFLY_SYS_setitimer,
		    0 /* ITIMER_REAL */, (uint64_t)(uintptr_t)&nitv,
		    (old_ptr != 0) ? (uint64_t)(uintptr_t)&oitv : 0);
		if (r < 0)
			return bsd_neg_to_linux(r);
		if (old_ptr != 0) {
			struct linux_itimerspec oits;
			tv_to_ts(&oitv.it_interval, &oits.it_interval);
			tv_to_ts(&oitv.it_value, &oits.it_value);
			k_memcpy((void *)(uintptr_t)old_ptr, &oits,
			    sizeof(oits));
		}
		return 0;
	}
	if (old_ptr != 0)
		k_memcpy((void *)(uintptr_t)old_ptr, &prev, sizeof(prev));
	return 0;
}

int64_t
handle_timer_gettime(int32_t tid, uint64_t curr_ptr)
{
	if (tid < 0 || tid >= POSIX_TIMERS_MAX)
		return -L_EINVAL;
	if (curr_ptr == 0)
		return -L_EFAULT;
	timer_lock();
	if (!g_posix_timers[tid].in_use) {
		timer_unlock();
		return -L_EINVAL;
	}
	int is_alarm = g_posix_timers[tid].is_real_alarm;
	timer_unlock();

	struct linux_itimerspec oits;
	k_bzero(&oits, sizeof(oits));
	if (is_alarm) {
		struct dfly_itimerval64 oitv;
		k_bzero(&oitv, sizeof(oitv));
		int64_t r = dfly_syscall2(DFLY_SYS_getitimer,
		    0 /* ITIMER_REAL */, (uint64_t)(uintptr_t)&oitv);
		if (r < 0)
			return bsd_neg_to_linux(r);
		tv_to_ts(&oitv.it_interval, &oits.it_interval);
		tv_to_ts(&oitv.it_value, &oits.it_value);
	}
	k_memcpy((void *)(uintptr_t)curr_ptr, &oits, sizeof(oits));
	return 0;
}

int64_t
handle_timer_getoverrun(int32_t tid)
{
	if (tid < 0 || tid >= POSIX_TIMERS_MAX)
		return -L_EINVAL;
	timer_lock();
	int ok = g_posix_timers[tid].in_use;
	timer_unlock();
	return ok ? 0 : -L_EINVAL;
}

int64_t
handle_timer_delete(int32_t tid)
{
	if (tid < 0 || tid >= POSIX_TIMERS_MAX)
		return -L_EINVAL;
	timer_lock();
	if (!g_posix_timers[tid].in_use) {
		timer_unlock();
		return -L_EINVAL;
	}
	int is_alarm = g_posix_timers[tid].is_real_alarm;
	g_posix_timers[tid].in_use = 0;
	timer_unlock();
	if (is_alarm) {
		struct dfly_itimerval64 z;
		k_bzero(&z, sizeof(z));
		dfly_syscall3(DFLY_SYS_setitimer, 0 /* ITIMER_REAL */,
		    (uint64_t)(uintptr_t)&z, 0);
	}
	return 0;
}

int64_t
handle_waitid(uint64_t idtype, uint64_t id, uint64_t infop_ptr,
    uint64_t lopts, uint64_t rusage_ptr)
{
	uint64_t valid = L_WEXITED | L_WSTOPPED | L_WCONTINUED |
	    L_WNOHANG | L_WNOWAIT;
	if ((lopts & ~valid) != 0)
		return -L_EINVAL;
	if ((lopts & (L_WEXITED | L_WSTOPPED | L_WCONTINUED)) == 0)
		return -L_EINVAL;

	uint64_t didtype = 0;
	if (idtype == L_P_ALL)
		didtype = DFLY_P_ALL;
	else if (idtype == L_P_PID)
		didtype = DFLY_P_PID;
	else if (idtype == L_P_PGID)
		didtype = DFLY_P_PGID;
	else if (idtype == L_P_PIDFD) {
		int32_t pid = 0;
		if (pidfd_get_pid((int)(int32_t)id, &pid) < 0)
			return -L_EINVAL;
		didtype = DFLY_P_PID;
		id = (uint64_t)(int64_t)pid;
	} else
		return -L_EINVAL;

	uint64_t dopts = 0;
	if (lopts & L_WNOHANG)    dopts |= DFLY_WNOHANG;
	if (lopts & L_WSTOPPED)   dopts |= DFLY_WSTOPPED;
	if (lopts & L_WEXITED)    dopts |= DFLY_WEXITED;
	if (lopts & L_WCONTINUED) dopts |= DFLY_WCONTINUED;
	if (lopts & L_WNOWAIT)    dopts |= DFLY_WNOWAIT;

	int32_t status = 0;
	struct dfly_wrusage wru;
	struct dfly_siginfo dsi;
	k_bzero(&wru, sizeof(wru));
	k_bzero(&dsi, sizeof(dsi));

	int64_t r = dfly_syscall6(DFLY_SYS_wait6, didtype, id,
	    (uint64_t)(uintptr_t)&status, dopts,
	    (uint64_t)(uintptr_t)&wru, (uint64_t)(uintptr_t)&dsi);
	if (r < 0)
		return bsd_neg_to_linux(r);
	if (r == 0) {
		if (infop_ptr != 0)
			k_bzero((void *)(uintptr_t)infop_ptr,
			    sizeof(struct linux_siginfo));
		return 0;
	}
	if (infop_ptr != 0) {
		struct linux_siginfo lsi;
		k_bzero(&lsi, sizeof(lsi));
		lsi.si_signo = 17; /* SIGCHLD */
		lsi.si_errno = 0;
		lsi.si_code = dsi.si_code;
		int32_t cpid = (dsi.si_pid > 0) ? dsi.si_pid : (int32_t)r;
		uint32_t cuid = (g_fake_root && dsi.si_uid == g_host_uid) ?
		    0 : dsi.si_uid;
		int32_t cstat = dsi.si_status;
		if (dsi.si_code == 2 /* CLD_KILLED */ ||
		    dsi.si_code == 3 /* CLD_DUMPED */ ||
		    dsi.si_code == 4 /* CLD_TRAPPED */ ||
		    dsi.si_code == 5 /* CLD_STOPPED */) {
			cstat = dfly_sig_to_linux(cstat);
		}
		k_memcpy(lsi.data + 0, &cpid, 4);
		k_memcpy(lsi.data + 4, &cuid, 4);
		k_memcpy(lsi.data + 8, &cstat, 4);
		k_memcpy((void *)(uintptr_t)infop_ptr, &lsi, sizeof(lsi));
	}
	if (rusage_ptr != 0) {
		k_memcpy((void *)(uintptr_t)rusage_ptr, &wru.wru_self,
		    sizeof(wru.wru_self));
	}
	return 0;
}

int64_t
handle_times(uint64_t buf_ptr)
{
	if (buf_ptr != 0) {
		struct dfly_rusage ru_self, ru_child;
		k_bzero(&ru_self, sizeof(ru_self));
		k_bzero(&ru_child, sizeof(ru_child));
		dfly_syscall2(DFLY_SYS_getrusage, 0 /* RUSAGE_SELF */,
		    (uint64_t)(uintptr_t)&ru_self);
		dfly_syscall2(DFLY_SYS_getrusage,
		    (uint64_t)-1 /* RUSAGE_CHILDREN */,
		    (uint64_t)(uintptr_t)&ru_child);
		struct linux_tms tms;
		tms.tms_utime = ru_self.ru_utime_sec * 100LL +
		    ru_self.ru_utime_usec / 10000LL;
		tms.tms_stime = ru_self.ru_stime_sec * 100LL +
		    ru_self.ru_stime_usec / 10000LL;
		tms.tms_cutime = ru_child.ru_utime_sec * 100LL +
		    ru_child.ru_utime_usec / 10000LL;
		tms.tms_cstime = ru_child.ru_stime_sec * 100LL +
		    ru_child.ru_stime_usec / 10000LL;
		k_memcpy((void *)(uintptr_t)buf_ptr, &tms, sizeof(tms));
	}
	struct linux_timespec ts;
	k_bzero(&ts, sizeof(ts));
	int64_t r = dfly_syscall2(DFLY_SYS_clock_gettime,
	    DFLY_CLOCK_MONOTONIC, (uint64_t)(uintptr_t)&ts);
	if (r < 0)
		return bsd_neg_to_linux(r);
	return ts.tv_sec * 100LL + ts.tv_nsec / 10000000LL;
}

static uint32_t g_personality = 0;

int64_t
handle_personality(uint64_t persona)
{
	if ((uint32_t)persona == 0xffffffffU)
		return (int64_t)g_personality;
	uint32_t old = g_personality;
	g_personality = (uint32_t)persona;
	return (int64_t)old;
}

int64_t
handle_sched_setparam(uint64_t pid, uint64_t param_ptr)
{
	if ((int32_t)pid < 0 || param_ptr == 0)
		return -L_EINVAL;
	int32_t prio = *(const int32_t *)(uintptr_t)param_ptr;
	return (prio == 0) ? 0 : -L_EINVAL;
}

int64_t
handle_sched_setscheduler(uint64_t pid, uint64_t policy, uint64_t param_ptr)
{
	if ((int32_t)pid < 0 || param_ptr == 0)
		return -L_EINVAL;
	uint32_t pol = (uint32_t)policy & ~0x40000000U;
	int32_t prio = *(const int32_t *)(uintptr_t)param_ptr;
	switch (pol) {
	case L_SCHED_OTHER:
	case L_SCHED_BATCH:
	case L_SCHED_IDLE:
		return (prio == 0) ? 0 : -L_EINVAL;
	case L_SCHED_FIFO:
	case L_SCHED_RR:
		if (prio < 1 || prio > 99)
			return -L_EINVAL;
		return -L_EPERM;
	default:
		return -L_EINVAL;
	}
}

int64_t
handle_sched_get_priority_max(uint64_t policy)
{
	switch ((uint32_t)policy) {
	case L_SCHED_OTHER:
	case L_SCHED_BATCH:
	case L_SCHED_IDLE:
		return 0;
	case L_SCHED_FIFO:
	case L_SCHED_RR:
		return 99;
	default:
		return -L_EINVAL;
	}
}

int64_t
handle_sched_get_priority_min(uint64_t policy)
{
	switch ((uint32_t)policy) {
	case L_SCHED_OTHER:
	case L_SCHED_BATCH:
	case L_SCHED_IDLE:
		return 0;
	case L_SCHED_FIFO:
	case L_SCHED_RR:
		return 1;
	default:
		return -L_EINVAL;
	}
}

int64_t
handle_sched_rr_get_interval(uint64_t pid, uint64_t tp_ptr)
{
	if (tp_ptr == 0)
		return -L_EFAULT;
	if ((int32_t)pid < 0)
		return -L_EINVAL;
	int64_t r = dfly_syscall2(DFLY_SYS_sched_rr_get_interval, pid, tp_ptr);
	if (r == -1 /* EPERM from p31b_proc */ &&
	    ((int32_t)pid == 0 ||
	     (int64_t)(int32_t)pid == dfly_syscall0(DFLY_SYS_getpid))) {
		struct linux_timespec ts;
		ts.tv_sec = 0;
		ts.tv_nsec = 100000000LL; /* 100 ms standard Linux RR quantum */
		k_memcpy((void *)(uintptr_t)tp_ptr, &ts, sizeof(ts));
		return 0;
	}
	return bsd_neg_to_linux(r);
}
