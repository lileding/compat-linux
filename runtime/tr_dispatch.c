#include "translator.h"

static int64_t
fake_mknod_stub(uint64_t ddfd, const char *mp, uint64_t mode)
{
	uint64_t ftype = mode & 0170000ULL;
	if (ftype != 0020000ULL /* S_IFCHR */ &&
	    ftype != 0060000ULL /* S_IFBLK */)
		return -L_EPERM;
	int64_t fd = dfly_syscall4(DFLY_SYS_openat, ddfd,
	    (uint64_t)(uintptr_t)mp,
	    DFLY_O_WRONLY | DFLY_O_CREAT | DFLY_O_EXCL, mode & 0777ULL);
	if (fd < 0)
		return bsd_neg_to_linux(fd);
	dfly_syscall1(DFLY_SYS_close, (uint64_t)fd);
	return 0;
}

static int64_t
do_chroot_dir(uint64_t path_ptr)
{
	const char *cp = (const char *)(uintptr_t)path_ptr;
	if (cp == NULL)
		return -L_EFAULT;
	char rbuf[512];
	int rerr = resolve_guest_path(L_AT_FDCWD, cp, rbuf, sizeof(rbuf),
	    RGP_READ, &cp, NULL);
	if (rerr < 0)
		return rerr;
	struct dfly_stat st;
	int64_t sr = dfly_syscall2(DFLY_SYS_stat, (uint64_t)(uintptr_t)cp,
	    (uint64_t)(uintptr_t)&st);
	if (sr < 0)
		return bsd_neg_to_linux(sr);
	if ((st.st_mode & 0170000) != 0040000)
		return -L_ENOTDIR;
	char nbuf[512];
	k_strlcpy(nbuf, cp, sizeof(nbuf));
	size_t nlen = k_strlen(nbuf);
	while (nlen > 1 && nbuf[nlen - 1] == '/')
		nbuf[--nlen] = 0;
	k_strlcpy(g_linux_root, nbuf, sizeof(g_linux_root));
	g_chroot_mode = 1;
	return 0;
}

void
sud_handle_syscall(struct sud_uframe *uf)
{
	uint64_t nr = uf->rax;
	int64_t ret = -L_ENOSYS;
	int unimpl = 0;
	int skip_rax_write = 0;

	struct host_tls *htls = cur_htls();
	if (__builtin_expect(htls->sud_enabled != 0 &&
	    nr != L_SYS_rt_sigreturn, 0)) {
		uint64_t sud_off = htls->sud_off;
		uint64_t sud_len = htls->sud_len;
		uint64_t sud_sel = htls->sud_selector;
		int exempt = (sud_len > 0 && uf->rip >= sud_off &&
		    uf->rip < sud_off + sud_len);
		if (!exempt) {
			if (sud_sel != 0) {
				uint8_t sel = *(const volatile uint8_t *)(uintptr_t)sud_sel;
				if (sel == L_SYSCALL_DISPATCH_FILTER_BLOCK) {
					deliver_sud_sigsys(uf);
					return;
				} else if (sel != L_SYSCALL_DISPATCH_FILTER_ALLOW) {
					int64_t pid = dfly_syscall0(DFLY_SYS_getpid);
					dfly_syscall2(DFLY_SYS_kill, (uint64_t)pid,
					    12 /* DFLY SIGSYS */);
					return;
				}
			} else {
				deliver_sud_sigsys(uf);
				return;
			}
		}
	}

	switch (nr) {
	case L_SYS_read:
		ret = handle_read(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_write:
		ret = handle_write(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_open:
		ret = handle_open(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_close:
		ret = handle_close(uf->rdi);
		break;
	case L_SYS_stat: {
		const char *sp = (const char *)(uintptr_t)uf->rdi;
		if (uf->rsi != 0) {
			int vs = try_stat_proc_virtual(sp,
			    (struct linux_stat *)(uintptr_t)uf->rsi);
			if (vs < 0) { ret = vs; break; }
			if (vs > 0) { ret = 0; break; }
			if (g_chroot_mode) {
				struct dfly_stat fds;
				int64_t ferr = 0;
				if (resolve_chroot_stat_fast(sp, 0, &fds,
				    &ferr)) {
					if (ferr < 0) {
						ret = ferr;
					} else {
						dfly_stat_to_linux(&fds,
						    (struct linux_stat *)(uintptr_t)uf->rsi);
						ret = 0;
					}
					break;
				}
			}
		}
		char rbuf[512];
		int rerr = resolve_guest_path(L_AT_FDCWD, sp, rbuf,
		    sizeof(rbuf), RGP_READ, &sp, NULL);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		ret = handle_stat_common(DFLY_SYS_stat,
		    (uint64_t)(uintptr_t)sp, 0, uf->rsi, 0, 0);
		break;
	}
	case L_SYS_fstat:
		ret = handle_stat_common(DFLY_SYS_fstat, uf->rdi, 0, uf->rsi,
		    0, 0);
		break;
	case L_SYS_lstat: {
		const char *sp = (const char *)(uintptr_t)uf->rdi;
		if (uf->rsi != 0) {
			int vs = try_stat_proc_virtual_nf(sp,
			    (struct linux_stat *)(uintptr_t)uf->rsi, 1);
			if (vs < 0) { ret = vs; break; }
			if (vs > 0) { ret = 0; break; }
			if (g_chroot_mode) {
				struct dfly_stat fds;
				int64_t ferr = 0;
				if (resolve_chroot_stat_fast(sp, 1, &fds,
				    &ferr)) {
					if (ferr < 0) {
						ret = ferr;
					} else {
						dfly_stat_to_linux(&fds,
						    (struct linux_stat *)(uintptr_t)uf->rsi);
						ret = 0;
					}
					break;
				}
			}
		}
		char rbuf[512];
		int rerr = resolve_guest_path(L_AT_FDCWD, sp, rbuf,
		    sizeof(rbuf), RGP_READ | RGP_NOFOLLOW, &sp, NULL);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		ret = handle_stat_common(DFLY_SYS_lstat,
		    (uint64_t)(uintptr_t)sp, 0, uf->rsi, 0, 0);
		break;
	}
	case L_SYS_poll:
		ret = handle_poll(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_lseek: {
		int64_t vret = 0;
		if (tr_procfs_try_lseek((int)uf->rdi, (int64_t)uf->rsi,
		    (int)uf->rdx, &vret)) {
			ret = vret;
			break;
		}
		int64_t r = dfly_syscall4(DFLY_SYS_lseek,
		    uf->rdi, 0, uf->rsi, uf->rdx);
		if (r < 0 && (uf->rdx == 3 /* SEEK_DATA */ ||
		    uf->rdx == 4 /* SEEK_HOLE */) &&
		    (-r == 1 /* EPERM */ || -r == 45 /* EOPNOTSUPP */)) {
			struct dfly_stat ds;
			int64_t off = (int64_t)uf->rsi;
			if (dfly_syscall2(DFLY_SYS_fstat, uf->rdi,
			    (uint64_t)(uintptr_t)&ds) == 0) {
				if (off < 0 || off >= ds.st_size) {
					ret = -6; /* -L_ENXIO */
				} else {
					ret = (uf->rdx == 3) ? off : ds.st_size;
				}
				break;
			}
		}
		ret = bsd_neg_to_linux(r);
		break;
	}
	case L_SYS_mmap:
		ret = handle_mmap(uf->rdi, uf->rsi, uf->rdx, uf->r10,
		    (int64_t)uf->r8, uf->r9);
		break;
	case L_SYS_mprotect: {
		uint64_t prot = uf->rdx;
		if (prot & 0x6ULL) /* x86_64 Linux: PROT_WRITE/PROT_EXEC imply PROT_READ */
			prot |= 0x1ULL;
		ret = bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_mprotect, uf->rdi, uf->rsi, prot));
		break;
	}
	case L_SYS_munmap:
		ret = handle_munmap(uf->rdi, uf->rsi);
		break;
	case L_SYS_brk:
		ret = handle_brk(uf->rdi);
		break;
	case L_SYS_rt_sigaction:
		ret = handle_rt_sigaction(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_rt_sigprocmask:
		ret = handle_rt_sigprocmask(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_rt_sigreturn:
		ret = handle_rt_sigreturn(uf, &skip_rax_write);
		break;
	case L_SYS_ioctl:
		ret = handle_ioctl(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_pread64:
		ret = bsd_neg_to_linux(dfly_syscall5(DFLY_SYS_extpread,
		    uf->rdi, uf->rsi, uf->rdx, 0, uf->r10));
		break;
	case L_SYS_pwrite64:
		ret = bsd_neg_to_linux(dfly_syscall5(DFLY_SYS_extpwrite,
		    uf->rdi, uf->rsi, uf->rdx, 0, uf->r10));
		break;
	case L_SYS_readv:
		ret = bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_readv, uf->rdi, uf->rsi, uf->rdx));
		break;
	case L_SYS_writev:
		ret = bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_writev, uf->rdi, uf->rsi, uf->rdx));
		break;
	case L_SYS_access: {
		const char *ap = (const char *)(uintptr_t)uf->rdi;
		struct linux_stat vls;
		int vs = try_stat_proc_virtual(ap, &vls);
		if (vs < 0) { ret = vs; break; }
		if (vs > 0) {
			ret = ((uf->rsi & 2 /* W_OK */) &&
			    (vls.st_mode & 0222U) == 0) ? -L_EACCES : 0;
			break;
		}
		char rbuf[512];
		int rerr = resolve_guest_path(L_AT_FDCWD, ap, rbuf,
		    sizeof(rbuf), RGP_READ, &ap, NULL);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_access, (uint64_t)(uintptr_t)ap,
		    uf->rsi));
		break;
	}
	case L_SYS_pipe: {
		if (uf->rdi == 0) {
			ret = -L_EFAULT;
		} else {
			int fds[2];
			int64_t r = dfly_pipe2(fds, 0);
			if (r == 0) {
				k_memcpy((void *)(uintptr_t)uf->rdi, fds,
				    sizeof(fds));
				ret = 0;
			} else {
				ret = bsd_neg_to_linux(r);
			}
		}
		break;
	}
	case L_SYS_select:
		ret = bsd_neg_to_linux(dfly_syscall5(DFLY_SYS_select,
		    uf->rdi, uf->rsi, uf->rdx, uf->r10, uf->r8));
		break;
	case L_SYS_sched_yield:
		ret = bsd_neg_to_linux(dfly_syscall0(DFLY_SYS_sched_yield));
		break;
	case L_SYS_mremap:
		ret = handle_mremap(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_msync: {
		uint64_t lflags = uf->rdx;
		uint64_t dflags = DFLY_MS_SYNC;
		if ((lflags & L_MS_ASYNC) && (lflags & L_MS_SYNC)) {
			ret = -L_EINVAL;
			break;
		}
		if (lflags & ~(L_MS_ASYNC | L_MS_INVALIDATE | L_MS_SYNC)) {
			ret = -L_EINVAL;
			break;
		}
		if (lflags & L_MS_ASYNC)
			dflags |= DFLY_MS_ASYNC;
		if (lflags & L_MS_INVALIDATE)
			dflags |= DFLY_MS_INVALIDATE;
		ret = bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_msync,
		    uf->rdi, uf->rsi, dflags));
		break;
	}
	case L_SYS_mincore: {
		if ((uf->rdi & 4095ULL) != 0) {
			ret = -L_EINVAL;
			break;
		}
		if (uf->rsi == 0) {
			ret = 0;
			break;
		}
		ret = bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_mincore,
		    uf->rdi, uf->rsi, uf->rdx));
		if (ret == 0 && uf->rdx != 0) {
			uint64_t npages = (uf->rsi + 4095ULL) >> 12;
			uint8_t *vec = (uint8_t *)(uintptr_t)uf->rdx;
			for (uint64_t i = 0; i < npages; i++)
				vec[i] &= 1U;
		}
		break;
	}
	case L_SYS_madvise:
		ret = handle_madvise(uf->rdi, uf->rsi, (int32_t)uf->rdx);
		break;
	case L_SYS_dup:
		ret = bsd_neg_to_linux(dfly_syscall1(DFLY_SYS_dup, uf->rdi));
		break;
	case L_SYS_dup2:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_dup2, uf->rdi, uf->rsi));
		break;
	case L_SYS_pause: {
		struct dfly_sigset cur;
		k_bzero(&cur, sizeof(cur));
		dfly_syscall3(DFLY_SYS_sigprocmask, DFLY_SIG_BLOCK, 0,
		    (uint64_t)(uintptr_t)&cur);
		ret = bsd_neg_to_linux(dfly_syscall1(DFLY_SYS_sigsuspend,
		    (uint64_t)(uintptr_t)&cur));
		break;
	}
	case L_SYS_nanosleep:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_nanosleep, uf->rdi, uf->rsi));
		break;
	case L_SYS_alarm: {
		struct {
			int64_t it_interval_sec;
			int64_t it_interval_usec;
			int64_t it_value_sec;
			int64_t it_value_usec;
		} nit, oit;
		k_bzero(&nit, sizeof(nit));
		k_bzero(&oit, sizeof(oit));
		nit.it_value_sec = (int64_t)(uint32_t)uf->rdi;
		int64_t r = dfly_syscall3(DFLY_SYS_setitimer, 0 /* ITIMER_REAL */,
		    (uint64_t)(uintptr_t)&nit, (uint64_t)(uintptr_t)&oit);
		if (r < 0) {
			ret = bsd_neg_to_linux(r);
		} else {
			int64_t rem = oit.it_value_sec;
			if (oit.it_value_usec > 0 && rem == 0)
				rem = 1;
			else if (oit.it_value_usec >= 500000)
				rem++;
			ret = rem;
		}
		break;
	}
	case L_SYS_getitimer:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_getitimer, uf->rdi, uf->rsi));
		break;
	case L_SYS_setitimer:
		ret = bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_setitimer, uf->rdi, uf->rsi,
		    uf->rdx));
		break;
	case L_SYS_getpid:
		ret = dfly_syscall0(DFLY_SYS_getpid);
		break;
	case L_SYS_sendfile: {
		uint64_t count = uf->r10;
		if (count > 0x7ffff000ULL)
			count = 0x7ffff000ULL;
		ret = handle_copy_file_range((int64_t)uf->rsi, uf->rdx,
		    (int64_t)uf->rdi, 0, count, 0);
		break;
	}
	case L_SYS_socket:
		ret = handle_socket(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_connect:
		ret = handle_bind_connect(DFLY_SYS_connect, uf->rdi,
		    uf->rsi, uf->rdx);
		break;
	case L_SYS_accept:
		ret = handle_accept4(uf->rdi, uf->rsi, uf->rdx, 0);
		break;
	case L_SYS_sendto:
		ret = handle_sendto(uf->rdi, uf->rsi, uf->rdx, uf->r10,
		    uf->r8, uf->r9);
		break;
	case L_SYS_recvfrom:
		ret = handle_recvfrom(uf->rdi, uf->rsi, uf->rdx, uf->r10,
		    uf->r8, uf->r9);
		break;
	case L_SYS_sendmsg:
		ret = handle_sendmsg(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_recvmsg:
		ret = handle_recvmsg(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_shutdown:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_shutdown, uf->rdi, uf->rsi));
		break;
	case L_SYS_bind:
		ret = handle_bind_connect(DFLY_SYS_bind, uf->rdi,
		    uf->rsi, uf->rdx);
		break;
	case L_SYS_listen:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_listen, uf->rdi, uf->rsi));
		break;
	case L_SYS_getsockname:
		ret = handle_sockname_peername(DFLY_SYS_getsockname, uf->rdi,
		    uf->rsi, uf->rdx);
		break;
	case L_SYS_getpeername:
		ret = handle_sockname_peername(DFLY_SYS_getpeername, uf->rdi,
		    uf->rsi, uf->rdx);
		break;
	case L_SYS_socketpair:
		ret = handle_socketpair(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_setsockopt:
		ret = handle_setsockopt(uf->rdi, uf->rsi, uf->rdx, uf->r10,
		    uf->r8);
		break;
	case L_SYS_getsockopt:
		ret = handle_getsockopt(uf->rdi, uf->rsi, uf->rdx, uf->r10,
		    uf->r8);
		break;
	case L_SYS_clone:
		ret = handle_clone(uf);
		break;
	case L_SYS_clone3:
		ret = handle_clone3(uf);
		break;
	case L_SYS_pidfd_open:
		ret = handle_pidfd_open(uf->rdi, uf->rsi);
		break;
	case L_SYS_pidfd_send_signal:
		ret = handle_pidfd_send_signal(uf->rdi, uf->rsi, uf->rdx,
		    uf->r10);
		break;
	case L_SYS_fork:
	case L_SYS_vfork:
		ret = handle_process_fork(uf, 0, 0, 0, 0, 0);
		break;
	case L_SYS_execve:
		ret = handle_execve(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_wait4:
		ret = handle_wait4(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_exit: {
		if (g_trace_syscalls) {
			struct fmt_buf fb;
			fb.len = 0;
			fb_str(&fb, "[sud] sys=60(");
			fb_hex(&fb, uf->rdi);
			fb_str(&fb, ") -> thread exit\n");
			fb_flush(2, &fb);
		}
		uint64_t ctid = cur_htls()->clear_child_tid;
		if (ctid != 0) {
			*(volatile int32_t *)(uintptr_t)ctid = 0;
			dfly_syscall2(DFLY_SYS_umtx_wakeup, ctid, 1);
		}
		dfly_syscall3(DFLY_SYS_extexit,
		    DFLY_EXTEXIT_LWP | DFLY_EXTEXIT_SIMPLE, uf->rdi, 0);
		dfly_syscall1(DFLY_SYS_exit, uf->rdi);
		break;
	}
	case L_SYS_kill:
		ret = handle_kill((int64_t)(int32_t)uf->rdi, (int)uf->rsi);
		break;
	case L_SYS_uname:
		ret = handle_uname(uf->rdi);
		break;
	case L_SYS_fcntl:
		ret = handle_fcntl(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_flock:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_flock, uf->rdi, uf->rsi));
		break;
	case L_SYS_fsync:
		ret = bsd_neg_to_linux(
		    dfly_syscall1(DFLY_SYS_fsync, uf->rdi));
		break;
	case L_SYS_fdatasync:
		ret = bsd_neg_to_linux(
		    dfly_syscall1(DFLY_SYS_fdatasync, uf->rdi));
		break;
	case L_SYS_truncate: {
		const char *tp = (const char *)(uintptr_t)uf->rdi;
		char rbuf[512];
		int rerr = resolve_guest_path(L_AT_FDCWD, tp, rbuf,
		    sizeof(rbuf), RGP_WRITE, &tp, NULL);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		ret = bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_truncate,
		    (uint64_t)(uintptr_t)tp, 0, uf->rsi));
		break;
	}
	case L_SYS_ftruncate:
		ret = bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_ftruncate, uf->rdi, 0, uf->rsi));
		break;
	case L_SYS_getcwd: {
		if (uf->rdi == 0 || uf->rsi == 0) {
			ret = -L_EINVAL;
		} else {
			char *dst = (char *)(uintptr_t)uf->rdi;
			int64_t r = dfly_syscall2(DFLY_SYS___getcwd,
			    uf->rdi, uf->rsi);
			if (r < 0) {
				ret = bsd_neg_to_linux(r);
			} else {
				char stripped[512];
				if (g_chroot_mode &&
				    strip_chroot_prefix(dst, stripped,
				    sizeof(stripped))) {
					size_t slen = k_strlen(stripped) + 1;
					if (slen > uf->rsi) {
						ret = -L_ERANGE;
						break;
					}
					k_memcpy(dst, stripped, slen);
				}
				ret = (int64_t)(k_strlen(dst) + 1);
			}
		}
		break;
	}
	case L_SYS_chdir: {
		const char *cp = (const char *)(uintptr_t)uf->rdi;
		char rbuf[512];
		int rerr = resolve_guest_path(L_AT_FDCWD, cp, rbuf,
		    sizeof(rbuf), RGP_READ, &cp, NULL);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		ret = bsd_neg_to_linux(dfly_syscall1(DFLY_SYS_chdir,
		    (uint64_t)(uintptr_t)cp));
		break;
	}
	case L_SYS_fchdir:
		ret = bsd_neg_to_linux(dfly_syscall1(DFLY_SYS_fchdir, uf->rdi));
		break;
	case L_SYS_rename: {
		const char *op = (const char *)(uintptr_t)uf->rdi;
		const char *np = (const char *)(uintptr_t)uf->rsi;
		char rb1[512], rb2[512];
		int rerr = resolve_guest_path(L_AT_FDCWD, op, rb1, sizeof(rb1),
		    RGP_WRITE | RGP_NOFOLLOW, &op, NULL);
		if (rerr == 0)
			rerr = resolve_guest_path(L_AT_FDCWD, np, rb2,
			    sizeof(rb2), RGP_WRITE | RGP_NOFOLLOW, &np, NULL);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		ret = bsd_neg_to_linux(dfly_syscall2(DFLY_SYS_rename,
		    (uint64_t)(uintptr_t)op, (uint64_t)(uintptr_t)np));
		if (ret == 0)
			tr_dircache_invalidate();
		break;
	}
	case L_SYS_mkdir: {
		const char *mp = (const char *)(uintptr_t)uf->rdi;
		char rbuf[512];
		int rerr = resolve_guest_path(L_AT_FDCWD, mp, rbuf,
		    sizeof(rbuf), RGP_WRITE | RGP_NOFOLLOW, &mp, NULL);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		ret = bsd_neg_to_linux(dfly_syscall2(DFLY_SYS_mkdir,
		    (uint64_t)(uintptr_t)mp, uf->rsi));
		break;
	}
	case L_SYS_rmdir: {
		const char *rp = (const char *)(uintptr_t)uf->rdi;
		char rbuf[512];
		int rerr = resolve_guest_path(L_AT_FDCWD, rp, rbuf,
		    sizeof(rbuf), RGP_WRITE | RGP_NOFOLLOW, &rp, NULL);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		ret = bsd_neg_to_linux(dfly_syscall1(DFLY_SYS_rmdir,
		    (uint64_t)(uintptr_t)rp));
		if (ret == 0)
			tr_dircache_invalidate();
		break;
	}
	case L_SYS_creat: {
		const char *cp = (const char *)(uintptr_t)uf->rdi;
		char rbuf[512];
		int rerr = resolve_guest_path(L_AT_FDCWD, cp, rbuf,
		    sizeof(rbuf), RGP_WRITE, &cp, NULL);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		ret = bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_open,
		    (uint64_t)(uintptr_t)cp,
		    DFLY_O_WRONLY | DFLY_O_CREAT | DFLY_O_TRUNC, uf->rsi));
		break;
	}
	case L_SYS_link: {
		const char *op = (const char *)(uintptr_t)uf->rdi;
		const char *np = (const char *)(uintptr_t)uf->rsi;
		char rb1[512], rb2[512];
		int rerr = resolve_guest_path(L_AT_FDCWD, op, rb1, sizeof(rb1),
		    RGP_WRITE | RGP_NOFOLLOW, &op, NULL);
		if (rerr == 0)
			rerr = resolve_guest_path(L_AT_FDCWD, np, rb2,
			    sizeof(rb2), RGP_WRITE | RGP_NOFOLLOW, &np, NULL);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		ret = bsd_neg_to_linux(dfly_syscall2(DFLY_SYS_link,
		    (uint64_t)(uintptr_t)op, (uint64_t)(uintptr_t)np));
		if (ret == 0)
			tr_dircache_invalidate();
		break;
	}
	case L_SYS_unlink: {
		const char *up = (const char *)(uintptr_t)uf->rdi;
		char rbuf[512];
		int rerr = resolve_guest_path(L_AT_FDCWD, up, rbuf,
		    sizeof(rbuf), RGP_WRITE | RGP_NOFOLLOW, &up, NULL);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		ret = bsd_neg_to_linux(dfly_syscall1(DFLY_SYS_unlink,
		    (uint64_t)(uintptr_t)up));
		if (ret == 0)
			tr_dircache_invalidate();
		break;
	}
	case L_SYS_symlink: {
		const char *np = (const char *)(uintptr_t)uf->rsi;
		char rbuf[512];
		int rerr = resolve_guest_path(L_AT_FDCWD, np, rbuf,
		    sizeof(rbuf), RGP_WRITE | RGP_NOFOLLOW, &np, NULL);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		ret = bsd_neg_to_linux(dfly_syscall2(DFLY_SYS_symlink,
		    uf->rdi, (uint64_t)(uintptr_t)np));
		if (ret == 0)
			tr_dircache_invalidate();
		break;
	}
	case L_SYS_readlink:
		ret = handle_readlink(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_chmod: {
		const char *cp = (const char *)(uintptr_t)uf->rdi;
		uint64_t pfd = 0;
		if (parse_proc_self_fd(cp, &pfd)) {
			ret = bsd_neg_to_linux(
			    dfly_syscall2(DFLY_SYS_fchmod, pfd, uf->rsi));
			if (g_fake_root && ret == -L_EPERM &&
			    (uf->rsi & 06000)) {
				ret = bsd_neg_to_linux(dfly_syscall2(
				    DFLY_SYS_fchmod, pfd,
				    uf->rsi & ~06000ULL));
			}
			break;
		}
		char rbuf[512];
		int rerr = resolve_guest_path(L_AT_FDCWD, cp, rbuf,
		    sizeof(rbuf), RGP_WRITE, &cp, NULL);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		ret = bsd_neg_to_linux(dfly_syscall2(DFLY_SYS_chmod,
		    (uint64_t)(uintptr_t)cp, uf->rsi));
		if (g_fake_root && ret == -L_EPERM && (uf->rsi & 06000)) {
			ret = bsd_neg_to_linux(dfly_syscall2(DFLY_SYS_chmod,
			    (uint64_t)(uintptr_t)cp, uf->rsi & ~06000ULL));
		}
		break;
	}
	case L_SYS_fchmod:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_fchmod, uf->rdi, uf->rsi));
		if (g_fake_root && ret == -L_EPERM && (uf->rsi & 06000)) {
			ret = bsd_neg_to_linux(dfly_syscall2(DFLY_SYS_fchmod,
			    uf->rdi, uf->rsi & ~06000ULL));
		}
		break;
	case L_SYS_chown: {
		const char *cp = (const char *)(uintptr_t)uf->rdi;
		uint64_t pfd = 0;
		if (parse_proc_self_fd(cp, &pfd)) {
			ret = bsd_neg_to_linux(
			    dfly_syscall3(DFLY_SYS_fchown, pfd, uf->rsi,
			    uf->rdx));
			if (g_fake_root && ret == -L_EPERM)
				ret = 0;
			break;
		}
		char rbuf[512];
		int rerr = resolve_guest_path(L_AT_FDCWD, cp, rbuf,
		    sizeof(rbuf), RGP_WRITE, &cp, NULL);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		ret = bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_chown,
		    (uint64_t)(uintptr_t)cp, uf->rsi, uf->rdx));
		if (g_fake_root && ret == -L_EPERM)
			ret = 0;
		break;
	}
	case L_SYS_fchown:
		ret = bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_fchown, uf->rdi, uf->rsi, uf->rdx));
		if (g_fake_root && ret == -L_EPERM)
			ret = 0;
		break;
	case L_SYS_lchown: {
		const char *cp = (const char *)(uintptr_t)uf->rdi;
		char rbuf[512];
		int rerr = resolve_guest_path(L_AT_FDCWD, cp, rbuf,
		    sizeof(rbuf), RGP_WRITE | RGP_NOFOLLOW, &cp, NULL);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		ret = bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_lchown,
		    (uint64_t)(uintptr_t)cp, uf->rsi, uf->rdx));
		if (g_fake_root && ret == -L_EPERM)
			ret = 0;
		break;
	}
	case L_SYS_umask:
		ret = dfly_syscall1(DFLY_SYS_umask, uf->rdi);
		break;
	case L_SYS_gettimeofday:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_gettimeofday, uf->rdi, uf->rsi));
		break;
	case L_SYS_getrusage:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_getrusage, uf->rdi, uf->rsi));
		break;
	case L_SYS_times:
		ret = handle_times(uf->rdi);
		break;
	case L_SYS_setfsuid:
		ret = g_fake_root ? (int64_t)g_fake_euid :
		    dfly_syscall0(DFLY_SYS_geteuid);
		break;
	case L_SYS_setfsgid:
		ret = g_fake_root ? (int64_t)g_fake_egid :
		    dfly_syscall0(DFLY_SYS_getegid);
		break;
	case L_SYS_rt_sigqueueinfo:
		if (uf->rdx == 0)
			ret = -L_EFAULT;
		else
			ret = handle_kill((int64_t)(int32_t)uf->rdi,
			    (int)uf->rsi);
		break;
	case L_SYS_utime:
		ret = handle_utime(uf->rdi, uf->rsi);
		break;
	case L_SYS_personality:
		ret = handle_personality(uf->rdi);
		break;
	case L_SYS_sched_setparam:
		ret = handle_sched_setparam(uf->rdi, uf->rsi);
		break;
	case L_SYS_sched_setscheduler:
		ret = handle_sched_setscheduler(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_sched_get_priority_max:
		ret = handle_sched_get_priority_max(uf->rdi);
		break;
	case L_SYS_sched_get_priority_min:
		ret = handle_sched_get_priority_min(uf->rdi);
		break;
	case L_SYS_sched_rr_get_interval:
		ret = handle_sched_rr_get_interval(uf->rdi, uf->rsi);
		break;
	case L_SYS_readahead:
		if (dfly_syscall3(DFLY_SYS_fcntl, uf->rdi, DFLY_F_GETFL, 0) < 0)
			ret = -L_EBADF;
		else
			ret = 0;
		break;
	case L_SYS_utimes:
		ret = handle_utimes(uf->rdi, uf->rsi);
		break;
	case L_SYS_futimesat:
		ret = handle_futimesat(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_rt_tgsigqueueinfo:
		if (uf->r10 == 0)
			ret = -L_EFAULT;
		else
			ret = handle_tgkill((int64_t)(int32_t)uf->rdi,
			    (int64_t)(int32_t)uf->rsi, (int)uf->rdx);
		break;
	case L_SYS_mlock2:
		if ((uf->rdx & ~(uint64_t)L_MLOCK_ONFAULT) != 0)
			ret = -L_EINVAL;
		else
			ret = bsd_neg_to_linux(dfly_syscall2(DFLY_SYS_mlock,
			    uf->rdi, uf->rsi));
		break;
	case L_SYS_mq_open:
		ret = handle_mq_open(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_mq_unlink:
		ret = handle_mq_unlink(uf->rdi);
		break;
	case L_SYS_mq_timedsend:
		ret = handle_mq_timedsend(uf->rdi, uf->rsi, uf->rdx, uf->r10,
		    uf->r8);
		break;
	case L_SYS_mq_timedreceive:
		ret = handle_mq_timedreceive(uf->rdi, uf->rsi, uf->rdx,
		    uf->r10, uf->r8);
		break;
	case L_SYS_mq_notify:
		ret = handle_mq_notify(uf->rdi, uf->rsi);
		break;
	case L_SYS_mq_getsetattr:
		ret = handle_mq_getsetattr(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_getrlimit: {
		uint64_t dres = 0;
		if (linux_rlimit_to_dfly(uf->rdi, &dres) < 0)
			ret = -L_EINVAL;
		else
			ret = bsd_neg_to_linux(
			    dfly_syscall2(DFLY_SYS_getrlimit, dres, uf->rsi));
		break;
	}
	case L_SYS_getuid:
		ret = g_fake_root ? (int64_t)g_fake_ruid :
		    dfly_syscall0(DFLY_SYS_getuid);
		break;
	case L_SYS_setuid:
		if (g_fake_root) {
			g_fake_ruid = g_fake_euid = g_fake_suid =
			    (uint32_t)uf->rdi;
			ret = 0;
		} else {
			ret = bsd_neg_to_linux(
			    dfly_syscall1(DFLY_SYS_setuid, uf->rdi));
		}
		break;
	case L_SYS_setgid:
		if (g_fake_root) {
			g_fake_rgid = g_fake_egid = g_fake_sgid =
			    (uint32_t)uf->rdi;
			ret = 0;
		} else {
			ret = bsd_neg_to_linux(
			    dfly_syscall1(DFLY_SYS_setgid, uf->rdi));
		}
		break;
	case L_SYS_setreuid:
		if (g_fake_root) {
			int32_t nr = (int32_t)uf->rdi;
			int32_t ne = (int32_t)uf->rsi;
			if (nr != -1)
				g_fake_ruid = (uint32_t)nr;
			if (ne != -1)
				g_fake_euid = (uint32_t)ne;
			if (nr != -1 || (ne != -1 && g_fake_euid != g_fake_ruid))
				g_fake_suid = g_fake_euid;
			ret = 0;
		} else {
			ret = bsd_neg_to_linux(
			    dfly_syscall2(DFLY_SYS_setreuid, uf->rdi, uf->rsi));
		}
		break;
	case L_SYS_setregid:
		if (g_fake_root) {
			int32_t nr = (int32_t)uf->rdi;
			int32_t ne = (int32_t)uf->rsi;
			if (nr != -1)
				g_fake_rgid = (uint32_t)nr;
			if (ne != -1)
				g_fake_egid = (uint32_t)ne;
			if (nr != -1 || (ne != -1 && g_fake_egid != g_fake_rgid))
				g_fake_sgid = g_fake_egid;
			ret = 0;
		} else {
			ret = bsd_neg_to_linux(
			    dfly_syscall2(DFLY_SYS_setregid, uf->rdi, uf->rsi));
		}
		break;
	case L_SYS_setresuid:
		if (g_fake_root) {
			if ((int32_t)uf->rdi != -1)
				g_fake_ruid = (uint32_t)uf->rdi;
			if ((int32_t)uf->rsi != -1)
				g_fake_euid = (uint32_t)uf->rsi;
			if ((int32_t)uf->rdx != -1)
				g_fake_suid = (uint32_t)uf->rdx;
			ret = 0;
		} else {
			ret = bsd_neg_to_linux(
			    dfly_syscall3(DFLY_SYS_setresuid, uf->rdi, uf->rsi,
			    uf->rdx));
		}
		break;
	case L_SYS_setresgid:
		if (g_fake_root) {
			if ((int32_t)uf->rdi != -1)
				g_fake_rgid = (uint32_t)uf->rdi;
			if ((int32_t)uf->rsi != -1)
				g_fake_egid = (uint32_t)uf->rsi;
			if ((int32_t)uf->rdx != -1)
				g_fake_sgid = (uint32_t)uf->rdx;
			ret = 0;
		} else {
			ret = bsd_neg_to_linux(
			    dfly_syscall3(DFLY_SYS_setresgid, uf->rdi, uf->rsi,
			    uf->rdx));
		}
		break;
	case L_SYS_getgid:
		ret = g_fake_root ? (int64_t)g_fake_rgid :
		    dfly_syscall0(DFLY_SYS_getgid);
		break;
	case L_SYS_geteuid:
		ret = g_fake_root ? (int64_t)g_fake_euid :
		    dfly_syscall0(DFLY_SYS_geteuid);
		break;
	case L_SYS_getegid:
		ret = g_fake_root ? (int64_t)g_fake_egid :
		    dfly_syscall0(DFLY_SYS_getegid);
		break;
	case L_SYS_setpgid:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_setpgid, uf->rdi, uf->rsi));
		break;
	case L_SYS_setsid:
		ret = bsd_neg_to_linux(dfly_syscall0(DFLY_SYS_setsid));
		break;
	case L_SYS_getgroups:
		if (g_fake_root && g_fake_ngroups >= 0) {
			if (uf->rdi == 0) {
				ret = g_fake_ngroups;
			} else if ((int64_t)uf->rdi < g_fake_ngroups) {
				ret = -L_EINVAL;
			} else if (g_fake_ngroups > 0) {
				k_memcpy((void *)(uintptr_t)uf->rsi,
				    g_fake_groups,
				    (size_t)g_fake_ngroups * 4U);
				ret = g_fake_ngroups;
			} else {
				ret = 0;
			}
		} else {
			ret = bsd_neg_to_linux(
			    dfly_syscall2(DFLY_SYS_getgroups, uf->rdi,
			    uf->rsi));
		}
		break;
	case L_SYS_setgroups:
		if (g_fake_root) {
			size_t n = (size_t)uf->rdi;
			if (n > 32)
				n = 32;
			if (n > 0 && uf->rsi != 0)
				k_memcpy(g_fake_groups,
				    (const void *)(uintptr_t)uf->rsi, n * 4U);
			g_fake_ngroups = (int)n;
			ret = 0;
		} else {
			ret = bsd_neg_to_linux(
			    dfly_syscall2(DFLY_SYS_setgroups, uf->rdi,
			    uf->rsi));
		}
		break;
	case L_SYS_getresuid:
		if (g_fake_root) {
			if (uf->rdi != 0)
				*(uint32_t *)(uintptr_t)uf->rdi = g_fake_ruid;
			if (uf->rsi != 0)
				*(uint32_t *)(uintptr_t)uf->rsi = g_fake_euid;
			if (uf->rdx != 0)
				*(uint32_t *)(uintptr_t)uf->rdx = g_fake_suid;
			ret = 0;
		} else {
			ret = bsd_neg_to_linux(
			    dfly_syscall3(DFLY_SYS_getresuid, uf->rdi, uf->rsi,
			    uf->rdx));
		}
		break;
	case L_SYS_getresgid:
		if (g_fake_root) {
			if (uf->rdi != 0)
				*(uint32_t *)(uintptr_t)uf->rdi = g_fake_rgid;
			if (uf->rsi != 0)
				*(uint32_t *)(uintptr_t)uf->rsi = g_fake_egid;
			if (uf->rdx != 0)
				*(uint32_t *)(uintptr_t)uf->rdx = g_fake_sgid;
			ret = 0;
		} else {
			ret = bsd_neg_to_linux(
			    dfly_syscall3(DFLY_SYS_getresgid, uf->rdi, uf->rsi,
			    uf->rdx));
		}
		break;
	case L_SYS_capget: {
		if (uf->rdi == 0) {
			ret = -L_EFAULT;
			break;
		}
		uint32_t ver = 0;
		k_memcpy(&ver, (const void *)(uintptr_t)uf->rdi, 4);
		if (ver == 0x19980330U) {
			if (uf->rsi != 0)
				k_bzero((void *)(uintptr_t)uf->rsi, 12);
		} else {
			uint32_t v3 = 0x20080522U;
			k_memcpy((void *)(uintptr_t)uf->rdi, &v3, 4);
			if (uf->rsi != 0)
				k_bzero((void *)(uintptr_t)uf->rsi, 24);
		}
		ret = 0;
		break;
	}
	case L_SYS_capset:
		ret = (uf->rdi == 0) ? -L_EFAULT : 0;
		break;
	case L_SYS_rt_sigpending:
		ret = handle_rt_sigpending(uf->rdi, uf->rsi);
		break;
	case L_SYS_rt_sigtimedwait:
		ret = handle_rt_sigtimedwait(uf->rdi, uf->rsi, uf->rdx,
		    uf->r10);
		break;
	case L_SYS_rt_sigsuspend: {
		if (uf->rsi != 8 || uf->rdi == 0) {
			ret = (uf->rdi == 0) ? -L_EFAULT : -L_EINVAL;
			break;
		}
		uint64_t lmask = 0;
		struct dfly_sigset dmask;
		k_memcpy(&lmask, (const void *)(uintptr_t)uf->rdi, 8);
		linux_sigset_to_dfly(lmask, &dmask);
		ret = bsd_neg_to_linux(dfly_syscall1(DFLY_SYS_sigsuspend,
		    (uint64_t)(uintptr_t)&dmask));
		break;
	}
	case L_SYS_mknod: {
		const char *mp = (const char *)(uintptr_t)uf->rdi;
		char rbuf[512];
		int rerr = resolve_guest_path(L_AT_FDCWD, mp, rbuf,
		    sizeof(rbuf), RGP_WRITE | RGP_NOFOLLOW, &mp, NULL);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		ret = bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_mknod,
		    (uint64_t)(uintptr_t)mp, uf->rsi, uf->rdx));
		if (g_fake_root && ret == -L_EPERM)
			ret = fake_mknod_stub(DFLY_AT_FDCWD, mp, uf->rsi);
		break;
	}
	case L_SYS_chroot:
		if (g_fake_root || g_chroot_mode)
			ret = do_chroot_dir(uf->rdi);
		else
			ret = bsd_neg_to_linux(
			    dfly_syscall1(DFLY_SYS_chroot, uf->rdi));
		break;
	case L_SYS_sync:
	case L_SYS_syncfs:
		ret = bsd_neg_to_linux(dfly_syscall0(DFLY_SYS_sync));
		break;
	case L_SYS_mount:
	case L_SYS_umount2:
		ret = -L_EPERM;
		break;
	case L_SYS_getpgid:
		ret = bsd_neg_to_linux(dfly_syscall1(DFLY_SYS_getpgid, uf->rdi));
		break;
	case L_SYS_getppid:
		ret = dfly_syscall0(DFLY_SYS_getppid);
		break;
	case L_SYS_getpgrp:
		ret = dfly_syscall0(DFLY_SYS_getpgrp);
		break;
	case L_SYS_getsid:
		ret = bsd_neg_to_linux(dfly_syscall1(DFLY_SYS_getsid, uf->rdi));
		break;
	case L_SYS_sigaltstack:
		ret = handle_sigaltstack(uf, uf->rdi, uf->rsi);
		break;
	case L_SYS_statfs:
		ret = handle_statfs(uf->rdi, uf->rsi);
		break;
	case L_SYS_fstatfs:
		ret = handle_fstatfs(uf->rdi, uf->rsi);
		break;
	case L_SYS_prctl:
		ret = handle_prctl(uf->rdi, uf->rsi, uf->rdx, uf->r10, uf->r8);
		break;
	case L_SYS_arch_prctl:
		ret = handle_arch_prctl(uf->rdi, uf->rsi);
		break;
	case L_SYS_setrlimit:
		if (uf->rsi == 0)
			ret = -L_EFAULT;
		else
			ret = handle_prlimit64(0, uf->rdi, uf->rsi, 0);
		break;
	case L_SYS_gettid:
		ret = dfly_syscall0(DFLY_SYS_lwp_gettid);
		break;
	case L_SYS_tkill:
		ret = handle_tgkill(dfly_syscall0(DFLY_SYS_getpid),
		    (int64_t)(int32_t)uf->rdi, (int)uf->rsi);
		break;
	case L_SYS_time: {
		struct linux_timespec ts;
		int64_t r = dfly_syscall2(DFLY_SYS_clock_gettime, DFLY_CLOCK_REALTIME,
		    (uint64_t)(uintptr_t)&ts);
		if (r < 0) {
			ret = bsd_neg_to_linux(r);
		} else {
			if (uf->rdi != 0)
				*(int64_t *)(uintptr_t)uf->rdi = ts.tv_sec;
			ret = ts.tv_sec;
		}
		break;
	}
	case L_SYS_futex:
		ret = handle_futex(uf->rdi, uf->rsi, uf->rdx, uf->r10,
		    uf->r8, uf->r9);
		break;
	case L_SYS_sched_getparam: {
		if (uf->rsi == 0) {
			ret = -L_EINVAL;
		} else {
			*(int32_t *)(uintptr_t)uf->rsi = 0;
			ret = 0;
		}
		break;
	}
	case L_SYS_sched_getscheduler:
		ret = 0; /* SCHED_OTHER */
		break;
	case L_SYS_getpriority: {
		int64_t prio = 0;
		uint8_t err = 0;
		__asm__ __volatile__(
		    "syscall\n\t"
		    "setc %1"
		    : "=a"(prio), "=qm"(err)
		    : "a"((uint64_t)DFLY_SYS_getpriority), "D"(uf->rdi),
		      "S"(uf->rsi)
		    : "rcx", "r11", "memory");
		if (err)
			ret = bsd_neg_to_linux(-prio);
		else
			ret = 20 - prio;
		break;
	}
	case L_SYS_setpriority:
		ret = bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_setpriority,
		    uf->rdi, uf->rsi, uf->rdx));
		break;
	case L_SYS_mlock:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_mlock, uf->rdi, uf->rsi));
		break;
	case L_SYS_munlock:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_munlock, uf->rdi, uf->rsi));
		break;
	case L_SYS_mlockall:
		if (uf->rdi & ~(uint64_t)(L_MCL_CURRENT | L_MCL_FUTURE)) {
			ret = -L_EINVAL;
		} else {
			uint64_t dflags = 0;
			if (uf->rdi & L_MCL_CURRENT)
				dflags |= DFLY_MCL_CURRENT;
			if (uf->rdi & L_MCL_FUTURE)
				dflags |= DFLY_MCL_FUTURE;
			ret = bsd_neg_to_linux(
			    dfly_syscall1(DFLY_SYS_mlockall, dflags));
		}
		break;
	case L_SYS_munlockall:
		ret = bsd_neg_to_linux(dfly_syscall0(DFLY_SYS_munlockall));
		break;
	case L_SYS_sched_setaffinity:
		if (uf->rsi == 0)
			ret = -L_EINVAL;
		else if (uf->rdx == 0)
			ret = -L_EFAULT;
		else
			ret = 0;
		break;
	case L_SYS_sched_getaffinity: {
		if (uf->rdx == 0) {
			ret = -L_EFAULT;
		} else if (uf->rsi == 0) {
			ret = -L_EINVAL;
		} else {
			size_t sz = (size_t)uf->rsi;
			int32_t ncpu = 1;
			int mib[2] = { 6 /* CTL_HW */, 3 /* HW_NCPU */ };
			size_t mlen = sizeof(ncpu);
			if (dfly_syscall6(DFLY_SYS___sysctl,
			    (uint64_t)(uintptr_t)mib, 2,
			    (uint64_t)(uintptr_t)&ncpu,
			    (uint64_t)(uintptr_t)&mlen, 0, 0) != 0 || ncpu < 1)
				ncpu = 1;
			if (ncpu > 128)
				ncpu = 128;
			size_t maxbits = sz * 8U;
			if ((size_t)ncpu > maxbits)
				ncpu = (int32_t)maxbits;
			uint8_t *dst = (uint8_t *)(uintptr_t)uf->rdx;
			k_bzero(dst, sz);
			for (int32_t i = 0; i < ncpu; i++)
				dst[i >> 3] |= (uint8_t)(1U << (i & 7));
			ret = (sz >= 8) ? 8 : (int64_t)sz;
		}
		break;
	}
	case L_SYS_timer_create:
		ret = handle_timer_create(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_timer_settime:
		ret = handle_timer_settime((int32_t)uf->rdi, uf->rsi,
		    uf->rdx, uf->r10);
		break;
	case L_SYS_timer_gettime:
		ret = handle_timer_gettime((int32_t)uf->rdi, uf->rsi);
		break;
	case L_SYS_timer_getoverrun:
		ret = handle_timer_getoverrun((int32_t)uf->rdi);
		break;
	case L_SYS_timer_delete:
		ret = handle_timer_delete((int32_t)uf->rdi);
		break;
	case L_SYS_epoll_create:
		if ((int32_t)uf->rdi <= 0)
			ret = -L_EINVAL;
		else
			ret = bsd_neg_to_linux(dfly_syscall0(DFLY_SYS_kqueue));
		break;
	case L_SYS_getdents:
		ret = handle_getdents(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_getdents64:
		ret = handle_getdents64(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_set_tid_address:
		cur_htls()->clear_child_tid = uf->rdi;
		ret = dfly_syscall0(DFLY_SYS_lwp_gettid);
		break;
	case L_SYS_clock_gettime:
		ret = handle_clock_gettime(uf->rdi, uf->rsi);
		break;
	case L_SYS_clock_getres:
		ret = handle_clock_getres(uf->rdi, uf->rsi);
		break;
	case L_SYS_clock_nanosleep:
		ret = handle_clock_nanosleep(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_exit_group:
		if (g_trace_syscalls) {
			struct fmt_buf fb;
			fb.len = 0;
			fb_str(&fb, "[sud] sys=231(");
			fb_hex(&fb, uf->rdi);
			fb_str(&fb, ") -> exit\n");
			fb_flush(2, &fb);
		}
		dfly_syscall1(DFLY_SYS_exit, uf->rdi);
		break;
	case L_SYS_epoll_wait:
		ret = handle_epoll_wait(uf->rdi, uf->rsi, (int32_t)uf->rdx,
		    (int32_t)uf->r10);
		break;
	case L_SYS_epoll_pwait:
		if (uf->r8 != 0) {
			int32_t tms = (int32_t)uf->r10;
			struct linux_timespec ts;
			uint64_t tp = 0;
			if (tms >= 0) {
				ts.tv_sec = tms / 1000;
				ts.tv_nsec = (int64_t)(tms % 1000) * 1000000LL;
				tp = (uint64_t)(uintptr_t)&ts;
			}
			ret = handle_epoll_pwait2(uf->rdi, uf->rsi,
			    (int32_t)uf->rdx, tp, uf->r8, uf->r9);
		} else {
			ret = handle_epoll_wait(uf->rdi, uf->rsi,
			    (int32_t)uf->rdx, (int32_t)uf->r10);
		}
		break;
	case L_SYS_epoll_pwait2:
		ret = handle_epoll_pwait2(uf->rdi, uf->rsi, (int32_t)uf->rdx,
		    uf->r10, uf->r8, uf->r9);
		break;
	case L_SYS_epoll_ctl:
		ret = handle_epoll_ctl(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_waitid:
		ret = handle_waitid(uf->rdi, uf->rsi, uf->rdx, uf->r10,
		    uf->r8);
		break;
	case L_SYS_tgkill:
		ret = handle_tgkill((int64_t)(int32_t)uf->rdi,
		    (int64_t)(int32_t)uf->rsi, (int)uf->rdx);
		break;
	case L_SYS_openat:
		ret = handle_openat(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_mkdirat: {
		const char *mp = (const char *)(uintptr_t)uf->rsi;
		char rbuf[512];
		uint64_t ddfd = trans_dirfd((int64_t)uf->rdi);
		int rabs = 0;
		int rerr = resolve_guest_path((int64_t)uf->rdi, mp, rbuf,
		    sizeof(rbuf), RGP_WRITE | RGP_NOFOLLOW, &mp, &rabs);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		if (rabs)
			ddfd = DFLY_AT_FDCWD;
		ret = bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_mkdirat,
		    ddfd, (uint64_t)(uintptr_t)mp, uf->rdx));
		break;
	}
	case L_SYS_mknodat: {
		const char *mp = (const char *)(uintptr_t)uf->rsi;
		char rbuf[512];
		uint64_t ddfd = trans_dirfd((int64_t)uf->rdi);
		int rabs = 0;
		int rerr = resolve_guest_path((int64_t)uf->rdi, mp, rbuf,
		    sizeof(rbuf), RGP_WRITE | RGP_NOFOLLOW, &mp, &rabs);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		if (rabs)
			ddfd = DFLY_AT_FDCWD;
		ret = bsd_neg_to_linux(dfly_syscall4(DFLY_SYS_mknodat,
		    ddfd, (uint64_t)(uintptr_t)mp, uf->rdx, uf->r10));
		if (g_fake_root && ret == -L_EPERM)
			ret = fake_mknod_stub(ddfd, mp, uf->rdx);
		break;
	}
	case L_SYS_fchownat: {
		const char *cp = (const char *)(uintptr_t)uf->rsi;
		if (cp == NULL) {
			ret = -L_EFAULT;
			break;
		}
		if ((uf->r8 & L_AT_EMPTY_PATH) && cp[0] == 0) {
			ret = bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_fchown,
			    uf->rdi, uf->rdx, uf->r10));
			if (g_fake_root && ret == -L_EPERM)
				ret = 0;
			break;
		}
		uint64_t dflags = 0;
		int nofollow = (uf->r8 & L_AT_SYMLINK_NOFOLLOW) ? 1 : 0;
		if (nofollow)
			dflags |= DFLY_AT_SYMLINK_NOFOLLOW;
		char rbuf[512];
		uint64_t ddfd = trans_dirfd((int64_t)uf->rdi);
		int rabs = 0;
		int rerr = resolve_guest_path((int64_t)uf->rdi, cp, rbuf,
		    sizeof(rbuf), RGP_WRITE | (nofollow ? RGP_NOFOLLOW : 0),
		    &cp, &rabs);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		if (rabs)
			ddfd = DFLY_AT_FDCWD;
		ret = bsd_neg_to_linux(dfly_syscall5(DFLY_SYS_fchownat,
		    ddfd, (uint64_t)(uintptr_t)cp, uf->rdx, uf->r10, dflags));
		if (g_fake_root && ret == -L_EPERM)
			ret = 0;
		break;
	}
	case L_SYS_newfstatat:
		ret = handle_newfstatat(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_unlinkat: {
		uint64_t dflags = 0;
		if (uf->rdx & L_AT_REMOVEDIR)
			dflags |= DFLY_AT_REMOVEDIR;
		const char *up = (const char *)(uintptr_t)uf->rsi;
		char rbuf[512];
		uint64_t ddfd = trans_dirfd((int64_t)uf->rdi);
		int rabs = 0;
		int rerr = resolve_guest_path((int64_t)uf->rdi, up, rbuf,
		    sizeof(rbuf), RGP_WRITE | RGP_NOFOLLOW, &up, &rabs);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		if (rabs)
			ddfd = DFLY_AT_FDCWD;
		ret = bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_unlinkat,
		    ddfd, (uint64_t)(uintptr_t)up, dflags));
		if (ret == 0)
			tr_dircache_invalidate();
		break;
	}
	case L_SYS_renameat: {
		const char *op = (const char *)(uintptr_t)uf->rsi;
		const char *np = (const char *)(uintptr_t)uf->r10;
		char rb1[512], rb2[512];
		uint64_t d1 = trans_dirfd((int64_t)uf->rdi);
		uint64_t d2 = trans_dirfd((int64_t)uf->rdx);
		int a1 = 0, a2 = 0;
		int rerr = resolve_guest_path((int64_t)uf->rdi, op, rb1,
		    sizeof(rb1), RGP_WRITE | RGP_NOFOLLOW, &op, &a1);
		if (rerr == 0)
			rerr = resolve_guest_path((int64_t)uf->rdx, np, rb2,
			    sizeof(rb2), RGP_WRITE | RGP_NOFOLLOW, &np, &a2);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		if (a1) d1 = DFLY_AT_FDCWD;
		if (a2) d2 = DFLY_AT_FDCWD;
		ret = bsd_neg_to_linux(dfly_syscall4(DFLY_SYS_renameat,
		    d1, (uint64_t)(uintptr_t)op, d2, (uint64_t)(uintptr_t)np));
		if (ret == 0)
			tr_dircache_invalidate();
		break;
	}
	case L_SYS_linkat:
		if (uf->r8 & ~(uint64_t)L_AT_SYMLINK_FOLLOW) {
			ret = -L_EINVAL;
		} else {
			int follow = (uf->r8 & L_AT_SYMLINK_FOLLOW) ? 1 : 0;
			uint64_t dflags = follow ? DFLY_AT_SYMLINK_FOLLOW : 0;
			const char *op = (const char *)(uintptr_t)uf->rsi;
			const char *np = (const char *)(uintptr_t)uf->r10;
			char rb1[512], rb2[512];
			uint64_t d1 = trans_dirfd((int64_t)uf->rdi);
			uint64_t d2 = trans_dirfd((int64_t)uf->rdx);
			int a1 = 0, a2 = 0;
			int rerr = resolve_guest_path((int64_t)uf->rdi, op,
			    rb1, sizeof(rb1),
			    RGP_WRITE | (follow ? 0 : RGP_NOFOLLOW), &op, &a1);
			if (rerr == 0)
				rerr = resolve_guest_path((int64_t)uf->rdx, np,
				    rb2, sizeof(rb2), RGP_WRITE | RGP_NOFOLLOW,
				    &np, &a2);
			if (rerr < 0) {
				ret = rerr;
				break;
			}
			if (a1) d1 = DFLY_AT_FDCWD;
			if (a2) d2 = DFLY_AT_FDCWD;
			ret = bsd_neg_to_linux(dfly_syscall5(DFLY_SYS_linkat,
			    d1, (uint64_t)(uintptr_t)op, d2,
			    (uint64_t)(uintptr_t)np, dflags));
			if (ret == 0)
				tr_dircache_invalidate();
		}
		break;
	case L_SYS_symlinkat: {
		const char *np = (const char *)(uintptr_t)uf->rdx;
		char rbuf[512];
		uint64_t ddfd = trans_dirfd((int64_t)uf->rsi);
		int rabs = 0;
		int rerr = resolve_guest_path((int64_t)uf->rsi, np, rbuf,
		    sizeof(rbuf), RGP_WRITE | RGP_NOFOLLOW, &np, &rabs);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		if (rabs)
			ddfd = DFLY_AT_FDCWD;
		ret = bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_symlinkat,
		    uf->rdi, ddfd, (uint64_t)(uintptr_t)np));
		if (ret == 0)
			tr_dircache_invalidate();
		break;
	}
	case L_SYS_readlinkat:
		ret = handle_readlinkat(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_fchmodat:
		ret = handle_fchmodat2(uf->rdi, uf->rsi, uf->rdx, 0);
		break;
	case L_SYS_fchmodat2:
		ret = handle_fchmodat2(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_faccessat:
	case L_SYS_faccessat2: {
		uint64_t dflags = 0;
		int nofollow = (uf->r10 & L_AT_SYMLINK_NOFOLLOW) ? 1 : 0;
		if (uf->r10 & L_AT_EACCESS)
			dflags |= DFLY_AT_EACCESS;
		if (nofollow)
			dflags |= DFLY_AT_SYMLINK_NOFOLLOW;
		const char *ap = (const char *)(uintptr_t)uf->rsi;
		struct linux_stat vls;
		int vs = try_stat_proc_virtual(ap, &vls);
		if (vs < 0) { ret = vs; break; }
		if (vs > 0) {
			ret = ((uf->rdx & 2 /* W_OK */) &&
			    (vls.st_mode & 0222U) == 0) ? -L_EACCES : 0;
			break;
		}
		char rbuf[512];
		uint64_t ddfd = trans_dirfd((int64_t)uf->rdi);
		int rabs = 0;
		int rerr = resolve_guest_path((int64_t)uf->rdi, ap, rbuf,
		    sizeof(rbuf), RGP_READ | (nofollow ? RGP_NOFOLLOW : 0),
		    &ap, &rabs);
		if (rerr < 0) {
			ret = rerr;
			break;
		}
		if (rabs)
			ddfd = DFLY_AT_FDCWD;
		ret = bsd_neg_to_linux(dfly_syscall4(DFLY_SYS_faccessat,
		    ddfd, (uint64_t)(uintptr_t)ap, uf->rdx, dflags));
		break;
	}
	case L_SYS_set_robust_list:
		ret = 0;
		break;
	case L_SYS_get_robust_list:
		if ((int32_t)uf->rdi != 0 &&
		    (int64_t)(int32_t)uf->rdi != dfly_syscall0(DFLY_SYS_getpid)) {
			ret = -L_ESRCH;
		} else if (uf->rsi == 0 || uf->rdx == 0) {
			ret = -L_EFAULT;
		} else {
			*(uint64_t *)(uintptr_t)uf->rsi = 0;
			*(uint64_t *)(uintptr_t)uf->rdx = 0;
			ret = 0;
		}
		break;
	case L_SYS_splice:
		ret = handle_copy_file_range((int64_t)uf->rdi, uf->rsi,
		    (int64_t)uf->rdx, uf->r10, uf->r8, 0);
		break;
	case L_SYS_sync_file_range: {
		int64_t r = bsd_neg_to_linux(
		    dfly_syscall1(DFLY_SYS_fdatasync, uf->rdi));
		ret = (r == -L_EINVAL) ? 0 : r;
		break;
	}
	case L_SYS_epoll_create1: {
		if (uf->rdi & ~L_EPOLL_CLOEXEC) {
			ret = -L_EINVAL;
		} else {
			int64_t kq = dfly_syscall0(DFLY_SYS_kqueue);
			if (kq >= 0 && (uf->rdi & L_EPOLL_CLOEXEC)) {
				dfly_syscall3(DFLY_SYS_fcntl, (uint64_t)kq,
				    DFLY_F_SETFD, 1);
			}
			ret = bsd_neg_to_linux(kq);
		}
		break;
	}
	case L_SYS_dup3:
		if ((int32_t)uf->rdi == (int32_t)uf->rsi) {
			ret = -L_EINVAL;
		} else if (uf->rdx == 0) {
			ret = bsd_neg_to_linux(
			    dfly_syscall2(DFLY_SYS_dup2, uf->rdi, uf->rsi));
		} else if (uf->rdx == L_O_CLOEXEC) {
			ret = bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_fcntl,
			    uf->rdi, DFLY_F_DUP2FD_CLOEXEC, uf->rsi));
		} else {
			ret = -L_EINVAL;
		}
		break;
	case L_SYS_pipe2: {
		if (uf->rdi == 0) {
			ret = -L_EFAULT;
		} else if (uf->rsi & ~(uint64_t)(L_O_CLOEXEC | L_O_NONBLOCK)) {
			ret = -L_EINVAL;
		} else {
			int fds[2];
			int64_t r = dfly_pipe2(fds,
			    linux_oflags_to_dfly(uf->rsi));
			if (r == 0) {
				k_memcpy((void *)(uintptr_t)uf->rdi, fds,
				    sizeof(fds));
				ret = 0;
			} else {
				ret = bsd_neg_to_linux(r);
			}
		}
		break;
	}
	case L_SYS_prlimit64:
		ret = handle_prlimit64(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_sendmmsg:
		ret = handle_sendmmsg(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_recvmmsg:
		ret = handle_recvmmsg(uf->rdi, uf->rsi, uf->rdx, uf->r10,
		    uf->r8);
		break;
	case L_SYS_getrandom:
		ret = bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_getrandom, uf->rdi, uf->rsi, uf->rdx));
		break;
	case L_SYS_pselect6:
		ret = handle_pselect6(uf->rdi, uf->rsi, uf->rdx, uf->r10,
		    uf->r8, uf->r9);
		break;
	case L_SYS_ppoll:
		ret = handle_ppoll(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_eventfd:
		ret = handle_eventfd2(uf->rdi, 0);
		break;
	case L_SYS_inotify_init:
		ret = handle_inotify_init1(0);
		break;
	case L_SYS_inotify_add_watch:
		ret = handle_inotify_add_watch(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_inotify_rm_watch:
		ret = handle_inotify_rm_watch(uf->rdi, uf->rsi);
		break;
	case L_SYS_timerfd_create:
		ret = handle_timerfd_create(uf->rdi, uf->rsi);
		break;
	case L_SYS_timerfd_settime:
		ret = handle_timerfd_settime(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_timerfd_gettime:
		ret = handle_timerfd_gettime(uf->rdi, uf->rsi);
		break;
	case L_SYS_signalfd:
		ret = handle_signalfd4(uf->rdi, uf->rsi, uf->rdx, 0);
		break;
	case L_SYS_signalfd4:
		ret = handle_signalfd4(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_accept4:
		ret = handle_accept4(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_inotify_init1:
		ret = handle_inotify_init1(uf->rdi);
		break;
	case L_SYS_eventfd2:
		ret = handle_eventfd2(uf->rdi, uf->rsi);
		break;
	case L_SYS_getcpu:
		if (uf->rdi != 0)
			*(uint32_t *)(uintptr_t)uf->rdi = 0;
		if (uf->rsi != 0)
			*(uint32_t *)(uintptr_t)uf->rsi = 0;
		ret = 0;
		break;
	case L_SYS_utimensat:
		ret = handle_utimensat(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_fallocate:
		if (uf->rsi != 0)
			ret = -L_EOPNOTSUPP;
		else
			ret = bsd_neg_to_linux(dfly_syscall3(
			    DFLY_SYS_posix_fallocate, uf->rdi, uf->rdx,
			    uf->r10));
		break;
	case L_SYS_execveat: {
		const char *ep = (const char *)(uintptr_t)uf->rsi;
		if (ep == NULL) {
			ret = -L_EFAULT;
		} else if ((int32_t)uf->rdi == L_AT_FDCWD || ep[0] == '/') {
			ret = handle_execve(uf->rsi, uf->rdx, uf->r10);
		} else {
			ret = -L_ENOSYS;
		}
		break;
	}
	case L_SYS_renameat2:
		if (uf->r8 != 0) {
			ret = -L_EINVAL;
		} else {
			const char *op = (const char *)(uintptr_t)uf->rsi;
			const char *np = (const char *)(uintptr_t)uf->r10;
			char rb1[512], rb2[512];
			uint64_t d1 = trans_dirfd((int64_t)uf->rdi);
			uint64_t d2 = trans_dirfd((int64_t)uf->rdx);
			int a1 = 0, a2 = 0;
			int rerr = resolve_guest_path((int64_t)uf->rdi, op,
			    rb1, sizeof(rb1), RGP_WRITE | RGP_NOFOLLOW,
			    &op, &a1);
			if (rerr == 0)
				rerr = resolve_guest_path((int64_t)uf->rdx, np,
				    rb2, sizeof(rb2), RGP_WRITE | RGP_NOFOLLOW,
				    &np, &a2);
			if (rerr < 0) {
				ret = rerr;
				break;
			}
			if (a1) d1 = DFLY_AT_FDCWD;
			if (a2) d2 = DFLY_AT_FDCWD;
			ret = bsd_neg_to_linux(dfly_syscall4(DFLY_SYS_renameat,
			    d1, (uint64_t)(uintptr_t)op, d2,
			    (uint64_t)(uintptr_t)np));
			if (ret == 0)
				tr_dircache_invalidate();
		}
		break;
	case L_SYS_preadv:
		ret = handle_preadv(uf->rdi, uf->rsi, (int64_t)uf->rdx,
		    (int64_t)uf->r10);
		break;
	case L_SYS_pwritev:
		ret = handle_pwritev(uf->rdi, uf->rsi, (int64_t)uf->rdx,
		    (int64_t)uf->r10);
		break;
	case L_SYS_preadv2:
		ret = handle_preadv2(uf->rdi, uf->rsi, (int64_t)uf->rdx,
		    (int64_t)uf->r10, uf->r9);
		break;
	case L_SYS_pwritev2:
		ret = handle_pwritev2(uf->rdi, uf->rsi, (int64_t)uf->rdx,
		    (int64_t)uf->r10, uf->r9);
		break;
	case L_SYS_openat2:
		ret = handle_openat2(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_memfd_create:
		ret = handle_memfd_create(uf->rdi, uf->rsi);
		break;
	case L_SYS_copy_file_range:
		ret = handle_copy_file_range((int64_t)uf->rdi, uf->rsi,
		    (int64_t)uf->rdx, uf->r10, uf->r8, uf->r9);
		break;
	case L_SYS_close_range:
		ret = handle_close_range((uint32_t)uf->rdi,
		    (uint32_t)uf->rsi, (uint32_t)uf->rdx);
		break;
	case L_SYS_membarrier:
		if ((int32_t)uf->rdi == 0)
			ret = 0x1f;
		else {
			__sync_synchronize();
			ret = 0;
		}
		break;
	case L_SYS_shmget:
		ret = handle_shmget(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_shmat:
		ret = handle_shmat(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_shmctl:
		ret = handle_shmctl(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_shmdt:
		ret = handle_shmdt(uf->rdi);
		break;
	case L_SYS_semget:
		ret = handle_semget(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_semop:
		ret = handle_semop(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_semtimedop:
		ret = handle_semtimedop(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_semctl:
		ret = handle_semctl(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_msgget:
		ret = handle_msgget(uf->rdi, uf->rsi);
		break;
	case L_SYS_msgsnd:
		ret = handle_msgsnd(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_msgrcv:
		ret = handle_msgrcv(uf->rdi, uf->rsi, uf->rdx, uf->r10,
		    uf->r8);
		break;
	case L_SYS_msgctl:
		ret = handle_msgctl(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_statx:
		ret = handle_statx(uf->rdi, uf->rsi, uf->rdx, uf->r10, uf->r8);
		break;
	case 99: /* sysinfo */
		ret = handle_sysinfo(uf->rdi);
		break;
	case 188: case 189: case 190: case 191:
	case 192: case 193: case 194: case 195:
	case 196: case 197: case 198: case 199: /* xattr family */
	case 463: case 464: case 465: case 466: /* *xattrat (6.13+) */
		ret = -L_EOPNOTSUPP;
		break;
	case 221: /* fadvise64 */
		ret = 0;
		break;
	/*
	 * Linux 6.18 LTS privileged kernel/admin/hardware syscalls:
	 * explicitly denied with -EPERM (mount/umount2 handled above).
	 */
	case 103: /* syslog */
	case 153: /* vhangup */
	case 155: /* pivot_root */
	case 159: /* adjtimex */
	case 163: /* acct */
	case 164: /* settimeofday */
	case 167: /* swapon */
	case 168: /* swapoff */
	case 169: /* reboot */
	case 170: /* sethostname */
	case 171: /* setdomainname */
	case 172: /* iopl */
	case 173: /* ioperm */
	case 175: /* init_module */
	case 176: /* delete_module */
	case 179: /* quotactl */
	case 227: /* clock_settime */
	case 246: /* kexec_load */
	case 298: /* perf_event_open */
	case 305: /* clock_adjtime */
	case 313: /* finit_module */
	case 320: /* kexec_file_load */
	case 443: /* quotactl_fd */
		ret = -L_EPERM;
		break;
	/*
	 * Linux 6.18 LTS optional subsystems with safe userland fallbacks
	 * and obsolete historical syscalls: explicitly return -ENOSYS silently
	 * while leaving unknown/future numbers to log UNIMPLEMENTED.
	 */
	case 101: /* ptrace */
	case 134: /* uselib */
	case 136: /* ustat */
	case 139: /* sysfs */
	case 154: /* modify_ldt */
	case 156: /* _sysctl */
	case 174: /* create_module */
	case 177: /* get_kernel_syms */
	case 178: /* query_module */
	case 180: /* nfsservctl */
	case 181: /* getpmsg */
	case 182: /* putpmsg */
	case 183: /* afs_syscall */
	case 184: /* tuxcall */
	case 185: /* security */
	case 205: /* set_thread_area */
	case 206: /* io_setup */
	case 207: /* io_destroy */
	case 208: /* io_getevents */
	case 209: /* io_submit */
	case 210: /* io_cancel */
	case 211: /* get_thread_area */
	case 212: /* lookup_dcookie */
	case 214: /* epoll_ctl_old */
	case 215: /* epoll_wait_old */
	case 216: /* remap_file_pages */
	case 219: /* restart_syscall */
	case 236: /* vserver */
	case 237: /* mbind */
	case 238: /* set_mempolicy */
	case 239: /* get_mempolicy */
	case 248: /* add_key */
	case 249: /* request_key */
	case 250: /* keyctl */
	case 251: /* ioprio_set */
	case 252: /* ioprio_get */
	case 256: /* migrate_pages */
	case 272: /* unshare */
	case 276: /* tee */
	case 278: /* vmsplice */
	case 279: /* move_pages */
	case 300: /* fanotify_init */
	case 301: /* fanotify_mark */
	case 303: /* name_to_handle_at */
	case 304: /* open_by_handle_at */
	case 308: /* setns */
	case 310: /* process_vm_readv */
	case 311: /* process_vm_writev */
	case 312: /* kcmp */
		ret = handle_kcmp(uf->rdi, uf->rsi, uf->rdx, uf->r10, uf->r8);
		break;
	case 314: /* sched_setattr */
	case 315: /* sched_getattr */
	case 317: /* seccomp */
	case 321: /* bpf */
	case 323: /* userfaultfd */
	case 329: /* pkey_mprotect */
	case 330: /* pkey_alloc */
	case 331: /* pkey_free */
	case 333: /* io_pgetevents */
	case L_SYS_rseq: /* 334: rseq */
	case 425: /* io_uring_setup */
	case 426: /* io_uring_enter */
	case 427: /* io_uring_register */
	case 428: /* open_tree */
	case 429: /* move_mount */
	case 430: /* fsopen */
	case 431: /* fsconfig */
	case 432: /* fsmount */
	case 433: /* fspick */
	case 438: /* pidfd_getfd */
	case 440: /* process_madvise */
	case 442: /* mount_setattr */
	case 444: /* landlock_create_ruleset */
	case 445: /* landlock_add_rule */
	case 446: /* landlock_restrict_self */
	case 447: /* memfd_secret */
	case 448: /* process_mrelease */
	case 449: /* futex_waitv */
	case 450: /* set_mempolicy_home_node */
	case 451: /* cachestat */
	case 453: /* map_shadow_stack */
	case 454: /* futex_wake */
	case 455: /* futex_wait */
	case 456: /* futex_requeue */
	case 457: /* statmount */
	case 458: /* listmount */
	case 459: /* lsm_get_self_attr */
	case 460: /* lsm_set_self_attr */
	case 461: /* lsm_list_modules */
	case 462: /* mseal */
	case 467: /* open_tree_attr */
	case 468: /* file_getattr */
	case 469: /* file_setattr */
		ret = -L_ENOSYS;
		break;
	default:
		unimpl = 1;
		ret = -L_ENOSYS;
		break;
	}

	if (unimpl) {
		struct fmt_buf fb;
		fb.len = 0;
		fb_str(&fb, "[sud] UNIMPLEMENTED sys=");
		fb_u64(&fb, nr);
		fb_str(&fb, " rdi=");
		fb_hex(&fb, uf->rdi);
		fb_str(&fb, " rsi=");
		fb_hex(&fb, uf->rsi);
		fb_str(&fb, " rdx=");
		fb_hex(&fb, uf->rdx);
		fb_str(&fb, " r10=");
		fb_hex(&fb, uf->r10);
		fb_ch(&fb, '\n');
		fb_flush(2, &fb);
	} else if (g_trace_syscalls) {
		struct fmt_buf fb;
		fb.len = 0;
		fb_str(&fb, "[sud] sys=");
		fb_u64(&fb, nr);
		fb_ch(&fb, '(');
		fb_hex(&fb, uf->rdi);
		fb_ch(&fb, ',');
		fb_hex(&fb, uf->rsi);
		fb_ch(&fb, ',');
		fb_hex(&fb, uf->rdx);
		fb_str(&fb, ") -> ");
		if (ret >= 0 && nr == L_SYS_mmap)
			fb_hex(&fb, (uint64_t)ret);
		else
			fb_i64(&fb, ret);
		fb_ch(&fb, '\n');
		fb_flush(2, &fb);
	}

	if (!skip_rax_write)
		uf->rax = (uint64_t)ret;
	deliver_deferred_signal(uf);
}
