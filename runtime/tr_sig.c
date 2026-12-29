#include "translator.h"

static struct linux_sigaction g_sigactions[65];

static inline uint8_t gs_read_u8_8(void)
{
	uint8_t v;
	__asm__ __volatile__("movb %%gs:8, %0" : "=q"(v));
	return v;
}

static inline void gs_write_u8_8(uint8_t v)
{
	__asm__ __volatile__("movb %0, %%gs:8" : : "q"(v) : "memory");
}

static inline uint64_t gs_read_u64(uint32_t off)
{
	uint64_t v = 0;
	if (off == 40)
		__asm__ __volatile__("movq %%gs:40, %0" : "=r"(v));
	else if (off == 48)
		__asm__ __volatile__("movq %%gs:48, %0" : "=r"(v));
	else if (off == 56)
		__asm__ __volatile__("movq %%gs:56, %0" : "=r"(v));
	return v;
}

static inline void gs_write_u64(uint32_t off, uint64_t v)
{
	if (off == 40)
		__asm__ __volatile__("movq %0, %%gs:40" : : "r"(v) : "memory");
	else if (off == 48)
		__asm__ __volatile__("movq %0, %%gs:48" : : "r"(v) : "memory");
	else if (off == 56)
		__asm__ __volatile__("movq %0, %%gs:56" : : "r"(v) : "memory");
}

static inline int32_t gs_read_i32_64(void)
{
	int32_t v;
	__asm__ __volatile__("movl %%gs:64, %0" : "=r"(v));
	return v;
}

static inline void gs_write_i32_64(int32_t v)
{
	__asm__ __volatile__("movl %0, %%gs:64" : : "r"(v) : "memory");
}

static inline void gs_or_pending(uint64_t bit)
{
	__asm__ __volatile__("lock orq %0, %%gs:40" : : "r"(bit) : "cc", "memory");
}

static inline uint64_t gs_xchg_pending(uint64_t val)
{
	__asm__ __volatile__("xchgq %0, %%gs:40" : "+r"(val) : : "memory");
	return val;
}

void
linux_sigset_to_dfly(uint64_t lmask, struct dfly_sigset *dmask)
{
	k_bzero(dmask, sizeof(*dmask));
	for (int lsig = 1; lsig <= 31; lsig++) {
		if (lmask & (1ULL << (lsig - 1))) {
			int dsig = linux_sig_to_dfly(lsig);
			if (dsig >= 1 && dsig <= 31)
				dmask->bits[0] |= (1U << (dsig - 1));
		}
	}
}

uint64_t
dfly_sigset_to_linux(const struct dfly_sigset *dmask)
{
	uint64_t lmask = 0;
	for (int dsig = 1; dsig <= 31; dsig++) {
		if (dmask->bits[0] & (1U << (dsig - 1))) {
			int lsig = dfly_sig_to_linux(dsig);
			if (lsig >= 1 && lsig <= 64)
				lmask |= (1ULL << (lsig - 1));
		}
	}
	return lmask;
}

static uint64_t
choose_guest_sigstack(uint64_t cur_rsp, const struct linux_sigaction *act)
{
	uint64_t ss_sp = gs_read_u64(48);
	uint64_t ss_sz = gs_read_u64(56);
	int32_t ss_fl = gs_read_i32_64();
	if ((act->sa_flags & L_SA_ONSTACK) && !(ss_fl & L_SS_DISABLE) && ss_sz > 0) {
		if (cur_rsp < ss_sp || cur_rsp >= ss_sp + ss_sz)
			return ss_sp + ss_sz;
	}
	return cur_rsp - 128ULL;
}

static void
fill_linux_siginfo(int lsig, const struct dfly_siginfo *dsi, struct linux_siginfo *lsi)
{
	k_bzero(lsi, sizeof(*lsi));
	lsi->si_signo = lsig;
	if (dsi != NULL) {
		lsi->si_errno = dsi->si_errno;
		lsi->si_code = dsi->si_code;
		if (lsig == 4 || lsig == 5 || lsig == 7 || lsig == 8 || lsig == 11) {
			uint64_t addr = (uint64_t)(uintptr_t)dsi->si_addr;
			k_memcpy(lsi->data, &addr, 8);
		} else {
			k_memcpy(lsi->data, &dsi->si_pid, 4);
			k_memcpy(lsi->data + 4, &dsi->si_uid, 4);
		}
	}
}

static void
sud_signal_trampoline(int dsig, struct dfly_siginfo *dsi, struct dfly_ucontext *duc)
{
	int lsig = dfly_sig_to_linux(dsig);
	if (lsig < 1 || lsig > 64)
		return;

	struct linux_sigaction act;
	k_memcpy(&act, &g_sigactions[lsig], sizeof(act));
	if (act.sa_handler <= 1ULL)
		return;

	uint8_t in_tr = gs_read_u8_8();
	if (in_tr != 0 ||
	    (g_excl_hi > g_excl_lo && duc->mc_rip >= g_excl_lo && duc->mc_rip < g_excl_hi)) {
		if (g_trace_syscalls) {
			struct fmt_buf fb;
			fb.len = 0;
			fb_str(&fb, "[sud-sig] tramp dsig=");
			fb_i64(&fb, dsig);
			fb_str(&fb, " lsig=");
			fb_i64(&fb, lsig);
			fb_str(&fb, " in_tr=1 rip=");
			fb_hex(&fb, duc->mc_rip);
			fb_str(&fb, " rsp=");
			fb_hex(&fb, duc->mc_rsp);
			fb_str(&fb, " -> h=");
			fb_hex(&fb, act.sa_handler);
			fb_str(&fb, " f=0\n");
			fb_flush(2, &fb);
		}
		gs_or_pending(1ULL << (lsig - 1));
		return;
	}

	if (act.sa_flags & L_SA_RESETHAND)
		g_sigactions[lsig].sa_handler = 0;

	uint64_t top = choose_guest_sigstack(duc->mc_rsp, &act);
	uint64_t faddr = (top - sizeof(struct linux_rt_sigframe)) & ~15ULL;
	faddr -= 8ULL;
	struct linux_rt_sigframe *frame = (struct linux_rt_sigframe *)(uintptr_t)faddr;
	k_bzero(frame, sizeof(*frame));

	frame->pretcode = act.sa_restorer;
	fill_linux_siginfo(lsig, dsi, &frame->info);

	frame->uc.uc_flags = 0;
	frame->uc.uc_link = 0;
	frame->uc.uc_stack.ss_sp = gs_read_u64(48);
	frame->uc.uc_stack.ss_size = gs_read_u64(56);
	frame->uc.uc_stack.ss_flags = gs_read_i32_64();
	frame->uc.uc_sigmask = dfly_sigset_to_linux(&duc->uc_sigmask);

	struct linux_sigcontext *sc = &frame->uc.uc_mcontext;
	sc->r8 = duc->mc_r8;   sc->r9 = duc->mc_r9;
	sc->r10 = duc->mc_r10; sc->r11 = duc->mc_r11;
	sc->r12 = duc->mc_r12; sc->r13 = duc->mc_r13;
	sc->r14 = duc->mc_r14; sc->r15 = duc->mc_r15;
	sc->rdi = duc->mc_rdi; sc->rsi = duc->mc_rsi;
	sc->rbp = duc->mc_rbp; sc->rbx = duc->mc_rbx;
	sc->rdx = duc->mc_rdx; sc->rax = duc->mc_rax;
	sc->rcx = duc->mc_rcx; sc->rsp = duc->mc_rsp;
	sc->rip = duc->mc_rip; sc->eflags = duc->mc_rflags;
	sc->cs = (uint16_t)duc->mc_cs;
	sc->ss = (uint16_t)duc->mc_ss;
	sc->err = duc->mc_err;
	sc->trapno = duc->mc_trapno;
	sc->cr2 = duc->mc_addr;
	sc->oldmask = frame->uc.uc_sigmask;
	sc->fpstate = (uint64_t)(uintptr_t)frame->fpstate;

	frame->magic = MAGIC_SUD_DUC;
	k_memcpy(&frame->orig_duc, duc, sizeof(*duc));

	if (g_trace_syscalls) {
		struct fmt_buf fb;
		fb.len = 0;
		fb_str(&fb, "[sud-sig] tramp dsig=");
		fb_i64(&fb, dsig);
		fb_str(&fb, " lsig=");
		fb_i64(&fb, lsig);
		fb_str(&fb, " in_tr=0 rip=");
		fb_hex(&fb, duc->mc_rip);
		fb_str(&fb, " rsp=");
		fb_hex(&fb, duc->mc_rsp);
		fb_str(&fb, " -> h=");
		fb_hex(&fb, act.sa_handler);
		fb_str(&fb, " f=");
		fb_hex(&fb, faddr);
		fb_ch(&fb, '\n');
		fb_flush(2, &fb);
	}

	duc->mc_rip = act.sa_handler;
	duc->mc_rsp = faddr;
	duc->mc_rdi = (uint64_t)lsig;
	duc->mc_rsi = (uint64_t)(uintptr_t)&frame->info;
	duc->mc_rdx = (uint64_t)(uintptr_t)&frame->uc;

	struct dfly_sigset addm;
	uint64_t block_l = act.sa_mask;
	if (!(act.sa_flags & L_SA_NODEFER) && lsig <= 64)
		block_l |= (1ULL << (lsig - 1));
	linux_sigset_to_dfly(block_l, &addm);
	duc->uc_sigmask.bits[0] |= addm.bits[0];
}

void
deliver_deferred_signal(struct sud_uframe *uf)
{
	uint64_t pend = gs_xchg_pending(0);
	if (pend == 0)
		return;
	int lsig = 1;
	while (lsig <= 64 && !(pend & (1ULL << (lsig - 1))))
		lsig++;
	if (lsig > 64)
		return;
	uint64_t rem = pend & ~(1ULL << (lsig - 1));
	if (rem != 0)
		gs_or_pending(rem);

	struct linux_sigaction act;
	k_memcpy(&act, &g_sigactions[lsig], sizeof(act));
	if (act.sa_handler <= 1ULL)
		return;
	if (act.sa_flags & L_SA_RESETHAND)
		g_sigactions[lsig].sa_handler = 0;

	struct dfly_sigset curmask, newmask;
	k_bzero(&curmask, sizeof(curmask));
	dfly_syscall3(DFLY_SYS_sigprocmask, DFLY_SIG_BLOCK, 0,
	    (uint64_t)(uintptr_t)&curmask);

	uint64_t block_l = act.sa_mask;
	if (!(act.sa_flags & L_SA_NODEFER))
		block_l |= (1ULL << (lsig - 1));
	linux_sigset_to_dfly(block_l, &newmask);
	dfly_syscall3(DFLY_SYS_sigprocmask, DFLY_SIG_BLOCK,
	    (uint64_t)(uintptr_t)&newmask, 0);

	uint64_t top = choose_guest_sigstack(uf->rsp, &act);
	uint64_t faddr = (top - sizeof(struct linux_rt_sigframe)) & ~15ULL;
	faddr -= 8ULL;
	struct linux_rt_sigframe *frame = (struct linux_rt_sigframe *)(uintptr_t)faddr;
	k_bzero(frame, sizeof(*frame));

	frame->pretcode = act.sa_restorer;
	fill_linux_siginfo(lsig, NULL, &frame->info);
	frame->uc.uc_stack.ss_sp = gs_read_u64(48);
	frame->uc.uc_stack.ss_size = gs_read_u64(56);
	frame->uc.uc_stack.ss_flags = gs_read_i32_64();
	frame->uc.uc_sigmask = dfly_sigset_to_linux(&curmask);

	struct linux_sigcontext *sc = &frame->uc.uc_mcontext;
	sc->r8 = uf->r8;   sc->r9 = uf->r9;
	sc->r10 = uf->r10; sc->r12 = uf->r12;
	sc->r13 = uf->r13; sc->r14 = uf->r14; sc->r15 = uf->r15;
	sc->rdi = uf->rdi; sc->rsi = uf->rsi;
	sc->rbp = uf->rbp; sc->rbx = uf->rbx;
	sc->rdx = uf->rdx; sc->rax = uf->rax;
	sc->rsp = uf->rsp; sc->rip = uf->rip;
	sc->eflags = uf->rflags;
	sc->oldmask = frame->uc.uc_sigmask;
	sc->fpstate = (uint64_t)(uintptr_t)frame->fpstate;

	frame->magic = MAGIC_SUD_UF;
	k_memcpy(&frame->orig_uf, uf, sizeof(*uf));

	if (g_trace_syscalls) {
		struct fmt_buf fb;
		fb.len = 0;
		fb_str(&fb, "[sud-sig] defer lsig=");
		fb_i64(&fb, lsig);
		fb_str(&fb, " rip=");
		fb_hex(&fb, uf->rip);
		fb_str(&fb, " rsp=");
		fb_hex(&fb, uf->rsp);
		fb_str(&fb, " -> h=");
		fb_hex(&fb, act.sa_handler);
		fb_str(&fb, " f=");
		fb_hex(&fb, faddr);
		fb_ch(&fb, '\n');
		fb_flush(2, &fb);
	}

	uf->rip = act.sa_handler;
	uf->rsp = faddr;
	uf->rdi = (uint64_t)lsig;
	uf->rsi = (uint64_t)(uintptr_t)&frame->info;
	uf->rdx = (uint64_t)(uintptr_t)&frame->uc;
}

int
deliver_sud_sigsys(struct sud_uframe *uf)
{
	struct linux_sigaction act;
	k_memcpy(&act, &g_sigactions[L_SIGSYS], sizeof(act));
	if (act.sa_handler <= 1ULL) {
		int64_t pid = dfly_syscall0(DFLY_SYS_getpid);
		dfly_syscall2(DFLY_SYS_kill, (uint64_t)pid, 12 /* SIGSYS */);
		return 1;
	}
	if (act.sa_flags & L_SA_RESETHAND)
		g_sigactions[L_SIGSYS].sa_handler = 0;

	struct dfly_sigset curmask, newmask;
	k_bzero(&curmask, sizeof(curmask));
	dfly_syscall3(DFLY_SYS_sigprocmask, DFLY_SIG_BLOCK, 0,
	    (uint64_t)(uintptr_t)&curmask);

	uint64_t block_l = act.sa_mask;
	if (!(act.sa_flags & L_SA_NODEFER))
		block_l |= (1ULL << (L_SIGSYS - 1));
	linux_sigset_to_dfly(block_l, &newmask);
	dfly_syscall3(DFLY_SYS_sigprocmask, DFLY_SIG_BLOCK,
	    (uint64_t)(uintptr_t)&newmask, 0);

	uint64_t top = choose_guest_sigstack(uf->rsp, &act);
	uint64_t faddr = (top - sizeof(struct linux_rt_sigframe)) & ~15ULL;
	faddr -= 8ULL;
	struct linux_rt_sigframe *frame =
	    (struct linux_rt_sigframe *)(uintptr_t)faddr;
	k_bzero(frame, sizeof(*frame));

	frame->pretcode = act.sa_restorer;
	frame->info.si_signo = L_SIGSYS;
	frame->info.si_errno = 0;
	frame->info.si_code = L_SYS_USER_DISPATCH;
	uint64_t call_addr = uf->rip;
	int32_t sys_nr = (int32_t)uf->rax;
	uint32_t arch = L_AUDIT_ARCH_X86_64;
	k_memcpy(frame->info.data + 0, &call_addr, 8);
	k_memcpy(frame->info.data + 8, &sys_nr, 4);
	k_memcpy(frame->info.data + 12, &arch, 4);

	frame->uc.uc_stack.ss_sp = gs_read_u64(48);
	frame->uc.uc_stack.ss_size = gs_read_u64(56);
	frame->uc.uc_stack.ss_flags = gs_read_i32_64();
	frame->uc.uc_sigmask = dfly_sigset_to_linux(&curmask);

	struct linux_sigcontext *sc = &frame->uc.uc_mcontext;
	sc->r8 = uf->r8;     sc->r9 = uf->r9;
	sc->r10 = uf->r10;   sc->r11 = uf->rflags;
	sc->r12 = uf->r12;   sc->r13 = uf->r13;
	sc->r14 = uf->r14;   sc->r15 = uf->r15;
	sc->rdi = uf->rdi;   sc->rsi = uf->rsi;
	sc->rbp = uf->rbp;   sc->rbx = uf->rbx;
	sc->rdx = uf->rdx;   sc->rax = uf->rax;
	sc->rcx = uf->rip;   sc->rsp = uf->rsp;
	sc->rip = uf->rip;   sc->eflags = uf->rflags;
	sc->oldmask = frame->uc.uc_sigmask;
	sc->fpstate = (uint64_t)(uintptr_t)frame->fpstate;

	frame->magic = MAGIC_SUD_UF;
	k_memcpy(&frame->orig_uf, uf, sizeof(*uf));

	uf->rip = act.sa_handler;
	uf->rsp = faddr;
	uf->rdi = L_SIGSYS;
	uf->rsi = (uint64_t)(uintptr_t)&frame->info;
	uf->rdx = (uint64_t)(uintptr_t)&frame->uc;
	return 1;
}

int64_t
handle_rt_sigaction(uint64_t lsig, uint64_t act_ptr, uint64_t oldact_ptr,
    uint64_t sigsetsize)
{
	if (sigsetsize != 8)
		return -L_EINVAL;
	if (lsig < 1 || lsig > 64)
		return -L_EINVAL;
	if ((lsig == 9 || lsig == 19) && act_ptr != 0)
		return -L_EINVAL;

	if (oldact_ptr != 0) {
		k_memcpy((void *)(uintptr_t)oldact_ptr,
		    &g_sigactions[lsig], sizeof(struct linux_sigaction));
	}
	if (act_ptr != 0) {
		struct linux_sigaction lact;
		k_memcpy(&lact, (const void *)(uintptr_t)act_ptr, sizeof(lact));
		k_memcpy(&g_sigactions[lsig], &lact, sizeof(lact));

		if (lsig <= 31) {
			int dsig = linux_sig_to_dfly((int)lsig);
			if (dsig >= 1 && dsig <= 31 && dsig != 9 && dsig != 17) {
				struct dfly_sigaction dact;
				k_bzero(&dact, sizeof(dact));
				if (lact.sa_handler <= 1ULL) {
					dact.d_handler = (void *)(uintptr_t)lact.sa_handler;
				} else {
					dact.d_handler = (void *)(uintptr_t)sud_signal_trampoline;
					dact.sa_flags = DFLY_SA_SIGINFO | DFLY_SA_ONSTACK;
				}
				if (lact.sa_flags & L_SA_RESTART)
					dact.sa_flags |= DFLY_SA_RESTART;
				if (lact.sa_flags & L_SA_RESETHAND)
					dact.sa_flags |= DFLY_SA_RESETHAND;
				if (lact.sa_flags & L_SA_NODEFER)
					dact.sa_flags |= DFLY_SA_NODEFER;
				if (lact.sa_flags & L_SA_NOCLDSTOP)
					dact.sa_flags |= DFLY_SA_NOCLDSTOP;
				if (lact.sa_flags & L_SA_NOCLDWAIT)
					dact.sa_flags |= DFLY_SA_NOCLDWAIT;
				linux_sigset_to_dfly(lact.sa_mask, &dact.sa_mask);
				dfly_syscall3(DFLY_SYS_sigaction, (uint64_t)dsig,
				    (uint64_t)(uintptr_t)&dact, 0);
			}
		}
	}
	return 0;
}

int64_t
handle_rt_sigprocmask(uint64_t lhow, uint64_t set_ptr, uint64_t oldset_ptr,
    uint64_t sigsetsize)
{
	if (sigsetsize != 8)
		return -L_EINVAL;
	int dhow = DFLY_SIG_BLOCK;
	if (lhow == L_SIG_BLOCK) dhow = DFLY_SIG_BLOCK;
	else if (lhow == L_SIG_UNBLOCK) dhow = DFLY_SIG_UNBLOCK;
	else if (lhow == L_SIG_SETMASK) dhow = DFLY_SIG_SETMASK;
	else if (set_ptr != 0) return -L_EINVAL;

	struct dfly_sigset dset, dold;
	struct dfly_sigset *dset_p = NULL;
	struct dfly_sigset *dold_p = (oldset_ptr != 0) ? &dold : NULL;
	if (set_ptr != 0) {
		uint64_t lmask = 0;
		k_memcpy(&lmask, (const void *)(uintptr_t)set_ptr, 8);
		linux_sigset_to_dfly(lmask, &dset);
		dset_p = &dset;
	}
	int64_t r = dfly_syscall3(DFLY_SYS_sigprocmask, (uint64_t)dhow,
	    (uint64_t)(uintptr_t)dset_p, (uint64_t)(uintptr_t)dold_p);
	if (r < 0)
		return bsd_neg_to_linux(r);
	if (oldset_ptr != 0) {
		uint64_t lold = dfly_sigset_to_linux(&dold);
		k_memcpy((void *)(uintptr_t)oldset_ptr, &lold, 8);
	}
	return 0;
}

int64_t
handle_rt_sigpending(uint64_t set_ptr, uint64_t sigsetsize)
{
	if (sigsetsize != 8)
		return -L_EINVAL;
	if (set_ptr == 0)
		return -L_EFAULT;
	struct dfly_sigset dset;
	k_bzero(&dset, sizeof(dset));
	int64_t r = dfly_syscall1(DFLY_SYS_sigpending,
	    (uint64_t)(uintptr_t)&dset);
	if (r < 0)
		return bsd_neg_to_linux(r);
	uint64_t lset = dfly_sigset_to_linux(&dset);
	k_memcpy((void *)(uintptr_t)set_ptr, &lset, 8);
	return 0;
}

int64_t
handle_rt_sigtimedwait(uint64_t uthese_ptr, uint64_t uinfo_ptr,
    uint64_t uts_ptr, uint64_t sigsetsize)
{
	if (sigsetsize != 8)
		return -L_EINVAL;
	if (uthese_ptr == 0)
		return -L_EFAULT;
	uint64_t lmask = 0;
	k_memcpy(&lmask, (const void *)(uintptr_t)uthese_ptr, 8);
	struct dfly_sigset dset;
	linux_sigset_to_dfly(lmask, &dset);
	struct dfly_siginfo dsi;
	k_bzero(&dsi, sizeof(dsi));
	int64_t r = dfly_syscall3(DFLY_SYS_sigtimedwait,
	    (uint64_t)(uintptr_t)&dset, (uint64_t)(uintptr_t)&dsi, uts_ptr);
	if (r < 0)
		return bsd_neg_to_linux(r);
	int lsig = dfly_sig_to_linux((int)r);
	if (lsig <= 0)
		lsig = (int)r;
	if (uinfo_ptr != 0) {
		struct linux_siginfo lsi;
		fill_linux_siginfo(lsig, &dsi, &lsi);
		k_memcpy((void *)(uintptr_t)uinfo_ptr, &lsi, sizeof(lsi));
	}
	return (int64_t)lsig;
}

int64_t
handle_sigaltstack(struct sud_uframe *uf, uint64_t ss_ptr, uint64_t oss_ptr)
{
	if (oss_ptr != 0) {
		struct linux_stack_t oss;
		k_bzero(&oss, sizeof(oss));
		oss.ss_sp = gs_read_u64(48);
		oss.ss_size = gs_read_u64(56);
		oss.ss_flags = gs_read_i32_64();
		if (!(oss.ss_flags & L_SS_DISABLE) && oss.ss_size > 0 &&
		    uf->rsp >= oss.ss_sp && uf->rsp < oss.ss_sp + oss.ss_size)
			oss.ss_flags |= L_SS_ONSTACK;
		k_memcpy((void *)(uintptr_t)oss_ptr, &oss, sizeof(oss));
	}
	if (ss_ptr != 0) {
		struct linux_stack_t nss;
		k_memcpy(&nss, (const void *)(uintptr_t)ss_ptr, sizeof(nss));
		if (nss.ss_flags & L_SS_DISABLE) {
			gs_write_u64(48, 0);
			gs_write_u64(56, 0);
			gs_write_i32_64(L_SS_DISABLE);
		} else {
			if (nss.ss_size < 2048)
				return -L_ENOMEM;
			gs_write_u64(48, nss.ss_sp);
			gs_write_u64(56, nss.ss_size);
			gs_write_i32_64(0);
		}
	}
	return 0;
}

int64_t
handle_rt_sigreturn(struct sud_uframe *uf, int *skip_rax_write)
{
	const struct linux_rt_sigframe *frame =
	    (const struct linux_rt_sigframe *)(uintptr_t)(uf->rsp - 8ULL);
	if (g_trace_syscalls) {
		struct fmt_buf fb;
		fb.len = 0;
		fb_str(&fb, "[sud-sig] sigret magic=");
		fb_hex(&fb, frame->magic);
		fb_str(&fb, " sc_rip=");
		fb_hex(&fb, frame->uc.uc_mcontext.rip);
		fb_str(&fb, " sc_rsp=");
		fb_hex(&fb, frame->uc.uc_mcontext.rsp);
		fb_ch(&fb, '\n');
		fb_flush(2, &fb);
	}
	if (frame->magic == MAGIC_SUD_DUC) {
		struct dfly_ucontext duc;
		k_memcpy(&duc, &frame->orig_duc, sizeof(duc));
		const struct linux_sigcontext *sc = &frame->uc.uc_mcontext;
		duc.mc_r8  = sc->r8;  duc.mc_r9  = sc->r9;
		duc.mc_r10 = sc->r10; duc.mc_r11 = sc->r11;
		duc.mc_r12 = sc->r12; duc.mc_r13 = sc->r13;
		duc.mc_r14 = sc->r14; duc.mc_r15 = sc->r15;
		duc.mc_rdi = sc->rdi; duc.mc_rsi = sc->rsi;
		duc.mc_rbp = sc->rbp; duc.mc_rbx = sc->rbx;
		duc.mc_rdx = sc->rdx; duc.mc_rax = sc->rax;
		duc.mc_rcx = sc->rcx; duc.mc_rsp = sc->rsp;
		duc.mc_rip = sc->rip;
		duc.mc_rflags = (duc.mc_rflags & ~0xdd5ULL) | (sc->eflags & 0xdd5ULL);
		linux_sigset_to_dfly(frame->uc.uc_sigmask, &duc.uc_sigmask);
		struct dfly_sigset allmask, savemask;
		k_bzero(&allmask, sizeof(allmask));
		k_bzero(&savemask, sizeof(savemask));
		allmask.bits[0] = 0xffffffffU;
		dfly_syscall3(DFLY_SYS_sigprocmask, DFLY_SIG_SETMASK,
		    (uint64_t)(uintptr_t)&allmask,
		    (uint64_t)(uintptr_t)&savemask);
		gs_write_u8_8(0);
		int64_t sr = dfly_syscall1(DFLY_SYS_sigreturn, (uint64_t)(uintptr_t)&duc);
		gs_write_u8_8(1);
		dfly_syscall3(DFLY_SYS_sigprocmask, DFLY_SIG_SETMASK,
		    (uint64_t)(uintptr_t)&savemask, 0);
		if (g_trace_syscalls) {
			struct fmt_buf fb;
			fb.len = 0;
			fb_str(&fb, "[sud-sig] sigret DFLY_SYS_sigreturn failed sr=");
			fb_i64(&fb, sr);
			fb_ch(&fb, '\n');
			fb_flush(2, &fb);
		}
		return bsd_neg_to_linux(sr);
	} else if (frame->magic == MAGIC_SUD_UF) {
		const struct linux_sigcontext *sc = &frame->uc.uc_mcontext;
		uf->r8  = sc->r8;  uf->r9  = sc->r9;
		uf->r10 = sc->r10; uf->r12 = sc->r12;
		uf->r13 = sc->r13; uf->r14 = sc->r14; uf->r15 = sc->r15;
		uf->rdi = sc->rdi; uf->rsi = sc->rsi;
		uf->rbp = sc->rbp; uf->rbx = sc->rbx;
		uf->rdx = sc->rdx; uf->rax = sc->rax;
		uf->rsp = sc->rsp; uf->rip = sc->rip;
		uf->rflags = (uf->rflags & ~0xdd5ULL) | (sc->eflags & 0xdd5ULL);
		struct dfly_sigset dmask;
		linux_sigset_to_dfly(frame->uc.uc_sigmask, &dmask);
		dfly_syscall3(DFLY_SYS_sigprocmask, DFLY_SIG_SETMASK,
		    (uint64_t)(uintptr_t)&dmask, 0);
		*skip_rax_write = 1;
		return 0;
	}
	return -L_EINVAL;
}

