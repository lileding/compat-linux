#include <stdint.h>
#include <stddef.h>

#define L_SYS_read		0
#define L_SYS_write		1
#define L_SYS_close		3
#define L_SYS_rt_sigaction	13
#define L_SYS_rt_sigprocmask	14
#define L_SYS_getpid		39
#define L_SYS_unlink		87
#define L_SYS_sigaltstack	131
#define L_SYS_gettid		186
#define L_SYS_exit_group	231
#define L_SYS_epoll_ctl		233
#define L_SYS_tgkill		234
#define L_SYS_openat		257
#define L_SYS_epoll_pwait	281
#define L_SYS_timerfd_create	283
#define L_SYS_timerfd_settime	286
#define L_SYS_epoll_create1	291
#define L_SYS_inotify_init1	294
#define L_SYS_inotify_add_watch	254
#define L_SYS_inotify_rm_watch	255

#define AT_FDCWD		(-100)
#define O_WRONLY		1
#define O_CREAT			0x0040
#define O_TRUNC			0x0200

#define L_SIGUSR1		10
#define L_SIGUSR2		12
#define L_SIGURG		23
#define L_SIG_BLOCK		0
#define L_SIG_UNBLOCK		1
#define L_SA_SIGINFO		0x00000004ULL
#define L_SA_RESTORER		0x04000000ULL
#define L_SA_ONSTACK		0x08000000ULL

#define CLOCK_MONOTONIC		1
#define TFD_CLOEXEC		0x80000
#define IN_CLOEXEC		0x80000
#define IN_MODIFY		0x00000002U
#define EPOLL_CLOEXEC		0x80000
#define EPOLL_CTL_ADD		1
#define EPOLLIN			0x001U

struct linux_sigaction {
	uint64_t sa_handler;
	uint64_t sa_flags;
	uint64_t sa_restorer;
	uint64_t sa_mask;
};

struct linux_stack_t {
	uint64_t ss_sp;
	int32_t  ss_flags;
	int32_t  pad;
	uint64_t ss_size;
};

struct linux_sigcontext {
	uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
	uint64_t rdi, rsi, rbp, rbx, rdx, rax, rcx, rsp;
	uint64_t rip, eflags;
	uint16_t cs, gs, fs, ss;
	uint64_t err, trapno, oldmask, cr2, fpstate;
	uint64_t reserved[8];
};

struct linux_ucontext {
	uint64_t uc_flags;
	uint64_t uc_link;
	struct linux_stack_t uc_stack;
	struct linux_sigcontext uc_mcontext;
	uint64_t uc_sigmask;
};

struct linux_timespec {
	int64_t tv_sec;
	int64_t tv_nsec;
};

struct linux_itimerspec {
	struct linux_timespec it_interval;
	struct linux_timespec it_value;
};

struct linux_epoll_event {
	uint32_t events;
	uint64_t data;
} __attribute__((packed));

struct linux_inotify_event {
	int32_t  wd;
	uint32_t mask;
	uint32_t cookie;
	uint32_t len;
};

static inline int64_t
sc0(uint64_t nr)
{
	int64_t ret;
	__asm__ __volatile__("syscall" : "=a"(ret) : "a"(nr) : "rcx", "r11", "memory");
	return ret;
}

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

static inline int64_t
sc6(uint64_t nr, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6)
{
	int64_t ret;
	register uint64_t r10 __asm__("r10") = a4;
	register uint64_t r8 __asm__("r8") = a5;
	register uint64_t r9 __asm__("r9") = a6;
	__asm__ __volatile__("syscall" : "=a"(ret) : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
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
	wr_str("[linux_sig_test] FAIL: ");
	wr_str(msg);
	wr_str(" val=");
	wr_i64(val);
	wr_str("\n");
	return 1;
}

#define CHECK(cond, name, val) do { \
	if (!(cond)) return fail_at((name), (int64_t)(val)); \
} while (0)

__attribute__((naked)) static void
restorer_trampoline(void)
{
	__asm__ __volatile__(
	    "movl $15, %%eax\n\t"
	    "syscall"
	    :
	    :
	    : "memory");
}

static volatile int g_usr1_count = 0;
static volatile int g_usr1_sig = 0;
static volatile int g_usr2_count = 0;
static volatile uint64_t g_usr2_sp = 0;
static volatile int g_urg_count = 0;
static volatile uint64_t g_urg_rip = 0;

static uint8_t g_guest_altstack[16384];

static void
sig_handler(int sig, void *info, void *uap)
{
	(void)info;
	volatile uint64_t local_var = 0;
	uint64_t sp_approx = (uint64_t)(uintptr_t)&local_var;
	struct linux_ucontext *uc = (struct linux_ucontext *)uap;

	if (sig == L_SIGUSR1) {
		g_usr1_sig = sig;
		g_usr1_count++;
	} else if (sig == L_SIGUSR2) {
		g_usr2_sp = sp_approx;
		g_usr2_count++;
	} else if (sig == L_SIGURG) {
		g_urg_rip = uc ? uc->uc_mcontext.rip : 0;
		g_urg_count++;
	}
}

int
run_tests(void)
{
	int64_t r;
	int64_t pid = sc0(L_SYS_getpid);
	int64_t tid = sc0(L_SYS_gettid);

	/* 1. SIGUSR1 delivery & rt_sigreturn */
	struct linux_sigaction sa;
	zero_mem(&sa, sizeof(sa));
	sa.sa_handler = (uint64_t)(uintptr_t)sig_handler;
	sa.sa_flags = L_SA_SIGINFO | L_SA_RESTORER;
	sa.sa_restorer = (uint64_t)(uintptr_t)restorer_trampoline;
	r = sc4(L_SYS_rt_sigaction, L_SIGUSR1, (uint64_t)(uintptr_t)&sa, 0, 8);
	CHECK(r == 0, "rt_sigaction SIGUSR1", r);

	r = sc3(L_SYS_tgkill, (uint64_t)pid, (uint64_t)tid, L_SIGUSR1);
	CHECK(r == 0, "tgkill SIGUSR1", r);
	CHECK(g_usr1_count == 1 && g_usr1_sig == L_SIGUSR1, "SIGUSR1 delivered", g_usr1_count);

	/* 2. sigaltstack + SIGUSR2 with SA_ONSTACK */
	struct linux_stack_t ss;
	zero_mem(&ss, sizeof(ss));
	ss.ss_sp = (uint64_t)(uintptr_t)g_guest_altstack;
	ss.ss_size = sizeof(g_guest_altstack);
	ss.ss_flags = 0;
	r = sc2(L_SYS_sigaltstack, (uint64_t)(uintptr_t)&ss, 0);
	CHECK(r == 0, "sigaltstack", r);

	sa.sa_flags = L_SA_SIGINFO | L_SA_RESTORER | L_SA_ONSTACK;
	r = sc4(L_SYS_rt_sigaction, L_SIGUSR2, (uint64_t)(uintptr_t)&sa, 0, 8);
	CHECK(r == 0, "rt_sigaction SIGUSR2", r);
	r = sc3(L_SYS_tgkill, (uint64_t)pid, (uint64_t)tid, L_SIGUSR2);
	CHECK(r == 0, "tgkill SIGUSR2", r);
	uint64_t alt_lo = (uint64_t)(uintptr_t)g_guest_altstack;
	uint64_t alt_hi = alt_lo + sizeof(g_guest_altstack);
	CHECK(g_usr2_count == 1 && g_usr2_sp >= alt_lo && g_usr2_sp < alt_hi,
	    "SIGUSR2 ran on guest altstack", (int64_t)g_usr2_sp);

	/* 3. SIGURG (Go preemption style) & ucontext.rip in guest text */
	r = sc4(L_SYS_rt_sigaction, L_SIGURG, (uint64_t)(uintptr_t)&sa, 0, 8);
	CHECK(r == 0, "rt_sigaction SIGURG", r);
	r = sc3(L_SYS_tgkill, (uint64_t)pid, (uint64_t)tid, L_SIGURG);
	CHECK(r == 0, "tgkill SIGURG", r);
	CHECK(g_urg_count == 1 && g_urg_rip >= 0x400000ULL && g_urg_rip < 0x500000ULL,
	    "SIGURG uc_mcontext.rip", (int64_t)g_urg_rip);

	/* 4. sigprocmask SIG_BLOCK / SIG_UNBLOCK pending delivery */
	g_usr1_count = 0;
	uint64_t mask = (1ULL << (L_SIGUSR1 - 1));
	r = sc4(L_SYS_rt_sigprocmask, L_SIG_BLOCK, (uint64_t)(uintptr_t)&mask, 0, 8);
	CHECK(r == 0, "rt_sigprocmask BLOCK", r);
	r = sc3(L_SYS_tgkill, (uint64_t)pid, (uint64_t)tid, L_SIGUSR1);
	CHECK(r == 0 && g_usr1_count == 0, "SIGUSR1 held while blocked", g_usr1_count);
	r = sc4(L_SYS_rt_sigprocmask, L_SIG_UNBLOCK, (uint64_t)(uintptr_t)&mask, 0, 8);
	CHECK(r == 0 && g_usr1_count == 1, "SIGUSR1 delivered on unblock", g_usr1_count);

	/* 5. timerfd_create + timerfd_settime + epoll_pwait + read */
	int64_t tfd = sc2(L_SYS_timerfd_create, CLOCK_MONOTONIC, TFD_CLOEXEC);
	CHECK(tfd >= 0, "timerfd_create", tfd);
	int64_t ep = sc1(L_SYS_epoll_create1, EPOLL_CLOEXEC);
	CHECK(ep >= 0, "epoll_create1 timerfd", ep);
	struct linux_epoll_event ev;
	ev.events = EPOLLIN;
	ev.data = 0x55AAULL;
	r = sc4(L_SYS_epoll_ctl, (uint64_t)ep, EPOLL_CTL_ADD, (uint64_t)tfd,
	    (uint64_t)(uintptr_t)&ev);
	CHECK(r == 0, "epoll_ctl timerfd", r);

	struct linux_itimerspec its;
	zero_mem(&its, sizeof(its));
	its.it_value.tv_nsec = 30000000LL; /* 30ms */
	r = sc4(L_SYS_timerfd_settime, (uint64_t)tfd, 0, (uint64_t)(uintptr_t)&its, 0);
	CHECK(r == 0, "timerfd_settime", r);

	struct linux_epoll_event out_ev;
	zero_mem(&out_ev, sizeof(out_ev));
	r = sc6(L_SYS_epoll_pwait, (uint64_t)ep, (uint64_t)(uintptr_t)&out_ev, 1, 2000, 0, 0);
	CHECK(r == 1 && (out_ev.events & EPOLLIN) && out_ev.data == 0x55AAULL,
	    "epoll_pwait timerfd", r);
	uint64_t exp = 0;
	r = sc3(L_SYS_read, (uint64_t)tfd, (uint64_t)(uintptr_t)&exp, 8);
	CHECK(r == 8 && exp >= 1, "read timerfd", (int64_t)exp);
	sc1(L_SYS_close, (uint64_t)ep);
	sc1(L_SYS_close, (uint64_t)tfd);

	/* 6. inotify_init1 + inotify_add_watch + modify + read */
	sc1(L_SYS_unlink, (uint64_t)(uintptr_t)"/tmp/inotify_probe");
	int64_t pfd = sc4(L_SYS_openat, (uint64_t)AT_FDCWD,
	    (uint64_t)(uintptr_t)"/tmp/inotify_probe", O_WRONLY | O_CREAT | O_TRUNC, 0644);
	CHECK(pfd >= 0, "create inotify_probe", pfd);

	int64_t ifd = sc1(L_SYS_inotify_init1, IN_CLOEXEC);
	CHECK(ifd >= 0, "inotify_init1", ifd);
	int64_t wd = sc3(L_SYS_inotify_add_watch, (uint64_t)ifd,
	    (uint64_t)(uintptr_t)"/tmp/inotify_probe", IN_MODIFY);
	CHECK(wd > 0, "inotify_add_watch", wd);

	CHECK(sc3(L_SYS_write, (uint64_t)pfd, (uint64_t)(uintptr_t)"mod", 3) == 3,
	    "write inotify_probe", -1);
	sc1(L_SYS_close, (uint64_t)pfd);

	struct linux_inotify_event iev[4];
	zero_mem(iev, sizeof(iev));
	r = sc3(L_SYS_read, (uint64_t)ifd, (uint64_t)(uintptr_t)iev, sizeof(iev));
	CHECK(r >= (int64_t)sizeof(struct linux_inotify_event) &&
	    iev[0].wd == (int32_t)wd && (iev[0].mask & IN_MODIFY),
	    "read inotify_event", (int64_t)iev[0].mask);
	sc2(L_SYS_inotify_rm_watch, (uint64_t)ifd, (uint64_t)wd);
	sc1(L_SYS_close, (uint64_t)ifd);
	sc1(L_SYS_unlink, (uint64_t)(uintptr_t)"/tmp/inotify_probe");

	wr_str("[linux_sig_test] ALL PASS\n");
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
