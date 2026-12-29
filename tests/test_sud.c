#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/sud.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#include "../runtime/dfly_syscall.h"

static volatile int g_dispatched_calls = 0;
static struct sud_uframe g_last_frame;
static volatile uint64_t g_last_host_sp = 0;

static void
__attribute__((used)) test_handler(struct sud_uframe *uf)
{
	uint64_t sp;
	__asm__ __volatile__("movq %%rsp, %0" : "=r"(sp));
	g_last_host_sp = sp;
	g_dispatched_calls++;
	g_last_frame = *uf;
	/* Simulate Linux syscall return: echo back sum of arg0..arg5 + rax */
	if (uf->rax == 999) {
		uf->rax = uf->rdi + uf->rsi + uf->rdx + uf->r10 + uf->r8 + uf->r9;
	} else {
		uf->rax = (uint64_t)-38; /* -ENOSYS */
	}
}

__asm__(
".text\n"
".globl test_trampoline\n"
"test_trampoline:\n"
"	pushq %rdi\n"
"	subq $8, %rsp\n"
"	call test_handler\n"
"	addq $8, %rsp\n"
"	popq %r11\n"
"	movq 0x48(%r11), %rax\n"
"	pushq %rax\n"
"	popfq\n"
"	movq 0x00(%r11), %rax\n"
"	movq 0x08(%r11), %rdi\n"
"	movq 0x10(%r11), %rsi\n"
"	movq 0x18(%r11), %rdx\n"
"	movq 0x20(%r11), %r10\n"
"	movq 0x28(%r11), %r8\n"
"	movq 0x30(%r11), %r9\n"
"	movq 0x50(%r11), %rbx\n"
"	movq 0x58(%r11), %rbp\n"
"	movq 0x60(%r11), %r12\n"
"	movq 0x68(%r11), %r13\n"
"	movq 0x70(%r11), %r14\n"
"	movq 0x78(%r11), %r15\n"
"	movq 0x38(%r11), %rcx\n"
"	movq 0x40(%r11), %rsp\n"
"	jmpq *%rcx\n"
);

extern void test_trampoline(void);

static __thread volatile uint8_t *t_sel_ptr = NULL;
static __thread volatile int t_sigsys_count = 0;
static __thread volatile int t_last_si_code = 0;
static __thread volatile uint64_t t_last_si_addr = 0;
static __thread volatile uint64_t t_last_rax = 0;
static __thread volatile uint64_t t_last_r10 = 0;
static __thread volatile uint64_t t_last_rdx = 0;
static __thread volatile uint64_t t_last_r8 = 0;
static __thread volatile uint64_t t_last_r9 = 0;
static __thread volatile uint64_t t_last_rcx = 0;
static __thread volatile int t_handler_pid = 0;

static void
wine_sigsys_handler(int sig, siginfo_t *si, void *uap)
{
	ucontext_t *uc = (ucontext_t *)uap;
	volatile uint8_t *sel = t_sel_ptr;

	assert(sig == SIGSYS);
	if (sel != NULL)
		*sel = SUD_SELECTOR_ALLOW;

	t_sigsys_count++;
	t_last_si_code = si->si_code;
	t_last_si_addr = (uint64_t)(uintptr_t)si->si_addr;
	t_last_rax = (uint64_t)uc->uc_mcontext.mc_rax;
	t_last_r10 = (uint64_t)uc->uc_mcontext.mc_r10;
	t_last_rdx = (uint64_t)uc->uc_mcontext.mc_rdx;
	t_last_r8  = (uint64_t)uc->uc_mcontext.mc_r8;
	t_last_r9  = (uint64_t)uc->uc_mcontext.mc_r9;
	t_last_rcx = (uint64_t)uc->uc_mcontext.mc_rcx;

	/* Verify native DragonFly syscalls work inside SIGSYS handler */
	t_handler_pid = (int)getpid();
	uc->uc_mcontext.mc_rax = 0xCAFEBABEULL;

	if (sel != NULL)
		*sel = SUD_SELECTOR_BLOCK;
}

static uint64_t
call_stub_b_with_xmm(uint64_t (*fn)(void), uint64_t in_lo, uint64_t in_hi,
    uint64_t *out_lo, uint64_t *out_hi)
{
	uint64_t ret;
	uint64_t xmm_in[2] = { in_lo, in_hi };
	uint64_t xmm_out[2] = { 0, 0 };

	__asm__ __volatile__(
	    "movdqu (%1), %%xmm0\n\t"
	    "callq *%2\n\t"
	    "movdqu %%xmm0, (%3)\n\t"
	    : "=a"(ret)
	    : "r"(xmm_in), "r"(fn), "r"(xmm_out)
	    : "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11",
	      "xmm0", "memory");
	*out_lo = xmm_out[0];
	*out_hi = xmm_out[1];
	return ret;
}

struct v2_thread_arg {
	int		fd;
	uint64_t	(*stub_a)(void);
	uint64_t	(*stub_b)(void);
	uint64_t	stub_a_page;
	int		enable_sud;
	int		expected_pid;
	uint64_t	result;
	int		sigsys_seen;
};

static void *
v2_worker(void *arg)
{
	struct v2_thread_arg *a = (struct v2_thread_arg *)arg;
	volatile uint8_t sel = SUD_SELECTOR_BLOCK;

	if (a->enable_sud) {
		t_sel_ptr = &sel;
		t_sigsys_count = 0;

		struct sud_thread_config tc;
		memset(&tc, 0, sizeof(tc));
		tc.selector_addr = (uint64_t)(uintptr_t)&sel;
		tc.flags = SUD_TFLAG_DELIVER_SIGSYS |
		    SUD_TFLAG_EXCLUDE_RANGES |
		    SUD_TFLAG_SELECTOR_PTR;
		tc.nranges = 1;
		tc.ranges[0].start = a->stub_a_page;
		tc.ranges[0].end = a->stub_a_page + 4096;

		if (ioctl(a->fd, SUD_IOC_SET_THREAD, &tc) != 0) {
			perror("worker SUD_IOC_SET_THREAD");
			abort();
		}
		uint64_t xlo = 0, xhi = 0;
		a->result = call_stub_b_with_xmm(a->stub_b,
		    0x0123456789ABCDEFULL, 0xFEDCBA9876543210ULL, &xlo, &xhi);
		sel = SUD_SELECTOR_ALLOW;
		assert(xlo == 0x0123456789ABCDEFULL);
		assert(xhi == 0xFEDCBA9876543210ULL);
		a->sigsys_seen = t_sigsys_count;
		/* Intentionally exit via pthread_exit WITHOUT SUD_IOC_CLEAR_THREAD
		 * to exercise automatic SYS_extexit cleanup in sud.ko. */
		pthread_exit(NULL);
	} else {
		t_sigsys_count = 0;
		a->result = a->stub_a();
		a->sigsys_seen = t_sigsys_count;
		return NULL;
	}
}

static void
run_v2_tests(int fd)
{
	struct sigaction sa;
	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = wine_sigsys_handler;
	sa.sa_flags = SA_SIGINFO;
	sigemptyset(&sa.sa_mask);
	if (sigaction(SIGSYS, &sa, NULL) != 0) {
		perror("sigaction SIGSYS");
		abort();
	}

	/* Page A (exempt): native DragonFly SYS_getpid (20) */
	uint8_t *page_a = mmap(NULL, 4096,
	    PROT_READ | PROT_WRITE | PROT_EXEC,
	    MAP_PRIVATE | MAP_ANON, -1, 0);
	assert(page_a != MAP_FAILED);
	static const uint8_t stub_a_code[] = {
		0x48, 0xc7, 0xc0, 0x14, 0x00, 0x00, 0x00, /* mov $20, %rax */
		0x0f, 0x05,                               /* syscall */
		0xc3                                      /* ret */
	};
	memcpy(page_a, stub_a_code, sizeof(stub_a_code));

	/* Page B (monitored): Wine win32u syscall 0x1042 with %r10 arg */
	uint8_t *page_b = mmap(NULL, 4096,
	    PROT_READ | PROT_WRITE | PROT_EXEC,
	    MAP_PRIVATE | MAP_ANON, -1, 0);
	assert(page_b != MAP_FAILED);
	static const uint8_t stub_b_code[] = {
		0x48, 0xc7, 0xc0, 0x42, 0x10, 0x00, 0x00, /* mov $0x1042, %rax */
		0x49, 0xc7, 0xc2, 0x44, 0x33, 0x22, 0x11, /* mov $0x11223344, %r10 */
		0x48, 0xc7, 0xc2, 0x22, 0x00, 0x00, 0x00, /* mov $0x22, %rdx */
		0x49, 0xc7, 0xc0, 0x33, 0x00, 0x00, 0x00, /* mov $0x33, %r8 */
		0x49, 0xc7, 0xc1, 0x44, 0x00, 0x00, 0x00, /* mov $0x44, %r9 */
		0x0f, 0x05,                               /* syscall (offset 35..36) */
		0xc3                                      /* ret (offset 37) */
	};
	memcpy(page_b, stub_b_code, sizeof(stub_b_code));
	uint64_t stub_b_ret_rip = (uint64_t)(uintptr_t)(page_b + 37);

	uint64_t (*stub_a)(void) = (uint64_t (*)(void))page_a;
	uint64_t (*stub_b)(void) = (uint64_t (*)(void))page_b;
	int my_pid = (int)getpid();

	/* Test 2a: SIGSYS + selector_addr + exempt range + win32u 0x1042 + %r10 + xmm0 */
	volatile uint8_t sel = SUD_SELECTOR_ALLOW;
	t_sel_ptr = &sel;
	t_sigsys_count = 0;

	struct sud_thread_config tc;
	memset(&tc, 0, sizeof(tc));
	tc.selector_addr = (uint64_t)(uintptr_t)&sel;
	tc.flags = SUD_TFLAG_DELIVER_SIGSYS |
	    SUD_TFLAG_EXCLUDE_RANGES |
	    SUD_TFLAG_SELECTOR_PTR;
	tc.nranges = 1;
	tc.ranges[0].start = (uint64_t)(uintptr_t)page_a;
	tc.ranges[0].end = (uint64_t)(uintptr_t)page_a + 4096;

	if (ioctl(fd, SUD_IOC_SET_THREAD, &tc) != 0) {
		perror("SUD_IOC_SET_THREAD");
		abort();
	}

	/* ALLOW bypasses interception even outside exempt range */
	uint64_t xlo = 0, xhi = 0;
	assert((int)stub_a() == my_pid);
	assert(t_sigsys_count == 0);

	/* BLOCK still exempts page_a by RIP range */
	sel = SUD_SELECTOR_BLOCK;
	assert((int)stub_a() == my_pid);
	assert(t_sigsys_count == 0);

	/* BLOCK intercepts page_b (win32u 0x1042) via SIGSYS with full state */
	uint64_t r = call_stub_b_with_xmm(stub_b,
	    0x1122334455667788ULL, 0x99AABBCCDDEEFF00ULL, &xlo, &xhi);
	sel = SUD_SELECTOR_ALLOW;
	assert(r == 0xCAFEBABEULL);
	assert(t_sigsys_count == 1);
	assert(t_last_si_code == SUD_SI_USER_DISPATCH);
	assert(t_last_si_addr == stub_b_ret_rip);
	assert(t_last_rax == 0x1042ULL);
	assert(t_last_r10 == 0x11223344ULL);
	assert(t_last_rdx == 0x22ULL);
	assert(t_last_r8 == 0x33ULL);
	assert(t_last_r9 == 0x44ULL);
	assert(t_last_rcx == stub_b_ret_rip);
	assert(t_handler_pid == my_pid);
	assert(xlo == 0x1122334455667788ULL);
	assert(xhi == 0x99AABBCCDDEEFF00ULL);
	printf("[test_sud] v2a SIGSYS/win32u/r10/xmm0 OK\n");

	/* Test 2b: Per-LWP isolation + SYS_extexit auto-cleanup */
	struct v2_thread_arg ta, tb;
	memset(&ta, 0, sizeof(ta));
	ta.fd = fd; ta.stub_a = stub_a; ta.stub_b = stub_b;
	ta.stub_a_page = (uint64_t)(uintptr_t)page_a;
	ta.enable_sud = 1; ta.expected_pid = my_pid;
	memset(&tb, 0, sizeof(tb));
	tb.fd = fd; tb.stub_a = stub_a; tb.stub_b = stub_b;
	tb.stub_a_page = (uint64_t)(uintptr_t)page_a;
	tb.enable_sud = 0; tb.expected_pid = my_pid;

	pthread_t th_a, th_b;
	assert(pthread_create(&th_a, NULL, v2_worker, &ta) == 0);
	assert(pthread_create(&th_b, NULL, v2_worker, &tb) == 0);
	assert(pthread_join(th_a, NULL) == 0);
	assert(pthread_join(th_b, NULL) == 0);
	assert(ta.result == 0xCAFEBABEULL && ta.sigsys_seen == 1);
	assert((int)tb.result == my_pid && tb.sigsys_seen == 0);
	printf("[test_sud] v2b per-LWP isolation & extexit cleanup OK\n");

	/* Test 2c: Invalid selector value kills process with SIGSYS */
	pid_t cpid = fork();
	assert(cpid >= 0);
	if (cpid == 0) {
		volatile uint8_t bad_sel = 0x42;
		t_sel_ptr = &bad_sel;
		struct sud_thread_config ctc;
		memset(&ctc, 0, sizeof(ctc));
		ctc.selector_addr = (uint64_t)(uintptr_t)&bad_sel;
		ctc.flags = SUD_TFLAG_DELIVER_SIGSYS |
		    SUD_TFLAG_EXCLUDE_RANGES |
		    SUD_TFLAG_SELECTOR_PTR;
		if (ioctl(fd, SUD_IOC_SET_THREAD, &ctc) != 0)
			_exit(99);
		(void)stub_b();
		_exit(98);
	}
	int st = 0;
	assert(waitpid(cpid, &st, 0) == cpid);
	assert(WIFSIGNALED(st) && WTERMSIG(st) == SIGSYS);
	printf("[test_sud] v2c invalid selector fatal SIGSYS OK\n");

	/* Test 2d: SUD_IOC_CLEAR_THREAD removes entry and second call gives ENOENT */
	if (ioctl(fd, SUD_IOC_CLEAR_THREAD) != 0) {
		perror("SUD_IOC_CLEAR_THREAD");
		abort();
	}
	assert((int)stub_a() == my_pid);
	errno = 0;
	assert(ioctl(fd, SUD_IOC_CLEAR_THREAD) == -1 && errno == ENOENT);
	printf("[test_sud] v2d SUD_IOC_CLEAR_THREAD OK\n");

	munmap(page_a, 4096);
	munmap(page_b, 4096);
}

static inline uint64_t
read_gs_30(void)
{
	uint64_t v;
	__asm__ __volatile__("movq %%gs:0x30, %0" : "=r"(v));
	return v;
}

struct v3_worker_arg {
	int		fd;
	uint64_t	(*guest_fn)(void);
	uint64_t	magic;
	int		do_fork;
	uint64_t	stack_lo;
	uint64_t	stack_hi;
	int		ok;
};

static void *
v3_worker(void *arg)
{
	struct v3_worker_arg *a = (struct v3_worker_arg *)arg;
	uint8_t *wstk = mmap(NULL, 65536, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANON, -1, 0);
	assert(wstk != MAP_FAILED);
	a->stack_lo = (uint64_t)(uintptr_t)wstk;
	a->stack_hi = a->stack_lo + 65536;
	uint64_t stop = a->stack_hi;

	assert(ioctl(a->fd, SUD_IOC_SET_STACK, &stop) == 0);

	uint64_t teb[8];
	memset(teb, 0, sizeof(teb));
	teb[6] = a->magic;
	assert(dfly_set_tls_area(1, teb, -1) == 0);
	assert(read_gs_30() == a->magic);

	uint64_t r = a->guest_fn();
	assert(r == 63);
	assert(read_gs_30() == a->magic);

	if (a->do_fork) {
		pid_t cpid = fork();
		assert(cpid >= 0);
		if (cpid == 0) {
			g_last_host_sp = 0;
			uint64_t cr = a->guest_fn();
			if (cr != 63)
				_exit(11);
			if (read_gs_30() != a->magic)
				_exit(12);
			if (g_last_host_sp < a->stack_lo ||
			    g_last_host_sp >= a->stack_hi)
				_exit(13);
			_exit(0);
		}
		int st = 0;
		assert(waitpid(cpid, &st, 0) == cpid);
		assert(WIFEXITED(st) && WEXITSTATUS(st) == 0);
	}

	assert(read_gs_30() == a->magic);
	a->ok = 1;
	/* Intentionally exit via pthread_exit without clearing stack to test
	 * automatic SYS_extexit cleanup in sud.ko. */
	pthread_exit(NULL);
}

static void
run_v3_tests(int fd, uint8_t *guest_page, uint8_t *hstack)
{
	typedef uint64_t (*guest_fn_t)(void);
	guest_fn_t gfn = (guest_fn_t)guest_page;

	/* v3a: SUD_FLAG_PER_LWP_STACK preserves hardware %gs:0x30 TEB */
	struct sud_config cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.handler_rip = (uint64_t)(uintptr_t)test_trampoline;
	cfg.fallback_stack = (uint64_t)(uintptr_t)hstack + 65536;
	cfg.flags = SUD_FLAG_PER_LWP_STACK | SUD_FLAG_INHERIT_FORK |
	    SUD_FLAG_EXCLUDE_RANGES;
	cfg.nranges = 1;
	cfg.ranges[0].start = (uint64_t)(uintptr_t)hstack; /* dummy; use include */
	cfg.ranges[0].end = (uint64_t)(uintptr_t)hstack + 65536;
	cfg.flags = SUD_FLAG_PER_LWP_STACK | SUD_FLAG_INHERIT_FORK;
	cfg.ranges[0].start = (uint64_t)(uintptr_t)guest_page;
	cfg.ranges[0].end = (uint64_t)(uintptr_t)guest_page + 4096;

	if (ioctl(fd, SUD_IOC_ENABLE, &cfg) != 0) {
		perror("v3 SUD_IOC_ENABLE");
		abort();
	}

	uint64_t teb[8];
	memset(teb, 0, sizeof(teb));
	teb[6] = 0xDEADBEEFCAFEBABEULL;
	assert(dfly_set_tls_area(1, teb, -1) == 0);
	assert(read_gs_30() == 0xDEADBEEFCAFEBABEULL);

	g_dispatched_calls = 0;
	uint64_t res = gfn();
	assert(g_dispatched_calls == 1);
	assert(res == 63);
	assert(read_gs_30() == 0xDEADBEEFCAFEBABEULL);
	printf("[test_sud] v3a SUD_FLAG_PER_LWP_STACK & %%gs:0x30 OK\n");

	/* v3b: 2 pthreads with distinct SUD_IOC_SET_STACK + %gs TEB + extexit cleanup */
	struct v3_worker_arg wa, wb;
	memset(&wa, 0, sizeof(wa));
	wa.fd = fd; wa.guest_fn = gfn; wa.magic = 0x1111222233334444ULL;
	memset(&wb, 0, sizeof(wb));
	wb.fd = fd; wb.guest_fn = gfn; wb.magic = 0x5555666677778888ULL;
	pthread_t tha, thb;
	assert(pthread_create(&tha, NULL, v3_worker, &wa) == 0);
	assert(pthread_create(&thb, NULL, v3_worker, &wb) == 0);
	assert(pthread_join(tha, NULL) == 0);
	assert(pthread_join(thb, NULL) == 0);
	assert(wa.ok == 1 && wb.ok == 1);
	assert(read_gs_30() == 0xDEADBEEFCAFEBABEULL);
	printf("[test_sud] v3b per-LWP stack & %%gs isolation + extexit OK\n");

	/* v3c: fork() from a worker thread inherits that worker's stack as fallback */
	struct v3_worker_arg wf;
	memset(&wf, 0, sizeof(wf));
	wf.fd = fd; wf.guest_fn = gfn; wf.magic = 0x9999AAAABBBBCCCCULL;
	wf.do_fork = 1;
	pthread_t thf;
	assert(pthread_create(&thf, NULL, v3_worker, &wf) == 0);
	assert(pthread_join(thf, NULL) == 0);
	assert(wf.ok == 1);
	printf("[test_sud] v3c fork from worker inherits per-LWP stack OK\n");

	if (ioctl(fd, SUD_IOC_DISABLE) != 0) {
		perror("v3 SUD_IOC_DISABLE");
		abort();
	}
	dfly_set_tls_area(1, NULL, 0);
}

int
main(void)
{
	int fd = open("/dev/sud", O_RDWR);
	if (fd < 0) {
		perror("open /dev/sud");
		return 1;
	}

	uint32_t ver = 0;
	if (ioctl(fd, SUD_IOC_GET_VERSION, &ver) != 0) {
		perror("SUD_IOC_GET_VERSION");
		return 1;
	}
	printf("[test_sud] version=%u\n", ver);
	assert(ver >= 1);

	/*
	 * Emit a small RWX guest code page:
	 *   mov $999, %rax
	 *   mov $1, %rdi; mov $2, %rsi; mov $4, %rdx;
	 *   mov $8, %r10; mov $16, %r8; mov $32, %r9;
	 *   syscall
	 *   ret
	 */
	uint8_t *guest_page = mmap(NULL, 4096,
	    PROT_READ | PROT_WRITE | PROT_EXEC,
	    MAP_PRIVATE | MAP_ANON, -1, 0);
	assert(guest_page != MAP_FAILED);

	static const uint8_t stub[] = {
		0x48, 0xc7, 0xc0, 0xe7, 0x03, 0x00, 0x00, /* mov $999, %rax */
		0x48, 0xc7, 0xc7, 0x01, 0x00, 0x00, 0x00, /* mov $1, %rdi */
		0x48, 0xc7, 0xc6, 0x02, 0x00, 0x00, 0x00, /* mov $2, %rsi */
		0x48, 0xc7, 0xc2, 0x04, 0x00, 0x00, 0x00, /* mov $4, %rdx */
		0x49, 0xc7, 0xc2, 0x08, 0x00, 0x00, 0x00, /* mov $8, %r10 */
		0x49, 0xc7, 0xc0, 0x10, 0x00, 0x00, 0x00, /* mov $16, %r8 */
		0x49, 0xc7, 0xc1, 0x20, 0x00, 0x00, 0x00, /* mov $32, %r9 */
		0x0f, 0x05,                               /* syscall */
		0xc3                                      /* ret */
	};
	memcpy(guest_page, stub, sizeof(stub));

	uint8_t *hstack = mmap(NULL, 65536, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANON, -1, 0);
	assert(hstack != MAP_FAILED);

	struct {
		uint64_t host_stack_top;
	} tls;
	tls.host_stack_top = (uint64_t)(uintptr_t)hstack + 65536;
	if (dfly_set_tls_area(1, &tls, -1) != 0) {
		fprintf(stderr, "dfly_set_tls_area(%%gs) failed\n");
		return 1;
	}

	struct sud_config cfg;
	memset(&cfg, 0, sizeof(cfg));
	cfg.handler_rip = (uint64_t)(uintptr_t)test_trampoline;
	cfg.fallback_stack = (uint64_t)(uintptr_t)hstack + 65536;
	cfg.stack_offset = 0;
	cfg.nranges = 1;
	cfg.ranges[0].start = (uint64_t)(uintptr_t)guest_page;
	cfg.ranges[0].end = (uint64_t)(uintptr_t)guest_page + 4096;

	if (ioctl(fd, SUD_IOC_ENABLE, &cfg) != 0) {
		perror("SUD_IOC_ENABLE");
		return 1;
	}

	/* Native host libc calls outside guest_page must pass through */
	printf("[test_sud] native printf passthrough OK (pid=%d)\n", getpid());

	typedef uint64_t (*guest_fn)(void);
	uint64_t res = ((guest_fn)guest_page)();
	printf("[test_sud] dispatched=%d result=%lu (expected 63)\n",
	    g_dispatched_calls, (unsigned long)res);

	assert(g_dispatched_calls == 1);
	assert(g_last_frame.rax == 999);
	assert(g_last_frame.rdi == 1);
	assert(g_last_frame.rsi == 2);
	assert(g_last_frame.rdx == 4);
	assert(g_last_frame.r10 == 8);
	assert(g_last_frame.r8 == 16);
	assert(g_last_frame.r9 == 32);
	assert(res == 63);

	if (ioctl(fd, SUD_IOC_DISABLE) != 0) {
		perror("SUD_IOC_DISABLE");
		return 1;
	}
	dfly_set_tls_area(1, NULL, 0);

	if (ver >= 2) {
		run_v2_tests(fd);
	} else {
		printf("[test_sud] v2 tests skipped (loaded sud version=%u)\n", ver);
	}
	if (ver >= 3) {
		run_v3_tests(fd, guest_page, hstack);
	} else {
		printf("[test_sud] v3 tests skipped (loaded sud version=%u)\n", ver);
	}

	close(fd);
	printf("[test_sud] PASS\n");
	return 0;
}
