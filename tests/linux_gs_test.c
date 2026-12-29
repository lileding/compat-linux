#include <stdint.h>
#include <stddef.h>

#define SYS_write		1
#define SYS_mmap		9
#define SYS_munmap		11
#define SYS_rt_sigaction	13
#define SYS_rt_sigreturn	15
#define SYS_getpid		39
#define SYS_clone		56
#define SYS_fork		57
#define SYS_exit		60
#define SYS_wait4		61
#define SYS_kill		62
#define SYS_sigaltstack		131
#define SYS_arch_prctl		158

#define PROT_NONE		0x0
#define PROT_READ		0x1
#define PROT_WRITE		0x2
#define MAP_PRIVATE		0x02
#define MAP_ANONYMOUS		0x20
#define MAP_FIXED_NOREPLACE	0x100000

#define EEXIST			17

#define ARCH_SET_GS		0x1001
#define ARCH_GET_GS		0x1004

#define SIGUSR1			10
#define SA_RESTORER		0x04000000ULL
#define SA_ONSTACK		0x08000000ULL
#define SA_SIGINFO		0x00000004ULL

#define CLONE_VM		0x00000100ULL
#define CLONE_FS		0x00000200ULL
#define CLONE_FILES		0x00000400ULL
#define CLONE_SIGHAND		0x00000800ULL
#define CLONE_THREAD		0x00010000ULL

struct l_sigaction {
	uint64_t handler;
	uint64_t flags;
	uint64_t restorer;
	uint64_t mask;
};

struct l_stack_t {
	uint64_t ss_sp;
	int32_t  ss_flags;
	int32_t  pad;
	uint64_t ss_size;
};

static inline int64_t sc6(int64_t nr, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6)
{
	int64_t ret;
	register uint64_t r10 __asm__("r10") = a4;
	register uint64_t r8  __asm__("r8")  = a5;
	register uint64_t r9  __asm__("r9")  = a6;
	__asm__ __volatile__("syscall"
	    : "=a"(ret)
	    : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
	    : "rcx", "r11", "memory");
	return ret;
}

static size_t slen(const char *s)
{
	size_t n = 0;
	while (s[n]) n++;
	return n;
}

static int streq(const char *a, const char *b)
{
	while (*a && *a == *b) { a++; b++; }
	return *a == *b;
}

static void puts_fd(int fd, const char *s)
{
	sc6(SYS_write, (uint64_t)fd, (uint64_t)(uintptr_t)s, slen(s), 0, 0, 0);
}

static void fail(const char *msg, int code)
{
	puts_fd(2, "[linux_gs_test] FAIL: ");
	puts_fd(2, msg);
	puts_fd(2, "\n");
	sc6(SYS_exit, (uint64_t)code, 0, 0, 0, 0, 0);
	for (;;) {}
}

static inline uint64_t rd_gs_30(void)
{
	uint64_t v;
	__asm__ __volatile__("movq %%gs:0x30, %0" : "=r"(v));
	return v;
}

static volatile int g_sig_hits = 0;
static volatile uint64_t g_sig_gs = 0;
static volatile uint64_t g_sig_sp = 0;
static volatile int g_thr_done = 0;
static volatile int g_thr_ok = 0;

static uint64_t g_main_teb[8];
static uint64_t g_thr_teb[8];
static uint8_t g_sigstk[16384];
static uint8_t g_tstack[65536];

static void sig_restorer(void)
{
	__asm__ __volatile__(
	    "movq $15, %%rax\n\t"
	    "syscall\n\t"
	    ::: "rax", "rcx", "r11", "memory");
}

static void usr1_handler(int sig, void *si, void *uc)
{
	uint64_t sp;
	(void)sig; (void)si; (void)uc;
	__asm__ __volatile__("movq %%rsp, %0" : "=r"(sp));
	g_sig_sp = sp;
	g_sig_gs = rd_gs_30();
	g_sig_hits++;
}

static void __attribute__((used)) clone_thr_main(void)
{
	g_thr_teb[6] = 0x2233445566778899ULL;
	int64_t r = sc6(SYS_arch_prctl, ARCH_SET_GS,
	    (uint64_t)(uintptr_t)g_thr_teb, 0, 0, 0, 0);
	if (r != 0)
		goto out;
	if (rd_gs_30() != 0x2233445566778899ULL)
		goto out;
	if (sc6(SYS_getpid, 0, 0, 0, 0, 0, 0) <= 0)
		goto out;
	if (rd_gs_30() != 0x2233445566778899ULL)
		goto out;
	g_thr_ok = 1;
out:
	__atomic_store_n(&g_thr_done, 1, __ATOMIC_SEQ_CST);
	sc6(SYS_exit, 0, 0, 0, 0, 0, 0);
	for (;;) {}
}

static int __attribute__((used)) c_main(int argc, char **argv)
{
	int hw_gs = 0;
	for (int i = 1; i < argc; i++) {
		if (streq(argv[i], "--hw-gs"))
			hw_gs = 1;
	}

	/* 1. MAP_FIXED_NOREPLACE must fail with -EEXIST without clobbering */
	uint64_t addr = 0x20000000ULL;
	int64_t m = sc6(SYS_mmap, addr, 4096, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, (uint64_t)-1, 0);
	if (m != (int64_t)addr)
		fail("initial MAP_FIXED_NOREPLACE failed", 1);
	volatile uint64_t *p = (volatile uint64_t *)(uintptr_t)addr;
	*p = 0x123456789ABCDEF0ULL;

	int64_t m2 = sc6(SYS_mmap, addr, 4096, PROT_NONE,
	    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, (uint64_t)-1, 0);
	if (m2 != -EEXIST)
		fail("overlapping MAP_FIXED_NOREPLACE did not return -EEXIST", 2);
	if (*p != 0x123456789ABCDEF0ULL)
		fail("MAP_FIXED_NOREPLACE clobbered existing mapping", 3);
	if (sc6(SYS_munmap, addr, 4096, 0, 0, 0, 0) != 0)
		fail("munmap failed", 4);

	/* 1b. Old compat-linux base (0x40000000) must be free for guest use */
	uint64_t old_base = 0x40000000ULL;
	int64_t mb = sc6(SYS_mmap, old_base, 4096, PROT_READ | PROT_WRITE,
	    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, (uint64_t)-1, 0);
	if (mb != (int64_t)old_base)
		fail("MAP_FIXED_NOREPLACE at 0x40000000 failed", 27);
	volatile uint64_t *pb = (volatile uint64_t *)(uintptr_t)old_base;
	*pb = 0xFEEDFACECAFEBABEULL;
	if (*pb != 0xFEEDFACECAFEBABEULL)
		fail("readback at 0x40000000 failed", 28);
	if (sc6(SYS_munmap, old_base, 4096, 0, 0, 0, 0) != 0)
		fail("munmap 0x40000000 failed", 29);

	/* 2. ARCH_SET_GS / ARCH_GET_GS */
	g_main_teb[6] = 0xA1B2C3D4E5F60718ULL;
	if (sc6(SYS_arch_prctl, ARCH_SET_GS,
	    (uint64_t)(uintptr_t)g_main_teb, 0, 0, 0, 0) != 0)
		fail("ARCH_SET_GS failed", 5);
	uint64_t got_gs = 0;
	if (sc6(SYS_arch_prctl, ARCH_GET_GS,
	    (uint64_t)(uintptr_t)&got_gs, 0, 0, 0, 0) != 0)
		fail("ARCH_GET_GS failed", 6);
	if (got_gs != (uint64_t)(uintptr_t)g_main_teb)
		fail("ARCH_GET_GS mismatch", 7);

	if (!hw_gs) {
		puts_fd(1, "[linux_gs_test] ALL PASS\n");
		return 0;
	}

	/* 3. Direct hardware %gs:0x30 across syscalls */
	if (rd_gs_30() != 0xA1B2C3D4E5F60718ULL)
		fail("hw %gs:0x30 mismatch before getpid", 8);
	if (sc6(SYS_getpid, 0, 0, 0, 0, 0, 0) <= 0)
		fail("getpid failed", 9);
	if (rd_gs_30() != 0xA1B2C3D4E5F60718ULL)
		fail("hw %gs:0x30 mismatch after getpid", 10);

	/* 4. %gs:0x30 preserved across SIGUSR1 + sigaltstack + rt_sigreturn */
	struct l_stack_t ss;
	ss.ss_sp = (uint64_t)(uintptr_t)g_sigstk;
	ss.ss_flags = 0;
	ss.pad = 0;
	ss.ss_size = sizeof(g_sigstk);
	if (sc6(SYS_sigaltstack, (uint64_t)(uintptr_t)&ss, 0, 0, 0, 0, 0) != 0)
		fail("sigaltstack failed", 11);

	struct l_sigaction sa;
	sa.handler = (uint64_t)(uintptr_t)usr1_handler;
	sa.flags = SA_RESTORER | SA_SIGINFO | SA_ONSTACK;
	sa.restorer = (uint64_t)(uintptr_t)sig_restorer;
	sa.mask = 0;
	if (sc6(SYS_rt_sigaction, SIGUSR1, (uint64_t)(uintptr_t)&sa,
	    0, 8, 0, 0) != 0)
		fail("rt_sigaction failed", 12);

	int64_t mypid = sc6(SYS_getpid, 0, 0, 0, 0, 0, 0);
	if (sc6(SYS_kill, (uint64_t)mypid, SIGUSR1, 0, 0, 0, 0) != 0)
		fail("kill SIGUSR1 failed", 13);
	if (g_sig_hits != 1)
		fail("SIGUSR1 handler not invoked", 14);
	if (g_sig_gs != 0xA1B2C3D4E5F60718ULL)
		fail("hw %gs:0x30 corrupted in SIGUSR1 handler", 15);
	if (rd_gs_30() != 0xA1B2C3D4E5F60718ULL)
		fail("hw %gs:0x30 corrupted after rt_sigreturn", 16);

	/* 5. clone() thread with distinct %gs TEB */
	uint64_t cflags = CLONE_VM | CLONE_THREAD | CLONE_SIGHAND |
	    CLONE_FS | CLONE_FILES;
	uint64_t ttop = (uint64_t)(uintptr_t)(g_tstack + sizeof(g_tstack)) & ~15ULL;
	int64_t cr;
	__asm__ __volatile__(
	    "movq %1, %%rax\n\t"
	    "movq %2, %%rdi\n\t"
	    "movq %3, %%rsi\n\t"
	    "xorq %%rdx, %%rdx\n\t"
	    "xorq %%r10, %%r10\n\t"
	    "xorq %%r8, %%r8\n\t"
	    "syscall\n\t"
	    "testq %%rax, %%rax\n\t"
	    "jnz 1f\n\t"
	    "andq $-16, %%rsp\n\t"
	    "call clone_thr_main\n\t"
	    "1:\n\t"
	    : "=a"(cr)
	    : "r"((int64_t)SYS_clone), "r"(cflags), "r"(ttop)
	    : "rdi", "rsi", "rdx", "r8", "r10", "rcx", "r11", "memory");
	if (cr < 0)
		fail("clone failed", 17);
	while (__atomic_load_n(&g_thr_done, __ATOMIC_SEQ_CST) == 0)
		__asm__ __volatile__("pause");
	if (!g_thr_ok)
		fail("clone thread %gs check failed", 18);
	if (rd_gs_30() != 0xA1B2C3D4E5F60718ULL)
		fail("parent %gs corrupted by clone thread", 19);

	/* 6. fork() preserves %gs:0x30 in child and parent */
	int64_t fpid = sc6(SYS_fork, 0, 0, 0, 0, 0, 0);
	if (fpid < 0)
		fail("fork failed", 20);
	if (fpid == 0) {
		if (rd_gs_30() != 0xA1B2C3D4E5F60718ULL)
			sc6(SYS_exit, 21, 0, 0, 0, 0, 0);
		if (sc6(SYS_getpid, 0, 0, 0, 0, 0, 0) <= 0)
			sc6(SYS_exit, 22, 0, 0, 0, 0, 0);
		if (rd_gs_30() != 0xA1B2C3D4E5F60718ULL)
			sc6(SYS_exit, 23, 0, 0, 0, 0, 0);
		sc6(SYS_exit, 0, 0, 0, 0, 0, 0);
	}
	int32_t st = 0;
	if (sc6(SYS_wait4, (uint64_t)fpid, (uint64_t)(uintptr_t)&st,
	    0, 0, 0, 0) != fpid)
		fail("wait4 failed", 24);
	if (st != 0)
		fail("fork child %gs check failed", 25);
	if (rd_gs_30() != 0xA1B2C3D4E5F60718ULL)
		fail("parent %gs corrupted after fork", 26);

	puts_fd(1, "[linux_gs_test] HW_GS ALL PASS\n");
	return 0;
}

void __attribute__((noreturn)) _start(void);
__asm__(
    ".text\n"
    ".globl _start\n"
    "_start:\n"
    "movq (%rsp), %rdi\n"
    "leaq 8(%rsp), %rsi\n"
    "andq $-16, %rsp\n"
    "call c_main\n"
    "movq %rax, %rdi\n"
    "movq $60, %rax\n"
    "syscall\n"
);
