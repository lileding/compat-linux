#include <stdint.h>
#include <stddef.h>

#define L_SYS_read		0
#define L_SYS_write		1
#define L_SYS_close		3
#define L_SYS_dup2		33
#define L_SYS_clone		56
#define L_SYS_fork		57
#define L_SYS_execve		59
#define L_SYS_wait4		61
#define L_SYS_exit_group	231
#define L_SYS_pipe2		293

#define CLONE_VM		0x00000100ULL
#define CLONE_VFORK		0x00004000ULL
#define SIGCHLD			17ULL
#define ENOENT			2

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

/* Clone with child_stack and immediately execve in child without touching stack locals */
static int64_t
clone_vfork_exec(void *child_stack, const char *path, char *const argv[], char *const envp[])
{
	int64_t pid;
	__asm__ __volatile__(
	    "movq %[flg], %%rdi\n\t"
	    "movq %[stk], %%rsi\n\t"
	    "xorl %%edx, %%edx\n\t"
	    "xorl %%r10d, %%r10d\n\t"
	    "xorl %%r8d, %%r8d\n\t"
	    "movl $56, %%eax\n\t"
	    "syscall\n\t"
	    "testq %%rax, %%rax\n\t"
	    "jnz 1f\n\t"
	    "movq %[pth], %%rdi\n\t"
	    "movq %[arg], %%rsi\n\t"
	    "movq %[env], %%rdx\n\t"
	    "movl $59, %%eax\n\t"
	    "syscall\n\t"
	    "movl $127, %%edi\n\t"
	    "movl $231, %%eax\n\t"
	    "syscall\n\t"
	    "1:\n\t"
	    : "=a"(pid)
	    : [flg]"r"(CLONE_VFORK | CLONE_VM | SIGCHLD),
	      [stk]"r"((uint64_t)(uintptr_t)child_stack),
	      [pth]"r"((uint64_t)(uintptr_t)path),
	      [arg]"r"((uint64_t)(uintptr_t)argv),
	      [env]"r"((uint64_t)(uintptr_t)envp)
	    : "rdi", "rsi", "rdx", "rcx", "r8", "r10", "r11", "memory");
	return pid;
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

static int
s_contains(const char *hay, const char *needle)
{
	size_t hl = s_len(hay);
	size_t nl = s_len(needle);
	if (nl == 0 || hl < nl)
		return 0;
	for (size_t i = 0; i <= hl - nl; i++) {
		size_t j = 0;
		while (j < nl && hay[i + j] == needle[j])
			j++;
		if (j == nl)
			return 1;
	}
	return 0;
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
	wr_str("[linux_proc_test] FAIL: ");
	wr_str(msg);
	wr_str(" val=");
	wr_i64(val);
	wr_str("\n");
	return 1;
}

#define CHECK(cond, name, val) do { \
	if (!(cond)) return fail_at((name), (int64_t)(val)); \
} while (0)

static int64_t
read_all(int fd, char *buf, size_t maxsz)
{
	size_t tot = 0;
	while (tot + 1 < maxsz) {
		int64_t n = sc3(L_SYS_read, (uint64_t)fd,
		    (uint64_t)(uintptr_t)(buf + tot), maxsz - 1 - tot);
		if (n <= 0)
			break;
		tot += (size_t)n;
	}
	buf[tot] = 0;
	return (int64_t)tot;
}

int
run_tests(void)
{
	int64_t r;
	int st = 0;

	/* Test 1: fork + exit 42 + wait4 */
	int64_t pid = sc0(L_SYS_fork);
	CHECK(pid >= 0, "fork test 1", pid);
	if (pid == 0)
		sc1(L_SYS_exit_group, 42);
	st = 0;
	r = sc4(L_SYS_wait4, (uint64_t)pid, (uint64_t)(uintptr_t)&st, 0, 0);
	CHECK(r == pid && ((st >> 8) & 0xff) == 42 && (st & 0x7f) == 0,
	    "wait4 exit 42", st);

	/* Test 2: fork + pipe + dup2 + native execve /bin/sh */
	int pfds[2] = {-1, -1};
	CHECK(sc2(L_SYS_pipe2, (uint64_t)(uintptr_t)pfds, 0) == 0, "pipe2 sh", -1);
	pid = sc0(L_SYS_fork);
	CHECK(pid >= 0, "fork sh", pid);
	if (pid == 0) {
		sc1(L_SYS_close, (uint64_t)pfds[0]);
		sc2(L_SYS_dup2, (uint64_t)pfds[1], 1);
		sc1(L_SYS_close, (uint64_t)pfds[1]);
		char *argv[] = {"sh", "-c", "uname -s && echo native_ok", NULL};
		char *envp[] = {NULL};
		sc3(L_SYS_execve, (uint64_t)(uintptr_t)"/bin/sh",
		    (uint64_t)(uintptr_t)argv, (uint64_t)(uintptr_t)envp);
		sc1(L_SYS_exit_group, 127);
	}
	sc1(L_SYS_close, (uint64_t)pfds[1]);
	char buf[256];
	zero_mem(buf, sizeof(buf));
	read_all(pfds[0], buf, sizeof(buf));
	sc1(L_SYS_close, (uint64_t)pfds[0]);
	st = 0;
	r = sc4(L_SYS_wait4, (uint64_t)pid, (uint64_t)(uintptr_t)&st, 0, 0);
	CHECK(r == pid && st == 0 && s_eq(buf, "DragonFly\nnative_ok\n"),
	    "native /bin/sh execve output", st);

	/* Test 3: clone(CLONE_VFORK|CLONE_VM|SIGCHLD) + execve /bin/echo */
	CHECK(sc2(L_SYS_pipe2, (uint64_t)(uintptr_t)pfds, 0) == 0, "pipe2 vfork", -1);
	int saved_stdout = (int)sc2(L_SYS_dup2, 1, 20);
	CHECK(saved_stdout == 20, "save stdout", saved_stdout);
	sc2(L_SYS_dup2, (uint64_t)pfds[1], 1);
	uint8_t cstack[8192];
	char *echo_argv[] = {"echo", "go_vfork_ok", NULL};
	char *echo_envp[] = {NULL};
	pid = clone_vfork_exec(cstack + sizeof(cstack), "/bin/echo", echo_argv, echo_envp);
	sc2(L_SYS_dup2, 20, 1);
	sc1(L_SYS_close, 20);
	sc1(L_SYS_close, (uint64_t)pfds[1]);
	CHECK(pid > 0, "clone_vfork_exec pid", pid);
	zero_mem(buf, sizeof(buf));
	read_all(pfds[0], buf, sizeof(buf));
	sc1(L_SYS_close, (uint64_t)pfds[0]);
	st = 0;
	r = sc4(L_SYS_wait4, (uint64_t)pid, (uint64_t)(uintptr_t)&st, 0, 0);
	CHECK(r == pid && st == 0 && s_eq(buf, "go_vfork_ok\n"),
	    "clone vfork /bin/echo output", st);

	/* Test 4: fork + execve Linux ELF /mnt/linux_hello */
	CHECK(sc2(L_SYS_pipe2, (uint64_t)(uintptr_t)pfds, 0) == 0, "pipe2 linux_hello", -1);
	pid = sc0(L_SYS_fork);
	CHECK(pid >= 0, "fork linux_hello", pid);
	if (pid == 0) {
		sc1(L_SYS_close, (uint64_t)pfds[0]);
		sc2(L_SYS_dup2, (uint64_t)pfds[1], 1);
		sc1(L_SYS_close, (uint64_t)pfds[1]);
		char *argv[] = {"/mnt/linux_hello", NULL};
		char *envp[] = {NULL};
		sc3(L_SYS_execve, (uint64_t)(uintptr_t)"/mnt/linux_hello",
		    (uint64_t)(uintptr_t)argv, (uint64_t)(uintptr_t)envp);
		sc1(L_SYS_exit_group, 127);
	}
	sc1(L_SYS_close, (uint64_t)pfds[1]);
	zero_mem(buf, sizeof(buf));
	read_all(pfds[0], buf, sizeof(buf));
	sc1(L_SYS_close, (uint64_t)pfds[0]);
	st = 0;
	r = sc4(L_SYS_wait4, (uint64_t)pid, (uint64_t)(uintptr_t)&st, 0, 0);
	CHECK(r == pid && st == 0 && s_contains(buf, "sysname=Linux"),
	    "linux ELF execve /mnt/linux_hello", st);

	/* Test 5: failed execve preserves SUD & returns -ENOENT */
	pid = sc0(L_SYS_fork);
	CHECK(pid >= 0, "fork enoent", pid);
	if (pid == 0) {
		char *argv[] = {"nonexistent", NULL};
		char *envp[] = {NULL};
		int64_t er = sc3(L_SYS_execve, (uint64_t)(uintptr_t)"/nonexistent_xyz_cmd",
		    (uint64_t)(uintptr_t)argv, (uint64_t)(uintptr_t)envp);
		if (er == -ENOENT)
			sc1(L_SYS_exit_group, 77);
		sc1(L_SYS_exit_group, 88);
	}
	st = 0;
	r = sc4(L_SYS_wait4, (uint64_t)pid, (uint64_t)(uintptr_t)&st, 0, 0);
	CHECK(r == pid && ((st >> 8) & 0xff) == 77, "failed execve ENOENT", st);

	wr_str("[linux_proc_test] ALL PASS\n");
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
