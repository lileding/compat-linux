#include <assert.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/sud.h>
#include <unistd.h>

#include "../runtime/dfly_syscall.h"

static volatile int g_dispatched_calls = 0;
static struct sud_uframe g_last_frame;

static void
__attribute__((used)) test_handler(struct sud_uframe *uf)
{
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
	assert(ver == SUD_VERSION);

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
	close(fd);
	printf("[test_sud] PASS\n");
	return 0;
}
