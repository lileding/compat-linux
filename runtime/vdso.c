#include <stdint.h>
#include "dfly_syscall.h"

#define VDSO_DATA_MAGIC	0x5644534f44415441ULL /* "VDSODATA" */

struct vdso_timespec {
	int64_t	tv_sec;
	int64_t	tv_nsec;
};

struct vdso_timeval {
	int64_t	tv_sec;
	int64_t	tv_usec;
};

struct vdso_kpmap_data {
	uint64_t			magic;
	const volatile int32_t		*upticks;
	const volatile struct vdso_timespec *ts_uptime;
	const volatile struct vdso_timespec *ts_realtime;
	const volatile int32_t		*fast_gtod;
};

volatile struct vdso_kpmap_data g_vdso_data
    __attribute__((section(".vdso_data"), used)) = {
	.magic = VDSO_DATA_MAGIC,
	.upticks = 0,
	.ts_uptime = 0,
	.ts_realtime = 0,
	.fast_gtod = 0,
};

static inline void
kpmap_read_ts(const volatile int32_t *upticks,
    const volatile struct vdso_timespec *pair, struct vdso_timespec *out)
{
	int32_t w, diff;
	do {
		w = *upticks;
		__asm__ __volatile__("lfence" ::: "memory");
		out->tv_sec = pair[w & 1].tv_sec;
		out->tv_nsec = pair[w & 1].tv_nsec;
		__asm__ __volatile__("lfence" ::: "memory");
		diff = *upticks - w;
	} while (diff > 1 || diff < 0);
}

static inline int
vdso_clock_to_dfly(int clk_id, uint64_t *dclk)
{
	switch (clk_id) {
	case 0: /* CLOCK_REALTIME */
		*dclk = DFLY_CLOCK_REALTIME;
		return 0;
	case 1: /* CLOCK_MONOTONIC */
	case 4: /* CLOCK_MONOTONIC_RAW */
		*dclk = DFLY_CLOCK_MONOTONIC;
		return 0;
	case 2: /* CLOCK_PROCESS_CPUTIME_ID */
		*dclk = DFLY_CLOCK_PROCESS_CPUTIME_ID;
		return 0;
	case 3: /* CLOCK_THREAD_CPUTIME_ID */
		*dclk = DFLY_CLOCK_THREAD_CPUTIME_ID;
		return 0;
	case 5: /* CLOCK_REALTIME_COARSE */
		*dclk = DFLY_CLOCK_REALTIME_FAST;
		return 0;
	case 6: /* CLOCK_MONOTONIC_COARSE */
		*dclk = DFLY_CLOCK_MONOTONIC_FAST;
		return 0;
	case 7: /* CLOCK_BOOTTIME */
		*dclk = DFLY_CLOCK_UPTIME;
		return 0;
	default:
		return -22; /* -EINVAL */
	}
}

__attribute__((visibility("default")))
int
__vdso_clock_gettime(int clk_id, struct vdso_timespec *tp)
{
	if (tp == 0)
		return -14; /* -EFAULT */

	const volatile int32_t *upticks = g_vdso_data.upticks;
	if (clk_id == 5 && upticks != 0 && g_vdso_data.ts_realtime != 0) {
		kpmap_read_ts(upticks, g_vdso_data.ts_realtime, tp);
		return 0;
	}
	if (clk_id == 6 && upticks != 0 && g_vdso_data.ts_uptime != 0) {
		kpmap_read_ts(upticks, g_vdso_data.ts_uptime, tp);
		return 0;
	}

	uint64_t dclk = 0;
	int err = vdso_clock_to_dfly(clk_id, &dclk);
	if (err < 0)
		return err;
	return (int)dfly_syscall2(DFLY_SYS_clock_gettime, dclk,
	    (uint64_t)(uintptr_t)tp);
}

int clock_gettime(int clk_id, struct vdso_timespec *tp)
    __attribute__((weak, alias("__vdso_clock_gettime"), visibility("default")));

__attribute__((visibility("default")))
int
__vdso_clock_getres(int clk_id, struct vdso_timespec *res)
{
	uint64_t dclk = 0;
	int err = vdso_clock_to_dfly(clk_id, &dclk);
	if (err < 0)
		return err;
	if (res == 0)
		return 0;
	return (int)dfly_syscall2(DFLY_SYS_clock_getres, dclk,
	    (uint64_t)(uintptr_t)res);
}

int clock_getres(int clk_id, struct vdso_timespec *res)
    __attribute__((weak, alias("__vdso_clock_getres"), visibility("default")));

__attribute__((visibility("default")))
int
__vdso_gettimeofday(struct vdso_timeval *tv, void *tz)
{
	const volatile int32_t *upticks = g_vdso_data.upticks;
	const volatile struct vdso_timespec *rt = g_vdso_data.ts_realtime;
	const volatile int32_t *fg = g_vdso_data.fast_gtod;
	if (tz == 0 && upticks != 0 && rt != 0 && fg != 0 && *fg != 0) {
		struct vdso_timespec ts;
		kpmap_read_ts(upticks, rt, &ts);
		if (tv != 0) {
			tv->tv_sec = ts.tv_sec;
			tv->tv_usec = ts.tv_nsec / 1000;
		}
		return 0;
	}
	return (int)dfly_syscall2(DFLY_SYS_gettimeofday,
	    (uint64_t)(uintptr_t)tv, (uint64_t)(uintptr_t)tz);
}

int gettimeofday(struct vdso_timeval *tv, void *tz)
    __attribute__((weak, alias("__vdso_gettimeofday"), visibility("default")));

__attribute__((visibility("default")))
int64_t
__vdso_time(int64_t *tloc)
{
	struct vdso_timespec ts;
	const volatile int32_t *upticks = g_vdso_data.upticks;
	const volatile struct vdso_timespec *rt = g_vdso_data.ts_realtime;
	if (upticks != 0 && rt != 0) {
		kpmap_read_ts(upticks, rt, &ts);
	} else {
		int64_t r = dfly_syscall2(DFLY_SYS_clock_gettime,
		    DFLY_CLOCK_REALTIME_FAST, (uint64_t)(uintptr_t)&ts);
		if (r < 0)
			return r;
	}
	if (tloc != 0)
		*tloc = ts.tv_sec;
	return ts.tv_sec;
}

int64_t time(int64_t *tloc)
    __attribute__((weak, alias("__vdso_time"), visibility("default")));

__attribute__((visibility("default")))
int
__vdso_getcpu(uint32_t *cpu, uint32_t *node, void *unused)
{
	(void)unused;
	if (cpu != 0)
		*cpu = 0;
	if (node != 0)
		*node = 0;
	return 0;
}

int getcpu(uint32_t *cpu, uint32_t *node, void *unused)
    __attribute__((weak, alias("__vdso_getcpu"), visibility("default")));
