#include "translator.h"

struct efd_entry {
	int		in_use;
	int		rd_fd;
	int		wr_fd;
	int		nonblock;
	int		semaphore;
	int		pipe_has_byte;
	uint64_t	counter;
};

static struct efd_entry g_eventfds[64];
static volatile int g_efd_lock = 0;
static int g_efd_count = 0;


struct tfd_entry {
	int	in_use;
	int	kq_fd;
	int	nonblock;
	int64_t	val_ms;
	int64_t	interval_ms;
};

static struct tfd_entry g_timerfds[32];
static volatile int g_tfd_lock = 0;
static int g_tfd_count = 0;

static void tfd_lock(void) { while (__atomic_test_and_set(&g_tfd_lock, __ATOMIC_ACQUIRE)) ; }
static void tfd_unlock(void) { __atomic_clear(&g_tfd_lock, __ATOMIC_RELEASE); }

static struct tfd_entry *
tfd_find_locked(int fd)
{
	for (int i = 0; i < 32; i++) {
		if (g_timerfds[i].in_use && g_timerfds[i].kq_fd == fd)
			return &g_timerfds[i];
	}
	return NULL;
}

struct ino_watch {
	int		in_use;
	int32_t		wd;
	int		vfd;
	uint32_t	lmask;
};

#define INO_MAX_INSTANCES	32
#define INO_MAX_WATCHES		256

struct ino_entry {
	int		in_use;
	int		kq_fd;
	int		nonblock;
	int32_t		next_wd;
	struct ino_watch watches[INO_MAX_WATCHES];
};

static struct ino_entry g_inotifys[INO_MAX_INSTANCES];
static volatile int g_ino_lock = 0;
static int g_ino_count = 0;

static void ino_lock(void) { while (__atomic_test_and_set(&g_ino_lock, __ATOMIC_ACQUIRE)) ; }
static void ino_unlock(void) { __atomic_clear(&g_ino_lock, __ATOMIC_RELEASE); }

static struct ino_entry *
ino_find_locked(int fd)
{
	for (int i = 0; i < INO_MAX_INSTANCES; i++) {
		if (g_inotifys[i].in_use && g_inotifys[i].kq_fd == fd)
			return &g_inotifys[i];
	}
	return NULL;
}

#define PIDFD_MAX_INSTANCES	64

struct pidfd_entry {
	int		in_use;
	int		kq_fd;
	int32_t		pid;
	int		nonblock;
};

static struct pidfd_entry g_pidfds[PIDFD_MAX_INSTANCES];
static volatile int g_pfd_lock = 0;
static int g_pfd_count = 0;

static void pfd_lock(void) { while (__atomic_test_and_set(&g_pfd_lock, __ATOMIC_ACQUIRE)) ; }
static void pfd_unlock(void) { __atomic_clear(&g_pfd_lock, __ATOMIC_RELEASE); }

static struct pidfd_entry *
pfd_find_locked(int fd)
{
	for (int i = 0; i < PIDFD_MAX_INSTANCES; i++) {
		if (g_pidfds[i].in_use && g_pidfds[i].kq_fd == fd)
			return &g_pidfds[i];
	}
	return NULL;
}

int
pidfd_get_pid(int fd, int32_t *pid_out)
{
	if (__atomic_load_n(&g_pfd_count, __ATOMIC_ACQUIRE) == 0)
		return -1;
	pfd_lock();
	struct pidfd_entry *p = pfd_find_locked(fd);
	if (p == NULL) {
		pfd_unlock();
		return -1;
	}
	if (pid_out != NULL)
		*pid_out = p->pid;
	pfd_unlock();
	return 0;
}

int64_t
handle_pidfd_open(uint64_t pid_arg, uint64_t flags)
{
	int32_t pid = (int32_t)pid_arg;
	if (pid <= 0)
		return -L_EINVAL;
	if (flags & ~(uint64_t)L_PIDFD_NONBLOCK)
		return -L_EINVAL;

	int64_t kr = dfly_syscall2(DFLY_SYS_kill, (uint64_t)(int64_t)pid, 0);
	if (kr == -3)
		return -L_ESRCH;

	int64_t kq = dfly_syscall0(DFLY_SYS_kqueue);
	if (kq < 0)
		return bsd_neg_to_linux(kq);
	dfly_syscall3(DFLY_SYS_fcntl, (uint64_t)kq, DFLY_F_SETFD,
	    DFLY_FD_CLOEXEC);

	struct dfly_kevent kev;
	k_bzero(&kev, sizeof(kev));
	kev.ident = (uint64_t)(int64_t)pid;
	kev.filter = DFLY_EVFILT_PROC;
	kev.flags = DFLY_EV_ADD | DFLY_EV_ENABLE;
	kev.fflags = DFLY_NOTE_EXIT;
	int64_t r = dfly_syscall6(DFLY_SYS_kevent, (uint64_t)kq,
	    (uint64_t)(uintptr_t)&kev, 1, 0, 0, 0);
	if (r < 0) {
		dfly_syscall1(DFLY_SYS_close, (uint64_t)kq);
		return bsd_neg_to_linux(r);
	}

	pfd_lock();
	struct pidfd_entry *slot = NULL;
	for (int i = 0; i < PIDFD_MAX_INSTANCES; i++) {
		if (!g_pidfds[i].in_use) {
			slot = &g_pidfds[i];
			break;
		}
	}
	if (slot == NULL) {
		pfd_unlock();
		dfly_syscall1(DFLY_SYS_close, (uint64_t)kq);
		return -L_EMFILE;
	}
	slot->in_use = 1;
	slot->kq_fd = (int)kq;
	slot->pid = pid;
	slot->nonblock = (flags & L_PIDFD_NONBLOCK) ? 1 : 0;
	__atomic_add_fetch(&g_pfd_count, 1, __ATOMIC_RELEASE);
	pfd_unlock();
	return kq;
}

int64_t
handle_pidfd_send_signal(uint64_t pidfd_arg, uint64_t sig_arg,
    uint64_t info_ptr, uint64_t flags)
{
	if (flags != 0)
		return -L_EINVAL;
	int32_t pid = 0;
	if (pidfd_get_pid((int)(int32_t)pidfd_arg, &pid) < 0) {
		int64_t fr = dfly_syscall3(DFLY_SYS_fcntl, pidfd_arg,
		    DFLY_F_GETFD, 0);
		if (fr < 0)
			return -L_EBADF;
		return -L_EINVAL;
	}
	if (info_ptr != 0) {
		/* Validate user siginfo si_code if needed; allow SI_USER/SI_QUEUE (<= 0). */
		int32_t si_code = 0;
		k_memcpy(&si_code, (const void *)(uintptr_t)(info_ptr + 8), 4);
		if (si_code >= 0 && si_code != 0)
			return -L_EPERM;
	}
	return handle_kill((int64_t)pid, (int)(int32_t)sig_arg);
}

#define SFD_MAX_INSTANCES	16

struct sfd_entry {
	int		in_use;
	int		kq_fd;
	int		nonblock;
	uint64_t	lmask;
};

static struct sfd_entry g_signalfds[SFD_MAX_INSTANCES];
static volatile int g_sfd_lock = 0;
static int g_sfd_count = 0;

static void sfd_lock(void) { while (__atomic_test_and_set(&g_sfd_lock, __ATOMIC_ACQUIRE)) ; }
static void sfd_unlock(void) { __atomic_clear(&g_sfd_lock, __ATOMIC_RELEASE); }

static struct sfd_entry *
sfd_find_locked(int fd)
{
	for (int i = 0; i < SFD_MAX_INSTANCES; i++) {
		if (g_signalfds[i].in_use && g_signalfds[i].kq_fd == fd)
			return &g_signalfds[i];
	}
	return NULL;
}

static int64_t
sfd_apply_mask(int kq, uint64_t old_mask, uint64_t new_mask)
{
	struct dfly_kevent kevs[32];
	int nkev = 0;
	for (int lsig = 1; lsig <= 31; lsig++) {
		if (lsig == 9 || lsig == 19)
			continue;
		uint64_t bit = 1ULL << (lsig - 1);
		int had = (old_mask & bit) != 0;
		int want = (new_mask & bit) != 0;
		if (had == want)
			continue;
		int dsig = linux_sig_to_dfly(lsig);
		if (dsig <= 0)
			continue;
		struct dfly_kevent *kev = &kevs[nkev++];
		k_bzero(kev, sizeof(*kev));
		kev->ident = (uint64_t)dsig;
		kev->filter = DFLY_EVFILT_SIGNAL;
		kev->flags = want ? (DFLY_EV_ADD | DFLY_EV_ENABLE | DFLY_EV_CLEAR)
		    : DFLY_EV_DELETE;
	}
	if (nkev == 0)
		return 0;
	return bsd_neg_to_linux(dfly_syscall6(DFLY_SYS_kevent, (uint64_t)kq,
	    (uint64_t)(uintptr_t)kevs, (uint64_t)nkev, 0, 0, 0));
}

int64_t
handle_signalfd4(uint64_t fd_arg, uint64_t mask_ptr, uint64_t sizemask, uint64_t flags)
{
	if (sizemask != 8)
		return -L_EINVAL;
	if (mask_ptr == 0)
		return -L_EFAULT;
	if (flags & ~(uint64_t)(L_SFD_NONBLOCK | L_SFD_CLOEXEC))
		return -L_EINVAL;

	uint64_t new_mask = 0;
	k_memcpy(&new_mask, (const void *)(uintptr_t)mask_ptr, 8);
	new_mask &= ~((1ULL << (9 - 1)) | (1ULL << (19 - 1)));

	int32_t fd32 = (int32_t)fd_arg;
	if (fd32 != -1) {
		sfd_lock();
		struct sfd_entry *s = sfd_find_locked((int)fd32);
		if (s == NULL) {
			sfd_unlock();
			return -L_EINVAL;
		}
		uint64_t old_mask = s->lmask;
		s->lmask = new_mask;
		if (flags & L_SFD_NONBLOCK)
			s->nonblock = 1;
		sfd_unlock();
		if (flags & L_SFD_CLOEXEC)
			dfly_syscall3(DFLY_SYS_fcntl, (uint64_t)fd32,
			    DFLY_F_SETFD, DFLY_FD_CLOEXEC);
		int64_t r = sfd_apply_mask((int)fd32, old_mask, new_mask);
		if (r < 0)
			return r;
		return (int64_t)fd32;
	}

	int64_t kq = dfly_syscall0(DFLY_SYS_kqueue);
	if (kq < 0)
		return bsd_neg_to_linux(kq);
	if (flags & L_SFD_CLOEXEC)
		dfly_syscall3(DFLY_SYS_fcntl, (uint64_t)kq, DFLY_F_SETFD, DFLY_FD_CLOEXEC);

	sfd_lock();
	struct sfd_entry *slot = NULL;
	for (int i = 0; i < SFD_MAX_INSTANCES; i++) {
		if (!g_signalfds[i].in_use) {
			slot = &g_signalfds[i];
			break;
		}
	}
	if (slot == NULL) {
		sfd_unlock();
		dfly_syscall1(DFLY_SYS_close, (uint64_t)kq);
		return -L_EMFILE;
	}
	k_bzero(slot, sizeof(*slot));
	slot->in_use = 1;
	slot->kq_fd = (int)kq;
	slot->nonblock = (flags & L_SFD_NONBLOCK) ? 1 : 0;
	slot->lmask = new_mask;
	__atomic_add_fetch(&g_sfd_count, 1, __ATOMIC_RELEASE);
	sfd_unlock();

	int64_t r = sfd_apply_mask((int)kq, 0, new_mask);
	if (r < 0) {
		sfd_lock();
		slot->in_use = 0;
		__atomic_sub_fetch(&g_sfd_count, 1, __ATOMIC_RELEASE);
		sfd_unlock();
		dfly_syscall1(DFLY_SYS_close, (uint64_t)kq);
		return r;
	}
	return kq;
}

int64_t
handle_timerfd_create(uint64_t clockid, uint64_t flags)
{
	uint64_t dclk = 0;
	int64_t cerr = linux_clock_to_dfly(clockid, &dclk);
	if (cerr < 0)
		return cerr;
	(void)dclk;
	if (flags & ~(uint64_t)(L_TFD_NONBLOCK | L_TFD_CLOEXEC))
		return -L_EINVAL;
	int64_t kq = dfly_syscall0(DFLY_SYS_kqueue);
	if (kq < 0)
		return bsd_neg_to_linux(kq);
	if (flags & L_TFD_CLOEXEC)
		dfly_syscall3(DFLY_SYS_fcntl, (uint64_t)kq, DFLY_F_SETFD, DFLY_FD_CLOEXEC);

	tfd_lock();
	struct tfd_entry *slot = NULL;
	for (int i = 0; i < 32; i++) {
		if (!g_timerfds[i].in_use) {
			slot = &g_timerfds[i];
			break;
		}
	}
	if (slot == NULL) {
		tfd_unlock();
		dfly_syscall1(DFLY_SYS_close, (uint64_t)kq);
		return -L_EMFILE;
	}
	k_bzero(slot, sizeof(*slot));
	slot->in_use = 1;
	slot->kq_fd = (int)kq;
	slot->nonblock = (flags & L_TFD_NONBLOCK) ? 1 : 0;
	__atomic_add_fetch(&g_tfd_count, 1, __ATOMIC_RELEASE);
	tfd_unlock();
	return kq;
}

static int64_t
timespec_to_ms(const struct linux_timespec *ts)
{
	if (ts->tv_sec == 0 && ts->tv_nsec == 0)
		return 0;
	int64_t ms = ts->tv_sec * 1000LL + (ts->tv_nsec + 999999LL) / 1000000LL;
	if (ms <= 0)
		ms = 1;
	return ms;
}

int64_t
handle_timerfd_settime(uint64_t fd, uint64_t flags, uint64_t new_ptr, uint64_t old_ptr)
{
	if (new_ptr == 0)
		return -L_EFAULT;
	struct linux_itimerspec nits;
	k_memcpy(&nits, (const void *)(uintptr_t)new_ptr, sizeof(nits));
	int64_t val_ms = timespec_to_ms(&nits.it_value);
	if ((flags & L_TFD_TIMER_ABSTIME) && val_ms > 0) {
		struct linux_timespec now;
		dfly_syscall2(DFLY_SYS_clock_gettime, DFLY_CLOCK_MONOTONIC, (uint64_t)(uintptr_t)&now);
		int64_t now_ms = timespec_to_ms(&now);
		val_ms -= now_ms;
		if (val_ms <= 0)
			val_ms = 1;
	}
	int64_t int_ms = timespec_to_ms(&nits.it_interval);

	tfd_lock();
	struct tfd_entry *t = tfd_find_locked((int)fd);
	if (t == NULL) {
		tfd_unlock();
		return -L_EINVAL;
	}
	if (old_ptr != 0)
		k_bzero((void *)(uintptr_t)old_ptr, sizeof(struct linux_itimerspec));
	t->val_ms = val_ms;
	t->interval_ms = int_ms;
	tfd_unlock();

	struct dfly_kevent kev;
	k_bzero(&kev, sizeof(kev));
	kev.ident = 1;
	kev.filter = DFLY_EVFILT_TIMER;
	if (val_ms == 0) {
		kev.flags = DFLY_EV_DELETE;
		dfly_syscall6(DFLY_SYS_kevent, fd, (uint64_t)(uintptr_t)&kev, 1, 0, 0, 0);
		return 0;
	}
	kev.flags = DFLY_EV_ADD | DFLY_EV_ENABLE;
	if (int_ms == 0)
		kev.flags |= DFLY_EV_ONESHOT;
	kev.data = val_ms;
	return bsd_neg_to_linux(dfly_syscall6(DFLY_SYS_kevent, fd,
	    (uint64_t)(uintptr_t)&kev, 1, 0, 0, 0));
}

int64_t
handle_timerfd_gettime(uint64_t fd, uint64_t curr_ptr)
{
	if (curr_ptr == 0)
		return -L_EFAULT;
	tfd_lock();
	struct tfd_entry *t = tfd_find_locked((int)fd);
	if (t == NULL) {
		tfd_unlock();
		return -L_EINVAL;
	}
	struct linux_itimerspec its;
	k_bzero(&its, sizeof(its));
	its.it_interval.tv_sec = t->interval_ms / 1000LL;
	its.it_interval.tv_nsec = (t->interval_ms % 1000LL) * 1000000LL;
	its.it_value.tv_sec = t->val_ms / 1000LL;
	its.it_value.tv_nsec = (t->val_ms % 1000LL) * 1000000LL;
	tfd_unlock();
	k_memcpy((void *)(uintptr_t)curr_ptr, &its, sizeof(its));
	return 0;
}

int64_t
handle_inotify_init1(uint64_t flags)
{
	if (flags & ~(uint64_t)(L_IN_NONBLOCK | L_IN_CLOEXEC))
		return -L_EINVAL;
	int64_t kq = dfly_syscall0(DFLY_SYS_kqueue);
	if (kq < 0)
		return bsd_neg_to_linux(kq);
	if (flags & L_IN_CLOEXEC)
		dfly_syscall3(DFLY_SYS_fcntl, (uint64_t)kq, DFLY_F_SETFD, DFLY_FD_CLOEXEC);

	ino_lock();
	struct ino_entry *slot = NULL;
	for (int i = 0; i < INO_MAX_INSTANCES; i++) {
		if (!g_inotifys[i].in_use) {
			slot = &g_inotifys[i];
			break;
		}
	}
	if (slot == NULL) {
		ino_unlock();
		dfly_syscall1(DFLY_SYS_close, (uint64_t)kq);
		return -L_EMFILE;
	}
	k_bzero(slot, sizeof(*slot));
	slot->in_use = 1;
	slot->kq_fd = (int)kq;
	slot->nonblock = (flags & L_IN_NONBLOCK) ? 1 : 0;
	slot->next_wd = 1;
	__atomic_add_fetch(&g_ino_count, 1, __ATOMIC_RELEASE);
	ino_unlock();
	return kq;
}

int64_t
handle_inotify_add_watch(uint64_t fd, uint64_t path_ptr, uint64_t mask)
{
	if (path_ptr == 0)
		return -L_EFAULT;
	int64_t vfd = dfly_syscall3(DFLY_SYS_open, path_ptr,
	    DFLY_O_RDONLY | DFLY_O_CLOEXEC, 0);
	if (vfd < 0)
		return bsd_neg_to_linux(vfd);

	uint32_t fflags = DFLY_NOTE_DELETE | DFLY_NOTE_WRITE | DFLY_NOTE_EXTEND |
	    DFLY_NOTE_ATTRIB | DFLY_NOTE_LINK | DFLY_NOTE_RENAME | DFLY_NOTE_REVOKE;

	ino_lock();
	struct ino_entry *ie = ino_find_locked((int)fd);
	if (ie == NULL) {
		ino_unlock();
		dfly_syscall1(DFLY_SYS_close, (uint64_t)vfd);
		return -L_EBADF;
	}
	struct ino_watch *w = NULL;
	for (int i = 0; i < INO_MAX_WATCHES; i++) {
		if (!ie->watches[i].in_use) {
			w = &ie->watches[i];
			break;
		}
	}
	if (w == NULL) {
		ino_unlock();
		dfly_syscall1(DFLY_SYS_close, (uint64_t)vfd);
		return -L_ENOSPC;
	}
	int32_t wd = ie->next_wd++;
	w->in_use = 1;
	w->wd = wd;
	w->vfd = (int)vfd;
	w->lmask = (uint32_t)mask;
	ino_unlock();

	struct dfly_kevent kev;
	k_bzero(&kev, sizeof(kev));
	kev.ident = (uint64_t)vfd;
	kev.filter = DFLY_EVFILT_VNODE;
	kev.flags = DFLY_EV_ADD | DFLY_EV_ENABLE | DFLY_EV_CLEAR;
	kev.fflags = fflags;
	kev.udata = (uint64_t)(uint32_t)wd;
	int64_t kr = dfly_syscall6(DFLY_SYS_kevent, fd,
	    (uint64_t)(uintptr_t)&kev, 1, 0, 0, 0);
	if (kr < 0) {
		ino_lock();
		w->in_use = 0;
		ino_unlock();
		dfly_syscall1(DFLY_SYS_close, (uint64_t)vfd);
		return bsd_neg_to_linux(kr);
	}
	return (int64_t)wd;
}

int64_t
handle_inotify_rm_watch(uint64_t fd, uint64_t wd)
{
	int vfd = -1;
	ino_lock();
	struct ino_entry *ie = ino_find_locked((int)fd);
	if (ie == NULL) {
		ino_unlock();
		return -L_EBADF;
	}
	for (int i = 0; i < INO_MAX_WATCHES; i++) {
		if (ie->watches[i].in_use && ie->watches[i].wd == (int32_t)wd) {
			vfd = ie->watches[i].vfd;
			ie->watches[i].in_use = 0;
			break;
		}
	}
	ino_unlock();
	if (vfd < 0)
		return -L_EINVAL;
	struct dfly_kevent kev;
	k_bzero(&kev, sizeof(kev));
	kev.ident = (uint64_t)vfd;
	kev.filter = DFLY_EVFILT_VNODE;
	kev.flags = DFLY_EV_DELETE;
	dfly_syscall6(DFLY_SYS_kevent, fd, (uint64_t)(uintptr_t)&kev, 1, 0, 0, 0);
	dfly_syscall1(DFLY_SYS_close, (uint64_t)vfd);
	return 0;
}

static void
efd_lock(void)
{
	while (__atomic_test_and_set(&g_efd_lock, __ATOMIC_ACQUIRE))
		;
}

static void
efd_unlock(void)
{
	__atomic_clear(&g_efd_lock, __ATOMIC_RELEASE);
}

static struct efd_entry *
efd_find_locked(int fd)
{
	for (int i = 0; i < 64; i++) {
		if (g_eventfds[i].in_use && g_eventfds[i].rd_fd == fd)
			return &g_eventfds[i];
	}
	return NULL;
}

int64_t
handle_eventfd2(uint64_t initval, uint64_t flags)
{
	if (flags & ~(uint64_t)(L_EFD_SEMAPHORE | L_EFD_NONBLOCK | L_EFD_CLOEXEC))
		return -L_EINVAL;

	int fds[2];
	uint64_t pflags = DFLY_O_NONBLOCK;
	if (flags & L_EFD_CLOEXEC)
		pflags |= DFLY_O_CLOEXEC;
	int64_t pr = dfly_pipe2(fds, pflags);
	if (pr < 0)
		return bsd_neg_to_linux(pr);

	int wr_fd = fds[1];
	int64_t hi = dfly_syscall3(DFLY_SYS_fcntl, (uint64_t)fds[1],
	    DFLY_F_DUPFD_CLOEXEC, 256);
	if (hi >= 0) {
		dfly_syscall1(DFLY_SYS_close, (uint64_t)fds[1]);
		wr_fd = (int)hi;
	} else {
		dfly_syscall3(DFLY_SYS_fcntl, (uint64_t)fds[1],
		    DFLY_F_SETFD, DFLY_FD_CLOEXEC);
	}

	efd_lock();
	struct efd_entry *slot = NULL;
	for (int i = 0; i < 64; i++) {
		if (!g_eventfds[i].in_use) {
			slot = &g_eventfds[i];
			break;
		}
	}
	if (slot == NULL) {
		efd_unlock();
		dfly_syscall1(DFLY_SYS_close, (uint64_t)fds[0]);
		dfly_syscall1(DFLY_SYS_close, (uint64_t)wr_fd);
		return -L_EMFILE;
	}

	k_bzero(slot, sizeof(*slot));
	slot->in_use = 1;
	slot->rd_fd = fds[0];
	slot->wr_fd = wr_fd;
	slot->nonblock = (flags & L_EFD_NONBLOCK) ? 1 : 0;
	slot->semaphore = (flags & L_EFD_SEMAPHORE) ? 1 : 0;
	slot->counter = (uint64_t)(uint32_t)initval;
	slot->pipe_has_byte = 0;
	if (slot->counter > 0) {
		uint8_t b = 1;
		dfly_syscall3(DFLY_SYS_write, (uint64_t)wr_fd,
		    (uint64_t)(uintptr_t)&b, 1);
		slot->pipe_has_byte = 1;
	}
	__atomic_add_fetch(&g_efd_count, 1, __ATOMIC_RELEASE);
	efd_unlock();
	return (int64_t)fds[0];
}

int64_t
handle_read(uint64_t fd, uint64_t buf, uint64_t count)
{
	if (__atomic_load_n(&g_efd_count, __ATOMIC_ACQUIRE) > 0) {
		efd_lock();
		struct efd_entry *e = efd_find_locked((int)fd);
		if (e != NULL) {
			if (count < 8) {
				efd_unlock();
				return -L_EINVAL;
			}
			if (buf == 0) {
				efd_unlock();
				return -L_EFAULT;
			}
			for (;;) {
				if (e->counter > 0) {
					uint64_t val = e->semaphore ? 1ULL : e->counter;
					e->counter -= val;
					if (e->counter == 0 && e->pipe_has_byte) {
						uint8_t dummy[16];
						dfly_syscall3(DFLY_SYS_read,
						    (uint64_t)e->rd_fd,
						    (uint64_t)(uintptr_t)dummy,
						    sizeof(dummy));
						e->pipe_has_byte = 0;
					}
					efd_unlock();
					k_memcpy((void *)(uintptr_t)buf, &val, 8);
					return 8;
				}
				if (e->nonblock) {
					efd_unlock();
					return -L_EAGAIN;
				}
				int wfd = e->rd_fd;
				efd_unlock();

				struct dfly_pollfd pfd;
				pfd.fd = wfd;
				pfd.events = DFLY_POLLIN;
				pfd.revents = 0;
				int64_t pr = dfly_syscall3(DFLY_SYS_poll,
				    (uint64_t)(uintptr_t)&pfd, 1, (uint64_t)-1);
				if (pr < 0)
					return bsd_neg_to_linux(pr);

				efd_lock();
				e = efd_find_locked((int)fd);
				if (e == NULL) {
					efd_unlock();
					return -L_EBADF;
				}
			}
		}
		efd_unlock();
	}
	if (__atomic_load_n(&g_tfd_count, __ATOMIC_ACQUIRE) > 0) {
		tfd_lock();
		struct tfd_entry *t = tfd_find_locked((int)fd);
		if (t != NULL) {
			int nb = t->nonblock;
			int64_t iv = t->interval_ms;
			int64_t vm = t->val_ms;
			tfd_unlock();
			if (count < 8)
				return -L_EINVAL;
			if (buf == 0)
				return -L_EFAULT;
			struct linux_timespec zts;
			k_bzero(&zts, sizeof(zts));
			struct dfly_kevent kev;
			k_bzero(&kev, sizeof(kev));
			int64_t kr = dfly_syscall6(DFLY_SYS_kevent, fd, 0, 0,
			    (uint64_t)(uintptr_t)&kev, 1,
			    nb ? (uint64_t)(uintptr_t)&zts : 0);
			if (kr < 0)
				return bsd_neg_to_linux(kr);
			if (kr == 0)
				return -L_EAGAIN;
			uint64_t exp = (kev.data > 0) ? (uint64_t)kev.data : 1ULL;
			if (iv > 0 && iv != vm) {
				struct dfly_kevent rkev;
				k_bzero(&rkev, sizeof(rkev));
				rkev.ident = 1;
				rkev.filter = DFLY_EVFILT_TIMER;
				rkev.flags = DFLY_EV_ADD | DFLY_EV_ENABLE;
				rkev.data = iv;
				dfly_syscall6(DFLY_SYS_kevent, fd,
				    (uint64_t)(uintptr_t)&rkev, 1, 0, 0, 0);
				tfd_lock();
				struct tfd_entry *t2 = tfd_find_locked((int)fd);
				if (t2 != NULL)
					t2->val_ms = iv;
				tfd_unlock();
			}
			k_memcpy((void *)(uintptr_t)buf, &exp, 8);
			return 8;
		}
		tfd_unlock();
	}
	if (__atomic_load_n(&g_ino_count, __ATOMIC_ACQUIRE) > 0) {
		ino_lock();
		struct ino_entry *ie = ino_find_locked((int)fd);
		if (ie != NULL) {
			int nb = ie->nonblock;
			ino_unlock();
			if (count < sizeof(struct linux_inotify_event))
				return -L_EINVAL;
			if (buf == 0)
				return -L_EFAULT;
			struct linux_timespec zts;
			k_bzero(&zts, sizeof(zts));
			struct dfly_kevent kevs[16];
			int64_t kr = dfly_syscall6(DFLY_SYS_kevent, fd, 0, 0,
			    (uint64_t)(uintptr_t)kevs, 16,
			    nb ? (uint64_t)(uintptr_t)&zts : 0);
			if (kr < 0)
				return bsd_neg_to_linux(kr);
			if (kr == 0)
				return -L_EAGAIN;
			size_t out_pos = 0;
			uint8_t *out = (uint8_t *)(uintptr_t)buf;
			for (int64_t i = 0; i < kr; i++) {
				if (out_pos + sizeof(struct linux_inotify_event) > count)
					break;
				struct linux_inotify_event ev;
				k_bzero(&ev, sizeof(ev));
				ev.wd = (int32_t)(uint32_t)kevs[i].udata;
				uint32_t ff = kevs[i].fflags;
				if (ff & (DFLY_NOTE_WRITE | DFLY_NOTE_EXTEND))
					ev.mask |= L_IN_MODIFY;
				if (ff & DFLY_NOTE_ATTRIB)
					ev.mask |= L_IN_ATTRIB;
				if (ff & DFLY_NOTE_DELETE)
					ev.mask |= L_IN_DELETE_SELF;
				if (ff & DFLY_NOTE_RENAME)
					ev.mask |= L_IN_MOVE_SELF;
				k_memcpy(out + out_pos, &ev, sizeof(ev));
				out_pos += sizeof(ev);
			}
			return (int64_t)out_pos;
		}
		ino_unlock();
	}
	if (__atomic_load_n(&g_sfd_count, __ATOMIC_ACQUIRE) > 0) {
		sfd_lock();
		struct sfd_entry *s = sfd_find_locked((int)fd);
		if (s != NULL) {
			int nb = s->nonblock;
			sfd_unlock();
			if (count < sizeof(struct linux_signalfd_siginfo))
				return -L_EINVAL;
			if (buf == 0)
				return -L_EFAULT;
			size_t max_ev = count / sizeof(struct linux_signalfd_siginfo);
			if (max_ev > 16)
				max_ev = 16;
			struct linux_timespec zts;
			k_bzero(&zts, sizeof(zts));
			struct dfly_kevent kevs[16];
			for (;;) {
				int64_t kr = dfly_syscall6(DFLY_SYS_kevent, fd, 0, 0,
				    (uint64_t)(uintptr_t)kevs, (uint64_t)max_ev,
				    nb ? (uint64_t)(uintptr_t)&zts : 0);
				if (kr < 0)
					return bsd_neg_to_linux(kr);
				if (kr == 0)
					return -L_EAGAIN;
				size_t out_pos = 0;
				uint8_t *out = (uint8_t *)(uintptr_t)buf;
				for (int64_t i = 0; i < kr; i++) {
					int lsig = dfly_sig_to_linux((int)kevs[i].ident);
					if (lsig <= 0)
						continue;
					struct linux_signalfd_siginfo si;
					k_bzero(&si, sizeof(si));
					si.ssi_signo = (uint32_t)lsig;
					if (lsig == 17) /* SIGCHLD -> CLD_EXITED */
						si.ssi_code = 1;
					k_memcpy(out + out_pos, &si, sizeof(si));
					out_pos += sizeof(si);
				}
				if (out_pos > 0)
					return (int64_t)out_pos;
				if (nb)
					return -L_EAGAIN;
			}
		}
		sfd_unlock();
	}
	{
		int64_t nl_ret = 0;
		if (nl_try_read_fd((int)fd, buf, count, &nl_ret))
			return nl_ret;
	}
	int64_t rr = dfly_syscall3(DFLY_SYS_read, fd, buf, count);
	if (rr == 0 && count > 0 &&
	    dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_TIOCISPTMASTER, 0) == 0)
		return -L_EIO;
	return bsd_neg_to_linux(rr);
}

int64_t
handle_write(uint64_t fd, uint64_t buf, uint64_t count)
{
	if (__atomic_load_n(&g_efd_count, __ATOMIC_ACQUIRE) > 0) {
		efd_lock();
		struct efd_entry *e = efd_find_locked((int)fd);
		if (e != NULL) {
			if (count < 8) {
				efd_unlock();
				return -L_EINVAL;
			}
			if (buf == 0) {
				efd_unlock();
				return -L_EFAULT;
			}
			uint64_t add = 0;
			k_memcpy(&add, (const void *)(uintptr_t)buf, 8);
			if (add == 0xffffffffffffffffULL) {
				efd_unlock();
				return -L_EINVAL;
			}
			if (add == 0) {
				efd_unlock();
				return 8;
			}
			if (add > 0xfffffffffffffffeULL - e->counter) {
				efd_unlock();
				return -L_EAGAIN;
			}
			e->counter += add;
			if (!e->pipe_has_byte) {
				uint8_t b = 1;
				dfly_syscall3(DFLY_SYS_write,
				    (uint64_t)e->wr_fd,
				    (uint64_t)(uintptr_t)&b, 1);
				e->pipe_has_byte = 1;
			}
			efd_unlock();
			return 8;
		}
		efd_unlock();
	}
	{
		int64_t nl_ret = 0;
		if (nl_try_write_fd((int)fd, buf, count, &nl_ret))
			return nl_ret;
	}
	return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_write, fd, buf, count));
}

int64_t
handle_close(uint64_t fd)
{
	int wr_fd = -1;
	if (__atomic_load_n(&g_efd_count, __ATOMIC_ACQUIRE) > 0) {
		efd_lock();
		struct efd_entry *e = efd_find_locked((int)fd);
		if (e != NULL) {
			wr_fd = e->wr_fd;
			e->in_use = 0;
			__atomic_sub_fetch(&g_efd_count, 1, __ATOMIC_RELEASE);
		}
		efd_unlock();
		if (wr_fd >= 0)
			dfly_syscall1(DFLY_SYS_close, (uint64_t)wr_fd);
	}
	if (__atomic_load_n(&g_tfd_count, __ATOMIC_ACQUIRE) > 0) {
		tfd_lock();
		struct tfd_entry *t = tfd_find_locked((int)fd);
		if (t != NULL) {
			t->in_use = 0;
			__atomic_sub_fetch(&g_tfd_count, 1, __ATOMIC_RELEASE);
		}
		tfd_unlock();
	}
	if (__atomic_load_n(&g_ino_count, __ATOMIC_ACQUIRE) > 0) {
		int vfds[INO_MAX_WATCHES];
		int nv = 0;
		ino_lock();
		struct ino_entry *ie = ino_find_locked((int)fd);
		if (ie != NULL) {
			for (int i = 0; i < INO_MAX_WATCHES; i++) {
				if (ie->watches[i].in_use && nv < INO_MAX_WATCHES)
					vfds[nv++] = ie->watches[i].vfd;
			}
			ie->in_use = 0;
			__atomic_sub_fetch(&g_ino_count, 1, __ATOMIC_RELEASE);
		}
		ino_unlock();
		for (int i = 0; i < nv; i++)
			dfly_syscall1(DFLY_SYS_close, (uint64_t)vfds[i]);
	}
	if (__atomic_load_n(&g_sfd_count, __ATOMIC_ACQUIRE) > 0) {
		sfd_lock();
		struct sfd_entry *s = sfd_find_locked((int)fd);
		if (s != NULL) {
			s->in_use = 0;
			__atomic_sub_fetch(&g_sfd_count, 1, __ATOMIC_RELEASE);
		}
		sfd_unlock();
	}
	if (__atomic_load_n(&g_pfd_count, __ATOMIC_ACQUIRE) > 0) {
		pfd_lock();
		struct pidfd_entry *p = pfd_find_locked((int)fd);
		if (p != NULL) {
			p->in_use = 0;
			__atomic_sub_fetch(&g_pfd_count, 1, __ATOMIC_RELEASE);
		}
		pfd_unlock();
	}
	nl_close_fd((int)fd);
	tr_procfs_on_close((int)fd);
	tr_mmap_on_close((int)fd);
	return bsd_neg_to_linux(dfly_syscall1(DFLY_SYS_close, fd));
}

int64_t
handle_fcntl(uint64_t fd, uint64_t cmd, uint64_t arg)
{
	switch (cmd) {
	case L_F_DUPFD:
	case L_F_GETFD:
	case L_F_SETFD:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_fcntl, fd, cmd, arg));
	case L_F_SETOWN:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_fcntl, fd, DFLY_F_SETOWN, arg));
	case L_F_GETOWN:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_fcntl, fd, DFLY_F_GETOWN, arg));
	case L_F_GETFL: {
		if (__atomic_load_n(&g_efd_count, __ATOMIC_ACQUIRE) > 0) {
			efd_lock();
			struct efd_entry *e = efd_find_locked((int)fd);
			if (e != NULL) {
				int nb = e->nonblock;
				efd_unlock();
				return (int64_t)(L_O_RDWR | (nb ? L_O_NONBLOCK : 0));
			}
			efd_unlock();
		}
		if (__atomic_load_n(&g_ino_count, __ATOMIC_ACQUIRE) > 0) {
			ino_lock();
			struct ino_entry *ie = ino_find_locked((int)fd);
			if (ie != NULL) {
				int nb = ie->nonblock;
				ino_unlock();
				return (int64_t)(L_O_RDONLY | (nb ? L_O_NONBLOCK : 0));
			}
			ino_unlock();
		}
		if (__atomic_load_n(&g_tfd_count, __ATOMIC_ACQUIRE) > 0) {
			tfd_lock();
			struct tfd_entry *te = tfd_find_locked((int)fd);
			if (te != NULL) {
				int nb = te->nonblock;
				tfd_unlock();
				return (int64_t)(L_O_RDWR | (nb ? L_O_NONBLOCK : 0));
			}
			tfd_unlock();
		}
		if (__atomic_load_n(&g_sfd_count, __ATOMIC_ACQUIRE) > 0) {
			sfd_lock();
			struct sfd_entry *se = sfd_find_locked((int)fd);
			if (se != NULL) {
				int nb = se->nonblock;
				sfd_unlock();
				return (int64_t)(L_O_RDWR | (nb ? L_O_NONBLOCK : 0));
			}
			sfd_unlock();
		}
		int64_t r = dfly_syscall3(DFLY_SYS_fcntl, fd, DFLY_F_GETFL, 0);
		if (r < 0)
			return bsd_neg_to_linux(r);
		return (int64_t)dfly_oflags_to_linux((uint64_t)r);
	}
	case L_F_SETFL: {
		if (__atomic_load_n(&g_efd_count, __ATOMIC_ACQUIRE) > 0) {
			efd_lock();
			struct efd_entry *e = efd_find_locked((int)fd);
			if (e != NULL) {
				e->nonblock = (arg & L_O_NONBLOCK) ? 1 : 0;
				efd_unlock();
				return 0;
			}
			efd_unlock();
		}
		if (__atomic_load_n(&g_ino_count, __ATOMIC_ACQUIRE) > 0) {
			ino_lock();
			struct ino_entry *ie = ino_find_locked((int)fd);
			if (ie != NULL) {
				ie->nonblock = (arg & L_O_NONBLOCK) ? 1 : 0;
				ino_unlock();
				return 0;
			}
			ino_unlock();
		}
		if (__atomic_load_n(&g_tfd_count, __ATOMIC_ACQUIRE) > 0) {
			tfd_lock();
			struct tfd_entry *te = tfd_find_locked((int)fd);
			if (te != NULL) {
				te->nonblock = (arg & L_O_NONBLOCK) ? 1 : 0;
				tfd_unlock();
				return 0;
			}
			tfd_unlock();
		}
		if (__atomic_load_n(&g_sfd_count, __ATOMIC_ACQUIRE) > 0) {
			sfd_lock();
			struct sfd_entry *se = sfd_find_locked((int)fd);
			if (se != NULL) {
				se->nonblock = (arg & L_O_NONBLOCK) ? 1 : 0;
				sfd_unlock();
				return 0;
			}
			sfd_unlock();
		}
		return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_fcntl, fd,
		    DFLY_F_SETFL, linux_oflags_to_dfly(arg)));
	}
	case L_F_DUPFD_CLOEXEC:
		return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_fcntl, fd,
		    DFLY_F_DUPFD_CLOEXEC, arg));
	case L_F_GETPIPE_SZ:
		return 16384;
	case L_F_SETPIPE_SZ:
		return ((int64_t)arg <= 0) ? -L_EINVAL : 16384;
	case L_F_ADD_SEALS:
	case L_F_GET_SEALS:
		return 0;
	case L_F_GETLK:
	case L_F_SETLK:
	case L_F_SETLKW:
	case L_F_OFD_GETLK:
	case L_F_OFD_SETLK:
	case L_F_OFD_SETLKW: {
		if (arg == 0)
			return -L_EFAULT;
		struct linux_flock lf;
		k_memcpy(&lf, (const void *)(uintptr_t)arg, sizeof(lf));
		int is_ofd = (cmd == L_F_OFD_GETLK || cmd == L_F_OFD_SETLK ||
		    cmd == L_F_OFD_SETLKW);
		if (is_ofd && lf.l_pid != 0)
			return -L_EINVAL;
		struct dfly_flock df;
		k_bzero(&df, sizeof(df));
		df.l_start = lf.l_start;
		df.l_len = lf.l_len;
		df.l_pid = lf.l_pid;
		df.l_whence = lf.l_whence;
		if (lf.l_type == L_F_RDLCK)
			df.l_type = DFLY_F_RDLCK;
		else if (lf.l_type == L_F_WRLCK)
			df.l_type = DFLY_F_WRLCK;
		else if (lf.l_type == L_F_UNLCK)
			df.l_type = DFLY_F_UNLCK;
		else
			return -L_EINVAL;

		uint64_t dcmd;
		if (cmd == L_F_GETLK || cmd == L_F_OFD_GETLK)
			dcmd = DFLY_F_GETLK;
		else if (cmd == L_F_SETLK || cmd == L_F_OFD_SETLK)
			dcmd = DFLY_F_SETLK;
		else
			dcmd = DFLY_F_SETLKW;
		int64_t r = dfly_syscall3(DFLY_SYS_fcntl, fd, dcmd,
		    (uint64_t)(uintptr_t)&df);
		if (r < 0)
			return bsd_neg_to_linux(r);
		if (cmd == L_F_GETLK || cmd == L_F_OFD_GETLK) {
			k_bzero(&lf, sizeof(lf));
			lf.l_start = df.l_start;
			lf.l_len = df.l_len;
			lf.l_pid = df.l_pid;
			lf.l_whence = df.l_whence;
			if (df.l_type == DFLY_F_RDLCK)
				lf.l_type = L_F_RDLCK;
			else if (df.l_type == DFLY_F_WRLCK)
				lf.l_type = L_F_WRLCK;
			else
				lf.l_type = L_F_UNLCK;
			k_memcpy((void *)(uintptr_t)arg, &lf, sizeof(lf));
		}
		return r;
	}
	default:
		return -L_EINVAL;
	}
}

static int64_t
kevent_apply_one(uint64_t kq, struct dfly_kevent *kev)
{
	return dfly_syscall6(DFLY_SYS_kevent, kq,
	    (uint64_t)(uintptr_t)kev, 1, 0, 0, 0);
}

int64_t
handle_epoll_ctl(uint64_t epfd, uint64_t op, uint64_t fd, uint64_t ev_ptr)
{
	if (op == L_EPOLL_CTL_DEL) {
		struct dfly_kevent kev;
		int64_t r1, r2;
		k_bzero(&kev, sizeof(kev));
		kev.ident = fd;
		kev.filter = DFLY_EVFILT_READ;
		kev.flags = DFLY_EV_DELETE;
		r1 = kevent_apply_one(epfd, &kev);

		k_bzero(&kev, sizeof(kev));
		kev.ident = fd;
		kev.filter = DFLY_EVFILT_WRITE;
		kev.flags = DFLY_EV_DELETE;
		r2 = kevent_apply_one(epfd, &kev);

		if (r1 == 0 || r2 == 0)
			return 0;
		if (r1 == -2 && r2 == -2)
			return -L_ENOENT;
		return bsd_neg_to_linux(r1 != -2 ? r1 : r2);
	}

	if (op != L_EPOLL_CTL_ADD && op != L_EPOLL_CTL_MOD)
		return -L_EINVAL;
	if (ev_ptr == 0)
		return -L_EFAULT;
	if (op == L_EPOLL_CTL_ADD) {
		struct dfly_stat ds;
		int64_t sr = dfly_syscall2(DFLY_SYS_fstat, fd,
		    (uint64_t)(uintptr_t)&ds);
		if (sr < 0)
			return bsd_neg_to_linux(sr);
		uint16_t ft = ds.st_mode & 0170000;
		if (ft == 0100000 || ft == 0040000)
			return -L_EPERM;
	}

	struct linux_epoll_event lev;
	k_memcpy(&lev, (const void *)(uintptr_t)ev_ptr, sizeof(lev));

	uint16_t base_flags = DFLY_EV_ADD | DFLY_EV_ENABLE;
	if (lev.events & L_EPOLLET)
		base_flags |= DFLY_EV_CLEAR;
	if (lev.events & L_EPOLLONESHOT)
		base_flags |= DFLY_EV_ONESHOT;

	int want_read = (lev.events & (L_EPOLLIN | L_EPOLLRDHUP)) != 0;
	int want_write = (lev.events & L_EPOLLOUT) != 0;

	int added_any = 0;
	int64_t read_err = 0;
	int64_t write_err = 0;
	struct dfly_kevent kev;
	if (want_read) {
		k_bzero(&kev, sizeof(kev));
		kev.ident = fd;
		kev.filter = DFLY_EVFILT_READ;
		kev.flags = base_flags;
		kev.udata = lev.data;
		int64_t r = kevent_apply_one(epfd, &kev);
		if (r == 0)
			added_any = 1;
		else
			read_err = r;
	} else if (op == L_EPOLL_CTL_MOD) {
		k_bzero(&kev, sizeof(kev));
		kev.ident = fd;
		kev.filter = DFLY_EVFILT_READ;
		kev.flags = DFLY_EV_DELETE;
		kevent_apply_one(epfd, &kev);
	}

	if (want_write) {
		k_bzero(&kev, sizeof(kev));
		kev.ident = fd;
		kev.filter = DFLY_EVFILT_WRITE;
		kev.flags = base_flags;
		kev.udata = lev.data;
		int64_t r = kevent_apply_one(epfd, &kev);
		if (r == 0)
			added_any = 1;
		else
			write_err = r;
	} else if (op == L_EPOLL_CTL_MOD) {
		k_bzero(&kev, sizeof(kev));
		kev.ident = fd;
		kev.filter = DFLY_EVFILT_WRITE;
		kev.flags = DFLY_EV_DELETE;
		kevent_apply_one(epfd, &kev);
	}

	if (want_read && want_write) {
		if (added_any)
			return 0;
		return bsd_neg_to_linux(read_err != 0 ? read_err : write_err);
	}
	if (want_read && read_err < 0)
		return bsd_neg_to_linux(read_err);
	if (want_write && write_err < 0)
		return bsd_neg_to_linux(write_err);

	return 0;
}

int64_t
handle_epoll_wait(uint64_t epfd, uint64_t events_ptr, int32_t maxevents,
    int32_t timeout_ms)
{
	if (maxevents <= 0)
		return -L_EINVAL;
	if (events_ptr == 0)
		return -L_EFAULT;

	int32_t n = maxevents;
	if (n > 64)
		n = 64;

	struct dfly_kevent kevs[64];
	struct linux_timespec ts;
	uint64_t ts_ptr = 0;
	if (timeout_ms >= 0) {
		ts.tv_sec = timeout_ms / 1000;
		ts.tv_nsec = (int64_t)(timeout_ms % 1000) * 1000000LL;
		ts_ptr = (uint64_t)(uintptr_t)&ts;
	}

	int64_t r = dfly_syscall6(DFLY_SYS_kevent, epfd, 0, 0,
	    (uint64_t)(uintptr_t)kevs, (uint64_t)n, ts_ptr);
	if (r < 0)
		return bsd_neg_to_linux(r);

	uint8_t *out = (uint8_t *)(uintptr_t)events_ptr;
	for (int64_t i = 0; i < r; i++) {
		struct linux_epoll_event lev;
		uint32_t ev = 0;
		if (kevs[i].filter == DFLY_EVFILT_READ)
			ev |= L_EPOLLIN;
		else if (kevs[i].filter == DFLY_EVFILT_WRITE)
			ev |= L_EPOLLOUT;
		if (kevs[i].flags & DFLY_EV_EOF)
			ev |= L_EPOLLHUP | L_EPOLLRDHUP;
		if (kevs[i].flags & DFLY_EV_ERROR)
			ev |= L_EPOLLERR;
		lev.events = ev;
		lev.data = kevs[i].udata;
		k_memcpy(out + (size_t)i * sizeof(lev), &lev, sizeof(lev));
	}
	return r;
}

int64_t
handle_epoll_pwait2(uint64_t epfd, uint64_t events_ptr, int32_t maxevents,
    uint64_t ts_ptr, uint64_t sigmask_ptr, uint64_t sigsetsize)
{
	int32_t timeout_ms = -1;
	if (ts_ptr != 0) {
		struct linux_timespec ts;
		k_memcpy(&ts, (const void *)(uintptr_t)ts_ptr, sizeof(ts));
		if (ts.tv_sec < 0 || ts.tv_nsec < 0 ||
		    ts.tv_nsec >= 1000000000LL)
			return -L_EINVAL;
		int64_t ms = ts.tv_sec * 1000LL +
		    (ts.tv_nsec + 999999LL) / 1000000LL;
		if (ms > 0x7fffffffLL)
			ms = 0x7fffffffLL;
		timeout_ms = (int32_t)ms;
	}

	int restore = 0;
	struct dfly_sigset old_dmask;
	if (sigmask_ptr != 0) {
		if (sigsetsize != 8)
			return -L_EINVAL;
		uint64_t lmask = 0;
		k_memcpy(&lmask, (const void *)(uintptr_t)sigmask_ptr, 8);
		struct dfly_sigset new_dmask;
		linux_sigset_to_dfly(lmask, &new_dmask);
		if (dfly_syscall3(DFLY_SYS_sigprocmask, DFLY_SIG_SETMASK,
		    (uint64_t)(uintptr_t)&new_dmask,
		    (uint64_t)(uintptr_t)&old_dmask) == 0)
			restore = 1;
	}

	int64_t r = handle_epoll_wait(epfd, events_ptr, maxevents, timeout_ms);
	if (restore)
		dfly_syscall3(DFLY_SYS_sigprocmask, DFLY_SIG_SETMASK,
		    (uint64_t)(uintptr_t)&old_dmask, 0);
	return r;
}


int64_t
handle_poll(uint64_t fds_ptr, uint64_t nfds, uint64_t timeout_ms)
{
	int64_t r = dfly_syscall3(DFLY_SYS_poll, fds_ptr, nfds, timeout_ms);
	if (r > 0 && fds_ptr != 0) {
		struct dfly_pollfd *fds = (struct dfly_pollfd *)(uintptr_t)fds_ptr;
		for (uint64_t i = 0; i < nfds; i++) {
			if (fds[i].fd < 0 || (fds[i].revents & DFLY_POLLIN) == 0)
				continue;
			if (dfly_syscall2(DFLY_SYS_ioctl, (uint64_t)fds[i].fd,
			    DFLY_TIOCISPTMASTER) == 0) {
				int32_t navail = 0;
				if (dfly_syscall3(DFLY_SYS_ioctl, (uint64_t)fds[i].fd,
				    DFLY_FIONREAD, (uint64_t)(uintptr_t)&navail) < 0) {
					fds[i].revents = (int16_t)(
					    (fds[i].revents & ~DFLY_POLLIN) | DFLY_POLLHUP);
				}
			}
		}
	}
	return bsd_neg_to_linux(r);
}

int64_t
handle_ppoll(uint64_t fds_ptr, uint64_t nfds, uint64_t ts_ptr)
{
	int64_t tms = -1;
	if (ts_ptr != 0) {
		const struct linux_timespec *ts =
		    (const struct linux_timespec *)(uintptr_t)ts_ptr;
		if (ts->tv_sec < 0 || ts->tv_nsec < 0 ||
		    ts->tv_nsec >= 1000000000LL)
			return -L_EINVAL;
		tms = ts->tv_sec * 1000LL +
		    (ts->tv_nsec + 999999LL) / 1000000LL;
	}
	return handle_poll(fds_ptr, nfds, (uint64_t)tms);
}

struct linux_pselect6_sig {
	uint64_t	ss_ptr;
	uint64_t	ss_len;
};

int64_t
handle_pselect6(uint64_t nfds, uint64_t rfds, uint64_t wfds, uint64_t efds,
    uint64_t ts_ptr, uint64_t sigarg_ptr)
{
	struct dfly_sigset dmask;
	uint64_t dmask_ptr = 0;
	if (sigarg_ptr != 0) {
		struct linux_pselect6_sig sa;
		k_memcpy(&sa, (const void *)(uintptr_t)sigarg_ptr, sizeof(sa));
		if (sa.ss_ptr != 0) {
			if (sa.ss_len < 8)
				return -L_EINVAL;
			uint64_t lmask = 0;
			k_memcpy(&lmask, (const void *)(uintptr_t)sa.ss_ptr,
			    sizeof(lmask));
			linux_sigset_to_dfly(lmask, &dmask);
			dmask_ptr = (uint64_t)(uintptr_t)&dmask;
		}
	}
	return bsd_neg_to_linux(dfly_syscall6(DFLY_SYS_pselect,
	    nfds, rfds, wfds, efds, ts_ptr, dmask_ptr));
}

int64_t
handle_kcmp(uint64_t pid1, uint64_t pid2, uint64_t type,
    uint64_t idx1, uint64_t idx2)
{
	if (type > 7)
		return -L_EINVAL;
	if (type != 0) /* KCMP_FILE */
		return -L_ENOSYS;

	int32_t p1 = (int32_t)pid1;
	int32_t p2 = (int32_t)pid2;
	int32_t fd1 = (int32_t)idx1;
	int32_t fd2 = (int32_t)idx2;
	if (fd1 < 0 || fd2 < 0)
		return -L_EBADF;

	int32_t self_pid = (int32_t)dfly_syscall0(DFLY_SYS_getpid);
	if (p1 == p2 && fd1 == fd2 && p1 == self_pid) {
		if (dfly_syscall3(DFLY_SYS_fcntl, (uint64_t)fd1,
		    DFLY_F_GETFD, 0) < 0)
			return -L_EBADF;
		return 0;
	}

	int mib[2] = { DFLY_CTL_KERN_ID, DFLY_KERN_FILE };
	size_t len = 0;
	int64_t sr = dfly_syscall6(DFLY_SYS___sysctl,
	    (uint64_t)(uintptr_t)mib, 2, 0,
	    (uint64_t)(uintptr_t)&len, 0, 0);
	if (sr < 0)
		return bsd_neg_to_linux(sr);

	size_t alloc = (len + 16384ULL + 4095ULL) & ~4095ULL;
	int64_t buf = dfly_syscall7(DFLY_SYS_mmap, 0, alloc, 0x3 /* RW */,
	    DFLY_MAP_PRIVATE | DFLY_MAP_ANON, (uint64_t)-1, 0, 0);
	if (buf < 0)
		return bsd_neg_to_linux(buf);

	size_t rlen = alloc;
	sr = dfly_syscall6(DFLY_SYS___sysctl,
	    (uint64_t)(uintptr_t)mib, 2, (uint64_t)buf,
	    (uint64_t)(uintptr_t)&rlen, 0, 0);
	if (sr < 0) {
		dfly_syscall2(DFLY_SYS_munmap, (uint64_t)buf, alloc);
		return bsd_neg_to_linux(sr);
	}

	uint64_t f1 = 0, f2 = 0;
	int found1 = 0, found2 = 0;
	const struct dfly_kinfo_file *kf =
	    (const struct dfly_kinfo_file *)(uintptr_t)buf;
	size_t n = rlen / sizeof(*kf);
	for (size_t i = 0; i < n; i++) {
		if (!found1 && kf[i].f_pid == p1 && kf[i].f_fd == fd1) {
			f1 = kf[i].f_file;
			found1 = 1;
		}
		if (!found2 && kf[i].f_pid == p2 && kf[i].f_fd == fd2) {
			f2 = kf[i].f_file;
			found2 = 1;
		}
		if (found1 && found2)
			break;
	}
	dfly_syscall2(DFLY_SYS_munmap, (uint64_t)buf, alloc);

	if (!found1 || !found2)
		return -L_EBADF;
	if (f1 == f2)
		return 0;
	return (f1 < f2) ? 1 : 2;
}

void
tr_fd_reset_locks_after_fork(void)
{
	g_efd_lock = 0;
	g_tfd_lock = 0;
	g_ino_lock = 0;
	g_sfd_lock = 0;
	g_pfd_lock = 0;
	nl_reset_lock_after_fork();
	tr_procfs_reset_after_fork();
	tr_dircache_reset_after_fork();
}
