#include "translator.h"

static void
dfly_ipc_perm_to_linux(const struct dfly_ipc_perm *dp,
    struct linux_ipc_perm *lp)
{
	k_bzero(lp, sizeof(*lp));
	lp->key = (int32_t)dp->key;
	lp->uid = (g_fake_root && dp->uid == g_host_uid) ? 0 : dp->uid;
	lp->gid = (g_fake_root && dp->gid == g_host_gid) ? 0 : dp->gid;
	lp->cuid = (g_fake_root && dp->cuid == g_host_uid) ? 0 : dp->cuid;
	lp->cgid = (g_fake_root && dp->cgid == g_host_gid) ? 0 : dp->cgid;
	lp->mode = (uint32_t)dp->mode;
	lp->seq = dp->seq;
}

static void
linux_ipc_perm_to_dfly(const struct linux_ipc_perm *lp,
    struct dfly_ipc_perm *dp)
{
	k_bzero(dp, sizeof(*dp));
	dp->key = (int64_t)lp->key;
	dp->uid = (g_fake_root && lp->uid == 0) ? g_host_uid : lp->uid;
	dp->gid = (g_fake_root && lp->gid == 0) ? g_host_gid : lp->gid;
	dp->cuid = (g_fake_root && lp->cuid == 0) ? g_host_uid : lp->cuid;
	dp->cgid = (g_fake_root && lp->cgid == 0) ? g_host_gid : lp->cgid;
	dp->mode = (uint16_t)lp->mode;
	dp->seq = lp->seq;
}

/* Shared memory */
int64_t
handle_shmget(uint64_t key, uint64_t size, uint64_t shmflg)
{
	return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_shmget,
	    (uint64_t)(int64_t)(int32_t)key, size, shmflg & 07777ULL));
}

int64_t
handle_shmat(uint64_t shmid, uint64_t shmaddr, uint64_t shmflg)
{
	uint64_t dflg = shmflg & (uint64_t)(L_SHM_RDONLY | L_SHM_RND);
	return bsd_neg_to_linux(
	    dfly_syscall3(DFLY_SYS_shmat, shmid, shmaddr, dflg));
}

int64_t
handle_shmdt(uint64_t shmaddr)
{
	return bsd_neg_to_linux(dfly_syscall1(DFLY_SYS_shmdt, shmaddr));
}

int64_t
handle_shmctl(uint64_t shmid, uint64_t cmd, uint64_t buf_ptr)
{
	uint64_t c = cmd & ~(uint64_t)L_IPC_64;
	switch (c) {
	case L_IPC_RMID:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_shmctl, shmid, DFLY_IPC_RMID, 0));
	case L_IPC_STAT: {
		if (buf_ptr == 0)
			return -L_EFAULT;
		struct dfly_shmid_ds ds;
		k_bzero(&ds, sizeof(ds));
		int64_t r = dfly_syscall3(DFLY_SYS_shmctl, shmid,
		    DFLY_IPC_STAT, (uint64_t)(uintptr_t)&ds);
		if (r < 0)
			return bsd_neg_to_linux(r);
		struct linux_shmid_ds ls;
		k_bzero(&ls, sizeof(ls));
		dfly_ipc_perm_to_linux(&ds.shm_perm, &ls.shm_perm);
		ls.shm_segsz = ds.shm_segsz;
		ls.shm_atime = ds.shm_atime;
		ls.shm_dtime = ds.shm_dtime;
		ls.shm_ctime = ds.shm_ctime;
		ls.shm_cpid = ds.shm_cpid;
		ls.shm_lpid = ds.shm_lpid;
		ls.shm_nattch = (uint64_t)ds.shm_nattch;
		k_memcpy((void *)(uintptr_t)buf_ptr, &ls, sizeof(ls));
		return r;
	}
	case L_IPC_SET: {
		if (buf_ptr == 0)
			return -L_EFAULT;
		struct linux_shmid_ds ls;
		k_memcpy(&ls, (const void *)(uintptr_t)buf_ptr, sizeof(ls));
		struct dfly_shmid_ds ds;
		k_bzero(&ds, sizeof(ds));
		linux_ipc_perm_to_dfly(&ls.shm_perm, &ds.shm_perm);
		return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_shmctl, shmid,
		    DFLY_IPC_SET, (uint64_t)(uintptr_t)&ds));
	}
	case L_SHM_LOCK:
	case L_SHM_UNLOCK:
		return g_fake_root ? 0 : -L_EPERM;
	default:
		return -L_EINVAL;
	}
}

/* Semaphores */
int64_t
handle_semget(uint64_t key, uint64_t nsems, uint64_t semflg)
{
	return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_semget,
	    (uint64_t)(int64_t)(int32_t)key, nsems, semflg & 07777ULL));
}

int64_t
handle_semop(uint64_t semid, uint64_t sops_ptr, uint64_t nsops)
{
	return bsd_neg_to_linux(
	    dfly_syscall3(DFLY_SYS_semop, semid, sops_ptr, nsops));
}

int64_t
handle_semtimedop(uint64_t semid, uint64_t sops_ptr, uint64_t nsops,
    uint64_t ts_ptr)
{
	if (ts_ptr == 0)
		return handle_semop(semid, sops_ptr, nsops);
	if (sops_ptr == 0)
		return -L_EFAULT;
	if (nsops == 0 || nsops > 32)
		return -L_EINVAL;

	struct linux_timespec tmo;
	k_memcpy(&tmo, (const void *)(uintptr_t)ts_ptr, sizeof(tmo));
	if (tmo.tv_sec < 0 || tmo.tv_nsec < 0 || tmo.tv_nsec >= 1000000000LL)
		return -L_EINVAL;

	struct linux_sembuf sops[32];
	k_memcpy(sops, (const void *)(uintptr_t)sops_ptr,
	    (size_t)nsops * sizeof(sops[0]));
	for (uint64_t i = 0; i < nsops; i++)
		sops[i].sem_flg |= (int16_t)L_IPC_NOWAIT;

	struct linux_timespec now;
	k_bzero(&now, sizeof(now));
	dfly_syscall2(DFLY_SYS_clock_gettime, DFLY_CLOCK_MONOTONIC,
	    (uint64_t)(uintptr_t)&now);
	int64_t deadline_sec = now.tv_sec + tmo.tv_sec;
	int64_t deadline_nsec = now.tv_nsec + tmo.tv_nsec;
	if (deadline_nsec >= 1000000000LL) {
		deadline_sec += 1;
		deadline_nsec -= 1000000000LL;
	}

	struct linux_timespec slp = { 0, 1000000LL }; /* 1 ms */
	for (;;) {
		int64_t r = bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_semop,
		    semid, (uint64_t)(uintptr_t)sops, nsops));
		if (r != -L_EAGAIN)
			return r;
		dfly_syscall2(DFLY_SYS_clock_gettime, DFLY_CLOCK_MONOTONIC,
		    (uint64_t)(uintptr_t)&now);
		if (now.tv_sec > deadline_sec ||
		    (now.tv_sec == deadline_sec &&
		     now.tv_nsec >= deadline_nsec))
			return -L_EAGAIN;
		dfly_syscall2(DFLY_SYS_nanosleep,
		    (uint64_t)(uintptr_t)&slp, 0);
	}
}

union dfly_semun {
	int32_t		val;
	void		*buf;
	uint16_t	*array;
};

int64_t
handle_semctl(uint64_t semid, uint64_t semnum, uint64_t cmd, uint64_t arg)
{
	uint64_t c = cmd & ~(uint64_t)L_IPC_64;
	union dfly_semun un;
	k_bzero(&un, sizeof(un));

	switch (c) {
	case L_IPC_RMID:
		return bsd_neg_to_linux(dfly_syscall4(DFLY_SYS___semctl,
		    semid, semnum, DFLY_IPC_RMID, (uint64_t)(uintptr_t)&un));
	case L_IPC_STAT: {
		if (arg == 0)
			return -L_EFAULT;
		struct dfly_semid_ds ds;
		k_bzero(&ds, sizeof(ds));
		un.buf = &ds;
		int64_t r = dfly_syscall4(DFLY_SYS___semctl, semid, semnum,
		    DFLY_IPC_STAT, (uint64_t)(uintptr_t)&un);
		if (r < 0)
			return bsd_neg_to_linux(r);
		struct linux_semid_ds ls;
		k_bzero(&ls, sizeof(ls));
		dfly_ipc_perm_to_linux(&ds.sem_perm, &ls.sem_perm);
		ls.sem_otime = ds.sem_otime;
		ls.sem_ctime = ds.sem_ctime;
		ls.sem_nsems = (uint64_t)ds.sem_nsems;
		k_memcpy((void *)(uintptr_t)arg, &ls, sizeof(ls));
		return r;
	}
	case L_IPC_SET: {
		if (arg == 0)
			return -L_EFAULT;
		struct linux_semid_ds ls;
		k_memcpy(&ls, (const void *)(uintptr_t)arg, sizeof(ls));
		struct dfly_semid_ds ds;
		k_bzero(&ds, sizeof(ds));
		linux_ipc_perm_to_dfly(&ls.sem_perm, &ds.sem_perm);
		un.buf = &ds;
		return bsd_neg_to_linux(dfly_syscall4(DFLY_SYS___semctl,
		    semid, semnum, DFLY_IPC_SET, (uint64_t)(uintptr_t)&un));
	}
	case L_GETPID:
		return bsd_neg_to_linux(dfly_syscall4(DFLY_SYS___semctl,
		    semid, semnum, DFLY_GETPID, (uint64_t)(uintptr_t)&un));
	case L_GETVAL:
		return bsd_neg_to_linux(dfly_syscall4(DFLY_SYS___semctl,
		    semid, semnum, DFLY_GETVAL, (uint64_t)(uintptr_t)&un));
	case L_GETNCNT:
		return bsd_neg_to_linux(dfly_syscall4(DFLY_SYS___semctl,
		    semid, semnum, DFLY_GETNCNT, (uint64_t)(uintptr_t)&un));
	case L_GETZCNT:
		return bsd_neg_to_linux(dfly_syscall4(DFLY_SYS___semctl,
		    semid, semnum, DFLY_GETZCNT, (uint64_t)(uintptr_t)&un));
	case L_GETALL:
		un.array = (uint16_t *)(uintptr_t)arg;
		return bsd_neg_to_linux(dfly_syscall4(DFLY_SYS___semctl,
		    semid, semnum, DFLY_GETALL, (uint64_t)(uintptr_t)&un));
	case L_SETVAL:
		un.val = (int32_t)arg;
		return bsd_neg_to_linux(dfly_syscall4(DFLY_SYS___semctl,
		    semid, semnum, DFLY_SETVAL, (uint64_t)(uintptr_t)&un));
	case L_SETALL:
		un.array = (uint16_t *)(uintptr_t)arg;
		return bsd_neg_to_linux(dfly_syscall4(DFLY_SYS___semctl,
		    semid, semnum, DFLY_SETALL, (uint64_t)(uintptr_t)&un));
	default:
		return -L_EINVAL;
	}
}

/* Message queues */
int64_t
handle_msgget(uint64_t key, uint64_t msgflg)
{
	return bsd_neg_to_linux(dfly_syscall2(DFLY_SYS_msgget,
	    (uint64_t)(int64_t)(int32_t)key, msgflg & 07777ULL));
}

int64_t
handle_msgsnd(uint64_t msqid, uint64_t msgp, uint64_t msgsz, uint64_t msgflg)
{
	return bsd_neg_to_linux(
	    dfly_syscall4(DFLY_SYS_msgsnd, msqid, msgp, msgsz, msgflg));
}

int64_t
handle_msgrcv(uint64_t msqid, uint64_t msgp, uint64_t msgsz, uint64_t msgtyp,
    uint64_t msgflg)
{
	return bsd_neg_to_linux(dfly_syscall5(DFLY_SYS_msgrcv,
	    msqid, msgp, msgsz, msgtyp, msgflg));
}

int64_t
handle_msgctl(uint64_t msqid, uint64_t cmd, uint64_t buf_ptr)
{
	uint64_t c = cmd & ~(uint64_t)L_IPC_64;
	switch (c) {
	case L_IPC_RMID:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_msgctl, msqid, DFLY_IPC_RMID, 0));
	case L_IPC_STAT: {
		if (buf_ptr == 0)
			return -L_EFAULT;
		struct dfly_msqid_ds ds;
		k_bzero(&ds, sizeof(ds));
		int64_t r = dfly_syscall3(DFLY_SYS_msgctl, msqid,
		    DFLY_IPC_STAT, (uint64_t)(uintptr_t)&ds);
		if (r < 0)
			return bsd_neg_to_linux(r);
		struct linux_msqid_ds ls;
		k_bzero(&ls, sizeof(ls));
		dfly_ipc_perm_to_linux(&ds.msg_perm, &ls.msg_perm);
		ls.msg_stime = ds.msg_stime;
		ls.msg_rtime = ds.msg_rtime;
		ls.msg_ctime = ds.msg_ctime;
		ls.msg_cbytes = ds.msg_cbytes;
		ls.msg_qnum = ds.msg_qnum;
		ls.msg_qbytes = ds.msg_qbytes;
		ls.msg_lspid = ds.msg_lspid;
		ls.msg_lrpid = ds.msg_lrpid;
		k_memcpy((void *)(uintptr_t)buf_ptr, &ls, sizeof(ls));
		return r;
	}
	case L_IPC_SET: {
		if (buf_ptr == 0)
			return -L_EFAULT;
		struct linux_msqid_ds ls;
		k_memcpy(&ls, (const void *)(uintptr_t)buf_ptr, sizeof(ls));
		struct dfly_msqid_ds ds;
		k_bzero(&ds, sizeof(ds));
		linux_ipc_perm_to_dfly(&ls.msg_perm, &ds.msg_perm);
		ds.msg_qbytes = ls.msg_qbytes;
		return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_msgctl, msqid,
		    DFLY_IPC_SET, (uint64_t)(uintptr_t)&ds));
	}
	default:
		return -L_EINVAL;
	}
}

/* POSIX message queues */
static void
linux_mq_attr_to_dfly(const struct linux_mq_attr *la,
    struct dfly_mq_attr *da)
{
	k_bzero(da, sizeof(*da));
	da->mq_flags = (la->mq_flags & L_O_NONBLOCK) ? DFLY_O_NONBLOCK : 0;
	da->mq_maxmsg = la->mq_maxmsg;
	da->mq_msgsize = la->mq_msgsize;
	da->mq_curmsgs = la->mq_curmsgs;
}

static void
dfly_mq_attr_to_linux(const struct dfly_mq_attr *da,
    struct linux_mq_attr *la)
{
	k_bzero(la, sizeof(*la));
	la->mq_flags = (da->mq_flags & DFLY_O_NONBLOCK) ? L_O_NONBLOCK : 0;
	la->mq_maxmsg = da->mq_maxmsg;
	la->mq_msgsize = da->mq_msgsize;
	la->mq_curmsgs = da->mq_curmsgs;
}

int64_t
handle_mq_open(uint64_t name_ptr, uint64_t lflags, uint64_t mode,
    uint64_t attr_ptr)
{
	if (name_ptr == 0)
		return -L_EFAULT;
	uint64_t dflags = linux_oflags_to_dfly(lflags);
	struct dfly_mq_attr dattr;
	uint64_t dattr_ptr = 0;
	if ((lflags & L_O_CREAT) && attr_ptr != 0) {
		struct linux_mq_attr lattr;
		k_memcpy(&lattr, (const void *)(uintptr_t)attr_ptr,
		    sizeof(lattr));
		linux_mq_attr_to_dfly(&lattr, &dattr);
		dattr_ptr = (uint64_t)(uintptr_t)&dattr;
	}
	int64_t r = dfly_syscall4(DFLY_SYS_mq_open, name_ptr, dflags, mode,
	    dattr_ptr);
	if (r >= 0) {
		dfly_syscall3(DFLY_SYS_fcntl, (uint64_t)r, DFLY_F_SETFD,
		    DFLY_FD_CLOEXEC);
	}
	return bsd_neg_to_linux(r);
}

int64_t
handle_mq_unlink(uint64_t name_ptr)
{
	if (name_ptr == 0)
		return -L_EFAULT;
	return bsd_neg_to_linux(dfly_syscall1(DFLY_SYS_mq_unlink, name_ptr));
}

int64_t
handle_mq_timedsend(uint64_t mqd, uint64_t msg_ptr, uint64_t msg_len,
    uint64_t msg_prio, uint64_t abs_timeout_ptr)
{
	return bsd_neg_to_linux(dfly_syscall5(DFLY_SYS_mq_timedsend,
	    mqd, msg_ptr, msg_len, msg_prio, abs_timeout_ptr));
}

int64_t
handle_mq_timedreceive(uint64_t mqd, uint64_t msg_ptr, uint64_t msg_len,
    uint64_t prio_ptr, uint64_t abs_timeout_ptr)
{
	return bsd_neg_to_linux(dfly_syscall5(DFLY_SYS_mq_timedreceive,
	    mqd, msg_ptr, msg_len, prio_ptr, abs_timeout_ptr));
}

int64_t
handle_mq_notify(uint64_t mqd, uint64_t sevp_ptr)
{
	if (sevp_ptr == 0)
		return bsd_neg_to_linux(dfly_syscall2(DFLY_SYS_mq_notify,
		    mqd, 0));
	uint64_t sigev_val = 0;
	int32_t signo = 0;
	int32_t notify = 0;
	k_memcpy(&sigev_val, (const void *)(uintptr_t)(sevp_ptr + 0), 8);
	k_memcpy(&signo, (const void *)(uintptr_t)(sevp_ptr + 8), 4);
	k_memcpy(&notify, (const void *)(uintptr_t)(sevp_ptr + 12), 4);
	struct dfly_sigevent dsev;
	k_bzero(&dsev, sizeof(dsev));
	if (notify == L_SIGEV_NONE) {
		dsev.sigev_notify = DFLY_SIGEV_NONE;
	} else if (notify == L_SIGEV_SIGNAL) {
		int dsig = linux_sig_to_dfly(signo);
		if (dsig <= 0)
			return -L_EINVAL;
		dsev.sigev_notify = DFLY_SIGEV_SIGNAL;
		dsev.u.signo = dsig;
		dsev.sigev_value = sigev_val;
	} else {
		return -L_EOPNOTSUPP;
	}
	return bsd_neg_to_linux(dfly_syscall2(DFLY_SYS_mq_notify, mqd,
	    (uint64_t)(uintptr_t)&dsev));
}

int64_t
handle_mq_getsetattr(uint64_t mqd, uint64_t new_ptr, uint64_t old_ptr)
{
	struct dfly_mq_attr dattr;
	if (new_ptr == 0) {
		int64_t r = dfly_syscall2(DFLY_SYS_mq_getattr, mqd,
		    (uint64_t)(uintptr_t)&dattr);
		if (r < 0)
			return bsd_neg_to_linux(r);
		if (old_ptr != 0) {
			struct linux_mq_attr lattr;
			dfly_mq_attr_to_linux(&dattr, &lattr);
			k_memcpy((void *)(uintptr_t)old_ptr, &lattr,
			    sizeof(lattr));
		}
		return 0;
	}
	struct linux_mq_attr nlattr;
	struct dfly_mq_attr ndattr, odattr;
	k_memcpy(&nlattr, (const void *)(uintptr_t)new_ptr, sizeof(nlattr));
	linux_mq_attr_to_dfly(&nlattr, &ndattr);
	k_bzero(&odattr, sizeof(odattr));
	int64_t r = dfly_syscall3(DFLY_SYS_mq_setattr, mqd,
	    (uint64_t)(uintptr_t)&ndattr,
	    (old_ptr != 0) ? (uint64_t)(uintptr_t)&odattr : 0);
	if (r < 0)
		return bsd_neg_to_linux(r);
	if (old_ptr != 0) {
		struct linux_mq_attr olattr;
		dfly_mq_attr_to_linux(&odattr, &olattr);
		k_memcpy((void *)(uintptr_t)old_ptr, &olattr, sizeof(olattr));
	}
	return 0;
}
