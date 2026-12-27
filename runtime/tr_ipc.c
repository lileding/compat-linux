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
