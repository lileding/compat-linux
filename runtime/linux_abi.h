#ifndef _LINUX_ABI_H_
#define _LINUX_ABI_H_

#include <stdint.h>
#include <stddef.h>

/* Linux x86_64 syscall numbers */
#define L_SYS_read		0
#define L_SYS_write		1
#define L_SYS_open		2
#define L_SYS_close		3
#define L_SYS_stat		4
#define L_SYS_fstat		5
#define L_SYS_lstat		6
#define L_SYS_poll		7
#define L_SYS_lseek		8
#define L_SYS_mmap		9
#define L_SYS_mprotect		10
#define L_SYS_munmap		11
#define L_SYS_brk		12
#define L_SYS_rt_sigaction	13
#define L_SYS_rt_sigprocmask	14
#define L_SYS_rt_sigreturn	15
#define L_SYS_ioctl		16
#define L_SYS_pread64		17
#define L_SYS_pwrite64		18
#define L_SYS_readv		19
#define L_SYS_writev		20
#define L_SYS_access		21
#define L_SYS_pipe		22
#define L_SYS_select		23
#define L_SYS_sched_yield	24
#define L_SYS_mremap		25
#define L_SYS_msync		26
#define L_SYS_mincore		27
#define L_SYS_madvise		28
#define L_SYS_shmget		29
#define L_SYS_shmat		30
#define L_SYS_shmctl		31
#define L_SYS_dup		32
#define L_SYS_dup2		33
#define L_SYS_pause		34
#define L_SYS_nanosleep		35
#define L_SYS_getitimer		36
#define L_SYS_alarm		37
#define L_SYS_setitimer		38
#define L_SYS_getpid		39
#define L_SYS_sendfile		40
#define L_SYS_socket		41
#define L_SYS_connect		42
#define L_SYS_accept		43
#define L_SYS_sendto		44
#define L_SYS_recvfrom		45
#define L_SYS_sendmsg		46
#define L_SYS_recvmsg		47
#define L_SYS_shutdown		48
#define L_SYS_bind		49
#define L_SYS_listen		50
#define L_SYS_getsockname	51
#define L_SYS_getpeername	52
#define L_SYS_socketpair	53
#define L_SYS_setsockopt	54
#define L_SYS_getsockopt	55
#define L_SYS_clone		56
#define L_SYS_fork		57
#define L_SYS_vfork		58
#define L_SYS_execve		59
#define L_SYS_wait4		61
#define L_SYS_exit		60
#define L_SYS_kill		62
#define L_SYS_uname		63
#define L_SYS_semget		64
#define L_SYS_semop		65
#define L_SYS_semctl		66
#define L_SYS_shmdt		67
#define L_SYS_msgget		68
#define L_SYS_msgsnd		69
#define L_SYS_msgrcv		70
#define L_SYS_msgctl		71
#define L_SYS_fcntl		72
#define L_SYS_flock		73
#define L_SYS_fsync		74
#define L_SYS_fdatasync		75
#define L_SYS_truncate		76
#define L_SYS_ftruncate		77
#define L_SYS_getdents		78
#define L_SYS_getcwd		79
#define L_SYS_chdir		80
#define L_SYS_fchdir		81
#define L_SYS_rename		82
#define L_SYS_mkdir		83
#define L_SYS_rmdir		84
#define L_SYS_creat		85
#define L_SYS_link		86
#define L_SYS_unlink		87
#define L_SYS_symlink		88
#define L_SYS_readlink		89
#define L_SYS_chmod		90
#define L_SYS_fchmod		91
#define L_SYS_chown		92
#define L_SYS_fchown		93
#define L_SYS_lchown		94
#define L_SYS_umask		95
#define L_SYS_gettimeofday	96
#define L_SYS_getrlimit		97
#define L_SYS_getrusage		98
#define L_SYS_times		100
#define L_SYS_getuid		102
#define L_SYS_setuid		105
#define L_SYS_setgid		106
#define L_SYS_getgid		104
#define L_SYS_geteuid		107
#define L_SYS_getegid		108
#define L_SYS_setpgid		109
#define L_SYS_setsid		112
#define L_SYS_setreuid		113
#define L_SYS_setregid		114
#define L_SYS_getgroups		115
#define L_SYS_setgroups		116
#define L_SYS_setresuid		117
#define L_SYS_getresuid		118
#define L_SYS_setresgid		119
#define L_SYS_getresgid		120
#define L_SYS_getpgid		121
#define L_SYS_setfsuid		122
#define L_SYS_setfsgid		123
#define L_SYS_getppid		110
#define L_SYS_getpgrp		111
#define L_SYS_getsid		124
#define L_SYS_capget		125
#define L_SYS_capset		126
#define L_SYS_rt_sigpending	127
#define L_SYS_rt_sigtimedwait	128
#define L_SYS_rt_sigqueueinfo	129
#define L_SYS_rt_sigsuspend	130
#define L_SYS_sigaltstack	131
#define L_SYS_utime		132
#define L_SYS_mknod		133
#define L_SYS_personality	135
#define L_SYS_statfs		137
#define L_SYS_fstatfs		138
#define L_SYS_getpriority	140
#define L_SYS_setpriority	141
#define L_SYS_sched_setparam	142
#define L_SYS_sched_getparam	143
#define L_SYS_sched_setscheduler 144
#define L_SYS_sched_getscheduler 145
#define L_SYS_sched_get_priority_max 146
#define L_SYS_sched_get_priority_min 147
#define L_SYS_sched_rr_get_interval 148
#define L_SYS_mlock		149
#define L_SYS_munlock		150
#define L_SYS_mlockall		151
#define L_SYS_munlockall	152
#define L_SYS_prctl		157
#define L_SYS_arch_prctl	158
#define L_SYS_setrlimit		160
#define L_SYS_chroot		161
#define L_SYS_sync		162
#define L_SYS_mount		165
#define L_SYS_umount2		166
#define L_SYS_gettid		186
#define L_SYS_readahead		187
#define L_SYS_tkill		200
#define L_SYS_time		201
#define L_SYS_futex		202
#define L_SYS_sched_setaffinity	203
#define L_SYS_sched_getaffinity	204
#define L_SYS_epoll_create	213
#define L_SYS_getdents64	217
#define L_SYS_set_tid_address	218
#define L_SYS_semtimedop	220
#define L_SYS_timer_create	222
#define L_SYS_timer_settime	223
#define L_SYS_timer_gettime	224
#define L_SYS_timer_getoverrun	225
#define L_SYS_timer_delete	226
#define L_SYS_clock_gettime	228
#define L_SYS_clock_getres	229
#define L_SYS_clock_nanosleep	230
#define L_SYS_exit_group	231

#define L_TIMER_ABSTIME		1
#define L_SYS_epoll_wait	232
#define L_SYS_epoll_ctl		233
#define L_SYS_tgkill		234
#define L_SYS_utimes		235
#define L_SYS_mq_open		240
#define L_SYS_mq_unlink		241
#define L_SYS_mq_timedsend	242
#define L_SYS_mq_timedreceive	243
#define L_SYS_mq_notify		244
#define L_SYS_mq_getsetattr	245
#define L_SYS_waitid		247
#define L_SYS_openat		257
#define L_SYS_mkdirat		258
#define L_SYS_mknodat		259
#define L_SYS_fchownat		260
#define L_SYS_futimesat		261
#define L_SYS_newfstatat	262
#define L_SYS_unlinkat		263
#define L_SYS_renameat		264
#define L_SYS_linkat		265
#define L_SYS_symlinkat		266
#define L_SYS_readlinkat	267
#define L_SYS_fchmodat		268
#define L_SYS_faccessat		269
#define L_SYS_pselect6		270
#define L_SYS_ppoll		271
#define L_SYS_inotify_init	253
#define L_SYS_inotify_add_watch	254
#define L_SYS_inotify_rm_watch	255
#define L_SYS_set_robust_list	273
#define L_SYS_get_robust_list	274
#define L_SYS_splice		275
#define L_SYS_sync_file_range	277
#define L_SYS_utimensat		280
#define L_SYS_epoll_pwait	281
#define L_SYS_signalfd		282
#define L_SYS_eventfd		284
#define L_SYS_fallocate		285
#define L_SYS_timerfd_create	283
#define L_SYS_timerfd_settime	286
#define L_SYS_timerfd_gettime	287
#define L_SYS_accept4		288
#define L_SYS_signalfd4		289
#define L_SYS_eventfd2		290
#define L_SYS_epoll_create1	291
#define L_SYS_dup3		292
#define L_SYS_pipe2		293
#define L_SYS_inotify_init1	294
#define L_SYS_preadv		295
#define L_SYS_pwritev		296
#define L_SYS_rt_tgsigqueueinfo	297
#define L_SYS_recvmmsg		299
#define L_SYS_prlimit64		302
#define L_SYS_sendmmsg		307
#define L_SYS_syncfs		306
#define L_SYS_getcpu		309
#define L_SYS_renameat2		316
#define L_SYS_getrandom		318
#define L_SYS_memfd_create	319
#define L_SYS_execveat		322
#define L_SYS_membarrier	324
#define L_SYS_mlock2		325
#define L_SYS_copy_file_range	326
#define L_SYS_preadv2		327
#define L_SYS_pwritev2		328
#define L_SYS_statx		332
#define L_SYS_rseq		334
#define L_SYS_pidfd_send_signal	424
#define L_SYS_pidfd_open	434
#define L_SYS_clone3		435
#define L_SYS_close_range	436
#define L_SYS_openat2		437
#define L_SYS_faccessat2	439
#define L_SYS_epoll_pwait2	441
#define L_SYS_fchmodat2		452

#define L_P_ALL			0
#define L_P_PID			1
#define L_P_PGID		2
#define L_P_PIDFD		3
#define L_PIDFD_NONBLOCK	L_O_NONBLOCK
#define L_WSTOPPED		2
#define L_WEXITED		4
#define L_WNOWAIT		0x01000000U

#define L_MLOCK_ONFAULT		1
#define L_RWF_HIPRI		0x1U
#define L_RWF_DSYNC		0x2U
#define L_RWF_SYNC		0x4U
#define L_RWF_NOWAIT		0x8U
#define L_RWF_APPEND		0x10U

#define L_RESOLVE_NO_XDEV	0x01ULL
#define L_RESOLVE_NO_MAGICLINKS	0x02ULL
#define L_RESOLVE_NO_SYMLINKS	0x04ULL
#define L_RESOLVE_BENEATH	0x08ULL
#define L_RESOLVE_IN_ROOT	0x10ULL
#define L_RESOLVE_CACHED	0x20ULL

#define L_SCHED_OTHER		0
#define L_SCHED_FIFO		1
#define L_SCHED_RR		2
#define L_SCHED_BATCH		3
#define L_SCHED_IDLE		5

#define L_SIGEV_SIGNAL		0
#define L_SIGEV_NONE		1
#define L_SIGEV_THREAD		2

#define L_MCL_CURRENT		1
#define L_MCL_FUTURE		2
#define L_MSG_WAITFORONE	0x10000
#define L_STATX_BASIC_STATS	0x000007ffU

/* Linux SysV IPC constants and structs */
#define L_IPC_RMID		0
#define L_IPC_SET		1
#define L_IPC_STAT		2
#define L_IPC_INFO		3
#define L_IPC_64		0x100
#define L_IPC_NOWAIT		04000
#define L_SHM_RDONLY		010000
#define L_SHM_RND		020000
#define L_SHM_LOCK		11
#define L_SHM_UNLOCK		12
#define L_GETPID		11
#define L_GETVAL		12
#define L_GETALL		13
#define L_GETNCNT		14
#define L_GETZCNT		15
#define L_SETVAL		16
#define L_SETALL		17

struct linux_ipc_perm {
	int32_t		key;
	uint32_t	uid;
	uint32_t	gid;
	uint32_t	cuid;
	uint32_t	cgid;
	uint32_t	mode;
	uint16_t	seq;
	uint16_t	pad2;
	uint64_t	r1;
	uint64_t	r2;
};
_Static_assert(sizeof(struct linux_ipc_perm) == 48, "linux_ipc_perm size");

struct linux_shmid_ds {
	struct linux_ipc_perm shm_perm;
	uint64_t	shm_segsz;
	int64_t		shm_atime;
	int64_t		shm_dtime;
	int64_t		shm_ctime;
	int32_t		shm_cpid;
	int32_t		shm_lpid;
	uint64_t	shm_nattch;
	uint64_t	r5;
	uint64_t	r6;
};
_Static_assert(sizeof(struct linux_shmid_ds) == 112, "linux_shmid_ds size");

struct linux_semid_ds {
	struct linux_ipc_perm sem_perm;
	int64_t		sem_otime;
	uint64_t	otime_hi;
	int64_t		sem_ctime;
	uint64_t	ctime_hi;
	uint64_t	sem_nsems;
	uint64_t	r3;
	uint64_t	r4;
};
_Static_assert(sizeof(struct linux_semid_ds) == 104, "linux_semid_ds size");

struct linux_msqid_ds {
	struct linux_ipc_perm msg_perm;
	int64_t		msg_stime;
	int64_t		msg_rtime;
	int64_t		msg_ctime;
	uint64_t	msg_cbytes;
	uint64_t	msg_qnum;
	uint64_t	msg_qbytes;
	int32_t		msg_lspid;
	int32_t		msg_lrpid;
	uint64_t	r4;
	uint64_t	r5;
};
_Static_assert(sizeof(struct linux_msqid_ds) == 120, "linux_msqid_ds size");

struct linux_sembuf {
	uint16_t	sem_num;
	int16_t		sem_op;
	int16_t		sem_flg;
};
_Static_assert(sizeof(struct linux_sembuf) == 6, "linux_sembuf size");

struct linux_statx_timestamp {
	int64_t		tv_sec;
	uint32_t	tv_nsec;
	int32_t		__reserved;
};
_Static_assert(sizeof(struct linux_statx_timestamp) == 16, "statx_ts size");

struct linux_statx {
	uint32_t	stx_mask;
	uint32_t	stx_blksize;
	uint64_t	stx_attributes;
	uint32_t	stx_nlink;
	uint32_t	stx_uid;
	uint32_t	stx_gid;
	uint16_t	stx_mode;
	uint16_t	__spare0[1];
	uint64_t	stx_ino;
	uint64_t	stx_size;
	uint64_t	stx_blocks;
	uint64_t	stx_attributes_mask;
	struct linux_statx_timestamp stx_atime;
	struct linux_statx_timestamp stx_btime;
	struct linux_statx_timestamp stx_ctime;
	struct linux_statx_timestamp stx_mtime;
	uint32_t	stx_rdev_major;
	uint32_t	stx_rdev_minor;
	uint32_t	stx_dev_major;
	uint32_t	stx_dev_minor;
	uint64_t	stx_mnt_id;
	uint32_t	stx_dio_mem_align;
	uint32_t	stx_dio_offset_align;
	uint64_t	__spare3[12];
};
_Static_assert(sizeof(struct linux_statx) == 256, "linux_statx size");

#define L_MFD_CLOEXEC		1
#define L_MFD_ALLOW_SEALING	2
#define L_MFD_NOEXEC_SEAL	8
#define L_MFD_EXEC		16

struct linux_iovec {
	void		*iov_base;
	uint64_t	iov_len;
};
_Static_assert(sizeof(struct linux_iovec) == 16, "linux_iovec size");

#define L_MS_ASYNC		1
#define L_MS_INVALIDATE		2
#define L_MS_SYNC		4

#define L_MREMAP_MAYMOVE	1
#define L_MREMAP_FIXED		2
#define L_MREMAP_DONTUNMAP	4

#define L_CLOSE_RANGE_UNSHARE	2
#define L_CLOSE_RANGE_CLOEXEC	4

/* Linux arch_prctl subcodes */
#define L_ARCH_SET_GS		0x1001
#define L_ARCH_SET_FS		0x1002
#define L_ARCH_GET_FS		0x1003
#define L_ARCH_GET_GS		0x1004

/* Linux mmap flags */
#define L_MAP_SHARED		0x0001
#define L_MAP_PRIVATE		0x0002
#define L_MAP_FIXED		0x0010
#define L_MAP_ANONYMOUS		0x0020
#define L_MAP_DENYWRITE		0x0800
#define L_MAP_NORESERVE		0x4000
#define L_MAP_POPULATE		0x8000
#define L_MAP_STACK		0x20000
#define L_MAP_FIXED_NOREPLACE	0x100000

/* Linux clone flags */
#define L_CLONE_VM		0x00000100ULL
#define L_CLONE_PIDFD		0x00001000ULL
#define L_CLONE_VFORK		0x00004000ULL
#define L_CLONE_THREAD		0x00010000ULL
#define L_CLONE_SETTLS		0x00080000ULL
#define L_CLONE_PARENT_SETTID	0x00100000ULL
#define L_CLONE_CHILD_CLEARTID	0x00200000ULL
#define L_CLONE_DETACHED	0x00400000ULL
#define L_CLONE_CHILD_SETTID	0x01000000ULL
#define L_CLONE_INTO_CGROUP	0x200000000ULL

struct linux_clone_args {
	uint64_t	flags;
	uint64_t	pidfd;
	uint64_t	child_tid;
	uint64_t	parent_tid;
	uint64_t	exit_signal;
	uint64_t	stack;
	uint64_t	stack_size;
	uint64_t	tls;
	uint64_t	set_tid;
	uint64_t	set_tid_size;
	uint64_t	cgroup;
};

/* Linux open/at/fcntl constants */
#define L_O_ACCMODE		0x0003
#define L_O_RDONLY		0x0000
#define L_O_RDWR		0x0002
#define L_O_CREAT		0x0040
#define L_O_EXCL		0x0080
#define L_O_NOCTTY		0x0100
#define L_O_TRUNC		0x0200
#define L_O_APPEND		0x0400
#define L_O_NONBLOCK		0x0800
#define L_O_DSYNC		0x1000
#define L_O_DIRECT		0x4000
#define L_O_LARGEFILE		0x8000
#define L_O_DIRECTORY		0x10000
#define L_O_NOFOLLOW		0x20000
#define L_O_PATH		0x200000
#define L_O_CLOEXEC		0x80000
#define L_O_SYNC		0x101000

#define L_AT_FDCWD		(-100)
#define L_AT_SYMLINK_NOFOLLOW	0x0100
#define L_AT_EACCESS		0x0200
#define L_AT_REMOVEDIR		0x0200
#define L_AT_SYMLINK_FOLLOW	0x0400
#define L_AT_EMPTY_PATH		0x1000

#define L_UTIME_NOW		0x3fffffffLL
#define L_UTIME_OMIT		0x3ffffffeLL

#define L_F_DUPFD		0
#define L_F_GETFD		1
#define L_F_SETFD		2
#define L_F_GETFL		3
#define L_F_SETFL		4
#define L_F_SETOWN		8
#define L_F_GETOWN		9
#define L_F_DUPFD_CLOEXEC	1030
#define L_F_SETPIPE_SZ		1031
#define L_F_GETPIPE_SZ		1032
#define L_F_GETLK		5
#define L_F_SETLK		6
#define L_F_SETLKW		7
#define L_F_OFD_GETLK		36
#define L_F_OFD_SETLK		37
#define L_F_OFD_SETLKW		38
#define L_F_ADD_SEALS		1033
#define L_F_GET_SEALS		1034
#define L_F_RDLCK		0
#define L_F_WRLCK		1
#define L_F_UNLCK		2

/* Linux futex ops */
#define L_FUTEX_WAIT		0
#define L_FUTEX_WAKE		1
#define L_FUTEX_REQUEUE		3
#define L_FUTEX_CMP_REQUEUE	4
#define L_FUTEX_WAKE_OP		5
#define L_FUTEX_WAIT_BITSET	9
#define L_FUTEX_WAKE_BITSET	10
#define L_FUTEX_PRIVATE_FLAG	128
#define L_FUTEX_CLOCK_REALTIME	256

/* Linux prctl ops */
#define L_PR_SET_PDEATHSIG	1
#define L_PR_GET_DUMPABLE	3
#define L_PR_SET_DUMPABLE	4
#define L_PR_SET_NAME		15
#define L_PR_GET_NAME		16
#define L_PR_SET_NO_NEW_PRIVS	38
#define L_PR_SET_SYSCALL_USER_DISPATCH	59
#define L_PR_SYS_DISPATCH_OFF	0
#define L_PR_SYS_DISPATCH_ON	1
#define L_SYSCALL_DISPATCH_FILTER_ALLOW	0
#define L_SYSCALL_DISPATCH_FILTER_BLOCK	1
#define L_SIGSYS		31
#define L_SYS_USER_DISPATCH	2
#define L_AUDIT_ARCH_X86_64	0xc000003eU
#define L_PR_SET_VMA		0x53564d41U

/* Linux epoll constants */
#define L_EPOLL_CLOEXEC		0x80000
#define L_EPOLL_CTL_ADD		1
#define L_EPOLL_CTL_DEL		2
#define L_EPOLL_CTL_MOD		3
#define L_EPOLLIN		0x0001U
#define L_EPOLLOUT		0x0004U
#define L_EPOLLERR		0x0008U
#define L_EPOLLHUP		0x0010U
#define L_EPOLLRDHUP		0x2000U
#define L_EPOLLONESHOT		(1U << 30)
#define L_EPOLLET		(1U << 31)

/* Linux eventfd / ioctl constants */
#define L_EFD_SEMAPHORE		0x00001
#define L_EFD_NONBLOCK		0x00800
#define L_EFD_CLOEXEC		0x80000
#define L_FIONBIO		0x5421
#define L_FIOASYNC		0x5452
#define L_FIOSETOWN		0x8901
#define L_SIOCSPGRP		0x8902
#define L_FIOGETOWN		0x8903
#define L_SIOCGPGRP		0x8904
#define L_FIONCLEX		0x5450
#define L_FIOCLEX		0x5451
#define L_TCGETS		0x5401
#define L_TCSETS		0x5402
#define L_TCSETSW		0x5403
#define L_TCSETSF		0x5404
#define L_TIOCSCTTY		0x540e
#define L_TIOCGPGRP		0x540f
#define L_TIOCSPGRP		0x5410
#define L_TIOCGWINSZ		0x5413
#define L_TIOCSWINSZ		0x5414
#define L_FIONREAD		0x541b
#define L_TIOCNOTTY		0x5422
#define L_TIOCGPTN		0x80045430U
#define L_TIOCSPTLCK		0x40045431U
#define L_TIOCGPTLCK		0x80045439U

#define DFLY_TIOCISPTMASTER	0x20007455UL
#define DFLY_FIODNAME		0x80106678UL
#define DFLY_TIOCSCTTY		0x20007461UL
#define DFLY_TIOCNOTTY		0x20007471UL

struct dfly_fiodname_args {
	void		*name;
	unsigned int	len;
	unsigned int	pad;
};

/* Linux socket constants */
#define L_AF_UNSPEC		0
#define L_AF_UNIX		1
#define L_AF_INET		2
#define L_AF_INET6		10
#define L_SOCK_NONBLOCK		0x800
#define L_SOCK_CLOEXEC		0x80000
#define L_SOL_SOCKET		1
#define L_IPPROTO_IP		0
#define L_IPPROTO_TCP		6
#define L_IPPROTO_UDP		17
#define L_IPPROTO_IPV6		41
#define L_SO_DEBUG		1
#define L_SO_REUSEADDR		2
#define L_SO_TYPE		3
#define L_SO_ERROR		4
#define L_SO_DONTROUTE		5
#define L_SO_BROADCAST		6
#define L_SO_SNDBUF		7
#define L_SO_RCVBUF		8
#define L_SO_KEEPALIVE		9
#define L_SO_OOBINLINE		10
#define L_SO_LINGER		13
#define L_SO_REUSEPORT		15
#define L_SO_RCVLOWAT		18
#define L_SO_PASSCRED		16
#define L_SO_SNDLOWAT		19
#define L_SO_RCVTIMEO		20
#define L_SO_SNDTIMEO		21
#define L_SO_ACCEPTCONN		30
#define L_SO_RCVTIMEO_NEW	66
#define L_SO_SNDTIMEO_NEW	67
#define L_TCP_NODELAY		1
#define L_TCP_MAXSEG		2
#define L_TCP_CORK		3
#define L_TCP_KEEPIDLE		4
#define L_TCP_KEEPINTVL		5
#define L_TCP_KEEPCNT		6
#define L_IP_TOS		1
#define L_IP_TTL		2
#define L_IP_RECVERR		11
#define L_IP_MULTICAST_TTL	33
#define L_IP_MULTICAST_LOOP	34
#define L_IPV6_RECVERR		25
#define L_IPV6_V6ONLY		26
#define L_MSG_OOB		0x1
#define L_MSG_PEEK		0x2
#define L_MSG_DONTROUTE		0x4
#define L_MSG_CTRUNC		0x8
#define L_MSG_TRUNC		0x20
#define L_MSG_DONTWAIT		0x40
#define L_MSG_EOR		0x80
#define L_MSG_WAITALL		0x100
#define L_MSG_NOSIGNAL		0x4000
#define L_MSG_CMSG_CLOEXEC	0x40000000U
#define L_SCM_RIGHTS		1
#define L_SCM_CREDENTIALS	2

struct linux_ucred {
	int32_t		pid;
	uint32_t	uid;
	uint32_t	gid;
};

#define L_WNOHANG		1
#define L_WUNTRACED		2
#define L_WCONTINUED		8

/* Linux signal, timerfd, inotify constants */
#define L_SIG_BLOCK		0
#define L_SIG_UNBLOCK		1
#define L_SIG_SETMASK		2
#define L_SA_NOCLDSTOP		0x00000001ULL
#define L_SA_NOCLDWAIT		0x00000002ULL
#define L_SA_SIGINFO		0x00000004ULL
#define L_SA_RESTORER		0x04000000ULL
#define L_SA_ONSTACK		0x08000000ULL
#define L_SA_RESTART		0x10000000ULL
#define L_SA_NODEFER		0x40000000ULL
#define L_SA_RESETHAND		0x80000000ULL
#define L_SS_ONSTACK		1
#define L_SS_DISABLE		2

#define L_TFD_TIMER_ABSTIME	1
#define L_TFD_NONBLOCK		0x800
#define L_TFD_CLOEXEC		0x80000

#define L_IN_NONBLOCK		0x800
#define L_IN_CLOEXEC		0x80000

#define L_SFD_NONBLOCK		0x800
#define L_SFD_CLOEXEC		0x80000
#define L_IN_MODIFY		0x00000002U
#define L_IN_ATTRIB		0x00000004U
#define L_IN_DELETE_SELF	0x00000400U
#define L_IN_MOVE_SELF		0x00000800U

#define MAGIC_SUD_DUC		0x5355445349475254ULL
#define MAGIC_SUD_UF		0x5355445349475546ULL

/* Linux errnos */
#define L_EPERM			1
#define L_ENOENT		2
#define L_ESRCH			3
#define L_EINTR			4
#define L_EIO			5
#define L_E2BIG			7
#define L_EBADF			9
#define L_EAGAIN		11
#define L_ENOMEM		12
#define L_EACCES		13
#define L_EFAULT		14
#define L_EBUSY			16
#define L_EEXIST		17
#define L_ENODEV		19
#define L_ENOTDIR		20
#define L_EISDIR		21
#define L_EINVAL		22
#define L_EMFILE		24
#define L_ENOTTY		25
#define L_ENOSPC		28
#define L_EPIPE			32
#define L_ERANGE		34
#define L_ENOSYS		38
#define L_ENOTEMPTY		39
#define L_ELOOP			40
#define L_EOPNOTSUPP		95
#define L_ETIMEDOUT		110
#define L_ENOTSOCK		88
#define L_EDESTADDRREQ		89
#define L_EMSGSIZE		90
#define L_EPROTOTYPE		91
#define L_ENOPROTOOPT		92
#define L_EPROTONOSUPPORT	93
#define L_EAFNOSUPPORT		97
#define L_EADDRINUSE		98
#define L_EADDRNOTAVAIL		99
#define L_ENETDOWN		100
#define L_ENETUNREACH		101
#define L_ENOBUFS		105
#define L_EISCONN		106
#define L_ENOTCONN		107
#define L_ESHUTDOWN		108
#define L_EHOSTUNREACH		113
#define L_EALREADY		114
#define L_EINPROGRESS		115

struct linux_utsname {
	char sysname[65];
	char nodename[65];
	char release[65];
	char version[65];
	char machine[65];
	char domainname[65];
};

struct linux_timespec {
	int64_t tv_sec;
	int64_t tv_nsec;
};

struct linux_stat {
	uint64_t st_dev;
	uint64_t st_ino;
	uint64_t st_nlink;
	uint32_t st_mode;
	uint32_t st_uid;
	uint32_t st_gid;
	uint32_t __pad0;
	uint64_t st_rdev;
	int64_t  st_size;
	int64_t  st_blksize;
	int64_t  st_blocks;
	int64_t  st_atime;
	int64_t  st_atime_nsec;
	int64_t  st_mtime;
	int64_t  st_mtime_nsec;
	int64_t  st_ctime;
	int64_t  st_ctime_nsec;
	int64_t  st_unused[3];
};

struct dfly_stat {
	uint64_t st_ino;
	uint32_t st_nlink;
	uint32_t st_dev;
	uint16_t st_mode;
	uint16_t st_padding1;
	uint32_t st_uid;
	uint32_t st_gid;
	uint32_t st_rdev;
	int64_t  st_atim_sec;
	int64_t  st_atim_nsec;
	int64_t  st_mtim_sec;
	int64_t  st_mtim_nsec;
	int64_t  st_ctim_sec;
	int64_t  st_ctim_nsec;
	int64_t  st_size;
	int64_t  st_blocks;
	uint32_t __old_st_blksize;
	uint32_t st_flags;
	uint32_t st_gen;
	int32_t  st_lspare;
	int64_t  st_blksize;
	int64_t  st_qspare2;
};

struct linux_statfs {
	int64_t  f_type;
	int64_t  f_bsize;
	uint64_t f_blocks;
	uint64_t f_bfree;
	uint64_t f_bavail;
	uint64_t f_files;
	uint64_t f_ffree;
	int32_t  f_fsid[2];
	int64_t  f_namelen;
	int64_t  f_frsize;
	int64_t  f_flags;
	int64_t  f_spare[4];
};
_Static_assert(sizeof(struct linux_statfs) == 120, "linux_statfs size");

struct linux_flock {
	int16_t  l_type;
	int16_t  l_whence;
	int32_t  pad0;
	int64_t  l_start;
	int64_t  l_len;
	int32_t  l_pid;
	int32_t  pad1;
};
_Static_assert(sizeof(struct linux_flock) == 32, "linux_flock size");

struct linux_signalfd_siginfo {
	uint32_t ssi_signo;
	int32_t  ssi_errno;
	int32_t  ssi_code;
	uint32_t ssi_pid;
	uint32_t ssi_uid;
	int32_t  ssi_fd;
	uint32_t ssi_tid;
	uint32_t ssi_band;
	uint32_t ssi_overrun;
	uint32_t ssi_trapno;
	int32_t  ssi_status;
	int32_t  ssi_int;
	uint64_t ssi_ptr;
	uint64_t ssi_utime;
	uint64_t ssi_stime;
	uint64_t ssi_addr;
	uint16_t ssi_addr_lsb;
	uint16_t __pad2;
	int32_t  ssi_syscall;
	uint64_t ssi_call_addr;
	uint32_t ssi_arch;
	uint8_t  __pad[28];
};
_Static_assert(sizeof(struct linux_signalfd_siginfo) == 128, "linux_signalfd_siginfo size");

struct linux_termios {
	uint32_t c_iflag;
	uint32_t c_oflag;
	uint32_t c_cflag;
	uint32_t c_lflag;
	uint8_t  c_line;
	uint8_t  c_cc[19];
};
_Static_assert(sizeof(struct linux_termios) == 36, "linux_termios size");

struct linux_msghdr {
	void		*msg_name;
	uint32_t	msg_namelen;
	uint32_t	pad0;
	void		*msg_iov;
	uint64_t	msg_iovlen;
	void		*msg_control;
	uint64_t	msg_controllen;
	int32_t		msg_flags;
	int32_t		pad1;
};
_Static_assert(sizeof(struct linux_msghdr) == 56, "linux_msghdr size");

struct linux_mmsghdr {
	struct linux_msghdr	msg_hdr;
	uint32_t		msg_len;
	uint32_t		pad0;
};
_Static_assert(sizeof(struct linux_mmsghdr) == 64, "linux_mmsghdr size");

struct linux_cmsghdr {
	uint64_t	cmsg_len;
	int32_t		cmsg_level;
	int32_t		cmsg_type;
};
_Static_assert(sizeof(struct linux_cmsghdr) == 16, "linux_cmsghdr size");

struct linux_sigaction {
	uint64_t	sa_handler;
	uint64_t	sa_flags;
	uint64_t	sa_restorer;
	uint64_t	sa_mask;
};
_Static_assert(sizeof(struct linux_sigaction) == 32, "linux_sigaction size");

struct linux_stack_t {
	uint64_t	ss_sp;
	int32_t		ss_flags;
	int32_t		pad;
	uint64_t	ss_size;
};
_Static_assert(sizeof(struct linux_stack_t) == 24, "linux_stack_t size");

struct linux_sigcontext {
	uint64_t	r8;
	uint64_t	r9;
	uint64_t	r10;
	uint64_t	r11;
	uint64_t	r12;
	uint64_t	r13;
	uint64_t	r14;
	uint64_t	r15;
	uint64_t	rdi;
	uint64_t	rsi;
	uint64_t	rbp;
	uint64_t	rbx;
	uint64_t	rdx;
	uint64_t	rax;
	uint64_t	rcx;
	uint64_t	rsp;
	uint64_t	rip;
	uint64_t	eflags;
	uint16_t	cs;
	uint16_t	gs;
	uint16_t	fs;
	uint16_t	ss;
	uint64_t	err;
	uint64_t	trapno;
	uint64_t	oldmask;
	uint64_t	cr2;
	uint64_t	fpstate;
	uint64_t	reserved[8];
};
_Static_assert(sizeof(struct linux_sigcontext) == 256, "linux_sigcontext size");

struct linux_ucontext {
	uint64_t		uc_flags;
	uint64_t		uc_link;
	struct linux_stack_t	uc_stack;
	struct linux_sigcontext	uc_mcontext;
	uint64_t		uc_sigmask;
};
_Static_assert(sizeof(struct linux_ucontext) == 304, "linux_ucontext size");

struct linux_siginfo {
	int32_t		si_signo;
	int32_t		si_errno;
	int32_t		si_code;
	int32_t		pad0;
	uint8_t		data[112];
};
_Static_assert(sizeof(struct linux_siginfo) == 128, "linux_siginfo size");

struct linux_rt_sigframe {
	uint64_t		pretcode;
	struct linux_ucontext	uc;
	struct linux_siginfo	info;
	uint8_t			fpstate[512];
	uint64_t		magic;
	struct dfly_ucontext	orig_duc;
	struct sud_uframe	orig_uf;
};

struct linux_itimerspec {
	struct linux_timespec	it_interval;
	struct linux_timespec	it_value;
};

struct linux_open_how {
	uint64_t	flags;
	uint64_t	mode;
	uint64_t	resolve;
};
_Static_assert(sizeof(struct linux_open_how) == 24, "linux_open_how size");

struct linux_utimbuf {
	int64_t		actime;
	int64_t		modtime;
};
_Static_assert(sizeof(struct linux_utimbuf) == 16, "linux_utimbuf size");

struct linux_timeval {
	int64_t		tv_sec;
	int64_t		tv_usec;
};
_Static_assert(sizeof(struct linux_timeval) == 16, "linux_timeval size");

struct linux_tms {
	int64_t		tms_utime;
	int64_t		tms_stime;
	int64_t		tms_cutime;
	int64_t		tms_cstime;
};
_Static_assert(sizeof(struct linux_tms) == 32, "linux_tms size");

struct linux_mq_attr {
	int64_t		mq_flags;
	int64_t		mq_maxmsg;
	int64_t		mq_msgsize;
	int64_t		mq_curmsgs;
	int64_t		pad[4];
};
_Static_assert(sizeof(struct linux_mq_attr) == 64, "linux_mq_attr size");

struct linux_inotify_event {
	int32_t		wd;
	uint32_t	mask;
	uint32_t	cookie;
	uint32_t	len;
};
_Static_assert(sizeof(struct linux_inotify_event) == 16, "linux_inotify_event size");

struct linux_epoll_event {
	uint32_t events;
	uint64_t data;
} __attribute__((packed));

struct clone_boot_ctx {
	struct sud_uframe uf;
	struct host_tls *htls;
	uint64_t flags;
	uint64_t child_tid_ptr;
	uint64_t newtls;
};
_Static_assert(sizeof(struct host_tls) <= 256, "host_tls overlaps clone_boot_ctx");
_Static_assert(256 + sizeof(struct clone_boot_ctx) <= 4096, "clone_boot_ctx overlaps host sigaltstack");


#endif /* !_LINUX_ABI_H_ */
