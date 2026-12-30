#ifndef _DFLY_SYSCALL_H_
#define _DFLY_SYSCALL_H_

#include <stdint.h>
#include <stddef.h>

/* DragonFly BSD x86_64 syscall numbers */
#define DFLY_SYS_exit		1
#define DFLY_SYS_read		3
#define DFLY_SYS_write		4
#define DFLY_SYS_open		5
#define DFLY_SYS_close		6
#define DFLY_SYS_access		33
#define DFLY_SYS_kill		37
#define DFLY_SYS_getpid		20
#define DFLY_SYS_getuid		24
#define DFLY_SYS_geteuid	25
#define DFLY_SYS_getppid	39
#define DFLY_SYS_dup		41
#define DFLY_SYS_getegid	43
#define DFLY_SYS_getgid		47
#define DFLY_SYS_ioctl		54
#define DFLY_SYS_readlink	58
#define DFLY_SYS_munmap		73
#define DFLY_SYS_mprotect	74
#define DFLY_SYS_madvise	75
#define DFLY_SYS_getpgrp	81
#define DFLY_SYS_dup2		90
#define DFLY_SYS_fcntl		92
#define DFLY_SYS_select		93
#define DFLY_SYS_gettimeofday	116
#define DFLY_SYS_readv		120
#define DFLY_SYS_writev		121
#define DFLY_SYS_extpread	173
#define DFLY_SYS_extpwrite	174
#define DFLY_SYS_getrlimit	194
#define DFLY_SYS_setrlimit	195
#define DFLY_SYS_mmap		197
#define DFLY_SYS_lseek		199
#define DFLY_SYS___sysctl	202
#define DFLY_SYS_poll		209
#define DFLY_SYS_clock_gettime	232
#define DFLY_SYS_clock_getres	234
#define DFLY_SYS_nanosleep	240
#define DFLY_SYS_getsid		310
#define DFLY_SYS___getcwd	326
#define DFLY_SYS_sched_yield	331
#define DFLY_SYS_kqueue		362
#define DFLY_SYS_kevent		363
#define DFLY_SYS_umtx_sleep	469
#define DFLY_SYS_umtx_wakeup	470
#define DFLY_SYS_set_tls_area	472
#define DFLY_SYS_get_tls_area	473
#define DFLY_SYS_stat		475
#define DFLY_SYS_fstat		476
#define DFLY_SYS_lstat		477
#define DFLY_SYS_extexit	494
#define DFLY_SYS_lwp_create	495
#define DFLY_SYS_lwp_gettid	496
#define DFLY_SYS_lwp_kill	497
#define DFLY_SYS_pselect	499
#define DFLY_SYS_openat		504
#define DFLY_SYS_fstatat	505
#define DFLY_SYS_faccessat	509
#define DFLY_SYS_readlinkat	527
#define DFLY_SYS_pipe2		538
#define DFLY_SYS_lwp_getaffinity 545
#define DFLY_SYS_getrandom	550
#define DFLY_SYS_link		9
#define DFLY_SYS_unlink		10
#define DFLY_SYS_chdir		12
#define DFLY_SYS_fchdir		13
#define DFLY_SYS_mknod		14
#define DFLY_SYS_chmod		15
#define DFLY_SYS_chown		16
#define DFLY_SYS_sync		36
#define DFLY_SYS_symlink	57
#define DFLY_SYS_umask		60
#define DFLY_SYS_chroot		61
#define DFLY_SYS_mincore	78
#define DFLY_SYS_setgroups	80
#define DFLY_SYS_fsync		95
#define DFLY_SYS_fchown		123
#define DFLY_SYS_fchmod		124
#define DFLY_SYS_rename		128
#define DFLY_SYS_flock		131
#define DFLY_SYS_mkdir		136
#define DFLY_SYS_rmdir		137
#define DFLY_SYS_statfs		157
#define DFLY_SYS_fstatfs	158
#define DFLY_SYS_truncate	200
#define DFLY_SYS_ftruncate	201
#define DFLY_SYS_lchown		254
#define DFLY_SYS_getdents	480
#define DFLY_SYS_fchmodat	506
#define DFLY_SYS_fchownat	507
#define DFLY_SYS_unlinkat	508
#define DFLY_SYS_renameat	523
#define DFLY_SYS_mkdirat	524
#define DFLY_SYS_mknodat	526
#define DFLY_SYS_symlinkat	528
#define DFLY_SYS_linkat		531
#define DFLY_SYS_utimensat	539
#define DFLY_SYS_futimens	540
#define DFLY_SYS_posix_fallocate 553
#define DFLY_SYS_fdatasync	554
#define DFLY_SYS_getresuid	360
#define DFLY_SYS_getresgid	361
#define DFLY_SYS_recvmsg	27
#define DFLY_SYS_sendmsg	28
#define DFLY_SYS_recvfrom	29
#define DFLY_SYS_accept		30
#define DFLY_SYS_getpeername	31
#define DFLY_SYS_getsockname	32
#define DFLY_SYS_socket		97
#define DFLY_SYS_connect	98
#define DFLY_SYS_bind		104
#define DFLY_SYS_setsockopt	105
#define DFLY_SYS_listen		106
#define DFLY_SYS_getsockopt	118
#define DFLY_SYS_sendto		133
#define DFLY_SYS_shutdown	134
#define DFLY_SYS_socketpair	135
#define DFLY_SYS_accept4	541
#define DFLY_SYS_fork		2
#define DFLY_SYS_wait4		7
#define DFLY_SYS_execve		59
#define DFLY_SYS_getgroups	79
#define DFLY_SYS_setpgid	82
#define DFLY_SYS_setitimer	83
#define DFLY_SYS_getitimer	86
#define DFLY_SYS_setuid		23
#define DFLY_SYS_setgid		181
#define DFLY_SYS_setreuid	126
#define DFLY_SYS_setregid	127
#define DFLY_SYS_setresuid	311
#define DFLY_SYS_setresgid	312
#define DFLY_SYS_getrusage	117
#define DFLY_SYS_msync		65
#define DFLY_SYS_setpriority	96
#define DFLY_SYS_getpriority	100
#define DFLY_SYS_setsid		147
#define DFLY_SYS_getpgid	207
#define DFLY_SYS_sigaltstack	53
#define DFLY_SYS_sigprocmask	340
#define DFLY_SYS_sigsuspend	341
#define DFLY_SYS_sigaction	342
#define DFLY_SYS_sigpending	343
#define DFLY_SYS_sigreturn	344
#define DFLY_SYS_sigtimedwait	345
#define DFLY_SYS_mlock		203
#define DFLY_SYS_munlock	204
#define DFLY_SYS___semctl	220
#define DFLY_SYS_semget		221
#define DFLY_SYS_semop		222
#define DFLY_SYS_msgctl		224
#define DFLY_SYS_msgget		225
#define DFLY_SYS_msgsnd		226
#define DFLY_SYS_msgrcv		227
#define DFLY_SYS_shmat		228
#define DFLY_SYS_shmctl		229
#define DFLY_SYS_shmdt		230
#define DFLY_SYS_shmget		231
#define DFLY_SYS_mlockall	324
#define DFLY_SYS_munlockall	325
#define DFLY_SYS_lwp_setaffinity 544
#define DFLY_SYS_closefrom	474
#define DFLY_SYS_utimes		138
#define DFLY_SYS_sched_rr_get_interval 334
#define DFLY_SYS_mq_open	510
#define DFLY_SYS_mq_unlink	512
#define DFLY_SYS_mq_getattr	513
#define DFLY_SYS_mq_setattr	514
#define DFLY_SYS_mq_notify	515
#define DFLY_SYS_mq_timedsend	518
#define DFLY_SYS_mq_timedreceive 519
#define DFLY_SYS_wait6		548

#define DFLY_P_PID		0
#define DFLY_P_PGID		2
#define DFLY_P_ALL		7
#define DFLY_WSTOPPED		2
#define DFLY_WNOWAIT		8
#define DFLY_WEXITED		0x10

struct dfly_rusage {
	int64_t		ru_utime_sec;
	int64_t		ru_utime_usec;
	int64_t		ru_stime_sec;
	int64_t		ru_stime_usec;
	int64_t		ru_rest[14];
};
_Static_assert(sizeof(struct dfly_rusage) == 144, "dfly_rusage size");

struct dfly_wrusage {
	struct dfly_rusage wru_self;
	struct dfly_rusage wru_children;
};
_Static_assert(sizeof(struct dfly_wrusage) == 288, "dfly_wrusage size");

struct dfly_mq_attr {
	int64_t		mq_flags;
	int64_t		mq_maxmsg;
	int64_t		mq_msgsize;
	int64_t		mq_curmsgs;
};
_Static_assert(sizeof(struct dfly_mq_attr) == 32, "dfly_mq_attr size");

#define DFLY_SIGEV_NONE		0
#define DFLY_SIGEV_SIGNAL	1
#define DFLY_SIGEV_THREAD	2

struct dfly_sigevent {
	int32_t		sigev_notify;
	int32_t		pad0;
	union {
		int32_t	signo;
		void	*attr;
	} u;
	uint64_t	sigev_value;
	void		*sigev_func;
};
_Static_assert(sizeof(struct dfly_sigevent) == 32, "dfly_sigevent size");

#define DFLY_IPC_RMID		0
#define DFLY_IPC_SET		1
#define DFLY_IPC_STAT		2
#define DFLY_GETNCNT		3
#define DFLY_GETPID		4
#define DFLY_GETVAL		5
#define DFLY_GETALL		6
#define DFLY_GETZCNT		7
#define DFLY_SETVAL		8
#define DFLY_SETALL		9

struct dfly_ipc_perm {
	uint32_t	cuid;
	uint32_t	cgid;
	uint32_t	uid;
	uint32_t	gid;
	uint16_t	mode;
	uint16_t	seq;
	uint32_t	pad0;
	int64_t		key;
};
_Static_assert(sizeof(struct dfly_ipc_perm) == 32, "dfly_ipc_perm size");

struct dfly_shmid_ds {
	struct dfly_ipc_perm shm_perm;
	uint64_t	shm_segsz;
	int32_t		shm_lpid;
	int32_t		shm_cpid;
	uint32_t	shm_nattch;
	uint32_t	pad0;
	int64_t		shm_atime;
	int64_t		shm_dtime;
	int64_t		shm_ctime;
	void		*shm_internal;
};
_Static_assert(sizeof(struct dfly_shmid_ds) == 88, "dfly_shmid_ds size");

struct dfly_semid_ds {
	struct dfly_ipc_perm sem_perm;
	void		*sem_base;
	uint16_t	sem_nsems;
	uint16_t	pad0[3];
	int64_t		sem_otime;
	int64_t		sem_pad1;
	int64_t		sem_ctime;
	int64_t		sem_pad2;
	int64_t		sem_pad3[4];
};
_Static_assert(sizeof(struct dfly_semid_ds) == 112, "dfly_semid_ds size");

struct dfly_msqid_ds {
	struct dfly_ipc_perm msg_perm;
	void		*msg_first;
	void		*msg_last;
	uint64_t	msg_cbytes;
	uint64_t	msg_qnum;
	uint64_t	msg_qbytes;
	int32_t		msg_lspid;
	int32_t		msg_lrpid;
	int64_t		msg_stime;
	int64_t		msg_pad1;
	int64_t		msg_rtime;
	int64_t		msg_pad2;
	int64_t		msg_ctime;
	int64_t		msg_pad3;
	int64_t		msg_pad4[4];
};
_Static_assert(sizeof(struct dfly_msqid_ds) == 160, "dfly_msqid_ds size");

#define DFLY_MCL_CURRENT	0x0001
#define DFLY_MCL_FUTURE		0x0002

/* DragonFly mman constants */
#define DFLY_MAP_SHARED		0x0001
#define DFLY_MAP_PRIVATE	0x0002
#define DFLY_MAP_FIXED		0x0010
#define DFLY_MAP_STACK		0x0400
#define DFLY_MAP_ANON		0x1000
#define DFLY_MAP_TRYFIXED	0x00010000ULL
#define DFLY_MAP_SIZEALIGN	0x00040000ULL

#define DFLY_SUD_IOC_SET_STACK	0x80085306ULL

#define DFLY_CTL_KERN_ID	1
#define DFLY_KERN_FILE		15

struct dfly_kinfo_file {
	uint64_t	f_size;		/* offset 0 */
	int32_t		f_pid;		/* offset 8 */
	uint32_t	f_uid;		/* offset 12 */
	int32_t		f_fd;		/* offset 16 */
	int32_t		pad0;		/* offset 20 */
	uint64_t	f_file;		/* offset 24 */
	uint8_t		rest[40];	/* offset 32..71 */
};
_Static_assert(sizeof(struct dfly_kinfo_file) == 72, "dfly_kinfo_file size");
_Static_assert(__builtin_offsetof(struct dfly_kinfo_file, f_pid) == 8, "f_pid off");
_Static_assert(__builtin_offsetof(struct dfly_kinfo_file, f_fd) == 16, "f_fd off");
_Static_assert(__builtin_offsetof(struct dfly_kinfo_file, f_file) == 24, "f_file off");

#define HOST_SLAB_SIZE		131072ULL /* 128 KB, power of 2 for MAP_SIZEALIGN */
#define HOST_SLAB_MASK		(~(HOST_SLAB_SIZE - 1ULL))
#define HOST_SIGALT_OFF		4096ULL
#define HOST_SIGALT_SIZE	16384ULL

#define DFLY_MS_SYNC		0x0000
#define DFLY_MS_ASYNC		0x0001
#define DFLY_MS_INVALIDATE	0x0002

/* DragonFly clock IDs */
#define DFLY_CLOCK_REALTIME		0
#define DFLY_CLOCK_MONOTONIC		4
#define DFLY_CLOCK_UPTIME		5
#define DFLY_CLOCK_REALTIME_FAST	10
#define DFLY_CLOCK_MONOTONIC_FAST	12
#define DFLY_CLOCK_THREAD_CPUTIME_ID	14
#define DFLY_CLOCK_PROCESS_CPUTIME_ID	15

/* DragonFly open/fcntl/at constants */
#define DFLY_O_RDONLY		0x0000
#define DFLY_O_WRONLY		0x0001
#define DFLY_O_RDWR		0x0002
#define DFLY_O_ACCMODE		0x0003
#define DFLY_O_NONBLOCK		0x0004
#define DFLY_O_APPEND		0x0008
#define DFLY_O_SYNC		0x0080
#define DFLY_O_NOFOLLOW		0x0100
#define DFLY_O_CREAT		0x0200
#define DFLY_O_TRUNC		0x0400
#define DFLY_O_EXCL		0x0800
#define DFLY_O_NOCTTY		0x8000
#define DFLY_O_DIRECT		0x00010000
#define DFLY_O_CLOEXEC		0x00020000
#define DFLY_O_DIRECTORY	0x08000000

#define DFLY_AT_FDCWD		0xFFFAFDCDU
#define DFLY_AT_SYMLINK_NOFOLLOW 1
#define DFLY_AT_REMOVEDIR	2
#define DFLY_AT_EACCESS		4
#define DFLY_AT_SYMLINK_FOLLOW	8

#define DFLY_F_DUPFD		0
#define DFLY_F_GETFD		1
#define DFLY_F_SETFD		2
#define DFLY_F_GETFL		3
#define DFLY_F_SETFL		4
#define DFLY_F_GETOWN		5
#define DFLY_F_SETOWN		6
#define DFLY_F_DUPFD_CLOEXEC	17
#define DFLY_F_DUP2FD_CLOEXEC	18
#define DFLY_F_GETPATH		19

/* DragonFly RLIMIT_* */
#define DFLY_RLIMIT_CPU		0
#define DFLY_RLIMIT_FSIZE	1
#define DFLY_RLIMIT_DATA	2
#define DFLY_RLIMIT_STACK	3
#define DFLY_RLIMIT_CORE	4
#define DFLY_RLIMIT_RSS		5
#define DFLY_RLIMIT_MEMLOCK	6
#define DFLY_RLIMIT_NPROC	7
#define DFLY_RLIMIT_NOFILE	8
#define DFLY_RLIMIT_AS		10

/* DragonFly extexit flags */
#define DFLY_EXTEXIT_SIMPLE	0
#define DFLY_EXTEXIT_LWP	(1 << 16)

/* DragonFly kevent constants */
#define DFLY_EVFILT_READ	(-1)
#define DFLY_EVFILT_WRITE	(-2)
#define DFLY_EV_ADD		0x0001
#define DFLY_EV_DELETE		0x0002
#define DFLY_EV_ENABLE		0x0004
#define DFLY_EV_ONESHOT		0x0010
#define DFLY_EV_CLEAR		0x0020
#define DFLY_EV_ERROR		0x4000
#define DFLY_EV_EOF		0x8000
#define DFLY_POLLIN		0x0001
#define DFLY_POLLHUP		0x0010
#define DFLY_FD_CLOEXEC		1

#define DFLY_F_GETLK		7
#define DFLY_F_SETLK		8
#define DFLY_F_SETLKW		9
#define DFLY_F_RDLCK		1
#define DFLY_F_UNLCK		2
#define DFLY_F_WRLCK		3

#define DFLY_UTIME_NOW		(-1LL)
#define DFLY_UTIME_OMIT		(-2LL)

#define DFLY_TIOCGETA		0x402c7413UL
#define DFLY_TIOCSETA		0x802c7414UL
#define DFLY_TIOCSETAW		0x802c7415UL
#define DFLY_TIOCSETAF		0x802c7416UL
#define DFLY_TIOCGWINSZ		0x40087468UL
#define DFLY_TIOCSWINSZ		0x80087467UL
#define DFLY_TIOCGPGRP		0x40047477UL
#define DFLY_TIOCSPGRP		0x80047476UL
#define DFLY_FIONREAD		0x4004667fUL
#define DFLY_FIOGETOWN		0x4004667bUL
#define DFLY_FIOSETOWN		0x8004667cUL
#define DFLY_FIOASYNC		0x8004667dUL
#define DFLY_SIOCSPGRP		0x80047308UL
#define DFLY_SIOCGPGRP		0x40047309UL

/* DragonFly socket constants */
#define DFLY_AF_UNSPEC		0
#define DFLY_AF_UNIX		1
#define DFLY_AF_INET		2
#define DFLY_AF_INET6		28

#define DFLY_SOCK_NONBLOCK	0x20000000
#define DFLY_SOCK_CLOEXEC	0x10000000

#define DFLY_SOL_SOCKET		0xffff
#define DFLY_IPPROTO_IP		0
#define DFLY_IPPROTO_TCP	6
#define DFLY_IPPROTO_UDP	17
#define DFLY_IPPROTO_IPV6	41

#define DFLY_SO_DEBUG		0x1
#define DFLY_SO_ACCEPTCONN	0x2
#define DFLY_SO_PASSCRED	0x4000
#define DFLY_SO_REUSEADDR	0x4
#define DFLY_SO_KEEPALIVE	0x8
#define DFLY_SO_DONTROUTE	0x10
#define DFLY_SO_BROADCAST	0x20
#define DFLY_SO_LINGER		0x80
#define DFLY_SO_OOBINLINE	0x100
#define DFLY_SO_REUSEPORT	0x200
#define DFLY_SO_NOSIGPIPE	0x800
#define DFLY_SO_SNDBUF		0x1001
#define DFLY_SO_RCVBUF		0x1002
#define DFLY_SO_SNDLOWAT	0x1003
#define DFLY_SO_RCVLOWAT	0x1004
#define DFLY_SO_SNDTIMEO	0x1005
#define DFLY_SO_RCVTIMEO	0x1006
#define DFLY_SO_ERROR		0x1007
#define DFLY_SO_TYPE		0x1008

#define DFLY_TCP_NODELAY	1
#define DFLY_TCP_MAXSEG		2
#define DFLY_TCP_NOPUSH		4
#define DFLY_TCP_KEEPIDLE	256
#define DFLY_TCP_KEEPINTVL	512
#define DFLY_TCP_KEEPCNT	1024

#define DFLY_IP_TOS		3
#define DFLY_IP_TTL		4
#define DFLY_IP_MULTICAST_TTL	10
#define DFLY_IP_MULTICAST_LOOP	11
#define DFLY_IPV6_V6ONLY	27

#define DFLY_MSG_OOB		0x1
#define DFLY_MSG_PEEK		0x2
#define DFLY_MSG_DONTROUTE	0x4
#define DFLY_MSG_EOR		0x8
#define DFLY_MSG_TRUNC		0x10
#define DFLY_MSG_CTRUNC		0x20
#define DFLY_MSG_WAITALL	0x40
#define DFLY_MSG_DONTWAIT	0x80
#define DFLY_MSG_NOSIGNAL	0x400
#define DFLY_MSG_CMSG_CLOEXEC	0x1000
#define DFLY_SCM_RIGHTS		1
#define DFLY_SCM_CREDS		3

struct dfly_cmsgcred {
	int32_t		cmcred_pid;
	uint32_t	cmcred_uid;
	uint32_t	cmcred_euid;
	uint32_t	cmcred_gid;
	int16_t		cmcred_ngroups;
	uint16_t	_pad;
	uint32_t	cmcred_groups[16];
};
_Static_assert(sizeof(struct dfly_cmsgcred) == 84, "dfly_cmsgcred size");

#define DFLY_WNOHANG		1
#define DFLY_WUNTRACED		2
#define DFLY_WCONTINUED		4

/* DragonFly signal & kqueue constants */
#define DFLY_SIG_BLOCK		1
#define DFLY_SIG_UNBLOCK	2
#define DFLY_SIG_SETMASK	3
#define DFLY_SA_ONSTACK		0x0001
#define DFLY_SA_RESTART		0x0002
#define DFLY_SA_RESETHAND	0x0004
#define DFLY_SA_NOCLDSTOP	0x0008
#define DFLY_SA_NODEFER		0x0010
#define DFLY_SA_NOCLDWAIT	0x0020
#define DFLY_SA_SIGINFO		0x0040
#define DFLY_SS_ONSTACK		1
#define DFLY_SS_DISABLE		4
#define DFLY_EVFILT_VNODE	(-4)
#define DFLY_EVFILT_PROC	(-5)
#define DFLY_EVFILT_SIGNAL	(-6)
#define DFLY_EVFILT_TIMER	(-7)
#define DFLY_NOTE_EXIT		0x80000000U
#define DFLY_NOTE_DELETE	0x0001U
#define DFLY_NOTE_WRITE		0x0002U
#define DFLY_NOTE_EXTEND	0x0004U
#define DFLY_NOTE_ATTRIB	0x0008U
#define DFLY_NOTE_LINK		0x0010U
#define DFLY_NOTE_RENAME	0x0020U
#define DFLY_NOTE_REVOKE	0x0040U

struct dfly_pollfd {
	int32_t	fd;
	int16_t	events;
	int16_t	revents;
};

struct dfly_flock {
	int64_t	l_start;
	int64_t	l_len;
	int32_t	l_pid;
	int16_t	l_type;
	int16_t	l_whence;
};
_Static_assert(sizeof(struct dfly_flock) == 24, "dfly_flock size");

struct dfly_dirent {
	uint64_t	d_ino;
	uint16_t	d_namlen;
	uint8_t		d_type;
	uint8_t		d_unused1;
	uint32_t	d_unused2;
	char		d_name[256];
};

struct dfly_statfs {
	int64_t		f_spare2;
	int64_t		f_bsize;
	int64_t		f_iosize;
	int64_t		f_blocks;
	int64_t		f_bfree;
	int64_t		f_bavail;
	int64_t		f_files;
	int64_t		f_ffree;
	int32_t		f_fsid[2];
	uint32_t	f_owner;
	int32_t		f_type;
	int32_t		f_flags;
	int64_t		f_syncwrites;
	int64_t		f_asyncwrites;
	char		f_fstypename[16];
	uint8_t		pad_tail[200];
};
_Static_assert(sizeof(struct dfly_statfs) == 320, "dfly_statfs size");

struct dfly_termios {
	uint32_t	c_iflag;
	uint32_t	c_oflag;
	uint32_t	c_cflag;
	uint32_t	c_lflag;
	uint8_t		c_cc[20];
	uint32_t	c_ispeed;
	uint32_t	c_ospeed;
};
_Static_assert(sizeof(struct dfly_termios) == 44, "dfly_termios size");

struct dfly_msghdr {
	void		*msg_name;
	uint32_t	msg_namelen;
	uint32_t	pad0;
	void		*msg_iov;
	int32_t		msg_iovlen;
	int32_t		pad1;
	void		*msg_control;
	uint32_t	msg_controllen;
	int32_t		msg_flags;
};
_Static_assert(sizeof(struct dfly_msghdr) == 48, "dfly_msghdr size");

struct dfly_cmsghdr {
	uint32_t	cmsg_len;
	int32_t		cmsg_level;
	int32_t		cmsg_type;
};
_Static_assert(sizeof(struct dfly_cmsghdr) == 12, "dfly_cmsghdr size");

struct dfly_sigset {
	uint32_t	bits[4];
};
_Static_assert(sizeof(struct dfly_sigset) == 16, "dfly_sigset size");

struct dfly_sigaction {
	void			*d_handler;
	int32_t			sa_flags;
	struct dfly_sigset	sa_mask;
	uint32_t		pad;
};
_Static_assert(sizeof(struct dfly_sigaction) == 32, "dfly_sigaction size");
_Static_assert(__builtin_offsetof(struct dfly_sigaction, sa_flags) == 8, "sa_flags off");
_Static_assert(__builtin_offsetof(struct dfly_sigaction, sa_mask) == 12, "sa_mask off");

struct dfly_stack_t {
	void		*ss_sp;
	uint64_t	ss_size;
	int32_t		ss_flags;
	int32_t		pad;
};
_Static_assert(sizeof(struct dfly_stack_t) == 24, "dfly_stack_t size");

struct dfly_siginfo {
	int32_t		si_signo;
	int32_t		si_errno;
	int32_t		si_code;
	int32_t		si_pid;
	uint32_t	si_uid;
	int32_t		si_status;
	void		*si_addr;
	uint8_t		pad[48];
};
_Static_assert(sizeof(struct dfly_siginfo) == 80, "dfly_siginfo size");

struct dfly_ucontext {
	struct dfly_sigset	uc_sigmask;
	uint8_t			pad0[48];
	int64_t			mc_onstack;
	uint64_t		mc_rdi;
	uint64_t		mc_rsi;
	uint64_t		mc_rdx;
	uint64_t		mc_rcx;
	uint64_t		mc_r8;
	uint64_t		mc_r9;
	uint64_t		mc_rax;
	uint64_t		mc_rbx;
	uint64_t		mc_rbp;
	uint64_t		mc_r10;
	uint64_t		mc_r11;
	uint64_t		mc_r12;
	uint64_t		mc_r13;
	uint64_t		mc_r14;
	uint64_t		mc_r15;
	uint64_t		mc_xflags;
	uint64_t		mc_trapno;
	uint64_t		mc_addr;
	uint64_t		mc_flags;
	uint64_t		mc_err;
	uint64_t		mc_rip;
	uint64_t		mc_cs;
	uint64_t		mc_rflags;
	uint64_t		mc_rsp;
	uint64_t		mc_ss;
	uint32_t		mc_len;
	uint32_t		mc_fpformat;
	uint32_t		mc_ownedfp;
	uint8_t			mc_tail[1060];
	uint8_t			uc_tail[64];
};
_Static_assert(__builtin_offsetof(struct dfly_ucontext, mc_onstack) == 64, "mc_onstack off");
_Static_assert(__builtin_offsetof(struct dfly_ucontext, mc_rip) == 64 + 168, "mc_rip off");
_Static_assert(__builtin_offsetof(struct dfly_ucontext, mc_rflags) == 64 + 184, "mc_rflags off");
_Static_assert(__builtin_offsetof(struct dfly_ucontext, mc_rsp) == 64 + 192, "mc_rsp off");
_Static_assert(sizeof(struct dfly_ucontext) == 1408, "dfly_ucontext size");

struct dfly_tls_info {
	void	*base;
	int	size;
};

struct dfly_lwp_params {
	void	(*lwp_func)(void *);
	void	*lwp_arg;
	void	*lwp_stack;
	int32_t	*lwp_tid1;
	int32_t	*lwp_tid2;
};

struct dfly_kevent {
	uint64_t	ident;
	int16_t		filter;
	uint16_t	flags;
	uint32_t	fflags;
	int64_t		data;
	uint64_t	udata;
};

/*
 * Raw DragonFly BSD x86_64 syscall wrappers.
 * On error (CF=1), return -bsd_errno; on success (CF=0), return rax.
 * Never touches %fs or libc errno.
 */
static inline int64_t
dfly_syscall0(uint64_t nr)
{
	int64_t ret;
	uint8_t err;
	__asm__ __volatile__(
	    "syscall\n\t"
	    "setc %1"
	    : "=a"(ret), "=qm"(err)
	    : "a"(nr)
	    : "rdx", "rcx", "r10", "r11", "memory");
	return err ? -ret : ret;
}

static inline int64_t
dfly_syscall1(uint64_t nr, uint64_t a1)
{
	int64_t ret;
	uint8_t err;
	__asm__ __volatile__(
	    "syscall\n\t"
	    "setc %1"
	    : "=a"(ret), "=qm"(err)
	    : "a"(nr), "D"(a1)
	    : "rdx", "rcx", "r10", "r11", "memory");
	return err ? -ret : ret;
}

static inline int64_t
dfly_syscall2(uint64_t nr, uint64_t a1, uint64_t a2)
{
	int64_t ret;
	uint8_t err;
	__asm__ __volatile__(
	    "syscall\n\t"
	    "setc %1"
	    : "=a"(ret), "=qm"(err)
	    : "a"(nr), "D"(a1), "S"(a2)
	    : "rdx", "rcx", "r10", "r11", "memory");
	return err ? -ret : ret;
}

static inline int64_t
dfly_syscall3(uint64_t nr, uint64_t a1, uint64_t a2, uint64_t a3)
{
	int64_t ret;
	uint8_t err;
	__asm__ __volatile__(
	    "syscall\n\t"
	    "setc %1"
	    : "=a"(ret), "=qm"(err), "+d"(a3)
	    : "a"(nr), "D"(a1), "S"(a2)
	    : "rcx", "r10", "r11", "memory");
	return err ? -ret : ret;
}

static inline int64_t
dfly_syscall4(uint64_t nr, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4)
{
	int64_t ret;
	uint8_t err;
	register uint64_t r10 __asm__("r10") = a4;
	__asm__ __volatile__(
	    "syscall\n\t"
	    "setc %1"
	    : "=a"(ret), "=qm"(err), "+d"(a3), "+r"(r10)
	    : "a"(nr), "D"(a1), "S"(a2)
	    : "rcx", "r11", "memory");
	return err ? -ret : ret;
}

static inline int64_t
dfly_syscall5(uint64_t nr, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5)
{
	int64_t ret;
	uint8_t err;
	register uint64_t r10 __asm__("r10") = a4;
	register uint64_t r8 __asm__("r8") = a5;
	__asm__ __volatile__(
	    "syscall\n\t"
	    "setc %1"
	    : "=a"(ret), "=qm"(err), "+d"(a3), "+r"(r10)
	    : "a"(nr), "D"(a1), "S"(a2), "r"(r8)
	    : "rcx", "r11", "memory");
	return err ? -ret : ret;
}

static inline int64_t
dfly_syscall6(uint64_t nr, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6)
{
	int64_t ret;
	uint8_t err;
	register uint64_t r10 __asm__("r10") = a4;
	register uint64_t r8 __asm__("r8") = a5;
	register uint64_t r9 __asm__("r9") = a6;
	__asm__ __volatile__(
	    "syscall\n\t"
	    "setc %1"
	    : "=a"(ret), "=qm"(err), "+d"(a3), "+r"(r10)
	    : "a"(nr), "D"(a1), "S"(a2), "r"(r8), "r"(r9)
	    : "rcx", "r11", "memory");
	return err ? -ret : ret;
}

static inline int64_t
dfly_syscall7(uint64_t nr, uint64_t a1, uint64_t a2, uint64_t a3,
    uint64_t a4, uint64_t a5, uint64_t a6, uint64_t a7)
{
	int64_t ret;
	uint8_t err;
	register uint64_t r10 __asm__("r10") = a4;
	register uint64_t r8 __asm__("r8") = a5;
	register uint64_t r9 __asm__("r9") = a6;
	__asm__ __volatile__(
	    "subq $16, %%rsp\n\t"
	    "movq %[arg7], 8(%%rsp)\n\t"
	    "syscall\n\t"
	    "setc %1\n\t"
	    "addq $16, %%rsp"
	    : "=a"(ret), "=qm"(err), "+d"(a3), "+r"(r10)
	    : "a"(nr), "D"(a1), "S"(a2), "r"(r8), "r"(r9),
	      [arg7]"r"(a7)
	    : "rcx", "r11", "memory");
	return err ? -ret : ret;
}

static inline int64_t
dfly_set_tls_area(int which, void *base, int size)
{
	struct dfly_tls_info info;
	info.base = base;
	info.size = size;
	return dfly_syscall3(DFLY_SYS_set_tls_area,
	    (uint64_t)which, (uint64_t)(uintptr_t)&info, sizeof(info));
}

static inline int64_t
dfly_pipe2(int fds[2], uint64_t flags)
{
	int64_t r0, r1;
	uint8_t err;
	__asm__ __volatile__(
	    "syscall\n\t"
	    "setc %2"
	    : "=a"(r0), "=d"(r1), "=qm"(err)
	    : "a"((uint64_t)DFLY_SYS_pipe2), "D"((uint64_t)(uintptr_t)fds),
	      "S"(flags)
	    : "rcx", "r10", "r11", "memory");
	if (err)
		return -r0;
	fds[0] = (int)r0;
	fds[1] = (int)r1;
	return 0;
}

struct host_tls {
	uint64_t	host_stack_top;	/* offset 0 */
	uint8_t		in_translator;	/* offset 8 */
	uint8_t		pad[7];
	uint64_t	guest_fsbase;	/* offset 16 */
	uint64_t	guest_gsbase;	/* offset 24 */
	uint64_t	clear_child_tid;/* offset 32 */
	uint64_t	pending_sigs;	/* offset 40 */
	uint64_t	guest_ss_sp;	/* offset 48 */
	uint64_t	guest_ss_size;	/* offset 56 */
	int32_t		guest_ss_flags;	/* offset 64 */
	int32_t		pad2;		/* offset 68 */
	uint64_t	sud_off;	/* offset 72 */
	uint64_t	sud_len;	/* offset 80 */
	uint64_t	sud_selector;	/* offset 88 */
	uint32_t	sud_enabled;	/* offset 96 */
	uint32_t	pad3;		/* offset 100 */
};

static inline struct host_tls *
cur_htls(void)
{
	uintptr_t sp;
	__asm__ __volatile__("movq %%rsp, %0" : "=r"(sp));
	return (struct host_tls *)(sp & HOST_SLAB_MASK);
}

#endif /* !_DFLY_SYSCALL_H_ */
