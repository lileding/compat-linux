#include <stdint.h>
#include <stddef.h>
#include <sys/sud.h>
#include "dfly_syscall.h"

extern void sud_resume_uframe(struct sud_uframe *uf)
    __attribute__((noreturn));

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
#define L_SYS_madvise		28
#define L_SYS_dup		32
#define L_SYS_dup2		33
#define L_SYS_nanosleep		35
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
#define L_SYS_getuid		102
#define L_SYS_getgid		104
#define L_SYS_geteuid		107
#define L_SYS_getegid		108
#define L_SYS_setpgid		109
#define L_SYS_setsid		112
#define L_SYS_getgroups		115
#define L_SYS_getpgid		121
#define L_SYS_getppid		110
#define L_SYS_getpgrp		111
#define L_SYS_getsid		124
#define L_SYS_sigaltstack	131
#define L_SYS_statfs		137
#define L_SYS_fstatfs		138
#define L_SYS_sched_getparam	143
#define L_SYS_sched_getscheduler 145
#define L_SYS_prctl		157
#define L_SYS_arch_prctl	158
#define L_SYS_setrlimit		160
#define L_SYS_gettid		186
#define L_SYS_tkill		200
#define L_SYS_time		201
#define L_SYS_futex		202
#define L_SYS_sched_getaffinity	204
#define L_SYS_epoll_create	213
#define L_SYS_getdents64	217
#define L_SYS_set_tid_address	218
#define L_SYS_clock_gettime	228
#define L_SYS_clock_getres	229
#define L_SYS_clock_nanosleep	230
#define L_SYS_exit_group	231

#define L_TIMER_ABSTIME		1
#define L_SYS_epoll_wait	232
#define L_SYS_epoll_ctl		233
#define L_SYS_tgkill		234
#define L_SYS_waitid		247
#define L_SYS_openat		257
#define L_SYS_mkdirat		258
#define L_SYS_fchownat		260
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
#define L_SYS_prlimit64		302
#define L_SYS_sendmmsg		307
#define L_SYS_getcpu		309
#define L_SYS_renameat2		316
#define L_SYS_execveat		322
#define L_SYS_copy_file_range	326
#define L_SYS_getrandom		318
#define L_SYS_statx		332
#define L_SYS_rseq		334
#define L_SYS_close_range	436
#define L_SYS_openat2		437
#define L_SYS_faccessat2	439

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
#define L_CLONE_VFORK		0x00004000ULL
#define L_CLONE_THREAD		0x00010000ULL
#define L_CLONE_SETTLS		0x00080000ULL
#define L_CLONE_PARENT_SETTID	0x00100000ULL
#define L_CLONE_CHILD_CLEARTID	0x00200000ULL
#define L_CLONE_CHILD_SETTID	0x01000000ULL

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
#define L_O_CLOEXEC		0x80000
#define L_O_SYNC		0x101000

#define L_AT_FDCWD		(-100)
#define L_AT_SYMLINK_NOFOLLOW	0x0100
#define L_AT_EACCESS		0x0200
#define L_AT_REMOVEDIR		0x0200
#define L_AT_EMPTY_PATH		0x1000

#define L_UTIME_NOW		0x3fffffffLL
#define L_UTIME_OMIT		0x3ffffffeLL

#define L_F_DUPFD		0
#define L_F_GETFD		1
#define L_F_SETFD		2
#define L_F_GETFL		3
#define L_F_SETFL		4
#define L_F_DUPFD_CLOEXEC	1030
#define L_F_GETLK		5
#define L_F_SETLK		6
#define L_F_SETLKW		7
#define L_F_RDLCK		0
#define L_F_WRLCK		1
#define L_F_UNLCK		2

/* Linux futex ops */
#define L_FUTEX_WAIT		0
#define L_FUTEX_WAKE		1
#define L_FUTEX_WAIT_BITSET	9
#define L_FUTEX_WAKE_BITSET	10

/* Linux prctl ops */
#define L_PR_SET_PDEATHSIG	1
#define L_PR_GET_DUMPABLE	3
#define L_PR_SET_DUMPABLE	4
#define L_PR_SET_NAME		15
#define L_PR_GET_NAME		16
#define L_PR_SET_NO_NEW_PRIVS	38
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

uint64_t g_brk_base = 0;
uint64_t g_brk_cur = 0;
uint64_t g_brk_limit = 0;
int g_trace_syscalls = 0;
char g_guest_exe_path[512];
char g_loader_path[512];
char g_linux_root[512];
uint64_t g_excl_lo = 0;
uint64_t g_excl_hi = 0;
static volatile int g_brk_lock = 0;

static void
k_bzero(void *dst, size_t n)
{
	uint8_t *p = (uint8_t *)dst;
	while (n--)
		*p++ = 0;
}

static void
k_memcpy(void *dst, const void *src, size_t n)
{
	uint8_t *d = (uint8_t *)dst;
	const uint8_t *s = (const uint8_t *)src;
	while (n--)
		*d++ = *s++;
}

static size_t
k_strlen(const char *s)
{
	size_t n = 0;
	while (s[n] != 0)
		n++;
	return n;
}

static int
k_streq(const char *a, const char *b)
{
	while (*a != 0 && *a == *b) {
		a++;
		b++;
	}
	return (*a == 0 && *b == 0);
}

static void
k_strlcpy(char *dst, const char *src, size_t sz)
{
	size_t i = 0;
	if (sz == 0)
		return;
	while (i + 1 < sz && src[i] != 0) {
		dst[i] = src[i];
		i++;
	}
	dst[i] = 0;
}

struct fmt_buf {
	char buf[240];
	size_t len;
};

static void
fb_ch(struct fmt_buf *fb, char c)
{
	if (fb->len + 1 < sizeof(fb->buf))
		fb->buf[fb->len++] = c;
}

static void
fb_str(struct fmt_buf *fb, const char *s)
{
	while (*s != 0 && fb->len + 1 < sizeof(fb->buf))
		fb->buf[fb->len++] = *s++;
}

static void
fb_u64(struct fmt_buf *fb, uint64_t v)
{
	char tmp[24];
	int i = 0;
	if (v == 0) {
		fb_ch(fb, '0');
		return;
	}
	while (v > 0 && i < 24) {
		tmp[i++] = (char)('0' + (v % 10));
		v /= 10;
	}
	while (i > 0)
		fb_ch(fb, tmp[--i]);
}

static void
fb_i64(struct fmt_buf *fb, int64_t v)
{
	if (v < 0) {
		fb_ch(fb, '-');
		fb_u64(fb, (uint64_t)(-(v + 1)) + 1ULL);
	} else {
		fb_u64(fb, (uint64_t)v);
	}
}

static void
fb_hex(struct fmt_buf *fb, uint64_t v)
{
	char tmp[20];
	int i = 0;
	fb_ch(fb, '0');
	fb_ch(fb, 'x');
	if (v == 0) {
		fb_ch(fb, '0');
		return;
	}
	while (v > 0 && i < 20) {
		int d = (int)(v & 0xf);
		tmp[i++] = (char)(d < 10 ? ('0' + d) : ('a' + d - 10));
		v >>= 4;
	}
	while (i > 0)
		fb_ch(fb, tmp[--i]);
}

static void
fb_flush(int fd, struct fmt_buf *fb)
{
	dfly_syscall3(DFLY_SYS_write, (uint64_t)fd,
	    (uint64_t)(uintptr_t)fb->buf, fb->len);
}

static int64_t
bsd_neg_to_linux(int64_t ret)
{
	if (ret >= 0)
		return ret;
	int64_t e = -ret;
	switch (e) {
	case 11: return -35;		/* BSD EDEADLK -> Linux EDEADLK */
	case 35: return -L_EAGAIN;	/* BSD EAGAIN -> Linux EAGAIN */
	case 36: return -L_EINPROGRESS;
	case 37: return -L_EALREADY;
	case 38: return -L_ENOTSOCK;
	case 39: return -L_EDESTADDRREQ;
	case 40: return -L_EMSGSIZE;
	case 41: return -L_EPROTOTYPE;
	case 42: return -L_ENOPROTOOPT;
	case 43: return -L_EPROTONOSUPPORT;
	case 45: return -L_EOPNOTSUPP;
	case 47: return -L_EAFNOSUPPORT;
	case 48: return -L_EADDRINUSE;
	case 49: return -L_EADDRNOTAVAIL;
	case 50: return -L_ENETDOWN;
	case 51: return -L_ENETUNREACH;
	case 53: return -103;		/* ECONNABORTED */
	case 54: return -104;		/* ECONNRESET */
	case 55: return -L_ENOBUFS;
	case 56: return -L_EISCONN;
	case 57: return -L_ENOTCONN;
	case 58: return -L_ESHUTDOWN;
	case 60: return -L_ETIMEDOUT;
	case 61: return -111;		/* ECONNREFUSED */
	case 62: return -L_ELOOP;
	case 63: return -36;		/* ENAMETOOLONG */
	case 65: return -L_EHOSTUNREACH;
	case 66: return -L_ENOTEMPTY;
	case 78: return -L_ENOSYS;
	case 84: return -75;		/* EOVERFLOW */
	default: return -e;
	}
}

static int
linux_sig_to_dfly(int lsig)
{
	if (lsig == 0)
		return 0;
	if (lsig < 0 || lsig > 31)
		return -1;
	switch (lsig) {
	case 7:  return 10;	/* SIGBUS */
	case 10: return 30;	/* SIGUSR1 */
	case 12: return 31;	/* SIGUSR2 */
	case 16: return -1;	/* SIGSTKFLT (unused on DragonFly) */
	case 17: return 20;	/* SIGCHLD */
	case 18: return 19;	/* SIGCONT */
	case 19: return 17;	/* SIGSTOP */
	case 20: return 18;	/* SIGTSTP */
	case 23: return 16;	/* SIGURG */
	case 29: return 23;	/* SIGIO */
	case 30: return -1;	/* SIGPWR (unused on DragonFly) */
	case 31: return 12;	/* SIGSYS */
	default: return lsig;
	}
}

static int
dfly_sig_to_linux(int dsig)
{
	switch (dsig) {
	case 7:  return -1;	/* SIGEMT */
	case 10: return 7;	/* SIGBUS */
	case 12: return 31;	/* SIGSYS */
	case 16: return 23;	/* SIGURG */
	case 17: return 19;	/* SIGSTOP */
	case 18: return 20;	/* SIGTSTP */
	case 19: return 18;	/* SIGCONT */
	case 20: return 17;	/* SIGCHLD */
	case 23: return 29;	/* SIGIO */
	case 29: return -1;	/* SIGINFO */
	case 30: return 10;	/* SIGUSR1 */
	case 31: return 12;	/* SIGUSR2 */
	default: return (dsig >= 1 && dsig <= 31) ? dsig : -1;
	}
}

static int
k_memmem(const uint8_t *hay, size_t hlen, const char *needle, size_t nlen)
{
	if (nlen == 0 || hlen < nlen)
		return 0;
	for (size_t i = 0; i <= hlen - nlen; i++) {
		size_t j = 0;
		while (j < nlen && hay[i + j] == (uint8_t)needle[j])
			j++;
		if (j == nlen)
			return 1;
	}
	return 0;
}

static uint64_t
trans_dirfd(int64_t dfd)
{
	if ((int32_t)dfd == L_AT_FDCWD)
		return (uint64_t)DFLY_AT_FDCWD;
	return (uint64_t)(int32_t)dfd;
}

static uint64_t
linux_oflags_to_dfly(uint64_t lflags)
{
	uint64_t d = lflags & L_O_ACCMODE;
	if (lflags & L_O_CREAT) d |= DFLY_O_CREAT;
	if (lflags & L_O_EXCL) d |= DFLY_O_EXCL;
	if (lflags & L_O_NOCTTY) d |= DFLY_O_NOCTTY;
	if (lflags & L_O_TRUNC) d |= DFLY_O_TRUNC;
	if (lflags & L_O_APPEND) d |= DFLY_O_APPEND;
	if (lflags & L_O_NONBLOCK) d |= DFLY_O_NONBLOCK;
	if (lflags & (L_O_DSYNC | L_O_SYNC)) d |= DFLY_O_SYNC;
	if (lflags & L_O_DIRECT) d |= DFLY_O_DIRECT;
	if (lflags & L_O_DIRECTORY) d |= DFLY_O_DIRECTORY;
	if (lflags & L_O_NOFOLLOW) d |= DFLY_O_NOFOLLOW;
	if (lflags & L_O_CLOEXEC) d |= DFLY_O_CLOEXEC;
	return d;
}

static uint64_t
dfly_oflags_to_linux(uint64_t dflags)
{
	uint64_t l = dflags & DFLY_O_ACCMODE;
	if (dflags & DFLY_O_NONBLOCK) l |= L_O_NONBLOCK;
	if (dflags & DFLY_O_APPEND) l |= L_O_APPEND;
	if (dflags & DFLY_O_SYNC) l |= L_O_SYNC;
	if (dflags & DFLY_O_NOFOLLOW) l |= L_O_NOFOLLOW;
	if (dflags & DFLY_O_CREAT) l |= L_O_CREAT;
	if (dflags & DFLY_O_TRUNC) l |= L_O_TRUNC;
	if (dflags & DFLY_O_EXCL) l |= L_O_EXCL;
	if (dflags & DFLY_O_NOCTTY) l |= L_O_NOCTTY;
	if (dflags & DFLY_O_DIRECT) l |= L_O_DIRECT;
	if (dflags & DFLY_O_CLOEXEC) l |= L_O_CLOEXEC;
	if (dflags & DFLY_O_DIRECTORY) l |= L_O_DIRECTORY;
	return l;
}

static void
dfly_stat_to_linux(const struct dfly_stat *ds, struct linux_stat *ls)
{
	k_bzero(ls, sizeof(*ls));
	ls->st_dev = (uint64_t)ds->st_dev;
	ls->st_ino = ds->st_ino;
	ls->st_nlink = (uint64_t)ds->st_nlink;
	ls->st_mode = (uint32_t)ds->st_mode;
	ls->st_uid = ds->st_uid;
	ls->st_gid = ds->st_gid;
	ls->st_rdev = (uint64_t)ds->st_rdev;
	ls->st_size = ds->st_size;
	ls->st_blksize = ds->st_blksize;
	ls->st_blocks = ds->st_blocks;
	ls->st_atime = ds->st_atim_sec;
	ls->st_atime_nsec = ds->st_atim_nsec;
	ls->st_mtime = ds->st_mtim_sec;
	ls->st_mtime_nsec = ds->st_mtim_nsec;
	ls->st_ctime = ds->st_ctim_sec;
	ls->st_ctime_nsec = ds->st_ctim_nsec;
}

static int64_t
handle_uname(uint64_t buf_ptr)
{
	struct linux_utsname *u = (struct linux_utsname *)(uintptr_t)buf_ptr;
	if (u == NULL)
		return -L_EFAULT;
	k_bzero(u, sizeof(*u));
	k_strlcpy(u->sysname, "Linux", sizeof(u->sysname));
	k_strlcpy(u->nodename, "compat-linux", sizeof(u->nodename));
	k_strlcpy(u->release, "6.6.0-compat-linux", sizeof(u->release));
	k_strlcpy(u->version, "#1 SMP DragonFly-Compat", sizeof(u->version));
	k_strlcpy(u->machine, "x86_64", sizeof(u->machine));
	k_strlcpy(u->domainname, "(none)", sizeof(u->domainname));
	return 0;
}

static int64_t
handle_mmap(uint64_t addr, uint64_t len, uint64_t prot, uint64_t lflags,
    int64_t fd, uint64_t off)
{
	uint64_t dflags = 0;
	if (!(lflags & (L_MAP_FIXED | L_MAP_FIXED_NOREPLACE)) &&
	    addr >= 0x7000000000ULL) {
		addr = 0;
	}
	if (lflags & L_MAP_SHARED)
		dflags |= DFLY_MAP_SHARED;
	if (lflags & L_MAP_PRIVATE)
		dflags |= DFLY_MAP_PRIVATE;
	if (lflags & (L_MAP_FIXED | L_MAP_FIXED_NOREPLACE))
		dflags |= DFLY_MAP_FIXED;
	if (lflags & L_MAP_ANONYMOUS) {
		dflags |= DFLY_MAP_ANON;
		fd = -1;
	}

	int64_t r = dfly_syscall7(DFLY_SYS_mmap, addr, len, prot, dflags,
	    (uint64_t)fd, 0, off);
	return bsd_neg_to_linux(r);
}

static int64_t
handle_brk(uint64_t req)
{
	while (__atomic_test_and_set(&g_brk_lock, __ATOMIC_ACQUIRE))
		;
	if (req == 0 || req < g_brk_base) {
		uint64_t cur = g_brk_cur;
		__atomic_clear(&g_brk_lock, __ATOMIC_RELEASE);
		return (int64_t)cur;
	}
	uint64_t cur_pg = (g_brk_cur + 4095ULL) & ~4095ULL;
	uint64_t req_pg = (req + 4095ULL) & ~4095ULL;
	if (g_brk_limit != 0 && req_pg > g_brk_limit) {
		uint64_t cur = g_brk_cur;
		__atomic_clear(&g_brk_lock, __ATOMIC_RELEASE);
		return (int64_t)cur;
	}
	if (req_pg > cur_pg) {
		int64_t r = dfly_syscall7(DFLY_SYS_mmap, cur_pg,
		    req_pg - cur_pg, 0x3 /* RW */,
		    DFLY_MAP_PRIVATE | DFLY_MAP_ANON | DFLY_MAP_FIXED,
		    (uint64_t)-1, 0, 0);
		if (r < 0) {
			uint64_t cur = g_brk_cur;
			__atomic_clear(&g_brk_lock, __ATOMIC_RELEASE);
			return (int64_t)cur;
		}
	}
	g_brk_cur = req;
	uint64_t ret = g_brk_cur;
	__atomic_clear(&g_brk_lock, __ATOMIC_RELEASE);
	return (int64_t)ret;
}

struct linux_sysinfo {
	int64_t		uptime;
	uint64_t	loads[3];
	uint64_t	totalram;
	uint64_t	freeram;
	uint64_t	sharedram;
	uint64_t	bufferram;
	uint64_t	totalswap;
	uint64_t	freeswap;
	uint16_t	procs;
	uint16_t	pad;
	uint32_t	pad2;
	uint64_t	totalhigh;
	uint64_t	freehigh;
	uint32_t	mem_unit;
	uint32_t	pad3;
};
_Static_assert(sizeof(struct linux_sysinfo) == 112, "linux_sysinfo size");

static int64_t
handle_sysinfo(uint64_t ptr)
{
	if (ptr == 0)
		return -L_EFAULT;
	struct linux_sysinfo si;
	k_bzero(&si, sizeof(si));
	struct linux_timespec ts;
	k_bzero(&ts, sizeof(ts));
	if (dfly_syscall2(DFLY_SYS_clock_gettime, DFLY_CLOCK_MONOTONIC,
	    (uint64_t)(uintptr_t)&ts) == 0)
		si.uptime = ts.tv_sec;
	si.totalram = 8ULL << 30;
	si.freeram = 4ULL << 30;
	si.bufferram = 256ULL << 20;
	si.procs = 64;
	si.mem_unit = 1;
	k_memcpy((void *)(uintptr_t)ptr, &si, sizeof(si));
	return 0;
}

static int64_t
handle_arch_prctl(uint64_t code, uint64_t addr)
{
	struct host_tls *htls;
	__asm__ __volatile__("movq %%gs:0, %0" : "=r"(htls));

	switch (code) {
	case L_ARCH_SET_FS: {
		int64_t r = dfly_set_tls_area(0, (void *)(uintptr_t)addr, -1);
		if (r == 0 && htls != NULL) {
			__asm__ __volatile__("movq %0, %%gs:16"
			    : : "r"(addr));
		}
		return bsd_neg_to_linux(r);
	}
	case L_ARCH_GET_FS: {
		if (addr == 0)
			return -L_EFAULT;
		uint64_t v = 0;
		__asm__ __volatile__("movq %%gs:16, %0" : "=r"(v));
		*(uint64_t *)(uintptr_t)addr = v;
		return 0;
	}
	case L_ARCH_SET_GS:
		__asm__ __volatile__("movq %0, %%gs:24" : : "r"(addr));
		return 0;
	case L_ARCH_GET_GS: {
		if (addr == 0)
			return -L_EFAULT;
		uint64_t v = 0;
		__asm__ __volatile__("movq %%gs:24, %0" : "=r"(v));
		*(uint64_t *)(uintptr_t)addr = v;
		return 0;
	}
	default:
		return -L_EINVAL;
	}
}

static int64_t
linux_clock_to_dfly(uint64_t lclk, uint64_t *out)
{
	switch (lclk) {
	case 0: *out = DFLY_CLOCK_REALTIME; return 0;
	case 1: *out = DFLY_CLOCK_MONOTONIC; return 0;
	case 2: *out = DFLY_CLOCK_PROCESS_CPUTIME_ID; return 0;
	case 3: *out = DFLY_CLOCK_THREAD_CPUTIME_ID; return 0;
	case 4: *out = DFLY_CLOCK_MONOTONIC; return 0;
	case 5: *out = DFLY_CLOCK_REALTIME_FAST; return 0;
	case 6: *out = DFLY_CLOCK_MONOTONIC_FAST; return 0;
	case 7: *out = DFLY_CLOCK_UPTIME; return 0;
	default: return -L_EINVAL;
	}
}

static int64_t
handle_clock_gettime(uint64_t lclk, uint64_t tp)
{
	uint64_t dclk = 0;
	int64_t err = linux_clock_to_dfly(lclk, &dclk);
	if (err < 0)
		return err;
	return bsd_neg_to_linux(
	    dfly_syscall2(DFLY_SYS_clock_gettime, dclk, tp));
}

static int64_t
handle_clock_getres(uint64_t lclk, uint64_t res)
{
	uint64_t dclk = 0;
	int64_t err = linux_clock_to_dfly(lclk, &dclk);
	if (err < 0)
		return err;
	return bsd_neg_to_linux(
	    dfly_syscall2(DFLY_SYS_clock_getres, dclk, res));
}

static int64_t
handle_clock_nanosleep(uint64_t lclk, uint64_t flags, uint64_t req_ptr,
    uint64_t rem_ptr)
{
	uint64_t dclk = 0;
	int64_t err = linux_clock_to_dfly(lclk, &dclk);
	if (err < 0)
		return err;
	if (flags & ~(uint64_t)L_TIMER_ABSTIME)
		return -L_EINVAL;
	if (req_ptr == 0)
		return -L_EFAULT;
	struct linux_timespec req;
	k_memcpy(&req, (const void *)(uintptr_t)req_ptr, sizeof(req));
	if (req.tv_sec < 0 || req.tv_nsec < 0 || req.tv_nsec >= 1000000000LL)
		return -L_EINVAL;
	if ((flags & L_TIMER_ABSTIME) == 0) {
		return bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_nanosleep, req_ptr, rem_ptr));
	}
	struct linux_timespec now;
	k_bzero(&now, sizeof(now));
	int64_t r = dfly_syscall2(DFLY_SYS_clock_gettime, dclk,
	    (uint64_t)(uintptr_t)&now);
	if (r < 0)
		return bsd_neg_to_linux(r);
	struct linux_timespec delta;
	delta.tv_sec = req.tv_sec - now.tv_sec;
	delta.tv_nsec = req.tv_nsec - now.tv_nsec;
	if (delta.tv_nsec < 0) {
		delta.tv_sec--;
		delta.tv_nsec += 1000000000LL;
	}
	if (delta.tv_sec < 0 || (delta.tv_sec == 0 && delta.tv_nsec <= 0))
		return 0;
	return bsd_neg_to_linux(
	    dfly_syscall2(DFLY_SYS_nanosleep, (uint64_t)(uintptr_t)&delta, 0));
}


static int
is_proc_self_exe(const char *path)
{
	if (k_streq(path, "/proc/self/exe") ||
	    k_streq(path, "/proc/thread-self/exe"))
		return 1;
	if (path[0] == '/' && path[1] == 'p' && path[2] == 'r' &&
	    path[3] == 'o' && path[4] == 'c' && path[5] == '/') {
		int64_t pid = dfly_syscall0(DFLY_SYS_getpid);
		char buf[48];
		char num[24];
		int ni = 0;
		uint64_t u = (uint64_t)pid;
		if (pid <= 0)
			return 0;
		while (u > 0 && ni < 20) {
			num[ni++] = (char)('0' + (u % 10));
			u /= 10;
		}
		int bi = 0;
		const char *pfx = "/proc/";
		while (*pfx)
			buf[bi++] = *pfx++;
		while (ni > 0)
			buf[bi++] = num[--ni];
		const char *sfx = "/exe";
		while (*sfx)
			buf[bi++] = *sfx++;
		buf[bi] = 0;
		if (k_streq(path, buf))
			return 1;
	}
	return 0;
}

static int
try_open_proc_self_fd(const char *path, uint64_t lflags, int64_t *out_fd)
{
	const char *p = NULL;
	const char *p1 = "/proc/self/fd/";
	const char *p2 = "/proc/thread-self/fd/";
	size_t i = 0;
	for (i = 0; p1[i] != 0 && path[i] == p1[i]; i++)
		;
	if (p1[i] == 0) {
		p = path + i;
	} else {
		for (i = 0; p2[i] != 0 && path[i] == p2[i]; i++)
			;
		if (p2[i] == 0)
			p = path + i;
	}
	if (p == NULL || *p < '0' || *p > '9')
		return 0;
	uint64_t target_fd = 0;
	while (*p >= '0' && *p <= '9') {
		target_fd = target_fd * 10 + (uint64_t)(*p - '0');
		if (target_fd > 0x7fffffffULL)
			return 0;
		p++;
	}
	if (*p != 0)
		return 0;
	uint64_t cmd = (lflags & L_O_CLOEXEC) ?
	    DFLY_F_DUPFD_CLOEXEC : DFLY_F_DUPFD;
	*out_fd = bsd_neg_to_linux(
	    dfly_syscall3(DFLY_SYS_fcntl, target_fd, cmd, 0));
	return 1;
}

static int
k_starts_with(const char *s, const char *pfx)
{
	if (s == NULL || pfx == NULL)
		return 0;
	while (*pfx != 0) {
		if (*s != *pfx)
			return 0;
		s++;
		pfx++;
	}
	return 1;
}

static int
path_in_tree(const char *p, const char *dir)
{
	size_t dlen = k_strlen(dir);
	return k_starts_with(p, dir) && (p[dlen] == 0 || p[dlen] == '/');
}

static int
is_host_only_etc(const char *p)
{
	return k_streq(p, "/etc/resolv.conf") ||
	       k_streq(p, "/etc/hosts") ||
	       k_streq(p, "/etc/passwd") ||
	       k_streq(p, "/etc/group") ||
	       k_streq(p, "/etc/localtime");
}

static int
is_strict_linux_sysroot_path(const char *p)
{
	return path_in_tree(p, "/usr/include") ||
	       path_in_tree(p, "/usr/lib/gcc");
}

static int
is_linux_sysroot_path(const char *p)
{
	if (p == NULL || p[0] != '/')
		return 0;
	if (g_linux_root[0] != 0 && path_in_tree(p, g_linux_root))
		return 0;
	if (is_host_only_etc(p))
		return 0;

	return path_in_tree(p, "/lib") ||
	       path_in_tree(p, "/lib64") ||
	       path_in_tree(p, "/usr/lib") ||
	       path_in_tree(p, "/usr/lib64") ||
	       path_in_tree(p, "/usr/include") ||
	       path_in_tree(p, "/usr/libexec") ||
	       path_in_tree(p, "/etc") ||
	       path_in_tree(p, "/usr/share") ||
	       path_in_tree(p, "/var/lib/dpkg") ||
	       path_in_tree(p, "/var/lib/apt") ||
	       path_in_tree(p, "/var/cache/apt");
}

static const char *
resolve_linux_path(const char *path, char *buf, size_t bufsz, int nofollow)
{
	if (g_linux_root[0] == 0 || path == NULL || path[0] != '/' ||
	    !is_linux_sysroot_path(path))
		return path;
	size_t rlen = k_strlen(g_linux_root);
	size_t plen = k_strlen(path);
	if (rlen == 0 || rlen + plen + 1 > bufsz)
		return path;
	k_memcpy(buf, g_linux_root, rlen);
	k_memcpy(buf + rlen, path, plen + 1);
	if (is_strict_linux_sysroot_path(path))
		return buf;
	struct dfly_stat st;
	uint64_t df = nofollow ? DFLY_AT_SYMLINK_NOFOLLOW : 0;
	int64_t r = dfly_syscall4(DFLY_SYS_fstatat, DFLY_AT_FDCWD,
	    (uint64_t)(uintptr_t)buf, (uint64_t)(uintptr_t)&st, df);
	if (r == 0)
		return buf;
	return path;
}

static int64_t
handle_open(uint64_t path_ptr, uint64_t lflags, uint64_t mode)
{
	const char *path = (const char *)(uintptr_t)path_ptr;
	if (path == NULL)
		return -L_EFAULT;
	int64_t pfd = 0;
	if (try_open_proc_self_fd(path, lflags, &pfd))
		return pfd;
	char rbuf[512];
	if (!(lflags & L_O_CREAT) && path[0] == '/')
		path = resolve_linux_path(path, rbuf, sizeof(rbuf), 0);
	return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_open,
	    (uint64_t)(uintptr_t)path,
	    linux_oflags_to_dfly(lflags), mode));
}

static int64_t
handle_openat(uint64_t dfd, uint64_t path_ptr, uint64_t lflags, uint64_t mode)
{
	const char *path = (const char *)(uintptr_t)path_ptr;
	if (path == NULL)
		return -L_EFAULT;
	int64_t pfd = 0;
	if (try_open_proc_self_fd(path, lflags, &pfd))
		return pfd;
	char rbuf[512];
	if (!(lflags & L_O_CREAT) && path[0] == '/')
		path = resolve_linux_path(path, rbuf, sizeof(rbuf), 0);
	return bsd_neg_to_linux(dfly_syscall4(DFLY_SYS_openat,
	    trans_dirfd((int64_t)dfd), (uint64_t)(uintptr_t)path,
	    linux_oflags_to_dfly(lflags), mode));
}

static void
dfly_statfs_to_linux(const struct dfly_statfs *ds, struct linux_statfs *ls)
{
	k_bzero(ls, sizeof(*ls));
	if (k_streq(ds->f_fstypename, "tmpfs"))
		ls->f_type = 0x01021994LL;
	else if (k_streq(ds->f_fstypename, "procfs"))
		ls->f_type = 0x9fa0LL;
	else if (k_streq(ds->f_fstypename, "devfs"))
		ls->f_type = 0x1cd1LL;
	else if (k_streq(ds->f_fstypename, "nfs"))
		ls->f_type = 0x6969LL;
	else
		ls->f_type = 0xEF53LL;

	ls->f_bsize = ds->f_bsize;
	ls->f_blocks = (uint64_t)ds->f_blocks;
	ls->f_bfree = (uint64_t)ds->f_bfree;
	ls->f_bavail = (ds->f_bavail > 0) ? (uint64_t)ds->f_bavail : 0;
	ls->f_files = (uint64_t)ds->f_files;
	ls->f_ffree = (uint64_t)ds->f_ffree;
	ls->f_fsid[0] = ds->f_fsid[0];
	ls->f_fsid[1] = ds->f_fsid[1];
	ls->f_namelen = 255;
	ls->f_frsize = ds->f_bsize;
	ls->f_flags = 0;
}

static int64_t
handle_statfs(uint64_t path_ptr, uint64_t buf_ptr)
{
	if (path_ptr == 0 || buf_ptr == 0)
		return -L_EFAULT;
	const char *path = (const char *)(uintptr_t)path_ptr;
	char rbuf[512];
	if (path[0] == '/')
		path = resolve_linux_path(path, rbuf, sizeof(rbuf), 0);
	struct dfly_statfs ds;
	int64_t r = dfly_syscall2(DFLY_SYS_statfs,
	    (uint64_t)(uintptr_t)path, (uint64_t)(uintptr_t)&ds);
	if (r < 0)
		return bsd_neg_to_linux(r);
	dfly_statfs_to_linux(&ds, (struct linux_statfs *)(uintptr_t)buf_ptr);
	return 0;
}

static int64_t
handle_fstatfs(uint64_t fd, uint64_t buf_ptr)
{
	if (buf_ptr == 0)
		return -L_EFAULT;
	struct dfly_statfs ds;
	int64_t r = dfly_syscall2(DFLY_SYS_fstatfs, fd,
	    (uint64_t)(uintptr_t)&ds);
	if (r < 0)
		return bsd_neg_to_linux(r);
	dfly_statfs_to_linux(&ds, (struct linux_statfs *)(uintptr_t)buf_ptr);
	return 0;
}

static int64_t
handle_getdents64(uint64_t fd, uint64_t buf_ptr, uint64_t count)
{
	if (buf_ptr == 0)
		return -L_EFAULT;
	if (count < 24)
		return -L_EINVAL;

	uint8_t kbuf[4096];
	size_t read_sz = (size_t)((count * 3ULL) / 4ULL);
	if (read_sz > sizeof(kbuf))
		read_sz = sizeof(kbuf);
	if (read_sz < 64)
		read_sz = 64;

	int64_t r = dfly_syscall3(DFLY_SYS_getdents, fd,
	    (uint64_t)(uintptr_t)kbuf, (uint64_t)read_sz);
	if (r <= 0)
		return bsd_neg_to_linux(r);

	uint8_t *out = (uint8_t *)(uintptr_t)buf_ptr;
	size_t in_pos = 0;
	size_t out_pos = 0;
	int64_t seq = 1;

	while (in_pos + 16 <= (size_t)r) {
		const struct dfly_dirent *dd =
		    (const struct dfly_dirent *)(kbuf + in_pos);
		size_t namlen = (size_t)dd->d_namlen;
		if (namlen > 255)
			break;
		size_t d_reclen = (16 + namlen + 1 + 7) & ~(size_t)7;
		if (in_pos + d_reclen > (size_t)r)
			break;

		size_t l_reclen = (19 + namlen + 1 + 7) & ~(size_t)7;
		if (out_pos + l_reclen > (size_t)count)
			break;

		uint8_t *dst = out + out_pos;
		k_bzero(dst, l_reclen);
		uint64_t ino = dd->d_ino;
		int64_t doff = seq++;
		uint16_t lr16 = (uint16_t)l_reclen;
		uint8_t dtype = dd->d_type;
		if (dtype == 15)
			dtype = 0;
		k_memcpy(dst + 0, &ino, 8);
		k_memcpy(dst + 8, &doff, 8);
		k_memcpy(dst + 16, &lr16, 2);
		dst[18] = dtype;
		k_memcpy(dst + 19, dd->d_name, namlen);
		dst[19 + namlen] = 0;

		in_pos += d_reclen;
		out_pos += l_reclen;
	}

	if (out_pos == 0 && r > 0)
		return -L_EINVAL;
	return (int64_t)out_pos;
}

static int64_t
handle_utimensat(uint64_t dfd, uint64_t path_ptr, uint64_t ts_ptr,
    uint64_t lflags)
{
	struct linux_timespec dts[2];
	uint64_t arg_ts = 0;
	if (ts_ptr != 0) {
		k_memcpy(dts, (const void *)(uintptr_t)ts_ptr, sizeof(dts));
		for (int i = 0; i < 2; i++) {
			if (dts[i].tv_nsec == L_UTIME_NOW)
				dts[i].tv_nsec = DFLY_UTIME_NOW;
			else if (dts[i].tv_nsec == L_UTIME_OMIT)
				dts[i].tv_nsec = DFLY_UTIME_OMIT;
		}
		arg_ts = (uint64_t)(uintptr_t)dts;
	}
	if (path_ptr == 0) {
		return bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_futimens, dfd, arg_ts));
	}
	uint64_t dflags = 0;
	if (lflags & L_AT_SYMLINK_NOFOLLOW)
		dflags |= DFLY_AT_SYMLINK_NOFOLLOW;
	return bsd_neg_to_linux(dfly_syscall4(DFLY_SYS_utimensat,
	    trans_dirfd((int64_t)dfd), path_ptr, arg_ts, dflags));
}

static int64_t
handle_stat_common(uint64_t dfly_sys, uint64_t a1, uint64_t a2,
    uint64_t linux_buf, uint64_t a4, int has_4)
{
	struct dfly_stat ds;
	if (linux_buf == 0)
		return -L_EFAULT;
	int64_t r = has_4 ?
	    dfly_syscall4(dfly_sys, a1, a2, (uint64_t)(uintptr_t)&ds, a4) :
	    dfly_syscall2(dfly_sys, a1, (uint64_t)(uintptr_t)&ds);
	if (r < 0)
		return bsd_neg_to_linux(r);
	dfly_stat_to_linux(&ds, (struct linux_stat *)(uintptr_t)linux_buf);
	return 0;
}

static int64_t
handle_newfstatat(uint64_t dfd, uint64_t path_ptr, uint64_t buf_ptr,
    uint64_t lflags)
{
	const char *path = (const char *)(uintptr_t)path_ptr;
	if (path == NULL || buf_ptr == 0)
		return -L_EFAULT;
	if ((lflags & L_AT_EMPTY_PATH) && path[0] == 0) {
		return handle_stat_common(DFLY_SYS_fstat,
		    (uint64_t)(int32_t)dfd, 0, buf_ptr, 0, 0);
	}
	uint64_t dflags = 0;
	int nofollow = (lflags & L_AT_SYMLINK_NOFOLLOW) ? 1 : 0;
	if (nofollow)
		dflags |= DFLY_AT_SYMLINK_NOFOLLOW;
	char rbuf[512];
	if (path[0] == '/')
		path = resolve_linux_path(path, rbuf, sizeof(rbuf), nofollow);
	return handle_stat_common(DFLY_SYS_fstatat, trans_dirfd((int64_t)dfd),
	    (uint64_t)(uintptr_t)path, buf_ptr, dflags, 1);
}

static int64_t
handle_readlink(uint64_t path_ptr, uint64_t buf_ptr, uint64_t bufsiz)
{
	const char *path = (const char *)(uintptr_t)path_ptr;
	char *buf = (char *)(uintptr_t)buf_ptr;
	if (path == NULL || buf == NULL)
		return -L_EFAULT;
	if (is_proc_self_exe(path)) {
		size_t n = k_strlen(g_guest_exe_path);
		if (n > bufsiz)
			n = bufsiz;
		for (size_t i = 0; i < n; i++)
			buf[i] = g_guest_exe_path[i];
		return (int64_t)n;
	}
	char rbuf[512];
	if (path[0] == '/')
		path = resolve_linux_path(path, rbuf, sizeof(rbuf), 1);
	return bsd_neg_to_linux(
	    dfly_syscall3(DFLY_SYS_readlink, (uint64_t)(uintptr_t)path,
	    buf_ptr, bufsiz));
}

static int64_t
handle_readlinkat(uint64_t dfd, uint64_t path_ptr, uint64_t buf_ptr,
    uint64_t bufsiz)
{
	const char *path = (const char *)(uintptr_t)path_ptr;
	char *buf = (char *)(uintptr_t)buf_ptr;
	if (path == NULL || buf == NULL)
		return -L_EFAULT;
	if (is_proc_self_exe(path)) {
		size_t n = k_strlen(g_guest_exe_path);
		if (n > bufsiz)
			n = bufsiz;
		for (size_t i = 0; i < n; i++)
			buf[i] = g_guest_exe_path[i];
		return (int64_t)n;
	}
	char rbuf[512];
	if (path[0] == '/')
		path = resolve_linux_path(path, rbuf, sizeof(rbuf), 1);
	return bsd_neg_to_linux(dfly_syscall4(DFLY_SYS_readlinkat,
	    trans_dirfd((int64_t)dfd), (uint64_t)(uintptr_t)path,
	    buf_ptr, bufsiz));
}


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

static int64_t linux_clock_to_dfly(uint64_t lclk, uint64_t *out);
static void nl_close_fd(int fd);
static int nl_try_read_fd(int fd, uint64_t buf, uint64_t count, int64_t *out_ret);
static int nl_try_write_fd(int fd, uint64_t buf, uint64_t count, int64_t *out_ret);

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

static int64_t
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

static int64_t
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

static int64_t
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

static int64_t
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

static int64_t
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

static int64_t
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

static int64_t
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

static int64_t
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

static int64_t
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

static int64_t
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

static int64_t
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
	nl_close_fd((int)fd);
	return bsd_neg_to_linux(dfly_syscall1(DFLY_SYS_close, fd));
}

static int64_t
handle_fcntl(uint64_t fd, uint64_t cmd, uint64_t arg)
{
	switch (cmd) {
	case L_F_DUPFD:
	case L_F_GETFD:
	case L_F_SETFD:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_fcntl, fd, cmd, arg));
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
	case L_F_GETLK:
	case L_F_SETLK:
	case L_F_SETLKW: {
		if (arg == 0)
			return -L_EFAULT;
		struct linux_flock lf;
		k_memcpy(&lf, (const void *)(uintptr_t)arg, sizeof(lf));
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

		uint64_t dcmd = (cmd == L_F_GETLK) ? DFLY_F_GETLK :
		    ((cmd == L_F_SETLK) ? DFLY_F_SETLK : DFLY_F_SETLKW);
		int64_t r = dfly_syscall3(DFLY_SYS_fcntl, fd, dcmd,
		    (uint64_t)(uintptr_t)&df);
		if (r < 0)
			return bsd_neg_to_linux(r);
		if (cmd == L_F_GETLK) {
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

static int
linux_rlimit_to_dfly(uint64_t lres, uint64_t *dres)
{
	switch (lres) {
	case 0: *dres = DFLY_RLIMIT_CPU; return 0;
	case 1: *dres = DFLY_RLIMIT_FSIZE; return 0;
	case 2: *dres = DFLY_RLIMIT_DATA; return 0;
	case 3: *dres = DFLY_RLIMIT_STACK; return 0;
	case 4: *dres = DFLY_RLIMIT_CORE; return 0;
	case 5: *dres = DFLY_RLIMIT_RSS; return 0;
	case 6: *dres = DFLY_RLIMIT_NPROC; return 0;
	case 7: *dres = DFLY_RLIMIT_NOFILE; return 0;
	case 8: *dres = DFLY_RLIMIT_MEMLOCK; return 0;
	case 9: *dres = DFLY_RLIMIT_AS; return 0;
	default: return -L_EINVAL;
	}
}

static int64_t
handle_prlimit64(uint64_t pid, uint64_t lres, uint64_t new_ptr, uint64_t old_ptr)
{
	if (pid != 0) {
		int64_t self_pid = dfly_syscall0(DFLY_SYS_getpid);
		if ((int64_t)(int32_t)pid != self_pid)
			return -L_ESRCH;
	}
	uint64_t dres = 0;
	if (linux_rlimit_to_dfly(lres, &dres) < 0)
		return -L_EINVAL;
	if (old_ptr != 0) {
		int64_t r = dfly_syscall2(DFLY_SYS_getrlimit, dres, old_ptr);
		if (r < 0)
			return bsd_neg_to_linux(r);
	}
	if (new_ptr != 0) {
		int64_t r = dfly_syscall2(DFLY_SYS_setrlimit, dres, new_ptr);
		if (r < 0)
			return bsd_neg_to_linux(r);
	}
	return 0;
}

static int64_t
handle_prctl(uint64_t opt, uint64_t arg2)
{
	switch (opt) {
	case L_PR_SET_PDEATHSIG:
	case L_PR_SET_DUMPABLE:
	case L_PR_SET_NAME:
	case L_PR_SET_NO_NEW_PRIVS:
	case L_PR_SET_VMA:
		return 0;
	case L_PR_GET_DUMPABLE:
		return 1;
	case L_PR_GET_NAME:
		if (arg2 == 0)
			return -L_EFAULT;
		k_strlcpy((char *)(uintptr_t)arg2, "antigravity", 16);
		return 0;
	default:
		return -L_EINVAL;
	}
}

static int64_t
handle_futex(uint64_t uaddr, uint64_t op, uint64_t val, uint64_t timeout_ptr)
{
	uint64_t cmd = op & 0x7fULL;
	if (cmd == L_FUTEX_WAIT || cmd == L_FUTEX_WAIT_BITSET) {
		if (timeout_ptr == 0) {
			for (;;) {
				int64_t r = dfly_syscall3(DFLY_SYS_umtx_sleep,
				    uaddr, val, 0);
				if (r == 0)
					return 0;
				if (r == -16)
					return -L_EAGAIN;
				if (r == -35)
					continue;
				return bsd_neg_to_linux(r);
			}
		} else {
			const struct linux_timespec *ts =
			    (const struct linux_timespec *)(uintptr_t)timeout_ptr;
			if (ts->tv_sec < 0 || ts->tv_nsec < 0 ||
			    ts->tv_nsec >= 1000000000LL)
				return -L_EINVAL;
			uint64_t us = (uint64_t)ts->tv_sec * 1000000ULL +
			    (uint64_t)(ts->tv_nsec + 999LL) / 1000ULL;
			if (us == 0 && (ts->tv_sec > 0 || ts->tv_nsec > 0))
				us = 1;
			if (us > 1000000ULL)
				us = 1000000ULL;
			if (us == 0)
				us = 1;
			int64_t r = dfly_syscall3(DFLY_SYS_umtx_sleep,
			    uaddr, val, us);
			if (r == 0)
				return 0;
			if (r == -16)
				return -L_EAGAIN;
			if (r == -35)
				return -L_ETIMEDOUT;
			return bsd_neg_to_linux(r);
		}
	} else if (cmd == L_FUTEX_WAKE || cmd == L_FUTEX_WAKE_BITSET) {
		int64_t r = dfly_syscall2(DFLY_SYS_umtx_wakeup, uaddr, val);
		if (r < 0)
			return bsd_neg_to_linux(r);
		return 0;
	}
	return -L_ENOSYS;
}

static void
clone_child_entry(void *arg)
{
	struct clone_boot_ctx *ctx = (struct clone_boot_ctx *)arg;
	struct host_tls *htls = ctx->htls;

	htls->in_translator = 1;
	dfly_set_tls_area(1, htls, -1);
	{
		struct dfly_stack_t hss;
		k_bzero(&hss, sizeof(hss));
		hss.ss_sp = (void *)((uintptr_t)htls + 4096ULL);
		hss.ss_size = 16384ULL;
		hss.ss_flags = 0;
		dfly_syscall2(DFLY_SYS_sigaltstack, (uint64_t)(uintptr_t)&hss, 0);
	}

	if ((ctx->flags & L_CLONE_SETTLS) && ctx->newtls != 0) {
		dfly_set_tls_area(0, (void *)(uintptr_t)ctx->newtls, -1);
		htls->guest_fsbase = ctx->newtls;
	}
	if ((ctx->flags & L_CLONE_CHILD_SETTID) && ctx->child_tid_ptr != 0) {
		int32_t tid = (int32_t)dfly_syscall0(DFLY_SYS_lwp_gettid);
		*(volatile int32_t *)(uintptr_t)ctx->child_tid_ptr = tid;
	}
	if (ctx->flags & L_CLONE_CHILD_CLEARTID) {
		htls->clear_child_tid = ctx->child_tid_ptr;
	}

	sud_resume_uframe(&ctx->uf);
}

static int64_t
handle_process_fork(struct sud_uframe *uf, uint64_t flags, uint64_t child_stack,
    uint64_t parent_tid, uint64_t child_tid, uint64_t newtls)
{
	int64_t pid = dfly_syscall0(DFLY_SYS_fork);
	if (pid < 0)
		return bsd_neg_to_linux(pid);
	if (pid > 0) {
		if ((flags & L_CLONE_PARENT_SETTID) && parent_tid != 0)
			*(int32_t *)(uintptr_t)parent_tid = (int32_t)pid;
		return pid;
	}
	/* Child process */
	g_brk_lock = 0;
	g_efd_lock = 0;
	g_tfd_lock = 0;
	g_ino_lock = 0;
	g_sfd_lock = 0;
	if (child_stack != 0)
		uf->rsp = child_stack;
	if ((flags & L_CLONE_SETTLS) && newtls != 0) {
		dfly_set_tls_area(0, (void *)(uintptr_t)newtls, -1);
		__asm__ __volatile__("movq %0, %%gs:16" : : "r"(newtls));
	}
	if ((flags & L_CLONE_CHILD_SETTID) && child_tid != 0) {
		int32_t cpid = (int32_t)dfly_syscall0(DFLY_SYS_getpid);
		*(int32_t *)(uintptr_t)child_tid = cpid;
	}
	if (flags & L_CLONE_CHILD_CLEARTID) {
		__asm__ __volatile__("movq %0, %%gs:32" : : "r"(child_tid));
	}
	return 0;
}

static int
is_linux_elf_binary(const char *path)
{
	int64_t fd = dfly_syscall3(DFLY_SYS_open, (uint64_t)(uintptr_t)path,
	    DFLY_O_RDONLY | DFLY_O_CLOEXEC, 0);
	if (fd < 0)
		return 0;

	uint8_t eh[64];
	int64_t n = dfly_syscall3(DFLY_SYS_read, (uint64_t)fd,
	    (uint64_t)(uintptr_t)eh, sizeof(eh));
	if (n != 64 || eh[0] != 0x7f || eh[1] != 'E' ||
	    eh[2] != 'L' || eh[3] != 'F' || eh[4] != 2) {
		dfly_syscall1(DFLY_SYS_close, (uint64_t)fd);
		return 0;
	}
	uint16_t e_machine = 0;
	k_memcpy(&e_machine, eh + 18, 2);
	if (e_machine != 62) {
		dfly_syscall1(DFLY_SYS_close, (uint64_t)fd);
		return 0;
	}
	if (eh[7] == 3) { /* ELFOSABI_LINUX */
		dfly_syscall1(DFLY_SYS_close, (uint64_t)fd);
		return 1;
	}
	if (eh[7] == 9) { /* ELFOSABI_FREEBSD */
		dfly_syscall1(DFLY_SYS_close, (uint64_t)fd);
		return 0;
	}

	uint64_t e_phoff = 0;
	uint16_t e_phentsize = 0;
	uint16_t e_phnum = 0;
	k_memcpy(&e_phoff, eh + 32, 8);
	k_memcpy(&e_phentsize, eh + 54, 2);
	k_memcpy(&e_phnum, eh + 56, 2);

	int is_linux = 1;
	if (e_phentsize == 56 && e_phnum > 0) {
		uint16_t nph = (e_phnum > 32) ? 32 : e_phnum;
		uint8_t phbuf[32 * 56];
		int64_t pr = dfly_syscall5(DFLY_SYS_extpread, (uint64_t)fd,
		    (uint64_t)(uintptr_t)phbuf, (uint64_t)nph * 56ULL,
		    0, e_phoff);
		if (pr > 0) {
			uint16_t got = (uint16_t)(pr / 56);
			for (uint16_t i = 0; i < got; i++) {
				const uint8_t *ph = phbuf + (size_t)i * 56;
				uint32_t ptype = 0;
				uint64_t poff = 0, pfilesz = 0;
				k_memcpy(&ptype, ph + 0, 4);
				k_memcpy(&poff, ph + 8, 8);
				k_memcpy(&pfilesz, ph + 32, 8);
				if (ptype == 3 && pfilesz > 0) { /* PT_INTERP */
					uint8_t ibuf[64];
					size_t rsz = (pfilesz > 64) ? 64 : (size_t)pfilesz;
					int64_t ir = dfly_syscall5(DFLY_SYS_extpread,
					    (uint64_t)fd, (uint64_t)(uintptr_t)ibuf,
					    rsz, 0, poff);
					if (ir > 0) {
						if (k_memmem(ibuf, (size_t)ir, "ld-elf", 6)) {
							is_linux = 0;
							break;
						}
						if (k_memmem(ibuf, (size_t)ir, "ld-linux", 8) ||
						    k_memmem(ibuf, (size_t)ir, "ld-musl", 7)) {
							is_linux = 1;
							break;
						}
					}
				} else if (ptype == 4 && pfilesz > 0) { /* PT_NOTE */
					uint8_t nbuf[256];
					size_t rsz = (pfilesz > 256) ? 256 : (size_t)pfilesz;
					int64_t nr = dfly_syscall5(DFLY_SYS_extpread,
					    (uint64_t)fd, (uint64_t)(uintptr_t)nbuf,
					    rsz, 0, poff);
					if (nr > 0 &&
					    k_memmem(nbuf, (size_t)nr, "DragonFly", 9)) {
						is_linux = 0;
						break;
					}
				}
			}
		}
	}
	dfly_syscall1(DFLY_SYS_close, (uint64_t)fd);
	return is_linux;
}

static int
append_loader_argv(const char **dst, int max)
{
	int idx = 0;
	dst[idx++] = g_loader_path;
	if (g_linux_root[0] != 0 &&
	    !k_streq(g_linux_root, "/compat/linux") && idx + 2 < max) {
		dst[idx++] = "-r";
		dst[idx++] = g_linux_root;
	}
	if (g_trace_syscalls && idx + 1 < max)
		dst[idx++] = "-t";
	if (idx + 1 < max)
		dst[idx++] = "--";
	return idx;
}

static int64_t
exec_with_loader(const char *arg1, const char *arg2, const char *arg3,
    uint64_t orig_argv_ptr, uint64_t envp_ptr)
{
	const char *const *orig = (const char *const *)(uintptr_t)orig_argv_ptr;
	size_t orig_extra = 0;
	if (orig != NULL && orig[0] != NULL) {
		while (orig[1 + orig_extra] != NULL)
			orig_extra++;
	}

	/* loader + optional "-r root" + optional "-t" + "--" + up to 3 prefix args + orig[1..] + NULL */
	size_t need = 5 + 3 + orig_extra + 1;
	const char *stack_argv[256];
	const char **new_argv = stack_argv;
	size_t map_sz = 0;

	if (need > 256) {
		map_sz = ((need * sizeof(const char *)) + 4095ULL) & ~4095ULL;
		int64_t mr = dfly_syscall7(DFLY_SYS_mmap, 0, map_sz,
		    0x3 /* RW */, DFLY_MAP_PRIVATE | DFLY_MAP_ANON,
		    (uint64_t)-1, 0, 0);
		if (mr < 0)
			return bsd_neg_to_linux(mr);
		new_argv = (const char **)(uintptr_t)mr;
	}

	int max = (map_sz > 0) ? (int)(map_sz / sizeof(const char *)) - 1 : 255;
	int idx = append_loader_argv(new_argv, max);
	if (arg1 != NULL && idx < max)
		new_argv[idx++] = arg1;
	if (arg2 != NULL && idx < max)
		new_argv[idx++] = arg2;
	if (arg3 != NULL && idx < max)
		new_argv[idx++] = arg3;
	for (size_t i = 0; i < orig_extra && idx < max; i++)
		new_argv[idx++] = orig[1 + i];
	new_argv[idx] = NULL;

	int64_t r = bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_execve,
	    (uint64_t)(uintptr_t)g_loader_path,
	    (uint64_t)(uintptr_t)new_argv, envp_ptr));
	if (map_sz > 0)
		dfly_syscall2(DFLY_SYS_munmap, (uint64_t)(uintptr_t)new_argv,
		    map_sz);
	return r;
}

static int
try_exec_linux_root_script(const char *path, uint64_t argv_ptr,
    uint64_t envp_ptr, int64_t *out_ret)
{
	if (g_linux_root[0] == 0 || g_loader_path[0] == 0 ||
	    !k_starts_with(path, g_linux_root))
		return 0;

	int64_t fd = dfly_syscall3(DFLY_SYS_open,
	    (uint64_t)(uintptr_t)path, DFLY_O_RDONLY, 0);
	if (fd < 0)
		return 0;

	char hdr[128];
	int64_t n = dfly_syscall3(DFLY_SYS_read, (uint64_t)fd,
	    (uint64_t)(uintptr_t)hdr, sizeof(hdr) - 1);
	dfly_syscall1(DFLY_SYS_close, (uint64_t)fd);
	if (n < 3 || hdr[0] != '#' || hdr[1] != '!')
		return 0;
	hdr[n] = 0;

	size_t pos = 2;
	while (hdr[pos] == ' ' || hdr[pos] == '\t')
		pos++;

	char interp[256];
	size_t ilen = 0;
	while (hdr[pos] != 0 && hdr[pos] != '\n' && hdr[pos] != '\r' &&
	    hdr[pos] != ' ' && hdr[pos] != '\t' && ilen + 1 < sizeof(interp))
		interp[ilen++] = hdr[pos++];
	interp[ilen] = 0;
	if (interp[0] != '/')
		return 0;

	while (hdr[pos] == ' ' || hdr[pos] == '\t')
		pos++;
	char iarg[128];
	size_t alen = 0;
	while (hdr[pos] != 0 && hdr[pos] != '\n' && hdr[pos] != '\r' &&
	    alen + 1 < sizeof(iarg))
		iarg[alen++] = hdr[pos++];
	while (alen > 0 && (iarg[alen - 1] == ' ' || iarg[alen - 1] == '\t'))
		alen--;
	iarg[alen] = 0;

	char cand[512];
	size_t rlen = k_strlen(g_linux_root);
	if (rlen + ilen + 1 > sizeof(cand))
		return 0;
	k_memcpy(cand, g_linux_root, rlen);
	k_memcpy(cand + rlen, interp, ilen + 1);

	struct dfly_stat st;
	if (dfly_syscall4(DFLY_SYS_fstatat, DFLY_AT_FDCWD,
	    (uint64_t)(uintptr_t)cand, (uint64_t)(uintptr_t)&st, 0) != 0)
		return 0;

	*out_ret = exec_with_loader(cand, (iarg[0] != 0) ? iarg : NULL, path,
	    argv_ptr, envp_ptr);
	return 1;
}

static uint64_t
strip_linux_root_from_envp(uint64_t envp_ptr, const char *new_envp[256],
    char new_path[2048])
{
	if (envp_ptr == 0 || g_linux_root[0] == 0)
		return envp_ptr;

	size_t rlen = k_strlen(g_linux_root);
	const char *const *orig = (const char *const *)(uintptr_t)envp_ptr;
	int envc = 0;
	int path_idx = -1;
	while (orig[envc] != NULL) {
		if (envc >= 255)
			return envp_ptr;
		if (path_idx < 0 && k_starts_with(orig[envc], "PATH="))
			path_idx = envc;
		envc++;
	}
	if (path_idx < 0)
		return envp_ptr;

	const char *val = orig[path_idx] + 5;
	size_t out = 0;
	const char *prefix = "PATH=";
	for (size_t i = 0; prefix[i] != 0; i++)
		new_path[out++] = prefix[i];

	int stripped = 0;
	int any_kept = 0;
	const char *p = val;
	for (;;) {
		const char *colon = p;
		while (*colon != 0 && *colon != ':')
			colon++;
		size_t seglen = (size_t)(colon - p);
		int is_linux = (seglen >= rlen && k_starts_with(p, g_linux_root) &&
		    (seglen == rlen || p[rlen] == '/'));
		if (is_linux) {
			stripped = 1;
		} else {
			size_t need = (any_kept ? 1U : 0U) + seglen;
			if (out + need >= 2048U)
				return envp_ptr;
			if (any_kept)
				new_path[out++] = ':';
			if (seglen > 0) {
				k_memcpy(new_path + out, p, seglen);
				out += seglen;
			}
			any_kept = 1;
		}
		if (*colon == 0)
			break;
		p = colon + 1;
	}
	if (!stripped)
		return envp_ptr;

	if (!any_kept)
		k_strlcpy(new_path, "PATH=/usr/local/bin:/usr/bin:/bin", 2048);
	else
		new_path[out] = 0;

	for (int i = 0; i < envc; i++)
		new_envp[i] = orig[i];
	new_envp[path_idx] = new_path;
	new_envp[envc] = NULL;
	return (uint64_t)(uintptr_t)new_envp;
}

static int64_t
handle_execve(uint64_t path_ptr, uint64_t argv_ptr, uint64_t envp_ptr)
{
	if (path_ptr == 0)
		return -L_EFAULT;
	const char *path = (const char *)(uintptr_t)path_ptr;
	if (is_proc_self_exe(path))
		path = g_guest_exe_path;
	char rbuf[512];
	if (path[0] == '/')
		path = resolve_linux_path(path, rbuf, sizeof(rbuf), 0);

	if (is_linux_elf_binary(path) && g_loader_path[0] != 0)
		return exec_with_loader(path, NULL, NULL, argv_ptr, envp_ptr);

	int64_t sret = 0;
	if (try_exec_linux_root_script(path, argv_ptr, envp_ptr, &sret))
		return sret;

	const char *native_envp[256];
	char native_path[2048];
	uint64_t clean_envp = strip_linux_root_from_envp(envp_ptr, native_envp,
	    native_path);

	return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_execve,
	    (uint64_t)(uintptr_t)path, argv_ptr, clean_envp));
}

static int64_t
handle_wait4(uint64_t pid, uint64_t status_ptr, uint64_t lopts,
    uint64_t rusage_ptr)
{
	uint64_t dopts = 0;
	if (lopts & L_WNOHANG)    dopts |= DFLY_WNOHANG;
	if (lopts & L_WUNTRACED)  dopts |= DFLY_WUNTRACED;
	if (lopts & L_WCONTINUED) dopts |= DFLY_WCONTINUED;

	int64_t r = dfly_syscall4(DFLY_SYS_wait4, pid, status_ptr, dopts,
	    rusage_ptr);
	if (r > 0 && status_ptr != 0) {
		int st = *(const int *)(uintptr_t)status_ptr;
		int low = st & 0x7f;
		if (low != 0 && low != 0x7f) {
			int lsig = dfly_sig_to_linux(low);
			st = (st & ~0x7f) | (lsig & 0x7f);
			*(int *)(uintptr_t)status_ptr = st;
		} else if ((st & 0xff) == 0x7f) {
			int sig = (st >> 8) & 0xff;
			int lsig = dfly_sig_to_linux(sig);
			st = (st & ~0xff00) | ((lsig & 0xff) << 8);
			*(int *)(uintptr_t)status_ptr = st;
		}
	}
	return bsd_neg_to_linux(r);
}

static int64_t
handle_clone(struct sud_uframe *uf)
{
	uint64_t flags = uf->rdi;
	uint64_t child_stack = uf->rsi;
	uint64_t parent_tid = uf->rdx;
	uint64_t child_tid = uf->r10;
	uint64_t newtls = uf->r8;

	if ((flags & (L_CLONE_VM | L_CLONE_THREAD)) !=
	    (L_CLONE_VM | L_CLONE_THREAD)) {
		return handle_process_fork(uf, flags, child_stack,
		    parent_tid, child_tid, newtls);
	}

	int64_t slab = dfly_syscall7(DFLY_SYS_mmap, 0, 65536ULL, 0x3 /* RW */,
	    DFLY_MAP_PRIVATE | DFLY_MAP_ANON, (uint64_t)-1, 0, 0);
	if (slab < 0)
		return bsd_neg_to_linux(slab);

	struct host_tls *htls = (struct host_tls *)(uintptr_t)slab;
	k_bzero(htls, sizeof(*htls));
	htls->host_stack_top = (uint64_t)slab + 65536ULL;
	htls->in_translator = 1;
	htls->guest_ss_flags = L_SS_DISABLE;

	struct clone_boot_ctx *ctx =
	    (struct clone_boot_ctx *)(uintptr_t)(slab + 256);
	k_memcpy(&ctx->uf, uf, sizeof(*uf));
	ctx->uf.rax = 0;
	if (child_stack != 0)
		ctx->uf.rsp = child_stack;
	ctx->htls = htls;
	ctx->flags = flags;
	ctx->child_tid_ptr = child_tid;
	ctx->newtls = newtls;

	int32_t new_tid = 0;
	struct dfly_lwp_params params;
	k_bzero(&params, sizeof(params));
	params.lwp_func = clone_child_entry;
	params.lwp_arg = ctx;
	params.lwp_stack = (void *)(uintptr_t)htls->host_stack_top;
	params.lwp_tid1 = &new_tid;
	if (flags & L_CLONE_PARENT_SETTID)
		params.lwp_tid2 = (int32_t *)(uintptr_t)parent_tid;

	int64_t r = dfly_syscall1(DFLY_SYS_lwp_create,
	    (uint64_t)(uintptr_t)&params);
	if (r < 0) {
		dfly_syscall2(DFLY_SYS_munmap, (uint64_t)slab, 65536ULL);
		return bsd_neg_to_linux(r);
	}
	return (int64_t)new_tid;
}

static int64_t
handle_tgkill(int64_t tgid, int64_t tid, int lsig)
{
	if (lsig >= 32)
		return 0;
	if (lsig < 0)
		return -L_EINVAL;
	int dsig = linux_sig_to_dfly(lsig);
	if (dsig < 0)
		return -L_EINVAL;
	return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_lwp_kill,
	    (uint64_t)tgid, (uint64_t)tid, (uint64_t)dsig));
}

static int64_t
handle_kill(int64_t pid, int lsig)
{
	if (lsig >= 32)
		return 0;
	if (lsig < 0)
		return -L_EINVAL;
	int dsig = linux_sig_to_dfly(lsig);
	if (dsig < 0)
		return -L_EINVAL;
	return bsd_neg_to_linux(dfly_syscall2(DFLY_SYS_kill,
	    (uint64_t)pid, (uint64_t)dsig));
}

static int64_t
kevent_apply_one(uint64_t kq, struct dfly_kevent *kev)
{
	return dfly_syscall6(DFLY_SYS_kevent, kq,
	    (uint64_t)(uintptr_t)kev, 1, 0, 0, 0);
}

static int64_t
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

static int64_t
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


static int64_t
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

static int64_t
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

static void
dfly_termios_to_linux(const struct dfly_termios *dt, struct linux_termios *lt)
{
	k_bzero(lt, sizeof(*lt));
	if (dt->c_iflag & 0x0100U) lt->c_iflag |= 0x0100U; /* ICRNL */
	if (dt->c_iflag & 0x0200U) lt->c_iflag |= 0x0400U; /* IXON */
	if (dt->c_oflag & 0x0001U) lt->c_oflag |= 0x0001U; /* OPOST */
	if (dt->c_oflag & 0x0002U) lt->c_oflag |= 0x0004U; /* ONLCR */
	lt->c_cflag = 0x0030U | 0x0080U | 0x000fU; /* CS8 | CREAD | B38400 */
	if (dt->c_lflag & 0x0080U) lt->c_lflag |= 0x0001U; /* ISIG */
	if (dt->c_lflag & 0x0100U) lt->c_lflag |= 0x0002U; /* ICANON */
	if (dt->c_lflag & 0x0008U) lt->c_lflag |= 0x0008U; /* ECHO */
	if (dt->c_lflag & 0x0400U) lt->c_lflag |= 0x8000U; /* IEXTEN */
	lt->c_cc[0]  = dt->c_cc[8];  /* VINTR */
	lt->c_cc[1]  = dt->c_cc[9];  /* VQUIT */
	lt->c_cc[2]  = dt->c_cc[3];  /* VERASE */
	lt->c_cc[3]  = dt->c_cc[5];  /* VKILL */
	lt->c_cc[4]  = dt->c_cc[0];  /* VEOF */
	lt->c_cc[5]  = dt->c_cc[17]; /* VTIME */
	lt->c_cc[6]  = dt->c_cc[16]; /* VMIN */
	lt->c_cc[8]  = dt->c_cc[12]; /* VSTART */
	lt->c_cc[9]  = dt->c_cc[13]; /* VSTOP */
	lt->c_cc[10] = dt->c_cc[10]; /* VSUSP */
}

static void
linux_termios_to_dfly(const struct linux_termios *lt, struct dfly_termios *dt)
{
	dt->c_iflag &= ~(uint32_t)(0x0100U | 0x0200U);
	if (lt->c_iflag & 0x0100U) dt->c_iflag |= 0x0100U;
	if (lt->c_iflag & 0x0400U) dt->c_iflag |= 0x0200U;
	dt->c_oflag &= ~(uint32_t)(0x0001U | 0x0002U);
	if (lt->c_oflag & 0x0001U) dt->c_oflag |= 0x0001U;
	if (lt->c_oflag & 0x0004U) dt->c_oflag |= 0x0002U;
	dt->c_lflag &= ~(uint32_t)(0x0080U | 0x0100U | 0x0008U | 0x0400U);
	if (lt->c_lflag & 0x0001U) dt->c_lflag |= 0x0080U;
	if (lt->c_lflag & 0x0002U) dt->c_lflag |= 0x0100U;
	if (lt->c_lflag & 0x0008U) dt->c_lflag |= 0x0008U;
	if (lt->c_lflag & 0x8000U) dt->c_lflag |= 0x0400U;
	dt->c_cc[8]  = lt->c_cc[0];
	dt->c_cc[9]  = lt->c_cc[1];
	dt->c_cc[3]  = lt->c_cc[2];
	dt->c_cc[5]  = lt->c_cc[3];
	dt->c_cc[0]  = lt->c_cc[4];
	dt->c_cc[17] = lt->c_cc[5];
	dt->c_cc[16] = lt->c_cc[6];
	dt->c_cc[12] = lt->c_cc[8];
	dt->c_cc[13] = lt->c_cc[9];
	dt->c_cc[10] = lt->c_cc[10];
}

static int64_t
handle_ioctl(uint64_t fd, uint64_t req, uint64_t arg)
{
	uint64_t cmd = (uint64_t)(uint32_t)req;
	switch (cmd) {
	case L_FIONBIO: {
		if (arg == 0)
			return -L_EFAULT;
		int val = *(const int *)(uintptr_t)arg;
		int64_t fl = handle_fcntl(fd, L_F_GETFL, 0);
		if (fl < 0)
			return fl;
		uint64_t nfl = val ? ((uint64_t)fl | L_O_NONBLOCK) :
		    ((uint64_t)fl & ~(uint64_t)L_O_NONBLOCK);
		return handle_fcntl(fd, L_F_SETFL, nfl);
	}
	case L_FIOCLEX:
		return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_fcntl, fd,
		    DFLY_F_SETFD, DFLY_FD_CLOEXEC));
	case L_FIONCLEX:
		return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_fcntl, fd,
		    DFLY_F_SETFD, 0));
	case L_FIONREAD:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_FIONREAD, arg));
	case L_TIOCGWINSZ:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_TIOCGWINSZ, arg));
	case L_TIOCSWINSZ:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_TIOCSWINSZ, arg));
	case L_TIOCGPGRP:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_TIOCGPGRP, arg));
	case L_TIOCSPGRP:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_TIOCSPGRP, arg));
	case L_TIOCSCTTY:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_TIOCSCTTY, 0));
	case L_TIOCNOTTY:
		return bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_TIOCNOTTY, 0));
	case L_TIOCSPTLCK:
		return bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_ioctl, fd, DFLY_TIOCISPTMASTER));
	case L_TIOCGPTLCK: {
		if (arg == 0)
			return -L_EFAULT;
		int64_t r = dfly_syscall2(DFLY_SYS_ioctl, fd, DFLY_TIOCISPTMASTER);
		if (r < 0)
			return bsd_neg_to_linux(r);
		*(int32_t *)(uintptr_t)arg = 0;
		return 0;
	}
	case L_TIOCGPTN: {
		if (arg == 0)
			return -L_EFAULT;
		int64_t r = dfly_syscall2(DFLY_SYS_ioctl, fd, DFLY_TIOCISPTMASTER);
		if (r < 0)
			return bsd_neg_to_linux(r);
		char namebuf[64];
		k_bzero(namebuf, sizeof(namebuf));
		struct dfly_fiodname_args fa;
		fa.name = namebuf;
		fa.len = (unsigned int)sizeof(namebuf);
		fa.pad = 0;
		r = dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_FIODNAME,
		    (uint64_t)(uintptr_t)&fa);
		if (r < 0)
			return bsd_neg_to_linux(r);
		namebuf[sizeof(namebuf) - 1] = 0;
		const char *slash = NULL;
		for (const char *p = namebuf; *p != 0; p++) {
			if (*p == '/')
				slash = p;
		}
		const char *digits = (slash != NULL) ? (slash + 1) : namebuf;
		if (digits[0] < '0' || digits[0] > '9')
			return -L_ENOTTY;
		uint32_t ptn = 0;
		for (const char *p = digits; *p != 0; p++) {
			if (*p < '0' || *p > '9')
				return -L_ENOTTY;
			ptn = ptn * 10U + (uint32_t)(*p - '0');
		}
		*(uint32_t *)(uintptr_t)arg = ptn;
		return 0;
	}
	case L_TCGETS: {
		if (arg == 0)
			return -L_EFAULT;
		struct dfly_termios dt;
		int64_t r = dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_TIOCGETA,
		    (uint64_t)(uintptr_t)&dt);
		if (r < 0)
			return bsd_neg_to_linux(r);
		struct linux_termios lt;
		dfly_termios_to_linux(&dt, &lt);
		k_memcpy((void *)(uintptr_t)arg, &lt, sizeof(lt));
		return 0;
	}
	case L_TCSETS:
	case L_TCSETSW:
	case L_TCSETSF: {
		if (arg == 0)
			return -L_EFAULT;
		struct dfly_termios dt;
		int64_t r = dfly_syscall3(DFLY_SYS_ioctl, fd, DFLY_TIOCGETA,
		    (uint64_t)(uintptr_t)&dt);
		if (r < 0)
			return bsd_neg_to_linux(r);
		struct linux_termios lt;
		k_memcpy(&lt, (const void *)(uintptr_t)arg, sizeof(lt));
		linux_termios_to_dfly(&lt, &dt);
		uint64_t dreq = (cmd == L_TCSETS) ? DFLY_TIOCSETA :
		    ((cmd == L_TCSETSW) ? DFLY_TIOCSETAW : DFLY_TIOCSETAF);
		return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_ioctl, fd,
		    dreq, (uint64_t)(uintptr_t)&dt));
	}
	default:
		return -L_ENOTTY;
	}
}


static int
linux_af_to_dfly(int laf, int *daf)
{
	switch (laf) {
	case L_AF_UNSPEC: *daf = DFLY_AF_UNSPEC; return 0;
	case L_AF_UNIX:   *daf = DFLY_AF_UNIX; return 0;
	case L_AF_INET:   *daf = DFLY_AF_INET; return 0;
	case L_AF_INET6:  *daf = DFLY_AF_INET6; return 0;
	default:          return -L_EAFNOSUPPORT;
	}
}

static uint16_t
dfly_af_to_linux(uint8_t daf)
{
	if (daf == DFLY_AF_INET6)
		return L_AF_INET6;
	return (uint16_t)daf;
}

static uint64_t
linux_socktype_to_dfly(uint64_t ltype)
{
	uint64_t dt = ltype & 0xfULL;
	if (ltype & L_SOCK_NONBLOCK)
		dt |= DFLY_SOCK_NONBLOCK;
	if (ltype & L_SOCK_CLOEXEC)
		dt |= DFLY_SOCK_CLOEXEC;
	return dt;
}

static uint64_t
linux_msgflags_to_dfly(uint64_t lf)
{
	uint64_t df = 0;
	if (lf & L_MSG_OOB)          df |= DFLY_MSG_OOB;
	if (lf & L_MSG_PEEK)         df |= DFLY_MSG_PEEK;
	if (lf & L_MSG_DONTROUTE)    df |= DFLY_MSG_DONTROUTE;
	if (lf & L_MSG_CTRUNC)       df |= DFLY_MSG_CTRUNC;
	if (lf & L_MSG_TRUNC)        df |= DFLY_MSG_TRUNC;
	if (lf & L_MSG_DONTWAIT)     df |= DFLY_MSG_DONTWAIT;
	if (lf & L_MSG_EOR)          df |= DFLY_MSG_EOR;
	if (lf & L_MSG_WAITALL)      df |= DFLY_MSG_WAITALL;
	if (lf & L_MSG_NOSIGNAL)     df |= DFLY_MSG_NOSIGNAL;
	if (lf & L_MSG_CMSG_CLOEXEC) df |= DFLY_MSG_CMSG_CLOEXEC;
	return df;
}

static uint32_t
dfly_msgflags_to_linux(uint32_t df)
{
	uint32_t lf = 0;
	if (df & DFLY_MSG_OOB)          lf |= L_MSG_OOB;
	if (df & DFLY_MSG_PEEK)         lf |= L_MSG_PEEK;
	if (df & DFLY_MSG_DONTROUTE)    lf |= L_MSG_DONTROUTE;
	if (df & DFLY_MSG_CTRUNC)       lf |= L_MSG_CTRUNC;
	if (df & DFLY_MSG_TRUNC)        lf |= L_MSG_TRUNC;
	if (df & DFLY_MSG_DONTWAIT)     lf |= L_MSG_DONTWAIT;
	if (df & DFLY_MSG_EOR)          lf |= L_MSG_EOR;
	if (df & DFLY_MSG_WAITALL)      lf |= L_MSG_WAITALL;
	if (df & DFLY_MSG_NOSIGNAL)     lf |= L_MSG_NOSIGNAL;
	if (df & DFLY_MSG_CMSG_CLOEXEC) lf |= L_MSG_CMSG_CLOEXEC;
	return lf;
}

static int64_t
linux_sockaddr_to_dfly(const void *src_p, uint32_t srclen,
    uint8_t dst[128], uint32_t *dstlen)
{
	if (src_p == NULL)
		return -L_EFAULT;
	if (srclen < 2 || srclen > 128)
		return -L_EINVAL;
	const uint8_t *src = (const uint8_t *)src_p;
	uint16_t lfam = 0;
	k_memcpy(&lfam, src, 2);
	int daf = 0;
	int err = linux_af_to_dfly((int)lfam, &daf);
	if (err < 0)
		return err;

	k_bzero(dst, 128);
	if (daf == DFLY_AF_UNIX) {
		if (srclen > 2 && src[2] == 0)
			return -L_EINVAL;
		uint32_t dlen = srclen;
		if (dlen > 106)
			dlen = 106;
		k_memcpy(dst, src, dlen);
		if (dlen > 2 && dlen < 106 && dst[dlen - 1] != 0)
			dst[dlen++] = 0;
		if (dlen == 106)
			dst[105] = 0;
		dst[0] = (uint8_t)dlen;
		dst[1] = DFLY_AF_UNIX;
		*dstlen = dlen;
		return 0;
	} else if (daf == DFLY_AF_INET) {
		if (srclen < 16)
			return -L_EINVAL;
		k_memcpy(dst, src, 16);
		dst[0] = 16;
		dst[1] = DFLY_AF_INET;
		*dstlen = 16;
		return 0;
	} else if (daf == DFLY_AF_INET6) {
		if (srclen < 28)
			return -L_EINVAL;
		k_memcpy(dst, src, 28);
		dst[0] = 28;
		dst[1] = DFLY_AF_INET6;
		*dstlen = 28;
		return 0;
	} else {
		k_memcpy(dst, src, srclen);
		dst[0] = (uint8_t)srclen;
		dst[1] = DFLY_AF_UNSPEC;
		*dstlen = srclen;
		return 0;
	}
}

static void
dfly_sockaddr_to_linux(const uint8_t *src, uint32_t srclen,
    void *dst_p, uint32_t dst_maxlen, uint32_t *out_len)
{
	uint32_t slen = srclen;
	if (slen == 0 && src[0] != 0)
		slen = (uint32_t)src[0];
	uint16_t lfam = (slen >= 2) ? dfly_af_to_linux(src[1]) : 0;
	uint32_t cplen = (slen < dst_maxlen) ? slen : dst_maxlen;
	uint8_t *dst = (uint8_t *)dst_p;
	if (cplen >= 2) {
		k_memcpy(dst, &lfam, 2);
		if (cplen > 2)
			k_memcpy(dst + 2, src + 2, cplen - 2);
	} else if (cplen == 1) {
		dst[0] = (uint8_t)(lfam & 0xff);
	}
	*out_len = slen;
}

static int
linux_sockopt_to_dfly(int llevel, int lopt, int *dlevel, int *dopt)
{
	if (llevel == L_SOL_SOCKET) {
		*dlevel = DFLY_SOL_SOCKET;
		switch (lopt) {
		case L_SO_DEBUG:     *dopt = DFLY_SO_DEBUG; return 0;
		case L_SO_REUSEADDR: *dopt = DFLY_SO_REUSEADDR; return 0;
		case L_SO_TYPE:      *dopt = DFLY_SO_TYPE; return 0;
		case L_SO_ERROR:     *dopt = DFLY_SO_ERROR; return 0;
		case L_SO_DONTROUTE: *dopt = DFLY_SO_DONTROUTE; return 0;
		case L_SO_BROADCAST: *dopt = DFLY_SO_BROADCAST; return 0;
		case L_SO_SNDBUF:    *dopt = DFLY_SO_SNDBUF; return 0;
		case L_SO_RCVBUF:    *dopt = DFLY_SO_RCVBUF; return 0;
		case L_SO_KEEPALIVE: *dopt = DFLY_SO_KEEPALIVE; return 0;
		case L_SO_OOBINLINE: *dopt = DFLY_SO_OOBINLINE; return 0;
		case L_SO_LINGER:    *dopt = DFLY_SO_LINGER; return 0;
		case L_SO_REUSEPORT: *dopt = DFLY_SO_REUSEPORT; return 0;
		case L_SO_RCVLOWAT:  *dopt = DFLY_SO_RCVLOWAT; return 0;
		case L_SO_SNDLOWAT:  *dopt = DFLY_SO_SNDLOWAT; return 0;
		case L_SO_RCVTIMEO:
		case L_SO_RCVTIMEO_NEW: *dopt = DFLY_SO_RCVTIMEO; return 0;
		case L_SO_SNDTIMEO:
		case L_SO_SNDTIMEO_NEW: *dopt = DFLY_SO_SNDTIMEO; return 0;
		case L_SO_ACCEPTCONN:   *dopt = DFLY_SO_ACCEPTCONN; return 0;
		default: return -L_ENOPROTOOPT;
		}
	} else if (llevel == L_IPPROTO_TCP) {
		*dlevel = DFLY_IPPROTO_TCP;
		switch (lopt) {
		case L_TCP_NODELAY:   *dopt = DFLY_TCP_NODELAY; return 0;
		case L_TCP_MAXSEG:    *dopt = DFLY_TCP_MAXSEG; return 0;
		case L_TCP_CORK:      *dopt = DFLY_TCP_NOPUSH; return 0;
		case L_TCP_KEEPIDLE:  *dopt = DFLY_TCP_KEEPIDLE; return 0;
		case L_TCP_KEEPINTVL: *dopt = DFLY_TCP_KEEPINTVL; return 0;
		case L_TCP_KEEPCNT:   *dopt = DFLY_TCP_KEEPCNT; return 0;
		default: return -L_ENOPROTOOPT;
		}
	} else if (llevel == L_IPPROTO_IP) {
		*dlevel = DFLY_IPPROTO_IP;
		switch (lopt) {
		case L_IP_TOS:            *dopt = DFLY_IP_TOS; return 0;
		case L_IP_TTL:            *dopt = DFLY_IP_TTL; return 0;
		case L_IP_MULTICAST_TTL:  *dopt = DFLY_IP_MULTICAST_TTL; return 0;
		case L_IP_MULTICAST_LOOP: *dopt = DFLY_IP_MULTICAST_LOOP; return 0;
		default: return -L_ENOPROTOOPT;
		}
	} else if (llevel == L_IPPROTO_IPV6) {
		*dlevel = DFLY_IPPROTO_IPV6;
		switch (lopt) {
		case L_IPV6_V6ONLY: *dopt = DFLY_IPV6_V6ONLY; return 0;
		default: return -L_ENOPROTOOPT;
		}
	}
	return -L_ENOPROTOOPT;
}


/*
 * Userspace AF_NETLINK (NETLINK_ROUTE) emulation backed by DragonFly
 * sysctl(CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST, 0).
 */
#define L_AF_NETLINK		16
#define L_NETLINK_ROUTE		0
#define L_SOL_NETLINK		270
#define L_SOCK_DGRAM		2
#define L_SOCK_RAW		3

#define L_NLMSG_NOOP		1
#define L_NLMSG_ERROR		2
#define L_NLMSG_DONE		3

#define L_NLM_F_REQUEST		0x0001
#define L_NLM_F_MULTI		0x0002
#define L_NLM_F_ACK		0x0004

#define L_RTM_NEWLINK		16
#define L_RTM_GETLINK		18
#define L_RTM_NEWADDR		20
#define L_RTM_GETADDR		22
#define L_RTM_GETROUTE		26

#define L_IFLA_ADDRESS		1
#define L_IFLA_BROADCAST	2
#define L_IFLA_IFNAME		3
#define L_IFLA_MTU		4

#define L_IFA_ADDRESS		1
#define L_IFA_LOCAL		2
#define L_IFA_LABEL		3
#define L_IFA_BROADCAST		4

#define L_ARPHRD_ETHER		1
#define L_ARPHRD_LOOPBACK	772

#define L_IFF_UP		0x00001U
#define L_IFF_BROADCAST		0x00002U
#define L_IFF_LOOPBACK		0x00008U
#define L_IFF_POINTOPOINT	0x00010U
#define L_IFF_RUNNING		0x00040U
#define L_IFF_MULTICAST		0x01000U
#define L_IFF_LOWER_UP		0x10000U

#define L_IFA_F_PERMANENT	0x80
#define L_RT_SCOPE_UNIVERSE	0
#define L_RT_SCOPE_LINK		253
#define L_RT_SCOPE_HOST		254

#define DFLY_CTL_NET		4
#define DFLY_PF_ROUTE		17
#define DFLY_NET_RT_IFLIST	3
#define DFLY_RTM_NEWADDR	12
#define DFLY_RTM_IFINFO		14
#define DFLY_RTAX_NETMASK	2
#define DFLY_RTAX_IFA		5
#define DFLY_RTAX_BRD		7
#define DFLY_RTAX_MAX		8
#define DFLY_AF_LINK		18
#define DFLY_IFF_UP		0x0001
#define DFLY_IFF_BROADCAST	0x0002
#define DFLY_IFF_LOOPBACK	0x0008
#define DFLY_IFF_POINTOPOINT	0x0010
#define DFLY_IFF_RUNNING	0x0040
#define DFLY_IFF_MULTICAST	0x8000

struct linux_sockaddr_nl {
	uint16_t	nl_family;
	uint16_t	nl_pad;
	uint32_t	nl_pid;
	uint32_t	nl_groups;
};
_Static_assert(sizeof(struct linux_sockaddr_nl) == 12, "linux_sockaddr_nl size");

struct linux_nlmsghdr {
	uint32_t	nlmsg_len;
	uint16_t	nlmsg_type;
	uint16_t	nlmsg_flags;
	uint32_t	nlmsg_seq;
	uint32_t	nlmsg_pid;
};
_Static_assert(sizeof(struct linux_nlmsghdr) == 16, "linux_nlmsghdr size");

struct linux_nlmsgerr {
	int32_t			error;
	struct linux_nlmsghdr	msg;
};
_Static_assert(sizeof(struct linux_nlmsgerr) == 20, "linux_nlmsgerr size");

struct linux_ifinfomsg {
	uint8_t		ifi_family;
	uint8_t		__ifi_pad;
	uint16_t	ifi_type;
	int32_t		ifi_index;
	uint32_t	ifi_flags;
	uint32_t	ifi_change;
};
_Static_assert(sizeof(struct linux_ifinfomsg) == 16, "linux_ifinfomsg size");

struct linux_ifaddrmsg {
	uint8_t		ifa_family;
	uint8_t		ifa_prefixlen;
	uint8_t		ifa_flags;
	uint8_t		ifa_scope;
	uint32_t	ifa_index;
};
_Static_assert(sizeof(struct linux_ifaddrmsg) == 8, "linux_ifaddrmsg size");

struct linux_rtattr {
	uint16_t	rta_len;
	uint16_t	rta_type;
};
_Static_assert(sizeof(struct linux_rtattr) == 4, "linux_rtattr size");

struct linux_iovec {
	void		*iov_base;
	uint64_t	iov_len;
};
_Static_assert(sizeof(struct linux_iovec) == 16, "linux_iovec size");

/* DragonFly BSD x86_64 routing message layouts (verified against <net/route.h>) */
struct dfly_if_msghdr {
	uint16_t	ifm_msglen;
	uint8_t		ifm_version;
	uint8_t		ifm_type;
	uint16_t	ifm_index;
	uint16_t	ifm_pad0;
	int32_t		ifm_flags;
	int32_t		ifm_addrs;
	uint8_t		ifi_type;
	uint8_t		ifi_pad1[7];
	uint64_t	ifi_mtu;
	uint8_t		ifi_rest[144];
};
_Static_assert(sizeof(struct dfly_if_msghdr) == 176, "dfly_if_msghdr size");

struct dfly_ifa_msghdr {
	uint16_t	ifam_msglen;
	uint8_t		ifam_version;
	uint8_t		ifam_type;
	uint16_t	ifam_index;
	uint16_t	ifam_pad0;
	int32_t		ifam_flags;
	int32_t		ifam_addrs;
	int32_t		ifam_metric;
	int32_t		ifam_pad1;
};
_Static_assert(sizeof(struct dfly_ifa_msghdr) == 24, "dfly_ifa_msghdr size");

struct dfly_sockaddr_dl {
	uint8_t		sdl_len;
	uint8_t		sdl_family;
	uint16_t	sdl_index;
	uint8_t		sdl_type;
	uint8_t		sdl_nlen;
	uint8_t		sdl_alen;
	uint8_t		sdl_slen;
	uint8_t		sdl_data[46];
};

#define NL_ALIGN4(n)		(((size_t)(n) + 3ULL) & ~3ULL)
#define DFLY_RT_ROUNDUP(len)	((len) > 0 ? (((size_t)(len) + 7ULL) & ~7ULL) : 8ULL)
#define NL_MAX_SOCKETS		32
#define NL_RESP_CAP		(64 * 1024)
#define NL_MAX_IFACES		64

struct nl_entry {
	int		in_use;
	int		fd;
	int		proto;
	int		nonblock;
	uint32_t	pid;
	uint32_t	groups;
	uint8_t		*resp_buf;
	size_t		resp_cap;
	size_t		resp_len;
	size_t		resp_pos;
};

static struct nl_entry g_nl_sockets[NL_MAX_SOCKETS];
static volatile int g_nl_lock = 0;
static int g_nl_count = 0;

static void nl_lock(void) { while (__atomic_test_and_set(&g_nl_lock, __ATOMIC_ACQUIRE)) ; }
static void nl_unlock(void) { __atomic_clear(&g_nl_lock, __ATOMIC_RELEASE); }

static struct nl_entry *
nl_find_locked(int fd)
{
	for (int i = 0; i < NL_MAX_SOCKETS; i++) {
		if (g_nl_sockets[i].in_use && g_nl_sockets[i].fd == fd)
			return &g_nl_sockets[i];
	}
	return NULL;
}

static uint32_t
nl_alloc_pid_locked(struct nl_entry *nl)
{
	if (nl->pid != 0)
		return nl->pid;
	uint32_t base = (uint32_t)dfly_syscall0(DFLY_SYS_getpid);
	if (base == 0)
		base = 1;
	int collision = 0;
	for (int i = 0; i < NL_MAX_SOCKETS; i++) {
		if (g_nl_sockets[i].in_use && &g_nl_sockets[i] != nl &&
		    g_nl_sockets[i].pid == base) {
			collision = 1;
			break;
		}
	}
	if (!collision) {
		nl->pid = base;
	} else {
		uint32_t slot = (uint32_t)(nl - g_nl_sockets) + 1U;
		nl->pid = (base & 0x000fffffU) | (slot << 20);
	}
	return nl->pid;
}

static uint32_t
dfly_ifflags_to_linux(int32_t dflags)
{
	uint32_t lf = 0;
	if (dflags & DFLY_IFF_UP)          lf |= L_IFF_UP;
	if (dflags & DFLY_IFF_BROADCAST)   lf |= L_IFF_BROADCAST;
	if (dflags & DFLY_IFF_LOOPBACK)    lf |= L_IFF_LOOPBACK;
	if (dflags & DFLY_IFF_POINTOPOINT) lf |= L_IFF_POINTOPOINT;
	if (dflags & DFLY_IFF_RUNNING)     lf |= L_IFF_RUNNING | L_IFF_LOWER_UP;
	if (dflags & DFLY_IFF_MULTICAST)   lf |= L_IFF_MULTICAST;
	return lf;
}

static uint8_t
nl_mask_to_prefixlen(const uint8_t *bytes, size_t nbytes)
{
	uint8_t bits = 0;
	for (size_t i = 0; i < nbytes; i++) {
		uint8_t b = bytes[i];
		if (b == 0xff) {
			bits += 8;
		} else {
			while (b & 0x80) {
				bits++;
				b <<= 1;
			}
			break;
		}
	}
	return bits;
}

static int
nl_buf_append(struct nl_entry *nl, const void *data, size_t n)
{
	if (nl->resp_len + n > nl->resp_cap)
		return -1;
	if (n > 0)
		k_memcpy(nl->resp_buf + nl->resp_len, data, n);
	nl->resp_len += n;
	return 0;
}

static int
nl_buf_append_zero(struct nl_entry *nl, size_t n)
{
	if (nl->resp_len + n > nl->resp_cap)
		return -1;
	if (n > 0)
		k_bzero(nl->resp_buf + nl->resp_len, n);
	nl->resp_len += n;
	return 0;
}

static int
nl_append_rta(struct nl_entry *nl, uint16_t type, const void *payload,
    size_t plen)
{
	size_t rta_len = sizeof(struct linux_rtattr) + plen;
	size_t aligned = NL_ALIGN4(rta_len);
	if (nl->resp_len + aligned > nl->resp_cap)
		return -1;
	struct linux_rtattr rta;
	rta.rta_len = (uint16_t)rta_len;
	rta.rta_type = type;
	k_memcpy(nl->resp_buf + nl->resp_len, &rta, sizeof(rta));
	nl->resp_len += sizeof(rta);
	if (plen > 0) {
		k_memcpy(nl->resp_buf + nl->resp_len, payload, plen);
		nl->resp_len += plen;
	}
	if (aligned > rta_len)
		nl_buf_append_zero(nl, aligned - rta_len);
	return 0;
}

static void
nl_append_done(struct nl_entry *nl, uint32_t seq, uint32_t pid)
{
	struct linux_nlmsghdr hdr;
	int32_t err = 0;
	hdr.nlmsg_len = (uint32_t)(sizeof(hdr) + sizeof(err));
	hdr.nlmsg_type = L_NLMSG_DONE;
	hdr.nlmsg_flags = L_NLM_F_MULTI;
	hdr.nlmsg_seq = seq;
	hdr.nlmsg_pid = pid;
	if (nl->resp_len + sizeof(hdr) + sizeof(err) <= nl->resp_cap) {
		nl_buf_append(nl, &hdr, sizeof(hdr));
		nl_buf_append(nl, &err, sizeof(err));
	}
}

static void
nl_append_error(struct nl_entry *nl, const struct linux_nlmsghdr *req,
    int32_t errcode, uint32_t pid)
{
	struct linux_nlmsghdr hdr;
	struct linux_nlmsgerr body;
	hdr.nlmsg_len = (uint32_t)(sizeof(hdr) + sizeof(body));
	hdr.nlmsg_type = L_NLMSG_ERROR;
	hdr.nlmsg_flags = 0;
	hdr.nlmsg_seq = req->nlmsg_seq;
	hdr.nlmsg_pid = pid;
	body.error = errcode;
	body.msg = *req;
	if (nl->resp_len + sizeof(hdr) + sizeof(body) <= nl->resp_cap) {
		nl_buf_append(nl, &hdr, sizeof(hdr));
		nl_buf_append(nl, &body, sizeof(body));
	}
}

struct nl_ifcache_item {
	uint16_t	index;
	int32_t		flags;
	char		name[32];
};

static int
nl_fetch_iflist(uint8_t *stack_buf, size_t stack_cap, uint8_t **out_buf,
    size_t *out_len, size_t *out_mmap_cap)
{
	int32_t mib[6] = { DFLY_CTL_NET, DFLY_PF_ROUTE, 0, 0, DFLY_NET_RT_IFLIST, 0 };
	size_t need = 0;
	*out_buf = NULL;
	*out_len = 0;
	*out_mmap_cap = 0;

	int64_t r = dfly_syscall6(DFLY_SYS___sysctl, (uint64_t)(uintptr_t)mib,
	    6, 0, (uint64_t)(uintptr_t)&need, 0, 0);
	if (r < 0)
		return (int)bsd_neg_to_linux(r);
	if (need == 0)
		return 0;

	/* Add headroom in case an interface changes between size query and fetch */
	size_t alloc_len = need + 2048;
	uint8_t *buf = stack_buf;
	size_t cap = stack_cap;
	if (alloc_len > stack_cap) {
		size_t map_len = (alloc_len + 4095ULL) & ~4095ULL;
		int64_t mp = dfly_syscall7(DFLY_SYS_mmap, 0, map_len,
		    0x3 /* RW */, DFLY_MAP_PRIVATE | DFLY_MAP_ANON,
		    (uint64_t)-1, 0, 0);
		if (mp < 0)
			return (int)bsd_neg_to_linux(mp);
		buf = (uint8_t *)(uintptr_t)mp;
		cap = map_len;
		*out_mmap_cap = map_len;
	}

	size_t got = cap;
	r = dfly_syscall6(DFLY_SYS___sysctl, (uint64_t)(uintptr_t)mib, 6,
	    (uint64_t)(uintptr_t)buf, (uint64_t)(uintptr_t)&got, 0, 0);
	if (r < 0) {
		if (*out_mmap_cap > 0) {
			dfly_syscall2(DFLY_SYS_munmap,
			    (uint64_t)(uintptr_t)buf, *out_mmap_cap);
			*out_mmap_cap = 0;
		}
		return (int)bsd_neg_to_linux(r);
	}
	*out_buf = buf;
	*out_len = got;
	return 0;
}

static void
nl_build_getlink(struct nl_entry *nl, uint32_t seq, uint32_t pid,
    const uint8_t *rtbuf, size_t rtlen)
{
	size_t off = 0;
	while (off + sizeof(struct dfly_if_msghdr) <= rtlen) {
		struct dfly_if_msghdr ifm;
		k_memcpy(&ifm, rtbuf + off, sizeof(ifm));
		if (ifm.ifm_msglen < sizeof(uint32_t) ||
		    off + ifm.ifm_msglen > rtlen)
			break;
		if (ifm.ifm_type == DFLY_RTM_IFINFO &&
		    ifm.ifm_msglen >= sizeof(ifm) + 8) {
			const uint8_t *sdl_p = rtbuf + off + sizeof(ifm);
			size_t sdl_avail = ifm.ifm_msglen - sizeof(ifm);
			uint8_t sdl_fam = sdl_p[1];
			uint8_t sdl_nlen = sdl_p[5];
			uint8_t sdl_alen = sdl_p[6];
			if (sdl_fam == DFLY_AF_LINK &&
			    (size_t)(8 + sdl_nlen + sdl_alen) <= sdl_avail) {
				size_t msg_start = nl->resp_len;
				struct linux_nlmsghdr hdr;
				k_bzero(&hdr, sizeof(hdr));
				hdr.nlmsg_type = L_RTM_NEWLINK;
				hdr.nlmsg_flags = L_NLM_F_MULTI;
				hdr.nlmsg_seq = seq;
				hdr.nlmsg_pid = pid;

				struct linux_ifinfomsg ifi;
				k_bzero(&ifi, sizeof(ifi));
				ifi.ifi_family = L_AF_UNSPEC;
				ifi.ifi_type = (ifm.ifm_flags & DFLY_IFF_LOOPBACK) ?
				    L_ARPHRD_LOOPBACK : L_ARPHRD_ETHER;
				ifi.ifi_index = (int32_t)ifm.ifm_index;
				ifi.ifi_flags = dfly_ifflags_to_linux(ifm.ifm_flags);
				ifi.ifi_change = 0;

				int ok = 0;
				if (nl_buf_append(nl, &hdr, sizeof(hdr)) == 0 &&
				    nl_buf_append(nl, &ifi, sizeof(ifi)) == 0) {
					ok = 1;
					char name[32];
					size_t nlen = sdl_nlen;
					if (nlen >= sizeof(name))
						nlen = sizeof(name) - 1;
					k_memcpy(name, sdl_p + 8, nlen);
					name[nlen] = 0;
					if (nl_append_rta(nl, L_IFLA_IFNAME,
					    name, nlen + 1) < 0)
						ok = 0;

					uint32_t mtu = (ifm.ifi_mtu > 0 &&
					    ifm.ifi_mtu <= 0xffffffffULL) ?
					    (uint32_t)ifm.ifi_mtu : 1500U;
					if (ok && nl_append_rta(nl, L_IFLA_MTU,
					    &mtu, sizeof(mtu)) < 0)
						ok = 0;

					if (ok && sdl_alen > 0) {
						if (nl_append_rta(nl, L_IFLA_ADDRESS,
						    sdl_p + 8 + sdl_nlen,
						    sdl_alen) < 0)
							ok = 0;
					}
				}
				if (ok) {
					size_t mlen = nl->resp_len - msg_start;
					size_t aligned = NL_ALIGN4(mlen);
					if (aligned > mlen)
						nl_buf_append_zero(nl, aligned - mlen);
					uint32_t mlen32 = (uint32_t)mlen;
					k_memcpy(nl->resp_buf + msg_start,
					    &mlen32, sizeof(mlen32));
				} else {
					nl->resp_len = msg_start;
				}
			}
		}
		off += ifm.ifm_msglen;
	}
	nl_append_done(nl, seq, pid);
}

static void
nl_build_getaddr(struct nl_entry *nl, uint32_t seq, uint32_t pid,
    uint8_t req_fam, const uint8_t *rtbuf, size_t rtlen)
{
	struct nl_ifcache_item ifcache[NL_MAX_IFACES];
	int nif = 0;

	size_t off = 0;
	while (off + 4 <= rtlen) {
		uint16_t msglen = 0;
		k_memcpy(&msglen, rtbuf + off, 2);
		uint8_t mtype = rtbuf[off + 3];
		if (msglen < 4 || off + msglen > rtlen)
			break;

		if (mtype == DFLY_RTM_IFINFO &&
		    msglen >= sizeof(struct dfly_if_msghdr) + 8) {
			struct dfly_if_msghdr ifm;
			k_memcpy(&ifm, rtbuf + off, sizeof(ifm));
			const uint8_t *sdl_p = rtbuf + off + sizeof(ifm);
			size_t sdl_avail = msglen - sizeof(ifm);
			uint8_t sdl_fam = sdl_p[1];
			uint8_t sdl_nlen = sdl_p[5];
			if (sdl_fam == DFLY_AF_LINK &&
			    (size_t)(8 + sdl_nlen) <= sdl_avail &&
			    nif < NL_MAX_IFACES) {
				ifcache[nif].index = ifm.ifm_index;
				ifcache[nif].flags = ifm.ifm_flags;
				size_t nlen = sdl_nlen;
				if (nlen >= sizeof(ifcache[nif].name))
					nlen = sizeof(ifcache[nif].name) - 1;
				k_memcpy(ifcache[nif].name, sdl_p + 8, nlen);
				ifcache[nif].name[nlen] = 0;
				nif++;
			}
		} else if (mtype == DFLY_RTM_NEWADDR &&
		    msglen >= sizeof(struct dfly_ifa_msghdr)) {
			struct dfly_ifa_msghdr ifam;
			k_memcpy(&ifam, rtbuf + off, sizeof(ifam));

			const uint8_t *p = rtbuf + off + sizeof(ifam);
			const uint8_t *end = rtbuf + off + msglen;
			const uint8_t *sa_mask = NULL;
			const uint8_t *sa_ifa = NULL;
			const uint8_t *sa_brd = NULL;

			for (int bit = 0; bit < DFLY_RTAX_MAX && p + 2 <= end; bit++) {
				if (!(ifam.ifam_addrs & (1 << bit)))
					continue;
				uint8_t salen = p[0];
				size_t step = DFLY_RT_ROUNDUP(salen);
				if (p + step > end && p + salen > end)
					break;
				if (bit == DFLY_RTAX_NETMASK)
					sa_mask = p;
				else if (bit == DFLY_RTAX_IFA)
					sa_ifa = p;
				else if (bit == DFLY_RTAX_BRD)
					sa_brd = p;
				if (p + step > end)
					break;
				p += step;
			}

			if (sa_ifa == NULL) {
				off += msglen;
				continue;
			}
			uint8_t daf = sa_ifa[1];
			uint8_t ifa_salen = sa_ifa[0];

			const struct nl_ifcache_item *ic = NULL;
			for (int i = 0; i < nif; i++) {
				if (ifcache[i].index == ifam.ifam_index) {
					ic = &ifcache[i];
					break;
				}
			}

			if (daf == DFLY_AF_INET && ifa_salen >= 8 &&
			    (req_fam == L_AF_UNSPEC || req_fam == L_AF_INET)) {
				uint8_t ip4[4];
				k_memcpy(ip4, sa_ifa + 4, 4);

				uint8_t mask4[4];
				k_bzero(mask4, sizeof(mask4));
				uint8_t pfx = 32;
				if (sa_mask != NULL) {
					uint8_t mlen = sa_mask[0];
					if (mlen > 4) {
						size_t c = (size_t)mlen - 4;
						if (c > 4)
							c = 4;
						k_memcpy(mask4, sa_mask + 4, c);
					}
					pfx = nl_mask_to_prefixlen(mask4, 4);
				}

				uint8_t scope = L_RT_SCOPE_UNIVERSE;
				if (ip4[0] == 127 ||
				    (ic != NULL && (ic->flags & DFLY_IFF_LOOPBACK)))
					scope = L_RT_SCOPE_HOST;
				else if (ip4[0] == 169 && ip4[1] == 254)
					scope = L_RT_SCOPE_LINK;

				size_t msg_start = nl->resp_len;
				struct linux_nlmsghdr hdr;
				k_bzero(&hdr, sizeof(hdr));
				hdr.nlmsg_type = L_RTM_NEWADDR;
				hdr.nlmsg_flags = L_NLM_F_MULTI;
				hdr.nlmsg_seq = seq;
				hdr.nlmsg_pid = pid;

				struct linux_ifaddrmsg ifa;
				ifa.ifa_family = L_AF_INET;
				ifa.ifa_prefixlen = pfx;
				ifa.ifa_flags = L_IFA_F_PERMANENT;
				ifa.ifa_scope = scope;
				ifa.ifa_index = (uint32_t)ifam.ifam_index;

				int ok = 0;
				if (nl_buf_append(nl, &hdr, sizeof(hdr)) == 0 &&
				    nl_buf_append(nl, &ifa, sizeof(ifa)) == 0) {
					ok = 1;
					if (nl_append_rta(nl, L_IFA_ADDRESS, ip4, 4) < 0)
						ok = 0;
					if (ok && nl_append_rta(nl, L_IFA_LOCAL, ip4, 4) < 0)
						ok = 0;
					if (ok && sa_brd != NULL && sa_brd[0] >= 8 &&
					    sa_brd[1] == DFLY_AF_INET &&
					    (ic == NULL || !(ic->flags & DFLY_IFF_LOOPBACK))) {
						uint8_t brd4[4];
						k_memcpy(brd4, sa_brd + 4, 4);
						if ((brd4[0] | brd4[1] | brd4[2] | brd4[3]) != 0) {
							if (nl_append_rta(nl, L_IFA_BROADCAST,
							    brd4, 4) < 0)
								ok = 0;
						}
					}
					if (ok && ic != NULL && ic->name[0] != 0) {
						size_t nl_len = k_strlen(ic->name) + 1;
						if (nl_append_rta(nl, L_IFA_LABEL,
						    ic->name, nl_len) < 0)
							ok = 0;
					}
				}
				if (ok) {
					size_t mlen = nl->resp_len - msg_start;
					size_t aligned = NL_ALIGN4(mlen);
					if (aligned > mlen)
						nl_buf_append_zero(nl, aligned - mlen);
					uint32_t mlen32 = (uint32_t)mlen;
					k_memcpy(nl->resp_buf + msg_start,
					    &mlen32, sizeof(mlen32));
				} else {
					nl->resp_len = msg_start;
				}
			} else if (daf == DFLY_AF_INET6 && ifa_salen >= 24 &&
			    (req_fam == L_AF_UNSPEC || req_fam == L_AF_INET6)) {
				uint8_t ip6[16];
				k_memcpy(ip6, sa_ifa + 8, 16);
				/* Strip KAME BSD embedded scope ID from link-local / ll-multicast */
				if ((ip6[0] == 0xfe && (ip6[1] & 0xc0) == 0x80) ||
				    (ip6[0] == 0xff &&
				    ((ip6[1] & 0x0f) == 0x01 || (ip6[1] & 0x0f) == 0x02))) {
					ip6[2] = 0;
					ip6[3] = 0;
				}

				uint8_t mask6[16];
				k_bzero(mask6, sizeof(mask6));
				uint8_t pfx = 128;
				if (sa_mask != NULL) {
					uint8_t mlen = sa_mask[0];
					if (mlen > 8) {
						size_t c = (size_t)mlen - 8;
						if (c > 16)
							c = 16;
						k_memcpy(mask6, sa_mask + 8, c);
					}
					pfx = nl_mask_to_prefixlen(mask6, 16);
				}

				uint8_t scope = L_RT_SCOPE_UNIVERSE;
				int is_loop6 = 1;
				for (int i = 0; i < 15; i++) {
					if (ip6[i] != 0) {
						is_loop6 = 0;
						break;
					}
				}
				if (is_loop6 && ip6[15] == 1)
					scope = L_RT_SCOPE_HOST;
				else if (ip6[0] == 0xfe && (ip6[1] & 0xc0) == 0x80)
					scope = L_RT_SCOPE_LINK;

				size_t msg_start = nl->resp_len;
				struct linux_nlmsghdr hdr;
				k_bzero(&hdr, sizeof(hdr));
				hdr.nlmsg_type = L_RTM_NEWADDR;
				hdr.nlmsg_flags = L_NLM_F_MULTI;
				hdr.nlmsg_seq = seq;
				hdr.nlmsg_pid = pid;

				struct linux_ifaddrmsg ifa;
				ifa.ifa_family = L_AF_INET6;
				ifa.ifa_prefixlen = pfx;
				ifa.ifa_flags = L_IFA_F_PERMANENT;
				ifa.ifa_scope = scope;
				ifa.ifa_index = (uint32_t)ifam.ifam_index;

				int ok = 0;
				if (nl_buf_append(nl, &hdr, sizeof(hdr)) == 0 &&
				    nl_buf_append(nl, &ifa, sizeof(ifa)) == 0) {
					ok = 1;
					if (nl_append_rta(nl, L_IFA_ADDRESS, ip6, 16) < 0)
						ok = 0;
				}
				if (ok) {
					size_t mlen = nl->resp_len - msg_start;
					size_t aligned = NL_ALIGN4(mlen);
					if (aligned > mlen)
						nl_buf_append_zero(nl, aligned - mlen);
					uint32_t mlen32 = (uint32_t)mlen;
					k_memcpy(nl->resp_buf + msg_start,
					    &mlen32, sizeof(mlen32));
				} else {
					nl->resp_len = msg_start;
				}
			}
		}
		off += msglen;
	}
	nl_append_done(nl, seq, pid);
}

static int64_t
nl_process_request_locked(struct nl_entry *nl, const uint8_t *req_buf,
    size_t req_len)
{
	if (req_len < sizeof(struct linux_nlmsghdr))
		return -L_EINVAL;

	if (nl->resp_buf == NULL) {
		int64_t mp = dfly_syscall7(DFLY_SYS_mmap, 0, NL_RESP_CAP,
		    0x3 /* RW */, DFLY_MAP_PRIVATE | DFLY_MAP_ANON,
		    (uint64_t)-1, 0, 0);
		if (mp < 0)
			return bsd_neg_to_linux(mp);
		nl->resp_buf = (uint8_t *)(uintptr_t)mp;
		nl->resp_cap = NL_RESP_CAP;
	}

	uint32_t pid = nl_alloc_pid_locked(nl);
	nl->resp_len = 0;
	nl->resp_pos = 0;

	struct linux_nlmsghdr req;
	k_memcpy(&req, req_buf, sizeof(req));
	uint8_t req_fam = (req_len > sizeof(req)) ? req_buf[sizeof(req)] : 0;

	if (req.nlmsg_type == L_RTM_GETLINK || req.nlmsg_type == L_RTM_GETADDR) {
		uint8_t stack_rt[8192];
		uint8_t *rtbuf = NULL;
		size_t rtlen = 0;
		size_t mmap_cap = 0;
		int err = nl_fetch_iflist(stack_rt, sizeof(stack_rt),
		    &rtbuf, &rtlen, &mmap_cap);
		if (err < 0)
			return (int64_t)err;
		if (req.nlmsg_type == L_RTM_GETLINK)
			nl_build_getlink(nl, req.nlmsg_seq, pid, rtbuf, rtlen);
		else
			nl_build_getaddr(nl, req.nlmsg_seq, pid, req_fam,
			    rtbuf, rtlen);
		if (mmap_cap > 0 && rtbuf != NULL) {
			dfly_syscall2(DFLY_SYS_munmap,
			    (uint64_t)(uintptr_t)rtbuf, mmap_cap);
		}
	} else if (req.nlmsg_type == L_RTM_GETROUTE) {
		nl_append_done(nl, req.nlmsg_seq, pid);
	} else if (req.nlmsg_flags & L_NLM_F_ACK) {
		nl_append_error(nl, &req, -L_EOPNOTSUPP, pid);
	} else {
		nl_append_done(nl, req.nlmsg_seq, pid);
	}

	return (int64_t)req_len;
}

static int64_t
nl_recv_locked(struct nl_entry *nl, uint8_t *dst, size_t dst_len,
    uint64_t lflags, void *src_ptr, uint32_t *addrlen_ptr,
    int32_t *out_msg_flags)
{
	if (out_msg_flags != NULL)
		*out_msg_flags = 0;
	if (nl->resp_buf == NULL || nl->resp_pos >= nl->resp_len) {
		if (nl->nonblock || (lflags & L_MSG_DONTWAIT))
			return -L_EAGAIN;
		return 0;
	}

	size_t avail = nl->resp_len - nl->resp_pos;
	const uint8_t *base = nl->resp_buf + nl->resp_pos;

	/* Pack as many complete nlmsghdr messages as fit in dst_len */
	size_t pack = 0;
	size_t pos = 0;
	while (pos + sizeof(struct linux_nlmsghdr) <= avail) {
		struct linux_nlmsghdr h;
		k_memcpy(&h, base + pos, sizeof(h));
		size_t step = NL_ALIGN4(h.nlmsg_len);
		if (step < sizeof(struct linux_nlmsghdr) || pos + step > avail)
			break;
		if (pack + step > dst_len)
			break;
		pack += step;
		pos += step;
	}

	size_t full_chunk = pack;
	size_t copy_len = pack;
	int truncated = 0;
	if (pack == 0) {
		/* First message alone exceeds dst_len */
		struct linux_nlmsghdr h;
		if (avail >= sizeof(h)) {
			k_memcpy(&h, base, sizeof(h));
			full_chunk = NL_ALIGN4(h.nlmsg_len);
			if (full_chunk < sizeof(h) || full_chunk > avail)
				full_chunk = avail;
		} else {
			full_chunk = avail;
		}
		copy_len = (dst_len < full_chunk) ? dst_len : full_chunk;
		if (copy_len < full_chunk)
			truncated = 1;
	}

	if (copy_len > 0 && dst != NULL)
		k_memcpy(dst, base, copy_len);

	if (!(lflags & L_MSG_PEEK))
		nl->resp_pos += full_chunk;

	if (src_ptr != NULL && addrlen_ptr != NULL) {
		struct linux_sockaddr_nl kaddr;
		k_bzero(&kaddr, sizeof(kaddr));
		kaddr.nl_family = L_AF_NETLINK;
		uint32_t maxl = *addrlen_ptr;
		uint32_t cpl = (maxl < sizeof(kaddr)) ? maxl : (uint32_t)sizeof(kaddr);
		if (cpl > 0)
			k_memcpy(src_ptr, &kaddr, cpl);
		*addrlen_ptr = (uint32_t)sizeof(kaddr);
	}

	if (truncated && out_msg_flags != NULL)
		*out_msg_flags |= L_MSG_TRUNC;

	if (lflags & L_MSG_TRUNC)
		return (int64_t)full_chunk;
	return (int64_t)copy_len;
}

static int64_t
nl_socket_create(uint64_t ltype, uint64_t proto)
{
	uint64_t stype = ltype & 0xfULL;
	if (stype != L_SOCK_RAW && stype != L_SOCK_DGRAM)
		return -L_EPROTONOSUPPORT;
	if (proto != L_NETLINK_ROUTE)
		return -L_EPROTONOSUPPORT;

	uint64_t dflags = 0;
	if (ltype & L_SOCK_NONBLOCK)
		dflags |= DFLY_SOCK_NONBLOCK;
	if (ltype & L_SOCK_CLOEXEC)
		dflags |= DFLY_SOCK_CLOEXEC;

	int64_t fd = dfly_syscall3(DFLY_SYS_socket, DFLY_AF_UNIX,
	    2ULL /* SOCK_DGRAM */ | dflags, 0);
	if (fd < 0)
		return bsd_neg_to_linux(fd);

	nl_lock();
	struct nl_entry *slot = NULL;
	for (int i = 0; i < NL_MAX_SOCKETS; i++) {
		if (!g_nl_sockets[i].in_use) {
			slot = &g_nl_sockets[i];
			break;
		}
	}
	if (slot == NULL) {
		nl_unlock();
		dfly_syscall1(DFLY_SYS_close, (uint64_t)fd);
		return -L_EMFILE;
	}
	k_bzero(slot, sizeof(*slot));
	slot->in_use = 1;
	slot->fd = (int)fd;
	slot->proto = (int)proto;
	slot->nonblock = (ltype & L_SOCK_NONBLOCK) ? 1 : 0;
	__atomic_add_fetch(&g_nl_count, 1, __ATOMIC_RELEASE);
	nl_unlock();
	return fd;
}

static void
nl_close_fd(int fd)
{
	if (__atomic_load_n(&g_nl_count, __ATOMIC_ACQUIRE) <= 0)
		return;
	uint8_t *buf = NULL;
	size_t cap = 0;
	nl_lock();
	struct nl_entry *nl = nl_find_locked(fd);
	if (nl != NULL) {
		buf = nl->resp_buf;
		cap = nl->resp_cap;
		nl->resp_buf = NULL;
		nl->resp_cap = 0;
		nl->in_use = 0;
		__atomic_sub_fetch(&g_nl_count, 1, __ATOMIC_RELEASE);
	}
	nl_unlock();
	if (buf != NULL && cap > 0)
		dfly_syscall2(DFLY_SYS_munmap, (uint64_t)(uintptr_t)buf, cap);
}

static int
nl_try_read_fd(int fd, uint64_t buf, uint64_t count, int64_t *out_ret)
{
	if (__atomic_load_n(&g_nl_count, __ATOMIC_ACQUIRE) <= 0)
		return 0;
	nl_lock();
	struct nl_entry *nl = nl_find_locked(fd);
	if (nl == NULL) {
		nl_unlock();
		return 0;
	}
	if (buf == 0 && count > 0) {
		nl_unlock();
		*out_ret = -L_EFAULT;
		return 1;
	}
	*out_ret = nl_recv_locked(nl, (uint8_t *)(uintptr_t)buf,
	    (size_t)count, 0, NULL, NULL, NULL);
	nl_unlock();
	return 1;
}

static int
nl_try_write_fd(int fd, uint64_t buf, uint64_t count, int64_t *out_ret)
{
	if (__atomic_load_n(&g_nl_count, __ATOMIC_ACQUIRE) <= 0)
		return 0;
	nl_lock();
	struct nl_entry *nl = nl_find_locked(fd);
	if (nl == NULL) {
		nl_unlock();
		return 0;
	}
	if (buf == 0 && count > 0) {
		nl_unlock();
		*out_ret = -L_EFAULT;
		return 1;
	}
	*out_ret = nl_process_request_locked(nl,
	    (const uint8_t *)(uintptr_t)buf, (size_t)count);
	nl_unlock();
	return 1;
}

static int64_t
handle_socket(uint64_t domain, uint64_t ltype, uint64_t proto)
{
	if ((int)domain == L_AF_NETLINK)
		return nl_socket_create(ltype, proto);
	int daf = 0;
	int err = linux_af_to_dfly((int)domain, &daf);
	if (err < 0)
		return err;
	uint64_t dtype = linux_socktype_to_dfly(ltype);
	return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_socket,
	    (uint64_t)daf, dtype, proto));
}

static int64_t
handle_socketpair(uint64_t domain, uint64_t ltype, uint64_t proto, uint64_t sv_ptr)
{
	if (sv_ptr == 0)
		return -L_EFAULT;
	int daf = 0;
	int err = linux_af_to_dfly((int)domain, &daf);
	if (err < 0)
		return err;
	uint64_t dtype = linux_socktype_to_dfly(ltype);
	return bsd_neg_to_linux(dfly_syscall4(DFLY_SYS_socketpair,
	    (uint64_t)daf, dtype, proto, sv_ptr));
}

static int64_t
handle_bind_connect(uint64_t dfly_sys, uint64_t fd, uint64_t addr_ptr,
    uint64_t addrlen)
{
	if (__atomic_load_n(&g_nl_count, __ATOMIC_ACQUIRE) > 0) {
		nl_lock();
		struct nl_entry *nl = nl_find_locked((int)fd);
		if (nl != NULL) {
			if (addr_ptr == 0) {
				nl_unlock();
				return -L_EFAULT;
			}
			if (addrlen < sizeof(struct linux_sockaddr_nl)) {
				nl_unlock();
				return -L_EINVAL;
			}
			struct linux_sockaddr_nl sa;
			k_memcpy(&sa, (const void *)(uintptr_t)addr_ptr, sizeof(sa));
			if (sa.nl_family != L_AF_NETLINK) {
				nl_unlock();
				return -L_EAFNOSUPPORT;
			}
			if (dfly_sys == DFLY_SYS_bind) {
				if (sa.nl_pid != 0)
					nl->pid = sa.nl_pid;
				else
					nl_alloc_pid_locked(nl);
				nl->groups = sa.nl_groups;
			}
			nl_unlock();
			return 0;
		}
		nl_unlock();
	}
	uint8_t dbuf[128];
	uint32_t dlen = 0;
	int64_t err = linux_sockaddr_to_dfly((const void *)(uintptr_t)addr_ptr,
	    (uint32_t)addrlen, dbuf, &dlen);
	if (err < 0)
		return err;
	return bsd_neg_to_linux(dfly_syscall3(dfly_sys, fd,
	    (uint64_t)(uintptr_t)dbuf, (uint64_t)dlen));
}

static int64_t
handle_accept4(uint64_t fd, uint64_t addr_ptr, uint64_t addrlen_ptr,
    uint64_t lflags)
{
	uint64_t dflags = 0;
	if (lflags & L_SOCK_NONBLOCK)
		dflags |= DFLY_SOCK_NONBLOCK;
	if (lflags & L_SOCK_CLOEXEC)
		dflags |= DFLY_SOCK_CLOEXEC;
	if (addr_ptr == 0) {
		int64_t r = dflags ?
		    dfly_syscall4(DFLY_SYS_accept4, fd, 0, 0, dflags) :
		    dfly_syscall3(DFLY_SYS_accept, fd, 0, 0);
		return bsd_neg_to_linux(r);
	}
	if (addrlen_ptr == 0)
		return -L_EFAULT;
	uint32_t guest_maxlen = *(const uint32_t *)(uintptr_t)addrlen_ptr;
	uint8_t dbuf[128];
	k_bzero(dbuf, sizeof(dbuf));
	int32_t dlen = (int32_t)sizeof(dbuf);
	int64_t r = dflags ?
	    dfly_syscall4(DFLY_SYS_accept4, fd, (uint64_t)(uintptr_t)dbuf,
	        (uint64_t)(uintptr_t)&dlen, dflags) :
	    dfly_syscall3(DFLY_SYS_accept, fd, (uint64_t)(uintptr_t)dbuf,
	        (uint64_t)(uintptr_t)&dlen);
	if (r < 0)
		return bsd_neg_to_linux(r);
	uint32_t out_len = 0;
	dfly_sockaddr_to_linux(dbuf, (uint32_t)dlen,
	    (void *)(uintptr_t)addr_ptr, guest_maxlen, &out_len);
	*(uint32_t *)(uintptr_t)addrlen_ptr = out_len;
	return r;
}

static int64_t
handle_sockname_peername(uint64_t dfly_sys, uint64_t fd, uint64_t addr_ptr,
    uint64_t addrlen_ptr)
{
	if (addr_ptr == 0 || addrlen_ptr == 0)
		return -L_EFAULT;
	if (__atomic_load_n(&g_nl_count, __ATOMIC_ACQUIRE) > 0) {
		nl_lock();
		struct nl_entry *nl = nl_find_locked((int)fd);
		if (nl != NULL) {
			struct linux_sockaddr_nl sa;
			k_bzero(&sa, sizeof(sa));
			sa.nl_family = L_AF_NETLINK;
			if (dfly_sys == DFLY_SYS_getsockname) {
				sa.nl_pid = nl_alloc_pid_locked(nl);
				sa.nl_groups = nl->groups;
			}
			uint32_t maxl = *(const uint32_t *)(uintptr_t)addrlen_ptr;
			uint32_t cpl = (maxl < sizeof(sa)) ? maxl : (uint32_t)sizeof(sa);
			if (cpl > 0)
				k_memcpy((void *)(uintptr_t)addr_ptr, &sa, cpl);
			*(uint32_t *)(uintptr_t)addrlen_ptr = (uint32_t)sizeof(sa);
			nl_unlock();
			return 0;
		}
		nl_unlock();
	}
	uint32_t guest_maxlen = *(const uint32_t *)(uintptr_t)addrlen_ptr;
	uint8_t dbuf[128];
	k_bzero(dbuf, sizeof(dbuf));
	int32_t dlen = (int32_t)sizeof(dbuf);
	int64_t r = dfly_syscall3(dfly_sys, fd, (uint64_t)(uintptr_t)dbuf,
	    (uint64_t)(uintptr_t)&dlen);
	if (r < 0)
		return bsd_neg_to_linux(r);
	uint32_t out_len = 0;
	dfly_sockaddr_to_linux(dbuf, (uint32_t)dlen,
	    (void *)(uintptr_t)addr_ptr, guest_maxlen, &out_len);
	*(uint32_t *)(uintptr_t)addrlen_ptr = out_len;
	return 0;
}

static int64_t
handle_sendto(uint64_t fd, uint64_t buf, uint64_t len, uint64_t lflags,
    uint64_t dest_ptr, uint64_t addrlen)
{
	if (__atomic_load_n(&g_nl_count, __ATOMIC_ACQUIRE) > 0) {
		nl_lock();
		struct nl_entry *nl = nl_find_locked((int)fd);
		if (nl != NULL) {
			if (buf == 0 && len > 0) {
				nl_unlock();
				return -L_EFAULT;
			}
			int64_t nr = nl_process_request_locked(nl,
			    (const uint8_t *)(uintptr_t)buf, (size_t)len);
			nl_unlock();
			return nr;
		}
		nl_unlock();
	}
	uint64_t dflags = linux_msgflags_to_dfly(lflags);
	if (dest_ptr == 0) {
		return bsd_neg_to_linux(dfly_syscall6(DFLY_SYS_sendto, fd,
		    buf, len, dflags, 0, 0));
	}
	uint8_t dbuf[128];
	uint32_t dlen = 0;
	int64_t err = linux_sockaddr_to_dfly((const void *)(uintptr_t)dest_ptr,
	    (uint32_t)addrlen, dbuf, &dlen);
	if (err < 0)
		return err;
	return bsd_neg_to_linux(dfly_syscall6(DFLY_SYS_sendto, fd, buf, len,
	    dflags, (uint64_t)(uintptr_t)dbuf, (uint64_t)dlen));
}

static int64_t
handle_recvfrom(uint64_t fd, uint64_t buf, uint64_t len, uint64_t lflags,
    uint64_t src_ptr, uint64_t addrlen_ptr)
{
	if (__atomic_load_n(&g_nl_count, __ATOMIC_ACQUIRE) > 0) {
		nl_lock();
		struct nl_entry *nl = nl_find_locked((int)fd);
		if (nl != NULL) {
			if (buf == 0 && len > 0) {
				nl_unlock();
				return -L_EFAULT;
			}
			if (src_ptr != 0 && addrlen_ptr == 0) {
				nl_unlock();
				return -L_EFAULT;
			}
			int64_t nr = nl_recv_locked(nl,
			    (uint8_t *)(uintptr_t)buf, (size_t)len, lflags,
			    (void *)(uintptr_t)src_ptr,
			    (uint32_t *)(uintptr_t)addrlen_ptr, NULL);
			nl_unlock();
			return nr;
		}
		nl_unlock();
	}
	uint64_t dflags = linux_msgflags_to_dfly(lflags);
	if (src_ptr == 0) {
		return bsd_neg_to_linux(dfly_syscall6(DFLY_SYS_recvfrom, fd,
		    buf, len, dflags, 0, 0));
	}
	if (addrlen_ptr == 0)
		return -L_EFAULT;
	uint32_t guest_maxlen = *(const uint32_t *)(uintptr_t)addrlen_ptr;
	uint8_t dbuf[128];
	k_bzero(dbuf, sizeof(dbuf));
	int32_t dlen = (int32_t)sizeof(dbuf);
	int64_t r = dfly_syscall6(DFLY_SYS_recvfrom, fd, buf, len, dflags,
	    (uint64_t)(uintptr_t)dbuf, (uint64_t)(uintptr_t)&dlen);
	if (r < 0)
		return bsd_neg_to_linux(r);
	uint32_t out_len = 0;
	dfly_sockaddr_to_linux(dbuf, (uint32_t)dlen,
	    (void *)(uintptr_t)src_ptr, guest_maxlen, &out_len);
	*(uint32_t *)(uintptr_t)addrlen_ptr = out_len;
	return r;
}

static int64_t
handle_setsockopt(uint64_t fd, uint64_t llevel, uint64_t lopt, uint64_t val,
    uint64_t optlen)
{
	if ((int)llevel == L_SOL_NETLINK &&
	    __atomic_load_n(&g_nl_count, __ATOMIC_ACQUIRE) > 0) {
		nl_lock();
		struct nl_entry *nl = nl_find_locked((int)fd);
		nl_unlock();
		if (nl != NULL)
			return 0;
	}
	if (((int)llevel == L_IPPROTO_IP && (int)lopt == L_IP_RECVERR) ||
	    ((int)llevel == L_IPPROTO_IPV6 && (int)lopt == L_IPV6_RECVERR))
		return 0;
	int dlevel = 0, dopt = 0;
	int err = linux_sockopt_to_dfly((int)llevel, (int)lopt, &dlevel, &dopt);
	if (err < 0)
		return err;
	return bsd_neg_to_linux(dfly_syscall5(DFLY_SYS_setsockopt, fd,
	    (uint64_t)dlevel, (uint64_t)dopt, val, optlen));
}

static int64_t
handle_getsockopt(uint64_t fd, uint64_t llevel, uint64_t lopt, uint64_t val,
    uint64_t optlen_ptr)
{
	int dlevel = 0, dopt = 0;
	int err = linux_sockopt_to_dfly((int)llevel, (int)lopt, &dlevel, &dopt);
	if (err < 0)
		return err;
	int64_t r = dfly_syscall5(DFLY_SYS_getsockopt, fd,
	    (uint64_t)dlevel, (uint64_t)dopt, val, optlen_ptr);
	if (r < 0)
		return bsd_neg_to_linux(r);
	if ((int)llevel == L_SOL_SOCKET && (int)lopt == L_SO_ERROR &&
	    val != 0 && optlen_ptr != 0 &&
	    *(const uint32_t *)(uintptr_t)optlen_ptr >= 4) {
		int berr = *(const int *)(uintptr_t)val;
		int lerr = (berr > 0) ? (int)(-bsd_neg_to_linux(-(int64_t)berr)) : 0;
		*(int *)(uintptr_t)val = lerr;
	}
	return r;
}

static int64_t
handle_sendmsg(uint64_t fd, uint64_t msg_ptr, uint64_t lflags)
{
	if (msg_ptr == 0)
		return -L_EFAULT;
	struct linux_msghdr lm;
	k_memcpy(&lm, (const void *)(uintptr_t)msg_ptr, sizeof(lm));
	if (lm.msg_iovlen > 1024)
		return -L_EINVAL;
	if (__atomic_load_n(&g_nl_count, __ATOMIC_ACQUIRE) > 0) {
		nl_lock();
		struct nl_entry *nl = nl_find_locked((int)fd);
		if (nl != NULL) {
			uint8_t reqbuf[2048];
			size_t total = 0;
			const struct linux_iovec *iov =
			    (const struct linux_iovec *)lm.msg_iov;
			for (uint64_t i = 0; i < lm.msg_iovlen; i++) {
				if (iov[i].iov_len == 0)
					continue;
				if (total + iov[i].iov_len > sizeof(reqbuf)) {
					nl_unlock();
					return -L_EINVAL;
				}
				k_memcpy(reqbuf + total, iov[i].iov_base,
				    (size_t)iov[i].iov_len);
				total += (size_t)iov[i].iov_len;
			}
			int64_t nr = nl_process_request_locked(nl, reqbuf, total);
			nl_unlock();
			return nr;
		}
		nl_unlock();
	}

	struct dfly_msghdr dm;
	k_bzero(&dm, sizeof(dm));
	uint8_t namebuf[128];
	if (lm.msg_name != NULL && lm.msg_namelen > 0) {
		uint32_t dlen = 0;
		int64_t err = linux_sockaddr_to_dfly(lm.msg_name,
		    lm.msg_namelen, namebuf, &dlen);
		if (err < 0)
			return err;
		dm.msg_name = namebuf;
		dm.msg_namelen = dlen;
	}
	dm.msg_iov = lm.msg_iov;
	dm.msg_iovlen = (int32_t)lm.msg_iovlen;

	uint8_t cbuf[1024];
	if (lm.msg_control != NULL && lm.msg_controllen > 0) {
		if (lm.msg_controllen > sizeof(cbuf))
			return -L_EINVAL;
		k_memcpy(cbuf, lm.msg_control, (size_t)lm.msg_controllen);
		size_t pos = 0;
		size_t tot = (size_t)lm.msg_controllen;
		while (pos + sizeof(struct linux_cmsghdr) <= tot) {
			struct linux_cmsghdr lc;
			k_memcpy(&lc, cbuf + pos, sizeof(lc));
			if (lc.cmsg_len < 16 || pos + lc.cmsg_len > tot)
				return -L_EINVAL;
			struct dfly_cmsghdr dc;
			dc.cmsg_len = (uint32_t)lc.cmsg_len;
			dc.cmsg_level = (lc.cmsg_level == L_SOL_SOCKET) ?
			    DFLY_SOL_SOCKET : lc.cmsg_level;
			dc.cmsg_type = lc.cmsg_type;
			k_bzero(cbuf + pos, 16);
			k_memcpy(cbuf + pos, &dc, sizeof(dc));
			pos += (size_t)((lc.cmsg_len + 7ULL) & ~7ULL);
		}
		dm.msg_control = cbuf;
		dm.msg_controllen = (uint32_t)lm.msg_controllen;
	}

	return bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_sendmsg, fd,
	    (uint64_t)(uintptr_t)&dm, linux_msgflags_to_dfly(lflags)));
}

static int64_t
handle_sendmmsg(uint64_t fd, uint64_t msgvec_ptr, uint64_t vlen,
    uint64_t lflags)
{
	if (vlen == 0)
		return 0;
	if (msgvec_ptr == 0)
		return -L_EFAULT;
	if (vlen > 1024)
		vlen = 1024;

	struct linux_mmsghdr *vec =
	    (struct linux_mmsghdr *)(uintptr_t)msgvec_ptr;
	uint64_t sent = 0;
	for (uint64_t i = 0; i < vlen; i++) {
		int64_t r = handle_sendmsg(fd,
		    (uint64_t)(uintptr_t)&vec[i].msg_hdr, lflags);
		if (r < 0)
			return (sent > 0) ? (int64_t)sent : r;
		vec[i].msg_len = (uint32_t)r;
		sent++;
	}
	return (int64_t)sent;
}

static int64_t
handle_recvmsg(uint64_t fd, uint64_t msg_ptr, uint64_t lflags)
{
	if (msg_ptr == 0)
		return -L_EFAULT;
	struct linux_msghdr lm;
	k_memcpy(&lm, (const void *)(uintptr_t)msg_ptr, sizeof(lm));
	if (lm.msg_iovlen > 1024)
		return -L_EINVAL;
	if (__atomic_load_n(&g_nl_count, __ATOMIC_ACQUIRE) > 0) {
		nl_lock();
		struct nl_entry *nl = nl_find_locked((int)fd);
		if (nl != NULL) {
			uint8_t *dst = NULL;
			size_t dst_len = 0;
			const struct linux_iovec *iov =
			    (const struct linux_iovec *)lm.msg_iov;
			if (lm.msg_iovlen == 1 && iov != NULL) {
				dst = (uint8_t *)iov[0].iov_base;
				dst_len = (size_t)iov[0].iov_len;
			} else if (lm.msg_iovlen > 1 && iov != NULL) {
				for (uint64_t i = 0; i < lm.msg_iovlen; i++)
					dst_len += (size_t)iov[i].iov_len;
			}
			int32_t mflags = 0;
			uint32_t namelen = lm.msg_namelen;
			int64_t nr;
			if (lm.msg_iovlen <= 1) {
				nr = nl_recv_locked(nl, dst, dst_len, lflags,
				    lm.msg_name,
				    lm.msg_name != NULL ? &namelen : NULL,
				    &mflags);
			} else {
				uint8_t tmp[8192];
				size_t cap = (dst_len < sizeof(tmp)) ? dst_len : sizeof(tmp);
				nr = nl_recv_locked(nl, tmp, cap, lflags,
				    lm.msg_name,
				    lm.msg_name != NULL ? &namelen : NULL,
				    &mflags);
				if (nr > 0) {
					size_t rem = (size_t)nr;
					if (rem > cap)
						rem = cap;
					size_t off = 0;
					for (uint64_t i = 0; i < lm.msg_iovlen && rem > 0; i++) {
						size_t c = (size_t)iov[i].iov_len;
						if (c > rem)
							c = rem;
						if (c > 0)
							k_memcpy(iov[i].iov_base, tmp + off, c);
						off += c;
						rem -= c;
					}
				}
			}
			nl_unlock();
			if (nr < 0)
				return nr;
			if (lm.msg_name != NULL)
				lm.msg_namelen = namelen;
			lm.msg_controllen = 0;
			lm.msg_flags = mflags;
			k_memcpy((void *)(uintptr_t)msg_ptr, &lm, sizeof(lm));
			return nr;
		}
		nl_unlock();
	}

	struct dfly_msghdr dm;
	k_bzero(&dm, sizeof(dm));
	uint8_t namebuf[128];
	uint32_t guest_namelen = lm.msg_namelen;
	if (lm.msg_name != NULL && lm.msg_namelen > 0) {
		k_bzero(namebuf, sizeof(namebuf));
		dm.msg_name = namebuf;
		dm.msg_namelen = sizeof(namebuf);
	}
	dm.msg_iov = lm.msg_iov;
	dm.msg_iovlen = (int32_t)lm.msg_iovlen;

	uint8_t cbuf[1024];
	uint64_t guest_ctrllen = lm.msg_controllen;
	if (lm.msg_control != NULL && lm.msg_controllen > 0) {
		k_bzero(cbuf, sizeof(cbuf));
		dm.msg_control = cbuf;
		dm.msg_controllen = (guest_ctrllen > sizeof(cbuf)) ?
		    (uint32_t)sizeof(cbuf) : (uint32_t)guest_ctrllen;
	}

	int64_t r = dfly_syscall3(DFLY_SYS_recvmsg, fd,
	    (uint64_t)(uintptr_t)&dm, linux_msgflags_to_dfly(lflags));
	if (r < 0)
		return bsd_neg_to_linux(r);

	if (lm.msg_name != NULL && guest_namelen > 0) {
		uint32_t out_len = 0;
		dfly_sockaddr_to_linux(namebuf, dm.msg_namelen,
		    lm.msg_name, guest_namelen, &out_len);
		lm.msg_namelen = out_len;
	}
	if (lm.msg_control != NULL) {
		size_t tot = (size_t)dm.msg_controllen;
		size_t pos = 0;
		while (pos + 16 <= tot) {
			struct dfly_cmsghdr dc;
			k_memcpy(&dc, cbuf + pos, sizeof(dc));
			if (dc.cmsg_len < 16 || pos + dc.cmsg_len > tot)
				break;
			struct linux_cmsghdr lc;
			lc.cmsg_len = (uint64_t)dc.cmsg_len;
			lc.cmsg_level = (dc.cmsg_level == DFLY_SOL_SOCKET) ?
			    L_SOL_SOCKET : dc.cmsg_level;
			lc.cmsg_type = dc.cmsg_type;
			k_memcpy(cbuf + pos, &lc, sizeof(lc));
			pos += (size_t)((dc.cmsg_len + 7U) & ~7U);
		}
		size_t out_tot = (pos > tot) ? pos : tot;
		if (out_tot > guest_ctrllen)
			out_tot = (size_t)guest_ctrllen;
		if (out_tot > sizeof(cbuf))
			out_tot = sizeof(cbuf);
		if (out_tot > 0)
			k_memcpy(lm.msg_control, cbuf, out_tot);
		lm.msg_controllen = (uint64_t)out_tot;
	} else {
		lm.msg_controllen = 0;
	}
	lm.msg_flags = (int32_t)dfly_msgflags_to_linux((uint32_t)dm.msg_flags);
	k_memcpy((void *)(uintptr_t)msg_ptr, &lm, sizeof(lm));
	return r;
}


static struct linux_sigaction g_sigactions[65];

static inline uint8_t gs_read_u8_8(void)
{
	uint8_t v;
	__asm__ __volatile__("movb %%gs:8, %0" : "=q"(v));
	return v;
}

static inline void gs_write_u8_8(uint8_t v)
{
	__asm__ __volatile__("movb %0, %%gs:8" : : "q"(v) : "memory");
}

static inline uint64_t gs_read_u64(uint32_t off)
{
	uint64_t v = 0;
	if (off == 40)
		__asm__ __volatile__("movq %%gs:40, %0" : "=r"(v));
	else if (off == 48)
		__asm__ __volatile__("movq %%gs:48, %0" : "=r"(v));
	else if (off == 56)
		__asm__ __volatile__("movq %%gs:56, %0" : "=r"(v));
	return v;
}

static inline void gs_write_u64(uint32_t off, uint64_t v)
{
	if (off == 40)
		__asm__ __volatile__("movq %0, %%gs:40" : : "r"(v) : "memory");
	else if (off == 48)
		__asm__ __volatile__("movq %0, %%gs:48" : : "r"(v) : "memory");
	else if (off == 56)
		__asm__ __volatile__("movq %0, %%gs:56" : : "r"(v) : "memory");
}

static inline int32_t gs_read_i32_64(void)
{
	int32_t v;
	__asm__ __volatile__("movl %%gs:64, %0" : "=r"(v));
	return v;
}

static inline void gs_write_i32_64(int32_t v)
{
	__asm__ __volatile__("movl %0, %%gs:64" : : "r"(v) : "memory");
}

static inline void gs_or_pending(uint64_t bit)
{
	__asm__ __volatile__("lock orq %0, %%gs:40" : : "r"(bit) : "cc", "memory");
}

static inline uint64_t gs_xchg_pending(uint64_t val)
{
	__asm__ __volatile__("xchgq %0, %%gs:40" : "+r"(val) : : "memory");
	return val;
}

static void
linux_sigset_to_dfly(uint64_t lmask, struct dfly_sigset *dmask)
{
	k_bzero(dmask, sizeof(*dmask));
	for (int lsig = 1; lsig <= 31; lsig++) {
		if (lmask & (1ULL << (lsig - 1))) {
			int dsig = linux_sig_to_dfly(lsig);
			if (dsig >= 1 && dsig <= 31)
				dmask->bits[0] |= (1U << (dsig - 1));
		}
	}
}

static uint64_t
dfly_sigset_to_linux(const struct dfly_sigset *dmask)
{
	uint64_t lmask = 0;
	for (int dsig = 1; dsig <= 31; dsig++) {
		if (dmask->bits[0] & (1U << (dsig - 1))) {
			int lsig = dfly_sig_to_linux(dsig);
			if (lsig >= 1 && lsig <= 64)
				lmask |= (1ULL << (lsig - 1));
		}
	}
	return lmask;
}

static uint64_t
choose_guest_sigstack(uint64_t cur_rsp, const struct linux_sigaction *act)
{
	uint64_t ss_sp = gs_read_u64(48);
	uint64_t ss_sz = gs_read_u64(56);
	int32_t ss_fl = gs_read_i32_64();
	if ((act->sa_flags & L_SA_ONSTACK) && !(ss_fl & L_SS_DISABLE) && ss_sz > 0) {
		if (cur_rsp < ss_sp || cur_rsp >= ss_sp + ss_sz)
			return ss_sp + ss_sz;
	}
	return cur_rsp - 128ULL;
}

static void
fill_linux_siginfo(int lsig, const struct dfly_siginfo *dsi, struct linux_siginfo *lsi)
{
	k_bzero(lsi, sizeof(*lsi));
	lsi->si_signo = lsig;
	if (dsi != NULL) {
		lsi->si_errno = dsi->si_errno;
		lsi->si_code = dsi->si_code;
		if (lsig == 4 || lsig == 5 || lsig == 7 || lsig == 8 || lsig == 11) {
			uint64_t addr = (uint64_t)(uintptr_t)dsi->si_addr;
			k_memcpy(lsi->data, &addr, 8);
		} else {
			k_memcpy(lsi->data, &dsi->si_pid, 4);
			k_memcpy(lsi->data + 4, &dsi->si_uid, 4);
		}
	}
}

static void
sud_signal_trampoline(int dsig, struct dfly_siginfo *dsi, struct dfly_ucontext *duc)
{
	int lsig = dfly_sig_to_linux(dsig);
	if (lsig < 1 || lsig > 64)
		return;

	struct linux_sigaction act;
	k_memcpy(&act, &g_sigactions[lsig], sizeof(act));
	if (act.sa_handler <= 1ULL)
		return;

	uint8_t in_tr = gs_read_u8_8();
	if (in_tr != 0 ||
	    (g_excl_hi > g_excl_lo && duc->mc_rip >= g_excl_lo && duc->mc_rip < g_excl_hi)) {
		if (g_trace_syscalls) {
			struct fmt_buf fb;
			fb.len = 0;
			fb_str(&fb, "[sud-sig] tramp dsig=");
			fb_i64(&fb, dsig);
			fb_str(&fb, " lsig=");
			fb_i64(&fb, lsig);
			fb_str(&fb, " in_tr=1 rip=");
			fb_hex(&fb, duc->mc_rip);
			fb_str(&fb, " rsp=");
			fb_hex(&fb, duc->mc_rsp);
			fb_str(&fb, " -> h=");
			fb_hex(&fb, act.sa_handler);
			fb_str(&fb, " f=0\n");
			fb_flush(2, &fb);
		}
		gs_or_pending(1ULL << (lsig - 1));
		return;
	}

	if (act.sa_flags & L_SA_RESETHAND)
		g_sigactions[lsig].sa_handler = 0;

	uint64_t top = choose_guest_sigstack(duc->mc_rsp, &act);
	uint64_t faddr = (top - sizeof(struct linux_rt_sigframe)) & ~15ULL;
	faddr -= 8ULL;
	struct linux_rt_sigframe *frame = (struct linux_rt_sigframe *)(uintptr_t)faddr;
	k_bzero(frame, sizeof(*frame));

	frame->pretcode = act.sa_restorer;
	fill_linux_siginfo(lsig, dsi, &frame->info);

	frame->uc.uc_flags = 0;
	frame->uc.uc_link = 0;
	frame->uc.uc_stack.ss_sp = gs_read_u64(48);
	frame->uc.uc_stack.ss_size = gs_read_u64(56);
	frame->uc.uc_stack.ss_flags = gs_read_i32_64();
	frame->uc.uc_sigmask = dfly_sigset_to_linux(&duc->uc_sigmask);

	struct linux_sigcontext *sc = &frame->uc.uc_mcontext;
	sc->r8 = duc->mc_r8;   sc->r9 = duc->mc_r9;
	sc->r10 = duc->mc_r10; sc->r11 = duc->mc_r11;
	sc->r12 = duc->mc_r12; sc->r13 = duc->mc_r13;
	sc->r14 = duc->mc_r14; sc->r15 = duc->mc_r15;
	sc->rdi = duc->mc_rdi; sc->rsi = duc->mc_rsi;
	sc->rbp = duc->mc_rbp; sc->rbx = duc->mc_rbx;
	sc->rdx = duc->mc_rdx; sc->rax = duc->mc_rax;
	sc->rcx = duc->mc_rcx; sc->rsp = duc->mc_rsp;
	sc->rip = duc->mc_rip; sc->eflags = duc->mc_rflags;
	sc->cs = (uint16_t)duc->mc_cs;
	sc->ss = (uint16_t)duc->mc_ss;
	sc->err = duc->mc_err;
	sc->trapno = duc->mc_trapno;
	sc->cr2 = duc->mc_addr;
	sc->oldmask = frame->uc.uc_sigmask;
	sc->fpstate = (uint64_t)(uintptr_t)frame->fpstate;

	frame->magic = MAGIC_SUD_DUC;
	k_memcpy(&frame->orig_duc, duc, sizeof(*duc));

	if (g_trace_syscalls) {
		struct fmt_buf fb;
		fb.len = 0;
		fb_str(&fb, "[sud-sig] tramp dsig=");
		fb_i64(&fb, dsig);
		fb_str(&fb, " lsig=");
		fb_i64(&fb, lsig);
		fb_str(&fb, " in_tr=0 rip=");
		fb_hex(&fb, duc->mc_rip);
		fb_str(&fb, " rsp=");
		fb_hex(&fb, duc->mc_rsp);
		fb_str(&fb, " -> h=");
		fb_hex(&fb, act.sa_handler);
		fb_str(&fb, " f=");
		fb_hex(&fb, faddr);
		fb_ch(&fb, '\n');
		fb_flush(2, &fb);
	}

	duc->mc_rip = act.sa_handler;
	duc->mc_rsp = faddr;
	duc->mc_rdi = (uint64_t)lsig;
	duc->mc_rsi = (uint64_t)(uintptr_t)&frame->info;
	duc->mc_rdx = (uint64_t)(uintptr_t)&frame->uc;

	struct dfly_sigset addm;
	uint64_t block_l = act.sa_mask;
	if (!(act.sa_flags & L_SA_NODEFER) && lsig <= 64)
		block_l |= (1ULL << (lsig - 1));
	linux_sigset_to_dfly(block_l, &addm);
	duc->uc_sigmask.bits[0] |= addm.bits[0];
}

static void
deliver_deferred_signal(struct sud_uframe *uf)
{
	uint64_t pend = gs_xchg_pending(0);
	if (pend == 0)
		return;
	int lsig = 1;
	while (lsig <= 64 && !(pend & (1ULL << (lsig - 1))))
		lsig++;
	if (lsig > 64)
		return;
	uint64_t rem = pend & ~(1ULL << (lsig - 1));
	if (rem != 0)
		gs_or_pending(rem);

	struct linux_sigaction act;
	k_memcpy(&act, &g_sigactions[lsig], sizeof(act));
	if (act.sa_handler <= 1ULL)
		return;
	if (act.sa_flags & L_SA_RESETHAND)
		g_sigactions[lsig].sa_handler = 0;

	struct dfly_sigset curmask, newmask;
	k_bzero(&curmask, sizeof(curmask));
	dfly_syscall3(DFLY_SYS_sigprocmask, DFLY_SIG_BLOCK, 0,
	    (uint64_t)(uintptr_t)&curmask);

	uint64_t block_l = act.sa_mask;
	if (!(act.sa_flags & L_SA_NODEFER))
		block_l |= (1ULL << (lsig - 1));
	linux_sigset_to_dfly(block_l, &newmask);
	dfly_syscall3(DFLY_SYS_sigprocmask, DFLY_SIG_BLOCK,
	    (uint64_t)(uintptr_t)&newmask, 0);

	uint64_t top = choose_guest_sigstack(uf->rsp, &act);
	uint64_t faddr = (top - sizeof(struct linux_rt_sigframe)) & ~15ULL;
	faddr -= 8ULL;
	struct linux_rt_sigframe *frame = (struct linux_rt_sigframe *)(uintptr_t)faddr;
	k_bzero(frame, sizeof(*frame));

	frame->pretcode = act.sa_restorer;
	fill_linux_siginfo(lsig, NULL, &frame->info);
	frame->uc.uc_stack.ss_sp = gs_read_u64(48);
	frame->uc.uc_stack.ss_size = gs_read_u64(56);
	frame->uc.uc_stack.ss_flags = gs_read_i32_64();
	frame->uc.uc_sigmask = dfly_sigset_to_linux(&curmask);

	struct linux_sigcontext *sc = &frame->uc.uc_mcontext;
	sc->r8 = uf->r8;   sc->r9 = uf->r9;
	sc->r10 = uf->r10; sc->r12 = uf->r12;
	sc->r13 = uf->r13; sc->r14 = uf->r14; sc->r15 = uf->r15;
	sc->rdi = uf->rdi; sc->rsi = uf->rsi;
	sc->rbp = uf->rbp; sc->rbx = uf->rbx;
	sc->rdx = uf->rdx; sc->rax = uf->rax;
	sc->rsp = uf->rsp; sc->rip = uf->rip;
	sc->eflags = uf->rflags;
	sc->oldmask = frame->uc.uc_sigmask;
	sc->fpstate = (uint64_t)(uintptr_t)frame->fpstate;

	frame->magic = MAGIC_SUD_UF;
	k_memcpy(&frame->orig_uf, uf, sizeof(*uf));

	if (g_trace_syscalls) {
		struct fmt_buf fb;
		fb.len = 0;
		fb_str(&fb, "[sud-sig] defer lsig=");
		fb_i64(&fb, lsig);
		fb_str(&fb, " rip=");
		fb_hex(&fb, uf->rip);
		fb_str(&fb, " rsp=");
		fb_hex(&fb, uf->rsp);
		fb_str(&fb, " -> h=");
		fb_hex(&fb, act.sa_handler);
		fb_str(&fb, " f=");
		fb_hex(&fb, faddr);
		fb_ch(&fb, '\n');
		fb_flush(2, &fb);
	}

	uf->rip = act.sa_handler;
	uf->rsp = faddr;
	uf->rdi = (uint64_t)lsig;
	uf->rsi = (uint64_t)(uintptr_t)&frame->info;
	uf->rdx = (uint64_t)(uintptr_t)&frame->uc;
}

static int64_t
handle_rt_sigaction(uint64_t lsig, uint64_t act_ptr, uint64_t oldact_ptr,
    uint64_t sigsetsize)
{
	if (sigsetsize != 8)
		return -L_EINVAL;
	if (lsig < 1 || lsig > 64)
		return -L_EINVAL;
	if ((lsig == 9 || lsig == 19) && act_ptr != 0)
		return -L_EINVAL;

	if (oldact_ptr != 0) {
		k_memcpy((void *)(uintptr_t)oldact_ptr,
		    &g_sigactions[lsig], sizeof(struct linux_sigaction));
	}
	if (act_ptr != 0) {
		struct linux_sigaction lact;
		k_memcpy(&lact, (const void *)(uintptr_t)act_ptr, sizeof(lact));
		k_memcpy(&g_sigactions[lsig], &lact, sizeof(lact));

		if (lsig <= 31) {
			int dsig = linux_sig_to_dfly((int)lsig);
			if (dsig >= 1 && dsig <= 31 && dsig != 9 && dsig != 17) {
				struct dfly_sigaction dact;
				k_bzero(&dact, sizeof(dact));
				if (lact.sa_handler <= 1ULL) {
					dact.d_handler = (void *)(uintptr_t)lact.sa_handler;
				} else {
					dact.d_handler = (void *)(uintptr_t)sud_signal_trampoline;
					dact.sa_flags = DFLY_SA_SIGINFO | DFLY_SA_ONSTACK;
				}
				if (lact.sa_flags & L_SA_RESTART)
					dact.sa_flags |= DFLY_SA_RESTART;
				if (lact.sa_flags & L_SA_RESETHAND)
					dact.sa_flags |= DFLY_SA_RESETHAND;
				if (lact.sa_flags & L_SA_NODEFER)
					dact.sa_flags |= DFLY_SA_NODEFER;
				if (lact.sa_flags & L_SA_NOCLDSTOP)
					dact.sa_flags |= DFLY_SA_NOCLDSTOP;
				if (lact.sa_flags & L_SA_NOCLDWAIT)
					dact.sa_flags |= DFLY_SA_NOCLDWAIT;
				linux_sigset_to_dfly(lact.sa_mask, &dact.sa_mask);
				dfly_syscall3(DFLY_SYS_sigaction, (uint64_t)dsig,
				    (uint64_t)(uintptr_t)&dact, 0);
			}
		}
	}
	return 0;
}

static int64_t
handle_rt_sigprocmask(uint64_t lhow, uint64_t set_ptr, uint64_t oldset_ptr,
    uint64_t sigsetsize)
{
	if (sigsetsize != 8)
		return -L_EINVAL;
	int dhow = DFLY_SIG_BLOCK;
	if (lhow == L_SIG_BLOCK) dhow = DFLY_SIG_BLOCK;
	else if (lhow == L_SIG_UNBLOCK) dhow = DFLY_SIG_UNBLOCK;
	else if (lhow == L_SIG_SETMASK) dhow = DFLY_SIG_SETMASK;
	else if (set_ptr != 0) return -L_EINVAL;

	struct dfly_sigset dset, dold;
	struct dfly_sigset *dset_p = NULL;
	struct dfly_sigset *dold_p = (oldset_ptr != 0) ? &dold : NULL;
	if (set_ptr != 0) {
		uint64_t lmask = 0;
		k_memcpy(&lmask, (const void *)(uintptr_t)set_ptr, 8);
		linux_sigset_to_dfly(lmask, &dset);
		dset_p = &dset;
	}
	int64_t r = dfly_syscall3(DFLY_SYS_sigprocmask, (uint64_t)dhow,
	    (uint64_t)(uintptr_t)dset_p, (uint64_t)(uintptr_t)dold_p);
	if (r < 0)
		return bsd_neg_to_linux(r);
	if (oldset_ptr != 0) {
		uint64_t lold = dfly_sigset_to_linux(&dold);
		k_memcpy((void *)(uintptr_t)oldset_ptr, &lold, 8);
	}
	return 0;
}

static int64_t
handle_sigaltstack(struct sud_uframe *uf, uint64_t ss_ptr, uint64_t oss_ptr)
{
	if (oss_ptr != 0) {
		struct linux_stack_t oss;
		k_bzero(&oss, sizeof(oss));
		oss.ss_sp = gs_read_u64(48);
		oss.ss_size = gs_read_u64(56);
		oss.ss_flags = gs_read_i32_64();
		if (!(oss.ss_flags & L_SS_DISABLE) && oss.ss_size > 0 &&
		    uf->rsp >= oss.ss_sp && uf->rsp < oss.ss_sp + oss.ss_size)
			oss.ss_flags |= L_SS_ONSTACK;
		k_memcpy((void *)(uintptr_t)oss_ptr, &oss, sizeof(oss));
	}
	if (ss_ptr != 0) {
		struct linux_stack_t nss;
		k_memcpy(&nss, (const void *)(uintptr_t)ss_ptr, sizeof(nss));
		if (nss.ss_flags & L_SS_DISABLE) {
			gs_write_u64(48, 0);
			gs_write_u64(56, 0);
			gs_write_i32_64(L_SS_DISABLE);
		} else {
			if (nss.ss_size < 2048)
				return -L_ENOMEM;
			gs_write_u64(48, nss.ss_sp);
			gs_write_u64(56, nss.ss_size);
			gs_write_i32_64(0);
		}
	}
	return 0;
}

static int64_t
handle_rt_sigreturn(struct sud_uframe *uf, int *skip_rax_write)
{
	const struct linux_rt_sigframe *frame =
	    (const struct linux_rt_sigframe *)(uintptr_t)(uf->rsp - 8ULL);
	if (g_trace_syscalls) {
		struct fmt_buf fb;
		fb.len = 0;
		fb_str(&fb, "[sud-sig] sigret magic=");
		fb_hex(&fb, frame->magic);
		fb_str(&fb, " sc_rip=");
		fb_hex(&fb, frame->uc.uc_mcontext.rip);
		fb_str(&fb, " sc_rsp=");
		fb_hex(&fb, frame->uc.uc_mcontext.rsp);
		fb_ch(&fb, '\n');
		fb_flush(2, &fb);
	}
	if (frame->magic == MAGIC_SUD_DUC) {
		struct dfly_ucontext duc;
		k_memcpy(&duc, &frame->orig_duc, sizeof(duc));
		const struct linux_sigcontext *sc = &frame->uc.uc_mcontext;
		duc.mc_r8  = sc->r8;  duc.mc_r9  = sc->r9;
		duc.mc_r10 = sc->r10; duc.mc_r11 = sc->r11;
		duc.mc_r12 = sc->r12; duc.mc_r13 = sc->r13;
		duc.mc_r14 = sc->r14; duc.mc_r15 = sc->r15;
		duc.mc_rdi = sc->rdi; duc.mc_rsi = sc->rsi;
		duc.mc_rbp = sc->rbp; duc.mc_rbx = sc->rbx;
		duc.mc_rdx = sc->rdx; duc.mc_rax = sc->rax;
		duc.mc_rcx = sc->rcx; duc.mc_rsp = sc->rsp;
		duc.mc_rip = sc->rip;
		duc.mc_rflags = (duc.mc_rflags & ~0xdd5ULL) | (sc->eflags & 0xdd5ULL);
		linux_sigset_to_dfly(frame->uc.uc_sigmask, &duc.uc_sigmask);
		struct dfly_sigset allmask, savemask;
		k_bzero(&allmask, sizeof(allmask));
		k_bzero(&savemask, sizeof(savemask));
		allmask.bits[0] = 0xffffffffU;
		dfly_syscall3(DFLY_SYS_sigprocmask, DFLY_SIG_SETMASK,
		    (uint64_t)(uintptr_t)&allmask,
		    (uint64_t)(uintptr_t)&savemask);
		gs_write_u8_8(0);
		int64_t sr = dfly_syscall1(DFLY_SYS_sigreturn, (uint64_t)(uintptr_t)&duc);
		gs_write_u8_8(1);
		dfly_syscall3(DFLY_SYS_sigprocmask, DFLY_SIG_SETMASK,
		    (uint64_t)(uintptr_t)&savemask, 0);
		if (g_trace_syscalls) {
			struct fmt_buf fb;
			fb.len = 0;
			fb_str(&fb, "[sud-sig] sigret DFLY_SYS_sigreturn failed sr=");
			fb_i64(&fb, sr);
			fb_ch(&fb, '\n');
			fb_flush(2, &fb);
		}
		return bsd_neg_to_linux(sr);
	} else if (frame->magic == MAGIC_SUD_UF) {
		const struct linux_sigcontext *sc = &frame->uc.uc_mcontext;
		uf->r8  = sc->r8;  uf->r9  = sc->r9;
		uf->r10 = sc->r10; uf->r12 = sc->r12;
		uf->r13 = sc->r13; uf->r14 = sc->r14; uf->r15 = sc->r15;
		uf->rdi = sc->rdi; uf->rsi = sc->rsi;
		uf->rbp = sc->rbp; uf->rbx = sc->rbx;
		uf->rdx = sc->rdx; uf->rax = sc->rax;
		uf->rsp = sc->rsp; uf->rip = sc->rip;
		uf->rflags = (uf->rflags & ~0xdd5ULL) | (sc->eflags & 0xdd5ULL);
		struct dfly_sigset dmask;
		linux_sigset_to_dfly(frame->uc.uc_sigmask, &dmask);
		dfly_syscall3(DFLY_SYS_sigprocmask, DFLY_SIG_SETMASK,
		    (uint64_t)(uintptr_t)&dmask, 0);
		*skip_rax_write = 1;
		return 0;
	}
	return -L_EINVAL;
}

struct linux_pselect6_sig {
	uint64_t	ss_ptr;
	uint64_t	ss_len;
};

static int64_t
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

static int64_t
handle_copy_file_range(int64_t fd_in, uint64_t off_in_ptr, int64_t fd_out,
    uint64_t off_out_ptr, uint64_t len, uint64_t flags)
{
	if (flags != 0)
		return -L_EINVAL;
	if (len == 0)
		return 0;

	int64_t *off_in = (int64_t *)(uintptr_t)off_in_ptr;
	int64_t *off_out = (int64_t *)(uintptr_t)off_out_ptr;
	if ((off_in != NULL && *off_in < 0) ||
	    (off_out != NULL && *off_out < 0))
		return -L_EINVAL;

	uint8_t buf[4096];
	uint64_t total = 0;
	while (total < len) {
		size_t chunk = (len - total > sizeof(buf)) ?
		    sizeof(buf) : (size_t)(len - total);
		int64_t nr;
		if (off_in != NULL) {
			nr = dfly_syscall5(DFLY_SYS_extpread, (uint64_t)fd_in,
			    (uint64_t)(uintptr_t)buf, chunk, 0,
			    (uint64_t)*off_in);
		} else {
			nr = dfly_syscall3(DFLY_SYS_read, (uint64_t)fd_in,
			    (uint64_t)(uintptr_t)buf, chunk);
		}
		if (nr < 0)
			return (total > 0) ? (int64_t)total : bsd_neg_to_linux(nr);
		if (nr == 0)
			break;

		int64_t written = 0;
		while (written < nr) {
			int64_t nw;
			if (off_out != NULL) {
				nw = dfly_syscall5(DFLY_SYS_extpwrite,
				    (uint64_t)fd_out,
				    (uint64_t)(uintptr_t)(buf + written),
				    (uint64_t)(nr - written), 0,
				    (uint64_t)(*off_out + written));
			} else {
				nw = dfly_syscall3(DFLY_SYS_write,
				    (uint64_t)fd_out,
				    (uint64_t)(uintptr_t)(buf + written),
				    (uint64_t)(nr - written));
			}
			if (nw <= 0) {
				if (off_in != NULL)
					*off_in += written;
				if (off_out != NULL)
					*off_out += written;
				total += (uint64_t)written;
				if (total > 0)
					return (int64_t)total;
				return (nw < 0) ? bsd_neg_to_linux(nw) : 0;
			}
			written += nw;
		}
		if (off_in != NULL)
			*off_in += written;
		if (off_out != NULL)
			*off_out += written;
		total += (uint64_t)written;
	}
	return (int64_t)total;
}

static int64_t
handle_close_range(uint32_t first, uint32_t last, uint32_t flags)
{
	if (first > last)
		return -L_EINVAL;
	if (flags & ~(L_CLOSE_RANGE_UNSHARE | L_CLOSE_RANGE_CLOEXEC))
		return -L_EINVAL;
	if (flags & L_CLOSE_RANGE_UNSHARE)
		return -L_ENOSYS;
	if (flags == 0 && last >= 0x7fffffffU)
		return bsd_neg_to_linux(dfly_syscall1(DFLY_SYS_closefrom,
		    (uint64_t)first));
	if (last - first > 4096U)
		return -L_ENOSYS;
	if (flags == 0) {
		for (uint32_t fd = first; ; fd++) {
			dfly_syscall1(DFLY_SYS_close, (uint64_t)fd);
			if (fd == last)
				break;
		}
		return 0;
	}
	for (uint32_t fd = first; ; fd++) {
		dfly_syscall3(DFLY_SYS_fcntl, (uint64_t)fd, DFLY_F_SETFD, 1);
		if (fd == last)
			break;
	}
	return 0;
}

void
sud_handle_syscall(struct sud_uframe *uf)
{
	uint64_t nr = uf->rax;
	int64_t ret = -L_ENOSYS;
	int unimpl = 0;
	int skip_rax_write = 0;

	switch (nr) {
	case L_SYS_read:
		ret = handle_read(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_write:
		ret = handle_write(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_open:
		ret = handle_open(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_close:
		ret = handle_close(uf->rdi);
		break;
	case L_SYS_stat: {
		const char *sp = (const char *)(uintptr_t)uf->rdi;
		char rbuf[512];
		if (sp != NULL && sp[0] == '/')
			sp = resolve_linux_path(sp, rbuf, sizeof(rbuf), 0);
		ret = handle_stat_common(DFLY_SYS_stat,
		    (uint64_t)(uintptr_t)sp, 0, uf->rsi, 0, 0);
		break;
	}
	case L_SYS_fstat:
		ret = handle_stat_common(DFLY_SYS_fstat, uf->rdi, 0, uf->rsi,
		    0, 0);
		break;
	case L_SYS_lstat: {
		const char *sp = (const char *)(uintptr_t)uf->rdi;
		char rbuf[512];
		if (sp != NULL && sp[0] == '/')
			sp = resolve_linux_path(sp, rbuf, sizeof(rbuf), 1);
		ret = handle_stat_common(DFLY_SYS_lstat,
		    (uint64_t)(uintptr_t)sp, 0, uf->rsi, 0, 0);
		break;
	}
	case L_SYS_poll:
		ret = handle_poll(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_lseek:
		ret = bsd_neg_to_linux(dfly_syscall4(DFLY_SYS_lseek,
		    uf->rdi, 0, uf->rsi, uf->rdx));
		break;
	case L_SYS_mmap:
		ret = handle_mmap(uf->rdi, uf->rsi, uf->rdx, uf->r10,
		    (int64_t)uf->r8, uf->r9);
		break;
	case L_SYS_mprotect:
		ret = bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_mprotect, uf->rdi, uf->rsi, uf->rdx));
		break;
	case L_SYS_munmap:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_munmap, uf->rdi, uf->rsi));
		break;
	case L_SYS_brk:
		ret = handle_brk(uf->rdi);
		break;
	case L_SYS_rt_sigaction:
		ret = handle_rt_sigaction(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_rt_sigprocmask:
		ret = handle_rt_sigprocmask(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_rt_sigreturn:
		ret = handle_rt_sigreturn(uf, &skip_rax_write);
		break;
	case L_SYS_ioctl:
		ret = handle_ioctl(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_pread64:
		ret = bsd_neg_to_linux(dfly_syscall5(DFLY_SYS_extpread,
		    uf->rdi, uf->rsi, uf->rdx, 0, uf->r10));
		break;
	case L_SYS_pwrite64:
		ret = bsd_neg_to_linux(dfly_syscall5(DFLY_SYS_extpwrite,
		    uf->rdi, uf->rsi, uf->rdx, 0, uf->r10));
		break;
	case L_SYS_readv:
		ret = bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_readv, uf->rdi, uf->rsi, uf->rdx));
		break;
	case L_SYS_writev:
		ret = bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_writev, uf->rdi, uf->rsi, uf->rdx));
		break;
	case L_SYS_access: {
		const char *ap = (const char *)(uintptr_t)uf->rdi;
		char rbuf[512];
		if (ap != NULL && ap[0] == '/')
			ap = resolve_linux_path(ap, rbuf, sizeof(rbuf), 0);
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_access, (uint64_t)(uintptr_t)ap,
		    uf->rsi));
		break;
	}
	case L_SYS_pipe: {
		if (uf->rdi == 0) {
			ret = -L_EFAULT;
		} else {
			int fds[2];
			int64_t r = dfly_pipe2(fds, 0);
			if (r == 0) {
				k_memcpy((void *)(uintptr_t)uf->rdi, fds,
				    sizeof(fds));
				ret = 0;
			} else {
				ret = bsd_neg_to_linux(r);
			}
		}
		break;
	}
	case L_SYS_select:
		ret = bsd_neg_to_linux(dfly_syscall5(DFLY_SYS_select,
		    uf->rdi, uf->rsi, uf->rdx, uf->r10, uf->r8));
		break;
	case L_SYS_sched_yield:
		ret = bsd_neg_to_linux(dfly_syscall0(DFLY_SYS_sched_yield));
		break;
	case L_SYS_mremap: {
		uint64_t old_addr = uf->rdi;
		uint64_t old_size = uf->rsi;
		uint64_t new_size = uf->rdx;
		uint64_t flags = uf->r10;
		if ((old_addr & 4095ULL) != 0 || new_size == 0 ||
		    (flags & ~(L_MREMAP_MAYMOVE | L_MREMAP_FIXED |
		    L_MREMAP_DONTUNMAP)) != 0) {
			ret = -L_EINVAL;
			break;
		}
		if (!(flags & L_MREMAP_FIXED) && new_size <= old_size) {
			uint64_t old_pg = (old_size + 4095ULL) & ~4095ULL;
			uint64_t new_pg = (new_size + 4095ULL) & ~4095ULL;
			if (old_pg > new_pg) {
				dfly_syscall2(DFLY_SYS_munmap,
				    old_addr + new_pg, old_pg - new_pg);
			}
			ret = (int64_t)old_addr;
			break;
		}
		/* Let glibc realloc fall back cleanly to mmap+memcpy+munmap. */
		ret = -L_ENOSYS;
		break;
	}
	case L_SYS_msync: {
		uint64_t lflags = uf->rdx;
		uint64_t dflags = DFLY_MS_SYNC;
		if ((lflags & L_MS_ASYNC) && (lflags & L_MS_SYNC)) {
			ret = -L_EINVAL;
			break;
		}
		if (lflags & ~(L_MS_ASYNC | L_MS_INVALIDATE | L_MS_SYNC)) {
			ret = -L_EINVAL;
			break;
		}
		if (lflags & L_MS_ASYNC)
			dflags |= DFLY_MS_ASYNC;
		if (lflags & L_MS_INVALIDATE)
			dflags |= DFLY_MS_INVALIDATE;
		ret = bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_msync,
		    uf->rdi, uf->rsi, dflags));
		break;
	}
	case L_SYS_madvise: {
		int32_t adv = (int32_t)uf->rdx;
		switch (adv) {
		case 0:  /* MADV_NORMAL */
		case 1:  /* MADV_RANDOM */
		case 2:  /* MADV_SEQUENTIAL */
		case 3:  /* MADV_WILLNEED */
		case 14: /* MADV_HUGEPAGE */
		case 15: /* MADV_NOHUGEPAGE */
		case 16: /* MADV_DONTDUMP */
		case 17: /* MADV_DODUMP */
			ret = 0;
			break;
		default:
			/* MADV_DONTNEED(4), MADV_FREE(8), etc.: do NOT return fake 0;
			 * Go runtime.sysUnusedOS falls back to MAP_FIXED|MAP_ANON mmap
			 * which both releases RAM and guarantees zeroed pages on reuse. */
			ret = -L_ENOSYS;
			break;
		}
		break;
	}
	case L_SYS_dup:
		ret = bsd_neg_to_linux(dfly_syscall1(DFLY_SYS_dup, uf->rdi));
		break;
	case L_SYS_dup2:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_dup2, uf->rdi, uf->rsi));
		break;
	case L_SYS_nanosleep:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_nanosleep, uf->rdi, uf->rsi));
		break;
	case L_SYS_getpid:
		ret = dfly_syscall0(DFLY_SYS_getpid);
		break;
	case L_SYS_sendfile: {
		uint64_t count = uf->r10;
		if (count > 0x7ffff000ULL)
			count = 0x7ffff000ULL;
		ret = handle_copy_file_range((int64_t)uf->rsi, uf->rdx,
		    (int64_t)uf->rdi, 0, count, 0);
		break;
	}
	case L_SYS_socket:
		ret = handle_socket(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_connect:
		ret = handle_bind_connect(DFLY_SYS_connect, uf->rdi,
		    uf->rsi, uf->rdx);
		break;
	case L_SYS_accept:
		ret = handle_accept4(uf->rdi, uf->rsi, uf->rdx, 0);
		break;
	case L_SYS_sendto:
		ret = handle_sendto(uf->rdi, uf->rsi, uf->rdx, uf->r10,
		    uf->r8, uf->r9);
		break;
	case L_SYS_recvfrom:
		ret = handle_recvfrom(uf->rdi, uf->rsi, uf->rdx, uf->r10,
		    uf->r8, uf->r9);
		break;
	case L_SYS_sendmsg:
		ret = handle_sendmsg(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_recvmsg:
		ret = handle_recvmsg(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_shutdown:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_shutdown, uf->rdi, uf->rsi));
		break;
	case L_SYS_bind:
		ret = handle_bind_connect(DFLY_SYS_bind, uf->rdi,
		    uf->rsi, uf->rdx);
		break;
	case L_SYS_listen:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_listen, uf->rdi, uf->rsi));
		break;
	case L_SYS_getsockname:
		ret = handle_sockname_peername(DFLY_SYS_getsockname, uf->rdi,
		    uf->rsi, uf->rdx);
		break;
	case L_SYS_getpeername:
		ret = handle_sockname_peername(DFLY_SYS_getpeername, uf->rdi,
		    uf->rsi, uf->rdx);
		break;
	case L_SYS_socketpair:
		ret = handle_socketpair(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_setsockopt:
		ret = handle_setsockopt(uf->rdi, uf->rsi, uf->rdx, uf->r10,
		    uf->r8);
		break;
	case L_SYS_getsockopt:
		ret = handle_getsockopt(uf->rdi, uf->rsi, uf->rdx, uf->r10,
		    uf->r8);
		break;
	case L_SYS_clone:
		ret = handle_clone(uf);
		break;
	case L_SYS_fork:
	case L_SYS_vfork:
		ret = handle_process_fork(uf, 0, 0, 0, 0, 0);
		break;
	case L_SYS_execve:
		ret = handle_execve(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_wait4:
		ret = handle_wait4(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_exit: {
		if (g_trace_syscalls) {
			struct fmt_buf fb;
			fb.len = 0;
			fb_str(&fb, "[sud] sys=60(");
			fb_hex(&fb, uf->rdi);
			fb_str(&fb, ") -> thread exit\n");
			fb_flush(2, &fb);
		}
		uint64_t ctid = 0;
		__asm__ __volatile__("movq %%gs:32, %0" : "=r"(ctid));
		if (ctid != 0) {
			*(volatile int32_t *)(uintptr_t)ctid = 0;
			dfly_syscall2(DFLY_SYS_umtx_wakeup, ctid, 1);
		}
		dfly_syscall3(DFLY_SYS_extexit,
		    DFLY_EXTEXIT_LWP | DFLY_EXTEXIT_SIMPLE, uf->rdi, 0);
		dfly_syscall1(DFLY_SYS_exit, uf->rdi);
		break;
	}
	case L_SYS_kill:
		ret = handle_kill((int64_t)(int32_t)uf->rdi, (int)uf->rsi);
		break;
	case L_SYS_uname:
		ret = handle_uname(uf->rdi);
		break;
	case L_SYS_fcntl:
		ret = handle_fcntl(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_flock:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_flock, uf->rdi, uf->rsi));
		break;
	case L_SYS_fsync:
		ret = bsd_neg_to_linux(
		    dfly_syscall1(DFLY_SYS_fsync, uf->rdi));
		break;
	case L_SYS_fdatasync:
		ret = bsd_neg_to_linux(
		    dfly_syscall1(DFLY_SYS_fdatasync, uf->rdi));
		break;
	case L_SYS_truncate:
		ret = bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_truncate, uf->rdi, 0, uf->rsi));
		break;
	case L_SYS_ftruncate:
		ret = bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_ftruncate, uf->rdi, 0, uf->rsi));
		break;
	case L_SYS_getcwd: {
		if (uf->rdi == 0 || uf->rsi == 0) {
			ret = -L_EINVAL;
		} else {
			int64_t r = dfly_syscall2(DFLY_SYS___getcwd,
			    uf->rdi, uf->rsi);
			if (r < 0)
				ret = bsd_neg_to_linux(r);
			else
				ret = (int64_t)(k_strlen((const char *)(uintptr_t)uf->rdi) + 1);
		}
		break;
	}
	case L_SYS_chdir: {
		const char *cp = (const char *)(uintptr_t)uf->rdi;
		char rbuf[512];
		if (cp != NULL && cp[0] == '/')
			cp = resolve_linux_path(cp, rbuf, sizeof(rbuf), 0);
		ret = bsd_neg_to_linux(dfly_syscall1(DFLY_SYS_chdir,
		    (uint64_t)(uintptr_t)cp));
		break;
	}
	case L_SYS_fchdir:
		ret = bsd_neg_to_linux(dfly_syscall1(DFLY_SYS_fchdir, uf->rdi));
		break;
	case L_SYS_rename:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_rename, uf->rdi, uf->rsi));
		break;
	case L_SYS_mkdir:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_mkdir, uf->rdi, uf->rsi));
		break;
	case L_SYS_rmdir:
		ret = bsd_neg_to_linux(dfly_syscall1(DFLY_SYS_rmdir, uf->rdi));
		break;
	case L_SYS_creat:
		ret = bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_open, uf->rdi,
		    DFLY_O_WRONLY | DFLY_O_CREAT | DFLY_O_TRUNC, uf->rsi));
		break;
	case L_SYS_link:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_link, uf->rdi, uf->rsi));
		break;
	case L_SYS_unlink:
		ret = bsd_neg_to_linux(dfly_syscall1(DFLY_SYS_unlink, uf->rdi));
		break;
	case L_SYS_symlink:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_symlink, uf->rdi, uf->rsi));
		break;
	case L_SYS_readlink:
		ret = handle_readlink(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_chmod:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_chmod, uf->rdi, uf->rsi));
		break;
	case L_SYS_fchmod:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_fchmod, uf->rdi, uf->rsi));
		break;
	case L_SYS_chown:
		ret = bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_chown, uf->rdi, uf->rsi, uf->rdx));
		break;
	case L_SYS_fchown:
		ret = bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_fchown, uf->rdi, uf->rsi, uf->rdx));
		break;
	case L_SYS_lchown:
		ret = bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_lchown, uf->rdi, uf->rsi, uf->rdx));
		break;
	case L_SYS_umask:
		ret = dfly_syscall1(DFLY_SYS_umask, uf->rdi);
		break;
	case L_SYS_gettimeofday:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_gettimeofday, uf->rdi, uf->rsi));
		break;
	case L_SYS_getrusage:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_getrusage, uf->rdi, uf->rsi));
		break;
	case L_SYS_getrlimit: {
		uint64_t dres = 0;
		if (linux_rlimit_to_dfly(uf->rdi, &dres) < 0)
			ret = -L_EINVAL;
		else
			ret = bsd_neg_to_linux(
			    dfly_syscall2(DFLY_SYS_getrlimit, dres, uf->rsi));
		break;
	}
	case L_SYS_getuid:
		ret = dfly_syscall0(DFLY_SYS_getuid);
		break;
	case L_SYS_getgid:
		ret = dfly_syscall0(DFLY_SYS_getgid);
		break;
	case L_SYS_geteuid:
		ret = dfly_syscall0(DFLY_SYS_geteuid);
		break;
	case L_SYS_getegid:
		ret = dfly_syscall0(DFLY_SYS_getegid);
		break;
	case L_SYS_setpgid:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_setpgid, uf->rdi, uf->rsi));
		break;
	case L_SYS_setsid:
		ret = bsd_neg_to_linux(dfly_syscall0(DFLY_SYS_setsid));
		break;
	case L_SYS_getgroups:
		ret = bsd_neg_to_linux(
		    dfly_syscall2(DFLY_SYS_getgroups, uf->rdi, uf->rsi));
		break;
	case L_SYS_getpgid:
		ret = bsd_neg_to_linux(dfly_syscall1(DFLY_SYS_getpgid, uf->rdi));
		break;
	case L_SYS_getppid:
		ret = dfly_syscall0(DFLY_SYS_getppid);
		break;
	case L_SYS_getpgrp:
		ret = dfly_syscall0(DFLY_SYS_getpgrp);
		break;
	case L_SYS_getsid:
		ret = bsd_neg_to_linux(dfly_syscall1(DFLY_SYS_getsid, uf->rdi));
		break;
	case L_SYS_sigaltstack:
		ret = handle_sigaltstack(uf, uf->rdi, uf->rsi);
		break;
	case L_SYS_statfs:
		ret = handle_statfs(uf->rdi, uf->rsi);
		break;
	case L_SYS_fstatfs:
		ret = handle_fstatfs(uf->rdi, uf->rsi);
		break;
	case L_SYS_prctl:
		ret = handle_prctl(uf->rdi, uf->rsi);
		break;
	case L_SYS_arch_prctl:
		ret = handle_arch_prctl(uf->rdi, uf->rsi);
		break;
	case L_SYS_setrlimit:
		if (uf->rsi == 0)
			ret = -L_EFAULT;
		else
			ret = handle_prlimit64(0, uf->rdi, uf->rsi, 0);
		break;
	case L_SYS_gettid:
		ret = dfly_syscall0(DFLY_SYS_lwp_gettid);
		break;
	case L_SYS_tkill:
		ret = handle_tgkill(dfly_syscall0(DFLY_SYS_getpid),
		    (int64_t)(int32_t)uf->rdi, (int)uf->rsi);
		break;
	case L_SYS_time: {
		struct linux_timespec ts;
		int64_t r = dfly_syscall2(DFLY_SYS_clock_gettime, DFLY_CLOCK_REALTIME,
		    (uint64_t)(uintptr_t)&ts);
		if (r < 0) {
			ret = bsd_neg_to_linux(r);
		} else {
			if (uf->rdi != 0)
				*(int64_t *)(uintptr_t)uf->rdi = ts.tv_sec;
			ret = ts.tv_sec;
		}
		break;
	}
	case L_SYS_futex:
		ret = handle_futex(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_sched_getparam: {
		if (uf->rsi == 0) {
			ret = -L_EINVAL;
		} else {
			*(int32_t *)(uintptr_t)uf->rsi = 0;
			ret = 0;
		}
		break;
	}
	case L_SYS_sched_getscheduler:
		ret = 0; /* SCHED_OTHER */
		break;
	case L_SYS_sched_getaffinity: {
		if (uf->rdx == 0) {
			ret = -L_EFAULT;
		} else if (uf->rsi == 0) {
			ret = -L_EINVAL;
		} else {
			size_t sz = (size_t)uf->rsi;
			k_bzero((void *)(uintptr_t)uf->rdx, sz);
			*(uint8_t *)(uintptr_t)uf->rdx = 0x1;
			ret = (sz >= 8) ? 8 : (int64_t)sz;
		}
		break;
	}
	case L_SYS_epoll_create:
		if ((int32_t)uf->rdi <= 0)
			ret = -L_EINVAL;
		else
			ret = bsd_neg_to_linux(dfly_syscall0(DFLY_SYS_kqueue));
		break;
	case L_SYS_getdents64:
		ret = handle_getdents64(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_set_tid_address:
		__asm__ __volatile__("movq %0, %%gs:32" : : "r"(uf->rdi));
		ret = dfly_syscall0(DFLY_SYS_lwp_gettid);
		break;
	case L_SYS_clock_gettime:
		ret = handle_clock_gettime(uf->rdi, uf->rsi);
		break;
	case L_SYS_clock_getres:
		ret = handle_clock_getres(uf->rdi, uf->rsi);
		break;
	case L_SYS_clock_nanosleep:
		ret = handle_clock_nanosleep(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_exit_group:
		if (g_trace_syscalls) {
			struct fmt_buf fb;
			fb.len = 0;
			fb_str(&fb, "[sud] sys=231(");
			fb_hex(&fb, uf->rdi);
			fb_str(&fb, ") -> exit\n");
			fb_flush(2, &fb);
		}
		dfly_syscall1(DFLY_SYS_exit, uf->rdi);
		break;
	case L_SYS_epoll_wait:
	case L_SYS_epoll_pwait:
		ret = handle_epoll_wait(uf->rdi, uf->rsi, (int32_t)uf->rdx,
		    (int32_t)uf->r10);
		break;
	case L_SYS_epoll_ctl:
		ret = handle_epoll_ctl(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_waitid:
		ret = -L_ENOSYS;
		break;
	case L_SYS_tgkill:
		ret = handle_tgkill((int64_t)(int32_t)uf->rdi,
		    (int64_t)(int32_t)uf->rsi, (int)uf->rdx);
		break;
	case L_SYS_openat:
		ret = handle_openat(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_mkdirat:
		ret = bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_mkdirat,
		    trans_dirfd((int64_t)uf->rdi), uf->rsi, uf->rdx));
		break;
	case L_SYS_fchownat: {
		uint64_t dflags = 0;
		if (uf->r8 & L_AT_SYMLINK_NOFOLLOW)
			dflags |= DFLY_AT_SYMLINK_NOFOLLOW;
		ret = bsd_neg_to_linux(dfly_syscall5(DFLY_SYS_fchownat,
		    trans_dirfd((int64_t)uf->rdi), uf->rsi, uf->rdx,
		    uf->r10, dflags));
		break;
	}
	case L_SYS_newfstatat:
		ret = handle_newfstatat(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_unlinkat: {
		uint64_t dflags = 0;
		if (uf->rdx & L_AT_REMOVEDIR)
			dflags |= DFLY_AT_REMOVEDIR;
		ret = bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_unlinkat,
		    trans_dirfd((int64_t)uf->rdi), uf->rsi, dflags));
		break;
	}
	case L_SYS_renameat:
		ret = bsd_neg_to_linux(dfly_syscall4(DFLY_SYS_renameat,
		    trans_dirfd((int64_t)uf->rdi), uf->rsi,
		    trans_dirfd((int64_t)uf->rdx), uf->r10));
		break;
	case L_SYS_linkat:
		if (uf->r8 != 0) {
			ret = -L_EINVAL;
		} else {
			ret = bsd_neg_to_linux(dfly_syscall5(DFLY_SYS_linkat,
			    trans_dirfd((int64_t)uf->rdi), uf->rsi,
			    trans_dirfd((int64_t)uf->rdx), uf->r10, 0));
		}
		break;
	case L_SYS_symlinkat:
		ret = bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_symlinkat,
		    uf->rdi, trans_dirfd((int64_t)uf->rsi), uf->rdx));
		break;
	case L_SYS_readlinkat:
		ret = handle_readlinkat(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_fchmodat: {
		uint64_t dflags = 0;
		if (uf->r10 & L_AT_SYMLINK_NOFOLLOW)
			dflags |= DFLY_AT_SYMLINK_NOFOLLOW;
		ret = bsd_neg_to_linux(dfly_syscall4(DFLY_SYS_fchmodat,
		    trans_dirfd((int64_t)uf->rdi), uf->rsi, uf->rdx, dflags));
		break;
	}
	case L_SYS_faccessat:
	case L_SYS_faccessat2: {
		uint64_t dflags = 0;
		int nofollow = (uf->r10 & L_AT_SYMLINK_NOFOLLOW) ? 1 : 0;
		if (uf->r10 & L_AT_EACCESS)
			dflags |= DFLY_AT_EACCESS;
		if (nofollow)
			dflags |= DFLY_AT_SYMLINK_NOFOLLOW;
		const char *ap = (const char *)(uintptr_t)uf->rsi;
		char rbuf[512];
		if (ap != NULL && ap[0] == '/')
			ap = resolve_linux_path(ap, rbuf, sizeof(rbuf), nofollow);
		ret = bsd_neg_to_linux(dfly_syscall4(DFLY_SYS_faccessat,
		    trans_dirfd((int64_t)uf->rdi), (uint64_t)(uintptr_t)ap,
		    uf->rdx, dflags));
		break;
	}
	case L_SYS_set_robust_list:
		ret = 0;
		break;
	case L_SYS_epoll_create1: {
		if (uf->rdi & ~L_EPOLL_CLOEXEC) {
			ret = -L_EINVAL;
		} else {
			int64_t kq = dfly_syscall0(DFLY_SYS_kqueue);
			if (kq >= 0 && (uf->rdi & L_EPOLL_CLOEXEC)) {
				dfly_syscall3(DFLY_SYS_fcntl, (uint64_t)kq,
				    DFLY_F_SETFD, 1);
			}
			ret = bsd_neg_to_linux(kq);
		}
		break;
	}
	case L_SYS_dup3:
		if ((int32_t)uf->rdi == (int32_t)uf->rsi) {
			ret = -L_EINVAL;
		} else if (uf->rdx == 0) {
			ret = bsd_neg_to_linux(
			    dfly_syscall2(DFLY_SYS_dup2, uf->rdi, uf->rsi));
		} else if (uf->rdx == L_O_CLOEXEC) {
			ret = bsd_neg_to_linux(dfly_syscall3(DFLY_SYS_fcntl,
			    uf->rdi, DFLY_F_DUP2FD_CLOEXEC, uf->rsi));
		} else {
			ret = -L_EINVAL;
		}
		break;
	case L_SYS_pipe2: {
		if (uf->rdi == 0) {
			ret = -L_EFAULT;
		} else if (uf->rsi & ~(uint64_t)(L_O_CLOEXEC | L_O_NONBLOCK)) {
			ret = -L_EINVAL;
		} else {
			int fds[2];
			int64_t r = dfly_pipe2(fds,
			    linux_oflags_to_dfly(uf->rsi));
			if (r == 0) {
				k_memcpy((void *)(uintptr_t)uf->rdi, fds,
				    sizeof(fds));
				ret = 0;
			} else {
				ret = bsd_neg_to_linux(r);
			}
		}
		break;
	}
	case L_SYS_prlimit64:
		ret = handle_prlimit64(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_sendmmsg:
		ret = handle_sendmmsg(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_getrandom:
		ret = bsd_neg_to_linux(
		    dfly_syscall3(DFLY_SYS_getrandom, uf->rdi, uf->rsi, uf->rdx));
		break;
	case L_SYS_pselect6:
		ret = handle_pselect6(uf->rdi, uf->rsi, uf->rdx, uf->r10,
		    uf->r8, uf->r9);
		break;
	case L_SYS_ppoll:
		ret = handle_ppoll(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_eventfd:
		ret = handle_eventfd2(uf->rdi, 0);
		break;
	case L_SYS_inotify_init:
		ret = handle_inotify_init1(0);
		break;
	case L_SYS_inotify_add_watch:
		ret = handle_inotify_add_watch(uf->rdi, uf->rsi, uf->rdx);
		break;
	case L_SYS_inotify_rm_watch:
		ret = handle_inotify_rm_watch(uf->rdi, uf->rsi);
		break;
	case L_SYS_timerfd_create:
		ret = handle_timerfd_create(uf->rdi, uf->rsi);
		break;
	case L_SYS_timerfd_settime:
		ret = handle_timerfd_settime(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_timerfd_gettime:
		ret = handle_timerfd_gettime(uf->rdi, uf->rsi);
		break;
	case L_SYS_signalfd:
		ret = handle_signalfd4(uf->rdi, uf->rsi, uf->rdx, 0);
		break;
	case L_SYS_signalfd4:
		ret = handle_signalfd4(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_accept4:
		ret = handle_accept4(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_inotify_init1:
		ret = handle_inotify_init1(uf->rdi);
		break;
	case L_SYS_eventfd2:
		ret = handle_eventfd2(uf->rdi, uf->rsi);
		break;
	case L_SYS_getcpu:
		if (uf->rdi != 0)
			*(uint32_t *)(uintptr_t)uf->rdi = 0;
		if (uf->rsi != 0)
			*(uint32_t *)(uintptr_t)uf->rsi = 0;
		ret = 0;
		break;
	case L_SYS_utimensat:
		ret = handle_utimensat(uf->rdi, uf->rsi, uf->rdx, uf->r10);
		break;
	case L_SYS_fallocate:
		if (uf->rsi != 0)
			ret = -L_EOPNOTSUPP;
		else
			ret = bsd_neg_to_linux(dfly_syscall3(
			    DFLY_SYS_posix_fallocate, uf->rdi, uf->rdx,
			    uf->r10));
		break;
	case L_SYS_execveat: {
		const char *ep = (const char *)(uintptr_t)uf->rsi;
		if (ep == NULL) {
			ret = -L_EFAULT;
		} else if ((int32_t)uf->rdi == L_AT_FDCWD || ep[0] == '/') {
			ret = handle_execve(uf->rsi, uf->rdx, uf->r10);
		} else {
			ret = -L_ENOSYS;
		}
		break;
	}
	case L_SYS_renameat2:
		if (uf->r8 != 0)
			ret = -L_EINVAL;
		else
			ret = bsd_neg_to_linux(dfly_syscall4(DFLY_SYS_renameat,
			    trans_dirfd((int64_t)uf->rdi), uf->rsi,
			    trans_dirfd((int64_t)uf->rdx), uf->r10));
		break;
	case L_SYS_copy_file_range:
		ret = handle_copy_file_range((int64_t)uf->rdi, uf->rsi,
		    (int64_t)uf->rdx, uf->r10, uf->r8, uf->r9);
		break;
	case L_SYS_close_range:
		ret = handle_close_range((uint32_t)uf->rdi,
		    (uint32_t)uf->rsi, (uint32_t)uf->rdx);
		break;
	case L_SYS_statx:
		ret = -L_ENOSYS;
		break;
	case L_SYS_rseq:
		ret = -L_ENOSYS;
		break;
	case L_SYS_openat2:
	case 27: /* mincore */
	case 434: /* pidfd_open: Go os/exec falls back cleanly on ENOSYS */
	case 435: /* clone3: glibc falls back cleanly to clone(56) */
		ret = -L_ENOSYS;
		break;
	case 99: /* sysinfo */
		ret = handle_sysinfo(uf->rdi);
		break;
	case 188: case 189: case 190: case 191:
	case 192: case 193: case 194: case 195:
	case 196: case 197: case 198: case 199: /* xattr family */
		ret = -L_EOPNOTSUPP;
		break;
	case 221: /* fadvise64 */
		ret = 0;
		break;
	default:
		unimpl = 1;
		ret = -L_ENOSYS;
		break;
	}

	if (unimpl) {
		struct fmt_buf fb;
		fb.len = 0;
		fb_str(&fb, "[sud] UNIMPLEMENTED sys=");
		fb_u64(&fb, nr);
		fb_str(&fb, " rdi=");
		fb_hex(&fb, uf->rdi);
		fb_str(&fb, " rsi=");
		fb_hex(&fb, uf->rsi);
		fb_str(&fb, " rdx=");
		fb_hex(&fb, uf->rdx);
		fb_str(&fb, " r10=");
		fb_hex(&fb, uf->r10);
		fb_ch(&fb, '\n');
		fb_flush(2, &fb);
	} else if (g_trace_syscalls) {
		struct fmt_buf fb;
		fb.len = 0;
		fb_str(&fb, "[sud] sys=");
		fb_u64(&fb, nr);
		fb_ch(&fb, '(');
		fb_hex(&fb, uf->rdi);
		fb_ch(&fb, ',');
		fb_hex(&fb, uf->rsi);
		fb_ch(&fb, ',');
		fb_hex(&fb, uf->rdx);
		fb_str(&fb, ") -> ");
		if (ret >= 0 && nr == L_SYS_mmap)
			fb_hex(&fb, (uint64_t)ret);
		else
			fb_i64(&fb, ret);
		fb_ch(&fb, '\n');
		fb_flush(2, &fb);
	}

	if (!skip_rax_write)
		uf->rax = (uint64_t)ret;
	deliver_deferred_signal(uf);
}
