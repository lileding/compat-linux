#ifndef _TRANSLATOR_H_
#define _TRANSLATOR_H_

#include <stdint.h>
#include <stddef.h>
#include <sys/sud.h>
#include "dfly_syscall.h"
#include "linux_abi.h"

extern void sud_resume_uframe(struct sud_uframe *uf)
    __attribute__((noreturn));

/* Shared runtime globals (defined in tr_util.c) */
extern uint64_t g_brk_base;
extern uint64_t g_brk_cur;
extern uint64_t g_brk_limit;
extern int g_trace_syscalls;
extern char g_guest_exe_path[512];
extern char g_guest_cmdline[2048];
extern size_t g_guest_cmdline_len;
extern char g_loader_path[512];
extern char g_linux_root[512];
extern int g_chroot_mode;
extern int g_fake_root;
extern uint32_t g_host_uid;
extern uint32_t g_host_gid;
extern uint32_t g_fake_ruid, g_fake_euid, g_fake_suid;
extern uint32_t g_fake_rgid, g_fake_egid, g_fake_sgid;
extern uint32_t g_fake_groups[32];
extern int g_fake_ngroups;
extern uint64_t g_excl_lo;
extern uint64_t g_excl_hi;
extern uint64_t g_vdso_base;
extern uint64_t g_vdso_size;
extern uint64_t g_stack_lo;
extern uint64_t g_stack_hi;
extern int g_sud_per_lwp_stack;

struct fmt_buf {
	char buf[240];
	size_t len;
};

/* tr_util.c */
void k_bzero(void *dst, size_t n);
void k_memcpy(void *dst, const void *src, size_t n);
size_t k_strlen(const char *s);
int k_streq(const char *a, const char *b);
int k_starts_with(const char *s, const char *pfx);
void k_strlcpy(char *dst, const char *src, size_t sz);
int k_memmem(const uint8_t *hay, size_t hlen, const char *needle, size_t nlen);
void fb_ch(struct fmt_buf *fb, char c);
void fb_str(struct fmt_buf *fb, const char *s);
void fb_u64(struct fmt_buf *fb, uint64_t v);
void fb_i64(struct fmt_buf *fb, int64_t v);
void fb_hex(struct fmt_buf *fb, uint64_t v);
void fb_flush(int fd, struct fmt_buf *fb);
int64_t bsd_neg_to_linux(int64_t ret);
int linux_sig_to_dfly(int lsig);
int dfly_sig_to_linux(int dsig);
uint64_t trans_dirfd(int64_t dfd);
uint64_t linux_oflags_to_dfly(uint64_t lflags);
uint64_t dfly_oflags_to_linux(uint64_t dflags);
void dfly_stat_to_linux(const struct dfly_stat *ds, struct linux_stat *ls);
int64_t linux_clock_to_dfly(uint64_t lclk, uint64_t *out);
void tr_brk_reset_lock(void);
int64_t handle_uname(uint64_t buf_ptr);
int64_t handle_mmap(uint64_t addr, uint64_t len, uint64_t prot,
    uint64_t lflags, int64_t fd, uint64_t off);
int64_t handle_munmap(uint64_t addr, uint64_t len);
int64_t handle_mremap(uint64_t old_addr, uint64_t old_size, uint64_t new_size,
    uint64_t flags);
int64_t handle_madvise(uint64_t addr, uint64_t len, int32_t adv);
void tr_mmap_on_close(int fd);
int64_t handle_brk(uint64_t req);
int64_t handle_sysinfo(uint64_t ptr);
int64_t handle_arch_prctl(uint64_t code, uint64_t addr);
int64_t handle_clock_gettime(uint64_t lclk, uint64_t tp);
int64_t handle_clock_getres(uint64_t lclk, uint64_t res);
int64_t handle_clock_nanosleep(uint64_t lclk, uint64_t flags, uint64_t req_ptr,
    uint64_t rem_ptr);

#define RGP_READ		0
#define RGP_WRITE		1
#define RGP_NOFOLLOW		2

/* tr_fs.c */
int is_proc_self_exe(const char *path);
int parse_proc_self_fd(const char *path, uint64_t *out_fd);
int try_open_proc_self_fd(const char *path, uint64_t lflags, int64_t *out_fd);
int strip_chroot_prefix(const char *host_path, char *out, size_t outsz);
void tr_dircache_invalidate(void);
void tr_dircache_reset_after_fork(void);
int resolve_chroot_stat_fast(const char *path, int nofollow,
    struct dfly_stat *ds_out, int64_t *err_out);
int resolve_guest_path(int64_t dfd, const char *path, char *buf, size_t bufsz,
    int flags, const char **out_path, int *resolved_abs);
const char *resolve_linux_path(const char *path, char *buf, size_t bufsz,
    int nofollow);
int is_linux_state_path(const char *p);
const char *resolve_linux_state_path(const char *path, char *buf,
    size_t bufsz);
int64_t handle_open(uint64_t path_ptr, uint64_t lflags, uint64_t mode);
int64_t handle_openat(uint64_t dfd, uint64_t path_ptr, uint64_t lflags,
    uint64_t mode);
int64_t handle_statfs(uint64_t path_ptr, uint64_t buf_ptr);
int64_t handle_fstatfs(uint64_t fd, uint64_t buf_ptr);
int64_t handle_getdents(uint64_t fd, uint64_t buf_ptr, uint64_t count);
int64_t handle_getdents64(uint64_t fd, uint64_t buf_ptr, uint64_t count);
int64_t handle_utime(uint64_t path_ptr, uint64_t times_ptr);
int64_t handle_utimes(uint64_t path_ptr, uint64_t tv_ptr);
int64_t handle_futimesat(uint64_t dfd, uint64_t path_ptr, uint64_t tv_ptr);
int64_t handle_utimensat(uint64_t dfd, uint64_t path_ptr, uint64_t ts_ptr,
    uint64_t lflags);
int64_t handle_fchmodat2(uint64_t dfd, uint64_t path_ptr, uint64_t mode,
    uint64_t lflags);
int64_t handle_openat2(uint64_t dfd, uint64_t path_ptr, uint64_t how_ptr,
    uint64_t size);
int64_t handle_stat_common(uint64_t dfly_sys, uint64_t a1, uint64_t a2,
    uint64_t linux_buf, uint64_t a4, int has_4);
int64_t handle_newfstatat(uint64_t dfd, uint64_t path_ptr, uint64_t buf_ptr,
    uint64_t lflags);
int64_t handle_statx(uint64_t dfd, uint64_t path_ptr, uint64_t lflags,
    uint64_t mask, uint64_t buf_ptr);
int64_t handle_readlink(uint64_t path_ptr, uint64_t buf_ptr, uint64_t bufsiz);
int64_t handle_readlinkat(uint64_t dfd, uint64_t path_ptr, uint64_t buf_ptr,
    uint64_t bufsiz);
int64_t handle_ioctl(uint64_t fd, uint64_t req, uint64_t arg);
int64_t handle_copy_file_range(int64_t fd_in, uint64_t off_in_ptr,
    int64_t fd_out, uint64_t off_out_ptr, uint64_t len, uint64_t flags);
int64_t handle_close_range(uint32_t first, uint32_t last, uint32_t flags);
int64_t handle_preadv(uint64_t fd, uint64_t iov_ptr, int64_t iovcnt,
    int64_t off);
int64_t handle_pwritev(uint64_t fd, uint64_t iov_ptr, int64_t iovcnt,
    int64_t off);
int64_t handle_preadv2(uint64_t fd, uint64_t iov_ptr, int64_t iovcnt,
    int64_t off, uint64_t flags);
int64_t handle_pwritev2(uint64_t fd, uint64_t iov_ptr, int64_t iovcnt,
    int64_t off, uint64_t flags);

/* tr_procfs.c */
int64_t create_mem_tmpfile(const char *tag, uint64_t lflags);
int is_virtual_sys_path(const char *path);
int try_open_proc_virtual(const char *path, uint64_t lflags, int64_t *out_fd);
int try_stat_proc_virtual(const char *path, struct linux_stat *ls);
int try_stat_proc_virtual_nf(const char *path, struct linux_stat *ls,
    int nofollow);
int try_readlink_proc_virtual(const char *path, char *buf, uint64_t bufsiz,
    int64_t *out_ret);
int tr_procfs_try_getdents(int fd, uint64_t buf_ptr, uint64_t count, int is64,
    int64_t *out_ret);
int tr_procfs_try_lseek(int fd, int64_t off, int whence, int64_t *out_ret);
void tr_procfs_on_close(int fd);
void tr_procfs_reset_after_fork(void);
int64_t handle_memfd_create(uint64_t name_ptr, uint64_t flags);

/* tr_fd.c */
void tr_fd_reset_locks_after_fork(void);
int64_t handle_kcmp(uint64_t pid1, uint64_t pid2, uint64_t type,
    uint64_t idx1, uint64_t idx2);
int64_t handle_signalfd4(uint64_t fd_arg, uint64_t mask_ptr,
    uint64_t sizemask, uint64_t flags);
int64_t handle_timerfd_create(uint64_t clockid, uint64_t flags);
int64_t handle_timerfd_settime(uint64_t fd, uint64_t flags, uint64_t new_ptr,
    uint64_t old_ptr);
int64_t handle_timerfd_gettime(uint64_t fd, uint64_t curr_ptr);
int64_t handle_inotify_init1(uint64_t flags);
int64_t handle_inotify_add_watch(uint64_t fd, uint64_t path_ptr,
    uint64_t mask);
int64_t handle_inotify_rm_watch(uint64_t fd, uint64_t wd);
int64_t handle_eventfd2(uint64_t initval, uint64_t flags);
int64_t handle_read(uint64_t fd, uint64_t buf, uint64_t count);
int64_t handle_write(uint64_t fd, uint64_t buf, uint64_t count);
int64_t handle_close(uint64_t fd);
int64_t handle_fcntl(uint64_t fd, uint64_t cmd, uint64_t arg);
int64_t handle_epoll_ctl(uint64_t epfd, uint64_t op, uint64_t fd,
    uint64_t ev_ptr);
int64_t handle_epoll_wait(uint64_t epfd, uint64_t events_ptr,
    int32_t maxevents, int32_t timeout_ms);
int64_t handle_epoll_pwait2(uint64_t epfd, uint64_t events_ptr,
    int32_t maxevents, uint64_t ts_ptr, uint64_t sigmask_ptr,
    uint64_t sigsetsize);
int64_t handle_poll(uint64_t fds_ptr, uint64_t nfds, uint64_t timeout_ms);
int64_t handle_ppoll(uint64_t fds_ptr, uint64_t nfds, uint64_t ts_ptr);
int64_t handle_pselect6(uint64_t nfds, uint64_t rfds, uint64_t wfds,
    uint64_t efds, uint64_t ts_ptr, uint64_t sigarg_ptr);
int64_t handle_pidfd_open(uint64_t pid, uint64_t flags);
int64_t handle_pidfd_send_signal(uint64_t pidfd, uint64_t sig,
    uint64_t info_ptr, uint64_t flags);
int pidfd_get_pid(int fd, int32_t *pid_out);

/* tr_proc.c */
int linux_rlimit_to_dfly(uint64_t lres, uint64_t *dres);
int64_t handle_prlimit64(uint64_t pid, uint64_t lres, uint64_t new_ptr,
    uint64_t old_ptr);
int64_t handle_prctl(uint64_t opt, uint64_t arg2, uint64_t arg3,
    uint64_t arg4, uint64_t arg5);
int64_t handle_futex(uint64_t uaddr, uint64_t op, uint64_t val,
    uint64_t timeout_ptr, uint64_t uaddr2, uint64_t val3);
int64_t handle_process_fork(struct sud_uframe *uf, uint64_t flags,
    uint64_t child_stack, uint64_t parent_tid, uint64_t child_tid,
    uint64_t newtls);
int64_t handle_execve(uint64_t path_ptr, uint64_t argv_ptr, uint64_t envp_ptr);
int64_t handle_wait4(uint64_t pid, uint64_t status_ptr, uint64_t lopts,
    uint64_t rusage_ptr);
int64_t handle_waitid(uint64_t idtype, uint64_t id, uint64_t infop_ptr,
    uint64_t lopts, uint64_t rusage_ptr);
int64_t handle_times(uint64_t buf_ptr);
int64_t handle_personality(uint64_t persona);
int64_t handle_sched_setparam(uint64_t pid, uint64_t param_ptr);
int64_t handle_sched_setscheduler(uint64_t pid, uint64_t policy,
    uint64_t param_ptr);
int64_t handle_sched_get_priority_max(uint64_t policy);
int64_t handle_sched_get_priority_min(uint64_t policy);
int64_t handle_sched_rr_get_interval(uint64_t pid, uint64_t tp_ptr);
int64_t handle_clone(struct sud_uframe *uf);
int64_t handle_clone3(struct sud_uframe *uf);
int64_t handle_tgkill(int64_t tgid, int64_t tid, int lsig);
int64_t handle_kill(int64_t pid, int lsig);
void tr_timers_reset_after_fork(void);
int64_t handle_timer_create(uint64_t clockid, uint64_t sevp_ptr,
    uint64_t timerid_ptr);
int64_t handle_timer_settime(int32_t tid, uint64_t flags, uint64_t new_ptr,
    uint64_t old_ptr);
int64_t handle_timer_gettime(int32_t tid, uint64_t curr_ptr);
int64_t handle_timer_getoverrun(int32_t tid);
int64_t handle_timer_delete(int32_t tid);

/* tr_net.c */
struct compat_net_iface {
	char		name[32];
	uint32_t	index;
	uint32_t	flags;	/* Linux IFF_* */
	uint32_t	mtu;
	uint16_t	type;	/* L_ARPHRD_LOOPBACK (772) / L_ARPHRD_ETHER (1) */
	uint8_t		addr_len;
	uint8_t		addr[8];
};
int net_list_ifaces(struct compat_net_iface *out, int max_out);
void nl_reset_lock_after_fork(void);
void nl_close_fd(int fd);
int nl_try_read_fd(int fd, uint64_t buf, uint64_t count, int64_t *out_ret);
int nl_try_write_fd(int fd, uint64_t buf, uint64_t count, int64_t *out_ret);
int64_t handle_socket(uint64_t domain, uint64_t ltype, uint64_t proto);
int64_t handle_socketpair(uint64_t domain, uint64_t ltype, uint64_t proto,
    uint64_t sv_ptr);
int64_t handle_bind_connect(uint64_t dfly_sys, uint64_t fd, uint64_t addr_ptr,
    uint64_t addrlen);
int64_t handle_accept4(uint64_t fd, uint64_t addr_ptr, uint64_t addrlen_ptr,
    uint64_t lflags);
int64_t handle_sockname_peername(uint64_t dfly_sys, uint64_t fd,
    uint64_t addr_ptr, uint64_t addrlen_ptr);
int64_t handle_sendto(uint64_t fd, uint64_t buf, uint64_t len, uint64_t lflags,
    uint64_t addr_ptr, uint64_t addrlen);
int64_t handle_recvfrom(uint64_t fd, uint64_t buf, uint64_t len,
    uint64_t lflags, uint64_t addr_ptr, uint64_t addrlen_ptr);
int64_t handle_setsockopt(uint64_t fd, uint64_t llevel, uint64_t lopt,
    uint64_t val_ptr, uint64_t vallen);
int64_t handle_getsockopt(uint64_t fd, uint64_t llevel, uint64_t lopt,
    uint64_t val_ptr, uint64_t vallen_ptr);
int64_t handle_sendmsg(uint64_t fd, uint64_t msg_ptr, uint64_t lflags);
int64_t handle_sendmmsg(uint64_t fd, uint64_t msgvec_ptr, uint64_t vlen,
    uint64_t lflags);
int64_t handle_recvmsg(uint64_t fd, uint64_t msg_ptr, uint64_t lflags);
int64_t handle_recvmmsg(uint64_t fd, uint64_t msgvec_ptr, uint64_t vlen,
    uint64_t lflags, uint64_t ts_ptr);

/* tr_sig.c */
void linux_sigset_to_dfly(uint64_t lmask, struct dfly_sigset *dmask);
uint64_t dfly_sigset_to_linux(const struct dfly_sigset *dmask);
void deliver_deferred_signal(struct sud_uframe *uf);
int deliver_sud_sigsys(struct sud_uframe *uf);
int64_t handle_rt_sigaction(uint64_t lsig, uint64_t act_ptr,
    uint64_t oldact_ptr, uint64_t sigsetsize);
int64_t handle_rt_sigprocmask(uint64_t lhow, uint64_t set_ptr,
    uint64_t oldset_ptr, uint64_t sigsetsize);
int64_t handle_rt_sigpending(uint64_t set_ptr, uint64_t sigsetsize);
int64_t handle_rt_sigtimedwait(uint64_t uthese_ptr, uint64_t uinfo_ptr,
    uint64_t uts_ptr, uint64_t sigsetsize);

/* tr_ipc.c */
int64_t handle_shmget(uint64_t key, uint64_t size, uint64_t shmflg);
int64_t handle_shmat(uint64_t shmid, uint64_t shmaddr, uint64_t shmflg);
int64_t handle_shmctl(uint64_t shmid, uint64_t cmd, uint64_t buf_ptr);
int64_t handle_shmdt(uint64_t shmaddr);
int64_t handle_semget(uint64_t key, uint64_t nsems, uint64_t semflg);
int64_t handle_semop(uint64_t semid, uint64_t sops_ptr, uint64_t nsops);
int64_t handle_semtimedop(uint64_t semid, uint64_t sops_ptr, uint64_t nsops,
    uint64_t ts_ptr);
int64_t handle_semctl(uint64_t semid, uint64_t semnum, uint64_t cmd,
    uint64_t arg);
int64_t handle_msgget(uint64_t key, uint64_t msgflg);
int64_t handle_msgsnd(uint64_t msqid, uint64_t msgp, uint64_t msgsz,
    uint64_t msgflg);
int64_t handle_msgrcv(uint64_t msqid, uint64_t msgp, uint64_t msgsz,
    uint64_t msgtyp, uint64_t msgflg);
int64_t handle_msgctl(uint64_t msqid, uint64_t cmd, uint64_t buf_ptr);
int64_t handle_mq_open(uint64_t name_ptr, uint64_t lflags, uint64_t mode,
    uint64_t attr_ptr);
int64_t handle_mq_unlink(uint64_t name_ptr);
int64_t handle_mq_timedsend(uint64_t mqd, uint64_t msg_ptr, uint64_t msg_len,
    uint64_t msg_prio, uint64_t abs_timeout_ptr);
int64_t handle_mq_timedreceive(uint64_t mqd, uint64_t msg_ptr, uint64_t msg_len,
    uint64_t prio_ptr, uint64_t abs_timeout_ptr);
int64_t handle_mq_notify(uint64_t mqd, uint64_t sevp_ptr);
int64_t handle_mq_getsetattr(uint64_t mqd, uint64_t new_ptr, uint64_t old_ptr);
int64_t handle_sigaltstack(struct sud_uframe *uf, uint64_t ss_ptr,
    uint64_t oss_ptr);
int64_t handle_rt_sigreturn(struct sud_uframe *uf, int *skip_rax_write);

/* tr_dispatch.c */
void sud_handle_syscall(struct sud_uframe *uf);

#endif /* !_TRANSLATOR_H_ */
