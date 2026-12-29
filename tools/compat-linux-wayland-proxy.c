/*
 * Minimal Wayland unix-socket proxy bridging DragonFly BSD's 32-bit dev_t
 * (DRM char major 34) in zwp_linux_dmabuf_feedback_v1.{main_device,
 * tranche_target_device} events to Linux's 64-bit dev_t (major 226).
 *
 * Keeps compat-linux's syscall translator completely protocol-agnostic.
 */

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define MAX_CONNS	32
#define MAX_FB_IDS	16
#define MAX_FDS		64
#define MAX_SEND_FDS	16
#define BUF_SIZE	65536

static volatile sig_atomic_t g_stop = 0;

struct dir_buf {
	uint8_t		in[BUF_SIZE];
	size_t		in_len;
	uint8_t		out[BUF_SIZE * 2];
	size_t		out_len;
	int		fds[MAX_FDS];
	int		nfds;
};

struct wl_conn {
	int		active;
	int		cfd;
	int		sfd;
	int		c_eof;
	int		s_eof;
	uint32_t	reg_id;
	uint32_t	dmabuf_global;
	uint32_t	dmabuf_id;
	uint32_t	fb_ids[MAX_FB_IDS];
	struct dir_buf	c2s;
	struct dir_buf	s2c;
};

static struct wl_conn g_conns[MAX_CONNS];

static void
on_signal(int sig)
{
	(void)sig;
	g_stop = 1;
}

static void
set_nonblock(int fd)
{
	int fl = fcntl(fd, F_GETFL, 0);
	if (fl >= 0)
		fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static void
close_fd_queue(struct dir_buf *db)
{
	for (int i = 0; i < db->nfds; i++)
		close(db->fds[i]);
	db->nfds = 0;
}

static void
close_conn(struct wl_conn *c)
{
	if (!c->active)
		return;
	close_fd_queue(&c->c2s);
	close_fd_queue(&c->s2c);
	if (c->cfd >= 0)
		close(c->cfd);
	if (c->sfd >= 0)
		close(c->sfd);
	memset(c, 0, sizeof(*c));
	c->cfd = -1;
	c->sfd = -1;
}

static int
is_fb_id(const struct wl_conn *c, uint32_t id)
{
	if (id == 0)
		return 0;
	for (int i = 0; i < MAX_FB_IDS; i++) {
		if (c->fb_ids[i] == id)
			return 1;
	}
	return 0;
}

static void
add_fb_id(struct wl_conn *c, uint32_t id)
{
	if (id == 0 || is_fb_id(c, id))
		return;
	for (int i = 0; i < MAX_FB_IDS; i++) {
		if (c->fb_ids[i] == 0) {
			c->fb_ids[i] = id;
			return;
		}
	}
}

static void
del_fb_id(struct wl_conn *c, uint32_t id)
{
	for (int i = 0; i < MAX_FB_IDS; i++) {
		if (c->fb_ids[i] == id)
			c->fb_ids[i] = 0;
	}
}

static int
append_out(struct dir_buf *db, const void *data, size_t n)
{
	if (db->out_len + n > sizeof(db->out))
		return -1;
	memcpy(db->out + db->out_len, data, n);
	db->out_len += n;
	return 0;
}

static void
process_c2s(struct wl_conn *c)
{
	size_t off = 0;
	struct dir_buf *db = &c->c2s;

	while (db->in_len - off >= 8) {
		uint32_t hdr[2];
		memcpy(hdr, db->in + off, 8);
		uint32_t obj = hdr[0];
		uint32_t size = hdr[1] >> 16;
		uint32_t op = hdr[1] & 0xffffU;

		if (size < 8 || (size & 3U) != 0)
			break;
		if (db->in_len - off < size)
			break;

		const uint8_t *msg = db->in + off;
		const uint32_t *pl = (const uint32_t *)(msg + 8);
		uint32_t plen = size - 8;

		/* wl_display.get_registry (obj=1, op=1, new_id) */
		if (obj == 1 && op == 1 && plen >= 4) {
			c->reg_id = pl[0];
		/* wl_registry.bind (name, str_len, str, version, new_id) */
		} else if (c->reg_id != 0 && obj == c->reg_id && op == 0 &&
		    plen >= 16 && c->dmabuf_global != 0 &&
		    pl[0] == c->dmabuf_global) {
			uint32_t slen = pl[1];
			uint32_t words = (slen + 3U) / 4U;
			if ((uint64_t)(2 + words + 2) * 4 <= plen)
				c->dmabuf_id = pl[2 + words + 1];
		/* zwp_linux_dmabuf_v1.{get_default_feedback=2, get_surface_feedback=3} */
		} else if (c->dmabuf_id != 0 && obj == c->dmabuf_id &&
		    (op == 2 || op == 3) && plen >= 4) {
			add_fb_id(c, pl[0]);
		/* zwp_linux_dmabuf_v1.destroy=0 or feedback.destroy=0 */
		} else if (op == 0) {
			if (c->dmabuf_id != 0 && obj == c->dmabuf_id)
				c->dmabuf_id = 0;
			else if (is_fb_id(c, obj))
				del_fb_id(c, obj);
		}

		if (append_out(db, msg, size) < 0)
			break;
		off += size;
	}
	if (off > 0) {
		memmove(db->in, db->in + off, db->in_len - off);
		db->in_len -= off;
	}
}

static void
process_s2c(struct wl_conn *c)
{
	size_t off = 0;
	struct dir_buf *db = &c->s2c;

	while (db->in_len - off >= 8) {
		uint32_t hdr[2];
		memcpy(hdr, db->in + off, 8);
		uint32_t obj = hdr[0];
		uint32_t size = hdr[1] >> 16;
		uint32_t op = hdr[1] & 0xffffU;

		if (size < 8 || (size & 3U) != 0)
			break;
		if (db->in_len - off < size)
			break;

		const uint8_t *msg = db->in + off;
		const uint32_t *pl = (const uint32_t *)(msg + 8);
		uint32_t plen = size - 8;

		/* wl_registry.global (name, str_len, str, version) */
		if (c->reg_id != 0 && obj == c->reg_id && op == 0 &&
		    plen >= 12) {
			uint32_t slen = pl[1];
			uint32_t words = (slen + 3U) / 4U;
			if (slen == sizeof("zwp_linux_dmabuf_v1") &&
			    (uint64_t)(2 + words + 1) * 4 <= plen &&
			    memcmp(&pl[2], "zwp_linux_dmabuf_v1", slen) == 0) {
				c->dmabuf_global = pl[0];
			}
		/* zwp_linux_dmabuf_feedback_v1.{main_device=2, tranche_target_device=4} */
		} else if (is_fb_id(c, obj) && (op == 2 || op == 4) &&
		    size == 16 && pl[0] == 4) {
			uint32_t ddev = pl[1];
			uint32_t maj = (ddev >> 8) & 0xffU;
			uint32_t min = ddev & 0xffU;
			if (maj == 34U)
				maj = 226U;
			uint64_t ldev = ((uint64_t)maj << 8) | (uint64_t)min;
			uint32_t out_msg[5] = {
				obj,
				(20U << 16) | op,
				8U,
				(uint32_t)ldev,
				(uint32_t)(ldev >> 32)
			};
			if (append_out(db, out_msg, sizeof(out_msg)) < 0)
				break;
			off += size;
			continue;
		}

		if (append_out(db, msg, size) < 0)
			break;
		off += size;
	}
	if (off > 0) {
		memmove(db->in, db->in + off, db->in_len - off);
		db->in_len -= off;
	}
}

static int
recv_into(int fd, struct dir_buf *db, int *eof_flag)
{
	if (db->in_len >= sizeof(db->in))
		return 0;

	struct iovec iov;
	iov.iov_base = db->in + db->in_len;
	iov.iov_len = sizeof(db->in) - db->in_len;

	char cbuf[CMSG_SPACE(sizeof(int) * MAX_SEND_FDS)];
	struct msghdr mh;
	memset(&mh, 0, sizeof(mh));
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;
	mh.msg_control = cbuf;
	mh.msg_controllen = sizeof(cbuf);

	ssize_t n = recvmsg(fd, &mh, 0);
	if (n < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
			return 0;
		return -1;
	}
	if (n == 0) {
		*eof_flag = 1;
		return 0;
	}
	db->in_len += (size_t)n;

	for (struct cmsghdr *cm = CMSG_FIRSTHDR(&mh); cm != NULL;
	    cm = CMSG_NXTHDR(&mh, cm)) {
		if (cm->cmsg_level == SOL_SOCKET &&
		    cm->cmsg_type == SCM_RIGHTS) {
			size_t dlen = cm->cmsg_len - CMSG_LEN(0);
			int count = (int)(dlen / sizeof(int));
			int *rfd = (int *)CMSG_DATA(cm);
			for (int i = 0; i < count; i++) {
				if (db->nfds < MAX_FDS)
					db->fds[db->nfds++] = rfd[i];
				else
					close(rfd[i]);
			}
		}
	}
	return 0;
}

static int
flush_out(int fd, struct dir_buf *db)
{
	if (db->out_len == 0)
		return 0;

	struct iovec iov;
	iov.iov_base = db->out;
	iov.iov_len = db->out_len;

	struct msghdr mh;
	memset(&mh, 0, sizeof(mh));
	mh.msg_iov = &iov;
	mh.msg_iovlen = 1;

	char cbuf[CMSG_SPACE(sizeof(int) * MAX_SEND_FDS)];
	int send_nfds = (db->nfds > MAX_SEND_FDS) ? MAX_SEND_FDS : db->nfds;
	if (send_nfds > 0) {
		mh.msg_control = cbuf;
		mh.msg_controllen = CMSG_SPACE(sizeof(int) * (size_t)send_nfds);
		struct cmsghdr *cm = CMSG_FIRSTHDR(&mh);
		cm->cmsg_level = SOL_SOCKET;
		cm->cmsg_type = SCM_RIGHTS;
		cm->cmsg_len = CMSG_LEN(sizeof(int) * (size_t)send_nfds);
		memcpy(CMSG_DATA(cm), db->fds, sizeof(int) * (size_t)send_nfds);
	}

	ssize_t n = sendmsg(fd, &mh, MSG_NOSIGNAL);
	if (n < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
			return 0;
		return -1;
	}
	if (n == 0)
		return 0;

	if (send_nfds > 0) {
		for (int i = 0; i < send_nfds; i++)
			close(db->fds[i]);
		memmove(db->fds, db->fds + send_nfds,
		    sizeof(int) * (size_t)(db->nfds - send_nfds));
		db->nfds -= send_nfds;
	}
	memmove(db->out, db->out + n, db->out_len - (size_t)n);
	db->out_len -= (size_t)n;
	return 0;
}

static int
connect_unix(const char *path)
{
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0)
		return -1;
	struct sockaddr_un un;
	memset(&un, 0, sizeof(un));
	un.sun_family = AF_UNIX;
	if (strlen(path) >= sizeof(un.sun_path)) {
		close(fd);
		errno = ENAMETOOLONG;
		return -1;
	}
	strcpy(un.sun_path, path);
	if (connect(fd, (struct sockaddr *)&un, sizeof(un)) < 0) {
		close(fd);
		return -1;
	}
	set_nonblock(fd);
	return fd;
}

int
main(int argc, char **argv)
{
	const char *in_path = NULL;
	const char *out_path = NULL;
	char def_in[256], def_out[256];

	for (int i = 1; i < argc; i++) {
		if (strcmp(argv[i], "-i") == 0 && i + 1 < argc) {
			in_path = argv[++i];
		} else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
			out_path = argv[++i];
		} else {
			fprintf(stderr, "Usage: %s [-i <host_wayland_sock>] "
			    "[-o <linux_wayland_sock>]\n", argv[0]);
			return 2;
		}
	}

	if (in_path == NULL || out_path == NULL) {
		const char *xdg = getenv("XDG_RUNTIME_DIR");
		const char *wld = getenv("WAYLAND_DISPLAY");
		if (xdg == NULL || xdg[0] == 0) {
			fprintf(stderr, "error: set XDG_RUNTIME_DIR or pass "
			    "-i/-o\n");
			return 2;
		}
		if (wld == NULL || wld[0] == 0)
			wld = "wayland-0";
		if (in_path == NULL) {
			snprintf(def_in, sizeof(def_in), "%s/%s", xdg, wld);
			in_path = def_in;
		}
		if (out_path == NULL) {
			snprintf(def_out, sizeof(def_out),
			    "%s/wayland-linux-0", xdg);
			out_path = def_out;
		}
	}

	signal(SIGPIPE, SIG_IGN);
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);

	int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (lfd < 0) {
		perror("socket");
		return 1;
	}
	struct sockaddr_un lun;
	memset(&lun, 0, sizeof(lun));
	lun.sun_family = AF_UNIX;
	if (strlen(out_path) >= sizeof(lun.sun_path)) {
		fprintf(stderr, "error: output socket path too long\n");
		close(lfd);
		return 1;
	}
	unlink(out_path);
	strcpy(lun.sun_path, out_path);
	if (bind(lfd, (struct sockaddr *)&lun, sizeof(lun)) < 0) {
		perror("bind");
		close(lfd);
		return 1;
	}
	if (listen(lfd, 16) < 0) {
		perror("listen");
		unlink(out_path);
		close(lfd);
		return 1;
	}
	set_nonblock(lfd);

	for (int i = 0; i < MAX_CONNS; i++) {
		g_conns[i].cfd = -1;
		g_conns[i].sfd = -1;
	}

	while (!g_stop) {
		struct pollfd pfds[1 + MAX_CONNS * 2];
		int pmap[1 + MAX_CONNS * 2];
		int nf = 0;

		pfds[nf].fd = lfd;
		pfds[nf].events = POLLIN;
		pfds[nf].revents = 0;
		pmap[nf] = -1;
		nf++;

		for (int i = 0; i < MAX_CONNS; i++) {
			struct wl_conn *c = &g_conns[i];
			if (!c->active)
				continue;
			short cev = 0, sev = 0;
			if (!c->c_eof && c->c2s.in_len < sizeof(c->c2s.in))
				cev |= POLLIN;
			if (c->s2c.out_len > 0)
				cev |= POLLOUT;
			if (!c->s_eof && c->s2c.in_len < sizeof(c->s2c.in))
				sev |= POLLIN;
			if (c->c2s.out_len > 0)
				sev |= POLLOUT;

			pfds[nf].fd = c->cfd;
			pfds[nf].events = cev;
			pfds[nf].revents = 0;
			pmap[nf] = i * 2;
			nf++;

			pfds[nf].fd = c->sfd;
			pfds[nf].events = sev;
			pfds[nf].revents = 0;
			pmap[nf] = i * 2 + 1;
			nf++;
		}

		int pr = poll(pfds, (nfds_t)nf, 200);
		if (pr < 0) {
			if (errno == EINTR)
				continue;
			perror("poll");
			break;
		}
		if (pr == 0)
			continue;

		if (pfds[0].revents & POLLIN) {
			int cfd = accept(lfd, NULL, NULL);
			if (cfd >= 0) {
				set_nonblock(cfd);
				int slot = -1;
				for (int i = 0; i < MAX_CONNS; i++) {
					if (!g_conns[i].active) {
						slot = i;
						break;
					}
				}
				int sfd = (slot >= 0) ?
				    connect_unix(in_path) : -1;
				if (slot < 0 || sfd < 0) {
					if (sfd >= 0)
						close(sfd);
					close(cfd);
				} else {
					struct wl_conn *c = &g_conns[slot];
					memset(c, 0, sizeof(*c));
					c->active = 1;
					c->cfd = cfd;
					c->sfd = sfd;
				}
			}
		}

		for (int p = 1; p < nf; p++) {
			int idx = pmap[p] / 2;
			int is_srv = pmap[p] & 1;
			struct wl_conn *c = &g_conns[idx];
			if (!c->active)
				continue;
			short rev = pfds[p].revents;
			if (rev & POLLERR) {
				close_conn(c);
				continue;
			}
			if (rev & (POLLIN | POLLHUP)) {
				int r = is_srv ?
				    recv_into(c->sfd, &c->s2c, &c->s_eof) :
				    recv_into(c->cfd, &c->c2s, &c->c_eof);
				if (r < 0) {
					close_conn(c);
					continue;
				}
				if (is_srv)
					process_s2c(c);
				else
					process_c2s(c);
			}
			if (rev & POLLOUT) {
				int r = is_srv ?
				    flush_out(c->sfd, &c->c2s) :
				    flush_out(c->cfd, &c->s2c);
				if (r < 0) {
					close_conn(c);
					continue;
				}
			}
		}

		for (int i = 0; i < MAX_CONNS; i++) {
			struct wl_conn *c = &g_conns[i];
			if (!c->active)
				continue;
			if (flush_out(c->sfd, &c->c2s) < 0 ||
			    flush_out(c->cfd, &c->s2c) < 0) {
				close_conn(c);
				continue;
			}
			if ((c->c_eof && c->c2s.out_len == 0) ||
			    (c->s_eof && c->s2c.out_len == 0)) {
				close_conn(c);
			}
		}
	}

	for (int i = 0; i < MAX_CONNS; i++)
		close_conn(&g_conns[i]);
	close(lfd);
	unlink(out_path);
	return 0;
}
