/*
 * Copyright 2018 Joey Hewitt <joey@joeyhewitt.com>
 *
 * This file is part of libqipcrtr4msmipc.
 *
 * libqipcrtr4msmipc is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * libqipcrtr4msmipc is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with libqipcrtr4msmipc.  If not, see <http://www.gnu.org/licenses/>.
 */

#define _GNU_SOURCE
#include <sys/types.h>
#include <sys/socket.h>
#include <linux/msm_ipc.h>
#include <linux/qrtr.h>

#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <unistd.h>

#define IPC_ROUTER_NID_LOCAL            1 /* from ipc_router.h in MSM kernel fork */

/* helpers */
static int is_socket_msm_ipc(int sockfd);
static int translate_addr_msmipc2qipcrtr(const struct sockaddr *addr, struct sockaddr_qrtr *addr_qrtr);
static int translate_addr_qipcrtr2msmipc(const struct sockaddr *addr, struct sockaddr_msm_ipc *addr_mi);
#define DBG(fmt, ...) do { fprintf(stderr, "libqipcrtr4msmipc %s: " fmt "\n", __FUNCTION__, ##__VA_ARGS__); } while(0)
#define DIE(fmt, ...) do { \
	DBG(fmt, ##__VA_ARGS__); \
	exit(2); \
} while(0)
static inline int min(int a, int b);

/* original functions */
static int (*real_socket)(int domain, int type, int protocol);
static int (*real_bind)(int sockfd, const struct sockaddr *addr, socklen_t addrlen);
static int (*real_getsockname)(int sockfd, struct sockaddr *addr, socklen_t *addrlen);
static ssize_t (*real_sendto)(int sockfd, const void *buf, size_t len, int flags, const struct sockaddr *, socklen_t);
static ssize_t (*real_recvfrom)(int sockfd, void *buf, size_t len, int flags, struct sockaddr *src_addr, socklen_t *addrlen);
static ssize_t (*real_recvmsg)(int sockfd, struct msghdr *msg, int flags);
static ssize_t (*real_recv)(int sockfd, void *buf, size_t len, int flags);
static int (*real_poll)(struct pollfd *fds, nfds_t nfds, int timeout);
static int (*real_ppoll)(struct pollfd *fds, nfds_t nfds, const struct timespec *timeout, const sigset_t *sigmask);
static int (*real_close)(int fd);

#define LOAD_DLSYM(n) do { real_##n = dlsym(RTLD_NEXT, #n); } while(0)
__attribute__ ((__constructor__)) static void init() {
	LOAD_DLSYM(socket);
	LOAD_DLSYM(bind);
	LOAD_DLSYM(getsockname);
	LOAD_DLSYM(sendto);
	LOAD_DLSYM(recvfrom);
	LOAD_DLSYM(recvmsg);
	LOAD_DLSYM(recv);
	LOAD_DLSYM(poll);
	LOAD_DLSYM(ppoll);
	LOAD_DLSYM(close);
}

/* state storage */
#define MAX_SOCKET_STATES 32
#define MAX_QMI_SERVICE 255
#define MAX_PENDING_LOOKUP_REPLIES (MAX_QMI_SERVICE + 1)
#define MAX_PEEKED_MESSAGE_SIZE 65536
#define NO_QUEUED_DATAGRAM -2

struct socket_state {
	int in_use;
	int lock_initialized;
	int fd;
	pthread_mutex_t lock;
	uint32_t service;
	uint32_t instance;
	struct qrtr_ctrl_pkt pending[MAX_PENDING_LOOKUP_REPLIES];
	size_t pending_head;
	size_t pending_count;
	unsigned char peeked[MAX_PEEKED_MESSAGE_SIZE];
	ssize_t peeked_size;
	struct sockaddr_qrtr peeked_source;
};

static pthread_mutex_t states_lock = PTHREAD_MUTEX_INITIALIZER;
static struct socket_state states[MAX_SOCKET_STATES];

static struct socket_state *get_socket_state(int fd, int create)
{
	struct socket_state *free_state = NULL;
	struct socket_state *state = NULL;

	pthread_mutex_lock(&states_lock);
	for (size_t i = 0; i < MAX_SOCKET_STATES; i++) {
		if (states[i].in_use && states[i].fd == fd) {
			state = &states[i];
			break;
		}
		if (!states[i].in_use && !free_state)
			free_state = &states[i];
	}

	if (!state && create && free_state) {
		state = free_state;
		state->in_use = 1;
		state->fd = fd;
		if (!state->lock_initialized) {
			pthread_mutex_init(&state->lock, NULL);
			state->lock_initialized = 1;
		}
	}
	pthread_mutex_unlock(&states_lock);
	return state;
}

/*
 * AF_MSM_IPC has no QRTR nameserver socket. Client lookups are therefore
 * answered from IPC_ROUTER_IOCTL_LOOKUP_SERVER and queued as synthetic QRTR
 * control packets on the requesting socket.
 */

/* intercepted functions */
int socket(int domain, int type, int protocol) {
	int fd = real_socket(domain != AF_QIPCRTR ? domain : AF_MSM_IPC, type, protocol);

	if (fd >= 0 && domain == AF_QIPCRTR)
		get_socket_state(fd, 1);
	return fd;
}

int bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
	if (addr->sa_family == AF_QIPCRTR) {
		// we don't have enough information to bind on AF_MSM_IPC yet
		return 0;
	} else {
		return real_bind(sockfd, addr, addrlen);
	}
}

int getsockname(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
	// getsockname() on AF_MSM_IPC causes 'Unable to handle kernel NULL pointer dereference at virtual address 00000000'
	if (is_socket_msm_ipc(sockfd)) {
		struct socket_state *state = get_socket_state(sockfd, 1);
		// we have to lookup with an ioctl to get the node and port we're on
		struct {
			struct server_lookup_args lookup_args;
			struct msm_ipc_server_info srv_info;
		} ioctl_args = {
			.lookup_args = {
				.port_name = {
					.service = state ? state->service : 0,
					.instance = state ? state->instance : 0,
				},
				.num_entries_in_array = 1,
			},
		};
		int rc = ioctl(sockfd, IPC_ROUTER_IOCTL_LOOKUP_SERVER, &ioctl_args);
		if (rc < 0 || ioctl_args.lookup_args.num_entries_found != 1) {
			DBG("server info not found");
			struct sockaddr_qrtr ret = {
				.sq_family = AF_QIPCRTR,
				.sq_node = IPC_ROUTER_NID_LOCAL,
				.sq_port = 0, // XXX we don't know, but a valid sq_node should be good enough for libqrtr in this case
			};
			memcpy(addr, &ret, min(sizeof(ret), *addrlen));
			*addrlen = sizeof(ret);
			return 0;
		}
		DBG("found server at node=%d, port=%d", ioctl_args.srv_info.node_id, ioctl_args.srv_info.port_id);
		struct sockaddr_qrtr ret = {
			.sq_family = AF_QIPCRTR,
			.sq_node = ioctl_args.srv_info.node_id,
			.sq_port = ioctl_args.srv_info.port_id,
		};
		memcpy(addr, &ret, min(sizeof(ret), *addrlen));
		*addrlen = sizeof(ret);
		return 0;
	} else {
		return real_getsockname(sockfd, addr, addrlen);
	}
}

ssize_t sendto(int sockfd, const void *buf, size_t len, int flags, const struct sockaddr *dest_addr, socklen_t addrlen) {
	struct sockaddr_msm_ipc sami;

	if (translate_addr_qipcrtr2msmipc(dest_addr, &sami)) {
		struct sockaddr_qrtr *dest_addr_qrtr = (struct sockaddr_qrtr *)dest_addr;
		const struct qrtr_ctrl_pkt *qrtr_ctrl_pkt = buf;

		if (dest_addr_qrtr->sq_node == IPC_ROUTER_NID_LOCAL && dest_addr_qrtr->sq_port == QRTR_PORT_CTRL &&
			len >= sizeof(*qrtr_ctrl_pkt) &&
			qrtr_ctrl_pkt->cmd == QRTR_TYPE_NEW_SERVER) {

			// translate to bind()
			const struct sockaddr_msm_ipc bind_addr = {
				.family = AF_MSM_IPC,
				.address = {
					.addrtype = MSM_IPC_ADDR_NAME,
					.addr = {
						.port_name = {
							.service = qrtr_ctrl_pkt->server.service,
							.instance = qrtr_ctrl_pkt->server.instance,
						},
					},
				},
			};
			if (real_bind(sockfd, (struct sockaddr*)&bind_addr, sizeof(bind_addr)) < 0) {
				// leave bind()'s errno for caller
				return -1;
			}
			struct socket_state *state = get_socket_state(sockfd, 1);
			if (state) {
				pthread_mutex_lock(&state->lock);
				state->service = qrtr_ctrl_pkt->server.service;
				state->instance = qrtr_ctrl_pkt->server.instance;
				pthread_mutex_unlock(&state->lock);
			}
			return len; // indicate whole packet was sent
		}

		if (dest_addr_qrtr->sq_node == IPC_ROUTER_NID_LOCAL &&
			dest_addr_qrtr->sq_port == QRTR_PORT_CTRL &&
			len >= sizeof(*qrtr_ctrl_pkt) &&
			qrtr_ctrl_pkt->cmd == QRTR_TYPE_NEW_LOOKUP) {
			struct socket_state *state = get_socket_state(sockfd, 1);
			uint32_t first_service = qrtr_ctrl_pkt->server.service;
			uint32_t last_service = first_service;
			int wildcard = !first_service && !qrtr_ctrl_pkt->server.instance;

			if (!state) {
				errno = ENOBUFS;
				return -1;
			}
			if (wildcard) {
				first_service = 1;
				last_service = MAX_QMI_SERVICE;
			}

			pthread_mutex_lock(&state->lock);
			state->pending_head = 0;
			state->pending_count = 0;
			for (uint32_t service = first_service; service <= last_service; service++) {
				struct {
					struct server_lookup_args lookup_args;
					struct msm_ipc_server_info srv_info;
				} ioctl_args = {
					.lookup_args = {
						.port_name = {
							.service = service,
							.instance = qrtr_ctrl_pkt->server.instance,
						},
						.num_entries_in_array = 1,
					},
				};

				if (ioctl(sockfd, IPC_ROUTER_IOCTL_LOOKUP_SERVER, &ioctl_args) < 0 ||
					ioctl_args.lookup_args.num_entries_found != 1)
					continue;

				state->pending[state->pending_count++] = (struct qrtr_ctrl_pkt) {
					.cmd = QRTR_TYPE_NEW_SERVER,
					.server = {
						.service = service,
						.instance = qrtr_ctrl_pkt->server.instance,
						.node = ioctl_args.srv_info.node_id,
						.port = ioctl_args.srv_info.port_id,
					},
				};
			}

			if (wildcard)
				state->pending[state->pending_count++] = (struct qrtr_ctrl_pkt) {
					.cmd = QRTR_TYPE_NEW_SERVER,
				};
			pthread_mutex_unlock(&state->lock);
			return len;
		}

		return real_sendto(sockfd, buf, len, flags, (const struct sockaddr*)&sami, sizeof(sami));
	} else {
		return real_sendto(sockfd, buf, len, flags, dest_addr, addrlen);
	}
}

static ssize_t result_size(size_t copied, size_t full, int flags)
{
	return flags & MSG_TRUNC ? full : copied;
}

static void copy_source(struct sockaddr *dst, socklen_t *dst_len,
			const struct sockaddr_qrtr *source)
{
	if (!dst || !dst_len)
		return;
	memcpy(dst, source, min(*dst_len, sizeof(*source)));
	*dst_len = sizeof(*source);
}

static size_t copy_to_iov(const unsigned char *source, size_t len,
			  const struct iovec *iov, size_t iovlen)
{
	size_t copied = 0;

	for (size_t i = 0; i < iovlen && copied < len; i++) {
		size_t chunk = min(iov[i].iov_len, len - copied);
		memcpy(iov[i].iov_base, source + copied, chunk);
		copied += chunk;
	}
	return copied;
}

static ssize_t receive_pending(int sockfd, void *buf, size_t len, int flags,
			       struct sockaddr *source, socklen_t *source_len)
{
	struct socket_state *state = get_socket_state(sockfd, 0);
	struct sockaddr_qrtr control = {
		.sq_family = AF_QIPCRTR,
		.sq_node = IPC_ROUTER_NID_LOCAL,
		.sq_port = QRTR_PORT_CTRL,
	};
	size_t copied;

	if (!state)
		return NO_QUEUED_DATAGRAM;
	pthread_mutex_lock(&state->lock);
	if (state->pending_head >= state->pending_count) {
		pthread_mutex_unlock(&state->lock);
		return NO_QUEUED_DATAGRAM;
	}

	copied = min(len, sizeof(state->pending[state->pending_head]));
	memcpy(buf, &state->pending[state->pending_head], copied);
	if (!(flags & MSG_PEEK)) {
		state->pending_head++;
		if (state->pending_head == state->pending_count)
			state->pending_head = state->pending_count = 0;
	}
	pthread_mutex_unlock(&state->lock);
	copy_source(source, source_len, &control);
	return result_size(copied, sizeof(struct qrtr_ctrl_pkt), flags);
}

/* Called with state->lock held. */
static ssize_t cache_next_datagram(struct socket_state *state, int flags)
{
	struct sockaddr_msm_ipc source;
	socklen_t source_len = sizeof(source);
	ssize_t size;

	if (state->peeked_size)
		return state->peeked_size;

	size = real_recvfrom(state->fd, state->peeked, sizeof(state->peeked),
			     flags & ~MSG_PEEK, (struct sockaddr *)&source, &source_len);
	if (size < 0)
		return size;
	if (!translate_addr_msmipc2qipcrtr((const struct sockaddr *)&source,
					   &state->peeked_source)) {
		errno = EAFNOSUPPORT;
		return -1;
	}
	state->peeked_size = size;
	return size;
}

static ssize_t receive_cached(int sockfd, void *buf, size_t len, int flags,
			      struct sockaddr *source, socklen_t *source_len,
			      int fill_cache)
{
	struct socket_state *state = get_socket_state(sockfd, fill_cache);
	ssize_t full;
	size_t copied;

	if (!state)
		return NO_QUEUED_DATAGRAM;
	pthread_mutex_lock(&state->lock);
	if (!state->peeked_size && fill_cache) {
		full = cache_next_datagram(state, flags);
		if (full < 0) {
			pthread_mutex_unlock(&state->lock);
			return full;
		}
	}
	if (!state->peeked_size) {
		pthread_mutex_unlock(&state->lock);
		return NO_QUEUED_DATAGRAM;
	}

	full = state->peeked_size;
	copied = min(len, state->peeked_size);
	memcpy(buf, state->peeked, copied);
	copy_source(source, source_len, &state->peeked_source);
	if (!(flags & MSG_PEEK))
		state->peeked_size = 0;
	pthread_mutex_unlock(&state->lock);
	return result_size(copied, full, flags);
}

ssize_t recv(int sockfd, void *buf, size_t len, int flags)
{
	ssize_t size = receive_pending(sockfd, buf, len, flags, NULL, NULL);

	if (size != NO_QUEUED_DATAGRAM)
		return size;
	size = receive_cached(sockfd, buf, len, flags, NULL, NULL,
			      (flags & MSG_PEEK) && is_socket_msm_ipc(sockfd));
	if (size != NO_QUEUED_DATAGRAM)
		return size;
	return real_recv(sockfd, buf, len, flags);
}

ssize_t recvfrom(int sockfd, void *buf, size_t len, int flags,
		 struct sockaddr *src_addr, socklen_t *addrlen)
{
	struct sockaddr_msm_ipc source;
	socklen_t source_len = sizeof(source);
	ssize_t size;

	size = receive_pending(sockfd, buf, len, flags, src_addr, addrlen);
	if (size != NO_QUEUED_DATAGRAM)
		return size;
	size = receive_cached(sockfd, buf, len, flags, src_addr, addrlen,
			      (flags & MSG_PEEK) && is_socket_msm_ipc(sockfd));
	if (size != NO_QUEUED_DATAGRAM)
		return size;

	size = real_recvfrom(sockfd, buf, len, flags,
			     src_addr ? (struct sockaddr *)&source : NULL,
			     src_addr ? &source_len : NULL);
	if (size >= 0 && src_addr && addrlen) {
		struct sockaddr_qrtr qrtr_source;
		if (translate_addr_msmipc2qipcrtr((const struct sockaddr *)&source,
						   &qrtr_source))
			copy_source(src_addr, addrlen, &qrtr_source);
	}
	return size;
}

ssize_t recvmsg(int sockfd, struct msghdr *msg, int flags)
{
	unsigned char buffer[MAX_PEEKED_MESSAGE_SIZE];
	struct sockaddr_msm_ipc source;
	void *caller_name = msg->msg_name;
	socklen_t caller_name_len = msg->msg_namelen;
	ssize_t size;
	size_t copied;

	size = receive_pending(sockfd, buffer, sizeof(buffer), flags,
			       (struct sockaddr *)msg->msg_name, &msg->msg_namelen);
	if (size >= 0)
		goto copy_buffer;
	if (size != NO_QUEUED_DATAGRAM)
		return size;
	size = receive_cached(sockfd, buffer, sizeof(buffer), flags,
			      (struct sockaddr *)msg->msg_name, &msg->msg_namelen,
			      (flags & MSG_PEEK) && is_socket_msm_ipc(sockfd));
	if (size >= 0)
		goto copy_buffer;
	if (size != NO_QUEUED_DATAGRAM)
		return size;

	if (!is_socket_msm_ipc(sockfd))
		return real_recvmsg(sockfd, msg, flags);
	msg->msg_name = caller_name ? &source : NULL;
	msg->msg_namelen = caller_name ? sizeof(source) : 0;
	size = real_recvmsg(sockfd, msg, flags);
	msg->msg_name = caller_name;
	if (size >= 0 && caller_name) {
		struct sockaddr_qrtr qrtr_source;
		if (translate_addr_msmipc2qipcrtr((const struct sockaddr *)&source,
						   &qrtr_source))
			copy_source(caller_name, &caller_name_len, &qrtr_source);
		msg->msg_namelen = caller_name_len;
	}
	return size;

copy_buffer:
	copied = copy_to_iov(buffer, size, msg->msg_iov, msg->msg_iovlen);
	msg->msg_controllen = 0;
	msg->msg_flags = copied < (size_t)size ? MSG_TRUNC : 0;
	return result_size(copied, size, flags);
}

static int mark_pending(struct pollfd *fds, nfds_t nfds)
{
	int ready = 0;

	for (nfds_t i = 0; i < nfds; i++) {
		struct socket_state *state = get_socket_state(fds[i].fd, 0);
		if (!state)
			continue;
		pthread_mutex_lock(&state->lock);
		if (state->pending_head < state->pending_count) {
			fds[i].revents |= POLLIN;
			ready++;
		}
		pthread_mutex_unlock(&state->lock);
	}
	return ready;
}

int poll(struct pollfd *fds, nfds_t nfds, int timeout)
{
	if (mark_pending(fds, nfds)) {
		int result = real_poll(fds, nfds, 0);
		if (result < 0)
			return result;
		mark_pending(fds, nfds);
		result = 0;
		for (nfds_t i = 0; i < nfds; i++)
			result += !!fds[i].revents;
		return result;
	}
	return real_poll(fds, nfds, timeout);
}

int ppoll(struct pollfd *fds, nfds_t nfds, const struct timespec *timeout,
	  const sigset_t *sigmask)
{
	if (mark_pending(fds, nfds)) {
		const struct timespec zero = { 0, 0 };
		int result = real_ppoll(fds, nfds, &zero, sigmask);
		if (result < 0)
			return result;
		mark_pending(fds, nfds);
		result = 0;
		for (nfds_t i = 0; i < nfds; i++)
			result += !!fds[i].revents;
		return result;
	}
	return real_ppoll(fds, nfds, timeout, sigmask);
}

int close(int fd)
{
	struct socket_state *state = get_socket_state(fd, 0);
	int result = real_close(fd);

	if (!result && state) {
		pthread_mutex_lock(&states_lock);
		pthread_mutex_lock(&state->lock);
		state->in_use = 0;
		state->pending_head = state->pending_count = 0;
		state->peeked_size = 0;
		pthread_mutex_unlock(&state->lock);
		pthread_mutex_unlock(&states_lock);
	}
	return result;
}

/* helpers */
static int translate_addr_msmipc2qipcrtr(const struct sockaddr *addr, struct sockaddr_qrtr *addr_qrtr) {
	if (addr->sa_family != AF_MSM_IPC) {
		return 0;
	}

	const struct sockaddr_msm_ipc *addr_mi = (const struct sockaddr_msm_ipc *)addr;

	if (addr_mi->address.addrtype != MSM_IPC_ADDR_ID) {
		// as far as I can see in the kernel, this won't happen in the usecases we cover
		DIE("got something other than MSM_IPC_ADDR_ID");
	}
	struct sockaddr_qrtr ret = {
		.sq_family = AF_QIPCRTR,
		.sq_node = addr_mi->address.addr.port_addr.node_id,
		.sq_port = addr_mi->address.addr.port_addr.port_id,
	};
	*addr_qrtr = ret;
	return 1;
}

static int translate_addr_qipcrtr2msmipc(const struct sockaddr *addr, struct sockaddr_msm_ipc *addr_mi) {
	if (addr->sa_family != AF_QIPCRTR) {
		return 0;
	}

	const struct sockaddr_qrtr *addr_qrtr = (const struct sockaddr_qrtr *)addr;

	struct sockaddr_msm_ipc ret = {
		.family = AF_MSM_IPC,
		.address = {
			.addrtype = MSM_IPC_ADDR_ID,
			.addr = {
				.port_addr = {
					.node_id = addr_qrtr->sq_node,
					.port_id = addr_qrtr->sq_port,
				},
			},
		},
	};

	*addr_mi = ret;
	return 1;
}

static inline int min(int a, int b) {
	return a < b ? a : b;
}

static int is_socket_msm_ipc(int sockfd) {
	int domain;
	socklen_t length = sizeof(domain);

	if (getsockopt(sockfd, SOL_SOCKET, SO_DOMAIN, &domain, &length) < 0) {
		return 0;
	}

	return length == sizeof(domain) && domain == AF_MSM_IPC;
}
