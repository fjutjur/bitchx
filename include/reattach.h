/* Local detach protocol. See COPYRIGHT for the project license. */
#ifndef BX_REATTACH_H
#define BX_REATTACH_H
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>
#include <stdio.h>
#include <time.h>

/* Keep the historical native layout: old scr-bx helpers use this frame. */
struct param {
	pid_t pgrp, pid;
	uid_t uid;
	int cols, rows;
	char tty[80], cookie[30], password[80], termid[81];
};

static inline int bx_attach_valid(const struct param *p)
{
	return p->pid > 1 && p->pgrp > 0 &&
		p->cols >= 2 && p->cols <= 1000 &&
		p->rows >= 2 && p->rows <= 1000 &&
		memchr(p->tty, 0, sizeof p->tty) &&
		memchr(p->cookie, 0, sizeof p->cookie) &&
		memchr(p->password, 0, sizeof p->password) &&
		memchr(p->termid, 0, sizeof p->termid);
}

/* A single absolute deadline covers every short read/write and EINTR. The
 * descriptor is nonblocking throughout, so a slow peer cannot defeat select.
 * This is a local handshake, never a server traffic path. */
static inline int bx_attach_transfer(int fd, void *data, size_t length,
	int writing, int seconds)
{
	struct timespec end, now;
	struct timeval wait;
	fd_set fds;
	size_t used = 0;
	int flags, result = -1, error;

	if (fd < 0 || fd >= FD_SETSIZE || seconds < 1)
	{
		errno = EINVAL;
		return -1;
	}
	if (clock_gettime(CLOCK_MONOTONIC, &end) < 0)
		return -1;
	end.tv_sec += seconds;
	flags = fcntl(fd, F_GETFL);
	if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
		return -1;
	while (used < length)
	{
		ssize_t n;
		if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
			break;
		wait.tv_sec = end.tv_sec - now.tv_sec;
		wait.tv_usec = (end.tv_nsec - now.tv_nsec) / 1000;
		if (wait.tv_usec < 0)
		{
			wait.tv_usec += 1000000;
			wait.tv_sec--;
		}
		if (wait.tv_sec < 0 || (!wait.tv_sec && !wait.tv_usec))
		{
			errno = ETIMEDOUT;
			break;
		}
		FD_ZERO(&fds);
		FD_SET(fd, &fds);
		n = select(fd + 1, writing ? NULL : &fds,
			writing ? &fds : NULL, NULL, &wait);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
		{
			if (!n) errno = ETIMEDOUT;
			break;
		}
		if (writing)
			n = send(fd, (char *)data + used, length - used,
#ifdef MSG_NOSIGNAL
				MSG_NOSIGNAL
#else
				0
#endif
			);
		else
			n = recv(fd, (char *)data + used, length - used, 0);
		if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
			continue;
		if (n <= 0)
		{
			if (!n) errno = ECONNRESET;
			break;
		}
		used += n;
	}
	if (used == length)
		result = 0;
	error = errno;
	if (fcntl(fd, F_SETFL, flags) < 0)
		return -1;
	errno = error;
	return result;
}

/* HOME is trusted. Reject untrusted .BitchX/screens components rather than
 * changing somebody else's directory permissions or following their links. */
static inline const char *bx_attach_socketpath(const char *home, char *path, size_t size)
{
	struct stat st;
	int n;
	if (!home || !*home)
	{
		errno = EINVAL;
		return NULL;
	}
	n = snprintf(path, size, "%s/.BitchX", home);
	if (n < 0 || (size_t)n >= size)
	{
		errno = ENAMETOOLONG;
		return NULL;
	}
	if (mkdir(path, 0700) < 0 && errno != EEXIST)
		return NULL;
	if (lstat(path, &st) < 0)
		return NULL;
	if (!S_ISDIR(st.st_mode) || st.st_uid != getuid() || (st.st_mode & 0022))
	{
		errno = EPERM;
		return NULL;
	}
	n = snprintf(path, size, "%s/.BitchX/screens", home);
	if (n < 0 || (size_t)n >= size)
	{
		errno = ENAMETOOLONG;
		return NULL;
	}
	if (mkdir(path, 0700) < 0 && errno != EEXIST)
		return NULL;
	if (lstat(path, &st) < 0)
		return NULL;
	if (!S_ISDIR(st.st_mode) || st.st_uid != getuid() || (st.st_mode & 0077))
	{
		errno = EPERM;
		return NULL;
	}
	return path;
}
#endif
