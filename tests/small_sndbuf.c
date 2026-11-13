/* Test only: sockets the client connects or accepts get SO_SNDBUF set to
 * $BX_TEST_SNDBUF, so a peer that reads slowly or not at all fills the
 * client's send buffer soon.  Nothing else is changed. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <sys/socket.h>

static void small(int fd)
{
	const char *size = getenv("BX_TEST_SNDBUF");
	int n;

	if (fd >= 0 && size && (n = atoi(size)) > 0)
		setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &n, sizeof n);
}

int connect(int fd, const struct sockaddr *addr, socklen_t len)
{
	static int (*real_connect)(int, const struct sockaddr *, socklen_t);

	if (!real_connect)
		real_connect = (int (*)(int, const struct sockaddr *, socklen_t))dlsym(RTLD_NEXT, "connect");
	small(fd);
	return real_connect(fd, addr, len);
}

int accept(int fd, struct sockaddr *addr, socklen_t *len)
{
	static int (*real_accept)(int, struct sockaddr *, socklen_t *);
	int s;

	if (!real_accept)
		real_accept = (int (*)(int, struct sockaddr *, socklen_t *))dlsym(RTLD_NEXT, "accept");
	small(s = real_accept(fd, addr, len));
	return s;
}
