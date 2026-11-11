/* Test only: while the file named by $BX_TEST_HIGH_FD_FLAG exists, new
 * sockets get a descriptor at or above FD_SETSIZE, as on a client with
 * many files open.  Nothing else is changed. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

int socket(int domain, int type, int protocol)
{
	static int (*real_socket)(int, int, int);
	const char *flag = getenv("BX_TEST_HIGH_FD_FLAG");
	int fd, high;

	if (!real_socket)
		real_socket = (int (*)(int, int, int))dlsym(RTLD_NEXT, "socket");
	fd = real_socket(domain, type, protocol);
	if (fd < 0 || !flag || access(flag, F_OK) != 0)
		return fd;
	if ((high = fcntl(fd, F_DUPFD, FD_SETSIZE)) < 0)
		return fd;
	close(fd);
	return high;
}
