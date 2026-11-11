/* Preloaded into a loopback client test.  The first select() that reports a
 * writable descriptor returns BX_TEST_SELECT_DELAY_MS late: the client then
 * looks at a socket that became ready before a deadline only after that
 * deadline has passed.  Every other call is passed through untouched. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <sys/select.h>
#include <unistd.h>

int select(int nfds, fd_set *rd, fd_set *wr, fd_set *ex, struct timeval *timeout)
{
	int (*real)(int, fd_set *, fd_set *, fd_set *, struct timeval *) =
		dlsym(RTLD_NEXT, "select");
	static int done;
	const char *ms = getenv("BX_TEST_SELECT_DELAY_MS");
	int rc = real(nfds, rd, wr, ex, timeout), fd;

	if (rc <= 0 || !wr || !ms || done)
		return rc;
	for (fd = 0; fd < nfds; fd++)
		if (FD_ISSET(fd, wr))
		{
			done = 1;
			usleep(atoi(ms) * 1000);
			break;
		}
	return rc;
}
