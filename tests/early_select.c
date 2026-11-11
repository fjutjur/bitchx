/* Preloaded into a loopback client test.  For BX_TEST_EARLY_SELECT_MS after
 * the first select() that asks about a writable descriptor, every select()
 * returns at once with the write set as it was given and nothing to read.
 * new_select() does the same when buffered input is waiting: it returns
 * without calling select(), so a pending connect looks writable.  Every
 * other call is passed through untouched. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <sys/select.h>
#include <time.h>

int select(int nfds, fd_set *rd, fd_set *wr, fd_set *ex, struct timeval *timeout)
{
	int (*real)(int, fd_set *, fd_set *, fd_set *, struct timeval *) =
		dlsym(RTLD_NEXT, "select");
	static struct timespec start;
	static int started;
	const char *ms = getenv("BX_TEST_EARLY_SELECT_MS");
	struct timespec now;
	int fd, set = 0;

	if (!ms || !wr)
		return real(nfds, rd, wr, ex, timeout);
	for (fd = 0; fd < nfds; fd++)
		if (FD_ISSET(fd, wr))
			set++;
	if (!set)
		return real(nfds, rd, wr, ex, timeout);
	clock_gettime(CLOCK_MONOTONIC, &now);
	if (!started)
	{
		started = 1;
		start = now;
	}
	if ((now.tv_sec - start.tv_sec) * 1000 + (now.tv_nsec - start.tv_nsec) / 1000000 >= atoi(ms))
		return real(nfds, rd, wr, ex, timeout);
	if (rd)
		FD_ZERO(rd);
	if (ex)
		FD_ZERO(ex);
	return set;
}
