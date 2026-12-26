/* Preloaded into the client by first_connect_delay.  gettimeofday() reports
 * whole seconds, as the client's own clock does on a system without that
 * call, and stays in the second of the first call: what waits for the clock
 * to move on waits for good, not for a part of a second. */
#include <stddef.h>
#include <sys/time.h>
#include <time.h>

int gettimeofday(struct timeval *restrict tv, void *restrict tz)
{
	static time_t second;

	(void)tz;
	if (!second)
		second = time(NULL);
	tv->tv_sec = second;
	tv->tv_usec = 0;
	return 0;
}
