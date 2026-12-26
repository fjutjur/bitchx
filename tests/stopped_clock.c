/* Preloaded into the client by first_connect_delay.  The clock has whole
 * seconds, as the client's own has on a system without gettimeofday(), and
 * never moves on: what waits for it waits for good, not for a part of a
 * second.  time() and gettimeofday() agree, whichever the client uses. */
#include <stddef.h>
#include <sys/time.h>
#include <time.h>

#define STOPPED 1700000000	/* first_connect_delay.py expects this one */

time_t time(time_t *t)
{
	if (t)
		*t = STOPPED;
	return STOPPED;
}

int gettimeofday(struct timeval *restrict tv, void *restrict tz)
{
	(void)tz;
	tv->tv_sec = STOPPED;
	tv->tv_usec = 0;
	return 0;
}
