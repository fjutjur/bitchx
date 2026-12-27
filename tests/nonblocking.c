/* Check the actual configured socket helpers, not only preprocessor flags. */
#undef NDEBUG
#include "irc.h"
#include "ircaux.h"
#include <assert.h>

int main(void)
{
	int pair[2], flags, rc;
	ssize_t n;
	char byte;
	rc = socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
	assert(rc == 0);
	rc = BX_set_non_blocking(pair[0]);
	assert(rc == 0);
	flags = fcntl(pair[0], F_GETFL);
	assert(flags >= 0 && (flags & O_NONBLOCK));
	errno = 0;
	n = read(pair[0], &byte, 1);
	assert(n == -1);
	assert(errno == EAGAIN || errno == EWOULDBLOCK);
	rc = BX_set_blocking(pair[0]);
	assert(rc == 0);
	flags = fcntl(pair[0], F_GETFL);
	assert(flags >= 0 && !(flags & O_NONBLOCK));
	rc = close(pair[0]);
	assert(rc == 0);
	rc = close(pair[1]);
	assert(rc == 0);
	puts("configured nonblocking socket helpers: PASS");
	return 0;
}
