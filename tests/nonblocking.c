/* Check the actual configured socket helpers, not only preprocessor flags. */
#include "irc.h"
#include "ircaux.h"
#include <assert.h>

int main(void)
{
	int pair[2], flags;
	char byte;
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
	assert(BX_set_non_blocking(pair[0]) == 0);
	flags = fcntl(pair[0], F_GETFL);
	assert(flags >= 0 && (flags & O_NONBLOCK));
	errno = 0;
	assert(read(pair[0], &byte, 1) == -1);
	assert(errno == EAGAIN || errno == EWOULDBLOCK);
	assert(BX_set_blocking(pair[0]) == 0);
	flags = fcntl(pair[0], F_GETFL);
	assert(flags >= 0 && !(flags & O_NONBLOCK));
	assert(close(pair[0]) == 0 && close(pair[1]) == 0);
	puts("configured nonblocking socket helpers: PASS");
	return 0;
}
