/* Compile the actual helper functions; unused terminal code is discarded. */
#define main scrbx_main
#include "../source/scr-bx.c"
#undef main
#include <assert.h>

int main(void)
{
	char path[] = "/tmp/bx-cookie-test-XXXXXX", other[200];
	char expected[] = "abcdefghijklmnopqrstuvwxyzAB\n";
	char long_cookie[200];
	int fd = mkstemp(path);
	assert(fd >= 0);
	assert(write(fd, expected, 29) == 29); close(fd);
	assert(!strcmp(get_cookie(path), "abcdefghijklmnopqrstuvwxyzAB"));
	assert(chmod(path, 0644) == 0); assert(!*get_cookie(path));
	assert(chmod(path, 0600) == 0);
	snprintf(other, sizeof other, "%s-link", path);
	assert(symlink(path, other) == 0); assert(!*get_cookie(other)); unlink(other);
	assert(link(path, other) == 0); assert(!*get_cookie(other)); unlink(other);
	fd = open(path, O_WRONLY | O_TRUNC); assert(fd >= 0);
	memset(long_cookie, 'X', sizeof long_cookie);
	assert(write(fd, long_cookie, sizeof long_cookie) == sizeof long_cookie); close(fd);
	assert(!*get_cookie(path));
	fd = open(path, O_WRONLY | O_TRUNC); assert(fd >= 0);
	assert(write(fd, expected, 28) == 28); close(fd);
	assert(!*get_cookie(path));
	fd = open(path, O_WRONLY | O_TRUNC); assert(fd >= 0);
	expected[10] = 0;
	assert(write(fd, expected, 29) == 29); close(fd);
	assert(!*get_cookie(path)); unlink(path);
	assert(mkfifo(path, 0600) == 0); assert(!*get_cookie(path)); unlink(path);
	assert(!*get_cookie(path));
	puts("actual scr-bx cookie reader rejects long, malformed and unsafe files");
	return 0;
}
