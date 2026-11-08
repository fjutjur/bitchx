#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "private_file.h"

static void content(const char *path, const char *expected)
{
	char buffer[64] = {0};
	int fd = open(path, O_RDONLY);
	assert(fd >= 0);
	assert(read(fd, buffer, sizeof(buffer)) == (ssize_t)strlen(expected));
	assert(!memcmp(buffer, expected, strlen(expected)));
	assert(close(fd) == 0);
}

int main(void)
{
	char dir[] = "/tmp/bitchx-download-XXXXXX";
	int fd, reader;
	mode_t old_umask = umask(0022);
	assert(mkdtemp(dir) && chdir(dir) == 0);
	fd = bx_open_download("file", O_CREAT | O_EXCL);
	assert(fd >= 0);
	assert(fcntl(fd, F_GETFD) & FD_CLOEXEC);
	{ struct stat st; assert(fstat(fd, &st) == 0 && (st.st_mode & 0777) == 0644); }
	assert(!(fcntl(fd, F_GETFL) & O_NONBLOCK));
	assert(write(fd, "old", 3) == 3 && close(fd) == 0);
	assert(bx_open_download("file", O_CREAT | O_EXCL) < 0 && errno == EEXIST);
	content("file", "old");
	assert(symlink("file", "symlink") == 0);
	assert(bx_open_download("symlink", O_TRUNC) < 0);
	assert(link("file", "hardlink") == 0);
	assert(bx_open_download("hardlink", O_TRUNC) < 0);
	content("file", "old");
	assert(unlink("hardlink") == 0);
	assert(mkfifo("fifo", 0600) == 0);
	reader = open("fifo", O_RDONLY | O_NONBLOCK);
	assert(reader >= 0 && bx_open_download("fifo", O_TRUNC) < 0);
	assert(close(reader) == 0);
	assert(bx_open_download("/dev/null", O_TRUNC) < 0);
	fd = bx_open_download("file", O_APPEND);
	assert(fd >= 0 && write(fd, "more", 4) == 4 && close(fd) == 0);
	content("file", "oldmore");
	fd = bx_open_download("file", O_TRUNC);
	assert(fd >= 0 && close(fd) == 0);
	content("file", "");
	assert(bx_open_download("missing", O_APPEND) < 0);
	assert(bx_open_download(NULL, O_CREAT) < 0);
	assert(unlink("file") == 0 && unlink("symlink") == 0 && unlink("fifo") == 0);
	assert(chdir("/") == 0 && rmdir(dir) == 0);
	umask(old_umask);
	puts("download files: PASS (exclusive create, truncate, append, links, FIFO)");
	return 0;
}
