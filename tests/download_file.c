#undef NDEBUG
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
	int fd = open(path, O_RDONLY), rc;
	ssize_t n;
	assert(fd >= 0);
	n = read(fd, buffer, sizeof(buffer));
	assert(n == (ssize_t)strlen(expected));
	assert(!memcmp(buffer, expected, strlen(expected)));
	rc = close(fd);
	assert(rc == 0);
}

int main(void)
{
	char dir[] = "/tmp/bitchx-download-XXXXXX";
	int fd, reader, rc, flags;
	ssize_t written;
	struct stat st;
	mode_t old_umask = umask(0022);
	char *tmp = mkdtemp(dir);
	assert(tmp);
	rc = chdir(dir);
	assert(rc == 0);
	fd = bx_open_download("file", O_CREAT | O_EXCL);
	assert(fd >= 0);
	flags = fcntl(fd, F_GETFD);
	assert(flags >= 0 && (flags & FD_CLOEXEC));
	rc = fstat(fd, &st);
	assert(rc == 0 && (st.st_mode & 0777) == 0644);
	flags = fcntl(fd, F_GETFL);
	assert(flags >= 0 && !(flags & O_NONBLOCK));
	written = write(fd, "old", 3);
	assert(written == 3);
	rc = close(fd);
	assert(rc == 0);
	fd = bx_open_download("file", O_CREAT | O_EXCL);
	assert(fd < 0 && errno == EEXIST);
	content("file", "old");
	rc = symlink("file", "symlink");
	assert(rc == 0);
	fd = bx_open_download("symlink", O_TRUNC);
	assert(fd < 0);
	rc = link("file", "hardlink");
	assert(rc == 0);
	fd = bx_open_download("hardlink", O_TRUNC);
	assert(fd < 0);
	content("file", "old");
	rc = unlink("hardlink");
	assert(rc == 0);
	rc = mkfifo("fifo", 0600);
	assert(rc == 0);
	reader = open("fifo", O_RDONLY | O_NONBLOCK);
	assert(reader >= 0);
	fd = bx_open_download("fifo", O_TRUNC);
	assert(fd < 0);
	rc = close(reader);
	assert(rc == 0);
	fd = bx_open_download("/dev/null", O_TRUNC);
	assert(fd < 0);
	fd = bx_open_download("file", O_APPEND);
	assert(fd >= 0);
	written = write(fd, "more", 4);
	assert(written == 4);
	rc = close(fd);
	assert(rc == 0);
	content("file", "oldmore");
	fd = bx_open_download("file", O_TRUNC);
	assert(fd >= 0);
	rc = close(fd);
	assert(rc == 0);
	content("file", "");
	fd = bx_open_download("missing", O_APPEND);
	assert(fd < 0);
	fd = bx_open_download(NULL, O_CREAT);
	assert(fd < 0);
	rc = unlink("file");
	assert(rc == 0);
	rc = unlink("symlink");
	assert(rc == 0);
	rc = unlink("fifo");
	assert(rc == 0);
	rc = chdir("/");
	assert(rc == 0);
	rc = rmdir(dir);
	assert(rc == 0);
	umask(old_umask);
	puts("download files: PASS (exclusive create, truncate, append, links, FIFO)");
	return 0;
}
