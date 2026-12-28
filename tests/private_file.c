/* Exercise the real file-opening implementation in a temporary directory. */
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

static void contents(const char *path, const char *expected)
{
	char buf[80] = {0};
	FILE *fp = fopen(path, "r");
	size_t n;
	int rc;
	assert(fp);
	n = fread(buf, 1, sizeof(buf) - 1, fp);
	assert(n == strlen(expected));
	assert(!strcmp(buf, expected));
	rc = fclose(fp);
	assert(rc == 0);
}

int main(void)
{
	char dir[] = "/tmp/bitchx-private-XXXXXX";
	struct stat st;
	FILE *fp;
	int fd, rc, flags;
	char *tmp = mkdtemp(dir);
	assert(tmp);
	rc = chdir(dir);
	assert(rc == 0);
	umask(0);
	fp = bx_fopen_private("settings", 0);
	assert(fp);
	fd = fileno(fp);
	rc = fstat(fd, &st);
	assert(rc == 0 && (st.st_mode & 0777) == 0600);
	flags = fcntl(fd, F_GETFD);
	assert(flags >= 0 && (flags & FD_CLOEXEC));
	flags = fcntl(fd, F_GETFL);
	assert(flags >= 0 && !(flags & O_NONBLOCK));
	rc = fputs("secret", fp);
	assert(rc >= 0);
	rc = fclose(fp);
	assert(rc == 0);
	rc = chmod("settings", 0644);
	assert(rc == 0);
	fp = bx_fopen_private("settings", 1);
	assert(fp);
	rc = fstat(fileno(fp), &st);
	assert(rc == 0 && (st.st_mode & 0777) == 0600);
	rc = fputs(" appended", fp);
	assert(rc >= 0);
	rc = fclose(fp);
	assert(rc == 0);
	contents("settings", "secret appended");
	rc = symlink("settings", "symlink");
	assert(rc == 0);
	fp = bx_fopen_private("symlink", 0);
	assert(!fp);
	contents("settings", "secret appended");
	rc = symlink("absent", "dangling");
	assert(rc == 0);
	fp = bx_fopen_private("dangling", 0);
	assert(!fp);
	rc = access("absent", F_OK);
	assert(rc < 0);
	rc = link("settings", "hardlink");
	assert(rc == 0);
	fp = bx_fopen_private("hardlink", 0);
	assert(!fp);
	contents("settings", "secret appended");
	rc = unlink("hardlink");
	assert(rc == 0);
	rc = mkfifo("fifo", 0600);
	assert(rc == 0);
	fp = bx_fopen_private("fifo", 0);
	assert(!fp);
	/* Even with a FIFO reader, reject before writing or changing mode. */
	fd = open("fifo", O_RDONLY | O_NONBLOCK);
	assert(fd >= 0);
	fp = bx_fopen_private("fifo", 1);
	assert(!fp);
	rc = close(fd);
	assert(rc == 0);
	fp = bx_fopen_private(".", 0);
	assert(!fp);
	fp = bx_fopen_private("/dev/null", 0);
	assert(!fp);
	fp = bx_fopen_private(NULL, 0);
	assert(!fp);
	fp = bx_fopen_private("", 0);
	assert(!fp);
	fp = bx_fopen_private("settings", 0);
	assert(fp);
	rc = fclose(fp);
	assert(rc == 0);
	contents("settings", "");
	rc = unlink("settings");
	assert(rc == 0);
	rc = unlink("symlink");
	assert(rc == 0);
	rc = unlink("dangling");
	assert(rc == 0);
	rc = unlink("fifo");
	assert(rc == 0);
	rc = chdir("/");
	assert(rc == 0);
	rc = rmdir(dir);
	assert(rc == 0);
	puts("private files: PASS (permissions, append, truncate, links, FIFO, devices)");
	return 0;
}
