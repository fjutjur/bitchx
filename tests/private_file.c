/* Exercise the real file-opening implementation in a temporary directory. */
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
	assert(fp);
	assert(fread(buf, 1, sizeof(buf) - 1, fp) == strlen(expected));
	assert(!strcmp(buf, expected));
	assert(fclose(fp) == 0);
}

int main(void)
{
	char dir[] = "/tmp/bitchx-private-XXXXXX";
	struct stat st;
	FILE *fp;
	int fd;
	assert(mkdtemp(dir));
	assert(chdir(dir) == 0);
	umask(0);
	fp = bx_fopen_private("settings", 0);
	assert(fp);
	fd = fileno(fp);
	assert(fstat(fd, &st) == 0 && (st.st_mode & 0777) == 0600);
	assert(fcntl(fd, F_GETFD) & FD_CLOEXEC);
	assert(!(fcntl(fd, F_GETFL) & O_NONBLOCK));
	assert(fputs("secret", fp) >= 0 && fclose(fp) == 0);
	assert(chmod("settings", 0644) == 0);
	fp = bx_fopen_private("settings", 1);
	assert(fp);
	assert(fstat(fileno(fp), &st) == 0 && (st.st_mode & 0777) == 0600);
	assert(fputs(" appended", fp) >= 0 && fclose(fp) == 0);
	contents("settings", "secret appended");
	assert(symlink("settings", "symlink") == 0);
	assert(!bx_fopen_private("symlink", 0));
	contents("settings", "secret appended");
	assert(symlink("absent", "dangling") == 0);
	assert(!bx_fopen_private("dangling", 0));
	assert(access("absent", F_OK) < 0);
	assert(link("settings", "hardlink") == 0);
	assert(!bx_fopen_private("hardlink", 0));
	contents("settings", "secret appended");
	assert(unlink("hardlink") == 0);
	assert(mkfifo("fifo", 0600) == 0);
	assert(!bx_fopen_private("fifo", 0));
	/* Even with a FIFO reader, reject before writing or changing mode. */
	fd = open("fifo", O_RDONLY | O_NONBLOCK);
	assert(fd >= 0);
	assert(!bx_fopen_private("fifo", 1));
	assert(close(fd) == 0);
	assert(!bx_fopen_private(".", 0));
	assert(!bx_fopen_private("/dev/null", 0));
	assert(!bx_fopen_private(NULL, 0));
	assert(!bx_fopen_private("", 0));
	fp = bx_fopen_private("settings", 0);
	assert(fp && fclose(fp) == 0);
	contents("settings", "");
	assert(unlink("settings") == 0);
	assert(unlink("symlink") == 0);
	assert(unlink("dangling") == 0);
	assert(unlink("fifo") == 0);
	assert(chdir("/") == 0 && rmdir(dir) == 0);
	puts("private files: PASS (permissions, append, truncate, links, FIFO, devices)");
	return 0;
}
