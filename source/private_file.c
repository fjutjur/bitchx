/* Private settings and logs. See COPYRIGHT for the project license. */
#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include "private_file.h"

FILE *bx_fopen_private(const char *path, int append)
{
#ifdef O_NOFOLLOW
	int fd, flags, saved_errno;
	struct stat st;
	FILE *fp;

	if (!path || !*path)
	{
		errno = EINVAL;
		return NULL;
	}
	/* Check the actual opened file before truncation. Nonblocking open
	 * prevents a pre-existing FIFO from hanging the client. */
	flags = O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK;
	if (append)
		flags |= O_APPEND;
#ifdef O_CLOEXEC
	flags |= O_CLOEXEC;
#endif
	fd = open(path, flags, 0600);
	if (fd < 0)
		return NULL;
	if (fstat(fd, &st) < 0)
		goto fail;
	if (!S_ISREG(st.st_mode) || st.st_uid != getuid() || st.st_nlink != 1)
	{
		errno = EPERM;
		goto fail;
	}
	/* Restrict existing files before writing; operate on the checked fd. */
	if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 || fchmod(fd, 0600) < 0)
		goto fail;
	flags = fcntl(fd, F_GETFL);
	if (flags < 0 || fcntl(fd, F_SETFL, flags & ~O_NONBLOCK) < 0)
		goto fail;
	if (!append && ftruncate(fd, 0) < 0)
		goto fail;
	fp = fdopen(fd, append ? "a" : "w");
	if (fp)
		return fp;
fail:
	saved_errno = errno;
	close(fd);
	errno = saved_errno;
	return NULL;
#else
	/* Fail closed on platforms without final-component symlink protection. */
	(void)path;
	(void)append;
	errno = ENOSYS;
	return NULL;
#endif
}
