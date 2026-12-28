/* Private settings, logs and DCC destinations. See COPYRIGHT. */
#include "defs.h"
#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include "private_file.h"

static int open_checked(const char *path, int flags, mode_t mode, int private_mode)
{
#ifdef O_NOFOLLOW
	int fd, current, saved_errno;
	struct stat st;
	int truncate = flags & O_TRUNC;
	if (!path || !*path || (flags & ~(O_CREAT | O_EXCL | O_TRUNC | O_APPEND)))
	{
		errno = EINVAL;
		return -1;
	}
	flags = (flags & ~O_TRUNC) | O_WRONLY | O_NOFOLLOW | O_NONBLOCK;
#ifdef O_CLOEXEC
	flags |= O_CLOEXEC;
#endif
	fd = open(path, flags, mode);
	if (fd < 0)
		return -1;
	if (fstat(fd, &st) < 0)
		goto fail;
	if (!S_ISREG(st.st_mode) || st.st_uid != getuid() || st.st_nlink != 1)
	{
		errno = EPERM;
		goto fail;
	}
	if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 ||
	    (private_mode && fchmod(fd, 0600) < 0))
		goto fail;
	current = fcntl(fd, F_GETFL);
	if (current < 0 || fcntl(fd, F_SETFL, current & ~O_NONBLOCK) < 0)
		goto fail;
	if (truncate && ftruncate(fd, 0) < 0)
		goto fail;
	return fd;
fail:
	saved_errno = errno;
	close(fd);
	errno = saved_errno;
	return -1;
#else
	(void)path; (void)flags; (void)mode; (void)private_mode;
	errno = ENOSYS;
	return -1;
#endif
}

int bx_open_download(const char *path, int flags)
{
	return open_checked(path, flags, 0644, 0);
}

FILE *bx_fopen_private(const char *path, int append)
{
	int fd, saved_errno;
	FILE *fp;
	fd = open_checked(path, O_CREAT | (append ? O_APPEND : O_TRUNC), 0600, 1);
	if (fd < 0)
		return NULL;
	fp = fdopen(fd, append ? "a" : "w");
	if (fp)
		return fp;
	saved_errno = errno;
	close(fd);
	errno = saved_errno;
	return NULL;
}
