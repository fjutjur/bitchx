/* Checked regular file destinations. See COPYRIGHT. */
#ifndef BX_PRIVATE_FILE_H
#define BX_PRIVATE_FILE_H
#include <stdio.h>

/* Final symlinks, nonregular files, foreign owners and multiple links are
 * refused. Parent directories must be trusted; this is not a path sandbox. */
FILE *bx_fopen_private(const char *path, int append); /* mode 0600 */
/* flags: O_CREAT, O_EXCL, O_TRUNC, O_APPEND as needed; mode 0644/umask. */
int bx_open_download(const char *path, int flags);
#endif
