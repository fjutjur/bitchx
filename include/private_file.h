/* Private settings and logs. See COPYRIGHT for the project license. */
#ifndef BX_PRIVATE_FILE_H
#define BX_PRIVATE_FILE_H
#include <stdio.h>

/* Open a regular file owned by this user, mode 0600, without following a
 * final symlink or truncating an unchecked destination. append is boolean.
 * Parent directories must be trusted; this is not a path sandbox. */
FILE *bx_fopen_private(const char *path, int append);
#endif
