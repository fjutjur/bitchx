/* Test only: inject one regular-file short write or write error, or one
 * failed socket write of a line containing $BX_TEST_SOCKET_WRITE_FAULT. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

ssize_t write(int fd, const void *buf, size_t count)
{
    static ssize_t (*real_write)(int, const void *, size_t);
    static int injected;
    struct stat st;
    const char *mode = getenv("BX_TEST_WRITE_FAULT");
    static int socket_injected;
    const char *marker = getenv("BX_TEST_SOCKET_WRITE_FAULT");
    if (!real_write)
        real_write = dlsym(RTLD_NEXT, "write");
    if (marker && !socket_injected && memmem(buf, count, marker, strlen(marker)) &&
        fstat(fd, &st) == 0 && S_ISSOCK(st.st_mode)) {
        socket_injected = 1;
        errno = EAGAIN;
        return -1;
    }
    if (mode && !injected && count == 3 && !memcmp(buf, "abc", 3) &&
        fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
        injected = 1;
        if (!strcmp(mode, "short")) return real_write(fd, buf, 2);
        if (!strcmp(mode, "zero")) return 0;
        errno = !strcmp(mode, "eintr") ? EINTR : ENOSPC;
        return -1;
    }
    return real_write(fd, buf, count);
}
