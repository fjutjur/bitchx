/* Test only: inject one regular-file short write or write error. */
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
    if (!real_write)
        real_write = dlsym(RTLD_NEXT, "write");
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
