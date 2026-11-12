/* Test only: inject one regular-file short write or write error, or one
 * failed socket write or send of a line containing
 * $BX_TEST_SOCKET_WRITE_FAULT. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

static int socket_injected;

/* The marked line, once, on a socket: the socket is full. */
static int socket_fault(int fd, const void *buf, size_t count)
{
    struct stat st;
    const char *marker = getenv("BX_TEST_SOCKET_WRITE_FAULT");

    if (marker && !socket_injected && memmem(buf, count, marker, strlen(marker)) &&
        fstat(fd, &st) == 0 && S_ISSOCK(st.st_mode)) {
        socket_injected = 1;
        errno = EAGAIN;
        return 1;
    }
    return 0;
}

ssize_t send(int fd, const void *buf, size_t count, int flags)
{
    static ssize_t (*real_send)(int, const void *, size_t, int);
    if (!real_send)
        real_send = dlsym(RTLD_NEXT, "send");
    if (socket_fault(fd, buf, count))
        return -1;
    return real_send(fd, buf, count, flags);
}

ssize_t write(int fd, const void *buf, size_t count)
{
    static ssize_t (*real_write)(int, const void *, size_t);
    static int injected;
    struct stat st;
    const char *mode = getenv("BX_TEST_WRITE_FAULT");
    if (!real_write)
        real_write = dlsym(RTLD_NEXT, "write");
    if (socket_fault(fd, buf, count))
        return -1;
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
