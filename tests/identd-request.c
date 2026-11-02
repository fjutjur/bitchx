/* Exercise identd_read through a local socketpair; no listener or traffic. */
#include "irc.h"
#include "module.h"
#include <assert.h>
#include <stdarg.h>
#include <sys/socket.h>
#include <unistd.h>

extern void identd_read(int);
extern int identd, already_identd;

char username[NAME_LEN + 1];
time_t now;
static Function_ptr functions[1000];
Function_ptr *global = functions;
static char response[512];
static int replies, closed;

static void log_message(const char *fmt, ...) { (void)fmt; }
static void close_request(int fd) { closed++; close(fd); }
static unsigned long set_flags(int fd, unsigned long flags)
{
    assert(fd == identd);
    assert(flags == (unsigned long)now);
    return flags;
}
static int send_reply(int fd, char *fmt, ...)
{
    va_list ap;
    int n;
    (void)fd;
    va_start(ap, fmt);
    n = vsnprintf(response, sizeof response, fmt, ap);
    va_end(ap);
    assert(n >= 0 && n < (int)sizeof response);
    replies++;
    return n;
}
static void check(const char *request, size_t length, const char *expected)
{
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    assert(send(pair[1], request, length, 0) == (ssize_t)length);
    shutdown(pair[1], SHUT_WR);
    replies = closed = 0;
    response[0] = 0;
    identd_read(pair[0]);
    assert(closed == 1);
    assert(replies == (expected != NULL));
    if (expected) assert(strcmp(response, expected) == 0);
    close(pair[1]);
}
int main(void)
{
    char long_request[99];
    memset(username, 'x', NAME_LEN);
    username[NAME_LEN] = 0;
    now = 7;
    identd = 99;
    global[PUT_IT] = (Function_ptr)log_message;
    global[DCC_PRINTF] = (Function_ptr)send_reply;
    global[CLOSE_SOCKETREAD] = (Function_ptr)close_request;
    global[SET_SOCKETFLAGS] = (Function_ptr)set_flags;
    check("123 , 456\r\n", 11,
          "123 , 456 : USERID : UNIX : xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\r\n");
    check("0,2\r\n", 5, NULL);
    check("+1,2\r\n", 7, NULL);
    check("-1,2\r\n", 7, NULL);
    check("65535,2\r\n", 9, NULL);
    check("123456,2\r\n", 10, NULL);
    check("1,2;junk\r\n", 10, NULL);
    check("1,2\0junk", 8, NULL);
    memset(long_request, '9', sizeof long_request);
    check(long_request, sizeof long_request, NULL);
    assert(already_identd > 0);
    puts("identd bounded requests: PASS");
    return 0;
}
