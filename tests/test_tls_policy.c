/* Exercise the real context constructor and bounded handshake helper. */
#undef NDEBUG
#include "irc.h"
#include "tls.h"
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    SSL_CTX *ctx = tls_client_ctx();
    SSL *ssl;
    int pair[2], high, rc, flags;

    assert(ctx);
    assert(SSL_CTX_get_min_proto_version(ctx) >= TLS1_2_VERSION);
#ifdef TLS1_3_VERSION
    if (argc > 1)
        assert(SSL_CTX_get_min_proto_version(ctx) == TLS1_3_VERSION);
#endif
    ssl = SSL_new(ctx);
    assert(ssl);
    rc = tls_prepare(ssl, "localhost");
    assert(rc == 0);
    rc = socketpair(AF_UNIX, SOCK_STREAM, 0, pair);
    assert(rc == 0);
    rc = SSL_set_fd(ssl, pair[0]);
    assert(rc == 1);
    /* The other end stays silent.  No handshake may finish after timeout. */
    rc = tls_connect_deadline(ssl, pair[0], 1);
    assert(rc != 1);
    flags = fcntl(pair[0], F_GETFL);
    assert(flags >= 0 && !(flags & O_NONBLOCK));
    assert(!SSL_is_init_finished(ssl));
    rc = tls_connect_deadline(ssl, -1, 1);
    assert(rc == -1);
    /* Not all hosts allow this many descriptors; exercise the guard when so. */
    high = fcntl(pair[0], F_DUPFD, FD_SETSIZE);
    if (high >= 0)
    {
        errno = 0;
        rc = tls_connect_deadline(ssl, high, 1);
        assert(rc == -1);
        assert(errno == EINVAL);
        close(high);
    }
    close(pair[0]);
    close(pair[1]);
    SSL_free(ssl);
    SSL_CTX_free(ctx);
    return 0;
}
