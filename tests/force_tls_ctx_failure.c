/* Force tls_client_ctx()'s minimum-version setup to fail during a loopback
 * client test. Interpose only the OpenSSL context control operation. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <openssl/ssl.h>

long SSL_CTX_ctrl(SSL_CTX *ctx, int cmd, long larg, void *parg)
{
	long (*real_ctrl)(SSL_CTX *, int, long, void *);

	if (cmd == SSL_CTRL_GET_MIN_PROTO_VERSION ||
	    cmd == SSL_CTRL_SET_MIN_PROTO_VERSION)
		return 0;
	real_ctrl = dlsym(RTLD_NEXT, "SSL_CTX_ctrl");
	return real_ctrl(ctx, cmd, larg, parg);
}
