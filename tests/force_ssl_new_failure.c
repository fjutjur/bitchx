/* Test only: SSL_new() fails, as it can when memory runs out.  Nothing
 * else is interposed. */
#include <openssl/ssl.h>

SSL *SSL_new(SSL_CTX *ctx)
{
	(void)ctx;
	return NULL;
}
