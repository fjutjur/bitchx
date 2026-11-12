/* Test only: count the live SSL and SSL_CTX objects in the client.
 * OpenSSL calls ex_data callbacks when an object is created and when it
 * is really freed, not when a reference to it is dropped.  The counts
 * ("ssl ctx") are rewritten to the file named by $BX_TEST_TLS_COUNT after
 * every change.  Link with -lcrypto. */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <openssl/crypto.h>

static int live[2], out = -1;

static void save(void)
{
	char buf[32];
	int len = snprintf(buf, sizeof buf, "%10d %10d\n", live[0], live[1]);

	if (out >= 0 && pwrite(out, buf, len, 0) != len)
		abort();
}

static void born(void *parent, void *ptr, CRYPTO_EX_DATA *ad, int idx, long kind, void *argp)
{
	live[kind]++;
	save();
}

static void died(void *parent, void *ptr, CRYPTO_EX_DATA *ad, int idx, long kind, void *argp)
{
	live[kind]--;
	save();
}

__attribute__((constructor)) static void count_tls_objects(void)
{
	const char *path = getenv("BX_TEST_TLS_COUNT");

	if (!path || (out = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600)) < 0)
		return;
	if (CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX_SSL, 0, NULL, born, NULL, died) < 0 ||
	    CRYPTO_get_ex_new_index(CRYPTO_EX_INDEX_SSL_CTX, 1, NULL, born, NULL, died) < 0)
		abort();
	save();
}
