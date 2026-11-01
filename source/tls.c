/*
 * tls.c: certificate checks for TLS server connections.
 *
 * fjutjur patch (FJU-57), distributed under the same terms as the rest
 * of BitchX.  See the COPYRIGHT file.
 *
 * Upstream BitchX encrypts server connections with TLS (-s, /server -SSL,
 * /window server -SSL) but never checks the server's certificate, so a
 * man in the middle can read and change everything.  This file adds the
 * check.  After the handshake, and before anything is sent, a connection
 * is used only if:
 *
 *  - the pins file (CTOOLZ_DIR/tls_pins, normally ~/.BitchX/tls_pins)
 *    has an entry for this host and port and the certificate's SHA-256
 *    fingerprint matches it; or
 *  - there is no entry, and the certificate chains to a CA in the system
 *    trust store and is valid for the host name (or IP address) the user
 *    connected to.
 *
 * Anything else closes the connection.  There is no switch to turn the
 * check off.  Protocol versions and ciphers are left to the system's
 * OpenSSL configuration.
 *
 * Pins file: plain text, one entry per line, '#' starts a comment:
 *     host port fingerprint
 * fingerprint is 64 hex digits, colons optional, as printed by
 *     openssl x509 -noout -fingerprint -sha256
 * Several lines for the same host and port are allowed; any may match.
 * See doc/tls.txt.
 */

#ifndef TLS_UNIT_TEST
#include "irc.h"
#include "struct.h"
#include "ircaux.h"
#include "output.h"
#include "vars.h"
#include "ssl.h"
#define MAIN_SOURCE
#include "modval.h"
#endif

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include "tls.h"

#define PIN_LINE_MAX 512

static int hexval(int c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	c = tolower(c);
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	return -1;
}

/*
 * Parse 64 hex digits (colons allowed anywhere between them) into a
 * 32-byte SHA-256 fingerprint.  Returns 0 on success, -1 otherwise.
 */
int tls_parse_fingerprint(const char *s, unsigned char out[32])
{
	int n = 0, v;

	for (; *s; s++)
	{
		if (*s == ':')
			continue;
		if (n >= 64 || (v = hexval((unsigned char)*s)) < 0)
			return -1;
		if (n % 2 == 0)
			out[n / 2] = v << 4;
		else
			out[n / 2] |= v;
		n++;
	}
	return (n == 64) ? 0 : -1;
}

/* "AB:CD:...": 32 pairs, 31 colons, NUL = 96 bytes. */
void tls_format_fingerprint(const unsigned char fp[32], char out[96])
{
	static const char hex[] = "0123456789ABCDEF";
	int i;

	for (i = 0; i < 32; i++)
	{
		out[i * 3] = hex[fp[i] >> 4];
		out[i * 3 + 1] = hex[fp[i] & 15];
		out[i * 3 + 2] = (i < 31) ? ':' : '\0';
	}
}

/*
 * Read one line of at most size-1 characters into buf, without the newline.
 * Returns -1 at end of file, 1 if the line was too long or contained a NUL
 * byte (buf then holds only part of it), 0 otherwise.
 */
static int read_pin_line(FILE *f, char *buf, size_t size)
{
	size_t n = 0;
	int c, bad = 0;

	if ((c = getc(f)) == EOF)
		return -1;
	for (; c != EOF && c != '\n'; c = getc(f))
	{
		if (c == '\0' || n + 1 >= size)
			bad = 1;
		else
			buf[n++] = c;
	}
	buf[n] = '\0';
	return bad;
}

/*
 * Look host/port up in the pins file at 'path'.  Returns
 *    1  there is an entry for host/port and one of them matches fp
 *    0  no entry for host/port (or no pins file at all)
 *   -1  there are entries for host/port, none matches fp
 *   -2  the file can't be read, an entry for host/port is malformed, or
 *       a line is too long or contains a NUL byte (it might be an entry
 *       for host/port that can't be read whole)
 * Both negative results mean: refuse the connection.
 */
int tls_pin_check(const char *path, const char *host, int port, const unsigned char fp[32])
{
	char line[PIN_LINE_MAX];
	FILE *f;
	int found = 0, result = 0, bad;

	if (!(f = fopen(path, "r")))
		return (errno == ENOENT) ? 0 : -2;

	while ((bad = read_pin_line(f, line, sizeof line)) >= 0)
	{
		char *h, *p, *fps, *extra, *end, *save = NULL;
		unsigned char want[32];
		long lport;

		if (bad)
		{
			result = -2;
			continue;
		}
		if ((h = strchr(line, '#')))
			*h = '\0';
		if (!(h = strtok_r(line, " \t\r\n", &save)))
			continue;
		p = strtok_r(NULL, " \t\r\n", &save);
		fps = strtok_r(NULL, " \t\r\n", &save);
		extra = strtok_r(NULL, " \t\r\n", &save);

		if (strcasecmp(h, host))
			continue;
		if (!p)
		{
			result = -2;
			continue;
		}
		errno = 0;
		lport = strtol(p, &end, 10);
		if (*end || errno || lport < 1 || lport > 65535)
		{
			result = -2;
			continue;
		}
		if (lport != port)
			continue;

		found = 1;
		if (!fps || extra || tls_parse_fingerprint(fps, want) < 0)
		{
			result = -2;
			continue;
		}
		if (!memcmp(want, fp, 32) && result != -2)
			result = 1;
	}
	if (ferror(f))
		result = -2;
	fclose(f);

	if (result)
		return result;
	return found ? -1 : 0;
}

#if defined(HAVE_LIBSSL) && !defined(TLS_UNIT_TEST)

#include <arpa/inet.h>
#include <netinet/in.h>
#include <fcntl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <openssl/x509v3.h>

#if OPENSSL_VERSION_NUMBER < 0x10100000L
#error "TLS certificate checks need OpenSSL 1.1.0 or later; configure --without-ssl"
#endif
#ifndef SSL_OP_NO_RENEGOTIATION
/* fjutjur (FJU-57): without it a renegotiation could change the checked certificate */
#error "TLS certificate checks need SSL_OP_NO_RENEGOTIATION (OpenSSL 1.1.0h or later); configure --without-ssl"
#endif

/* Caller frees the result. */
static char *pins_path(void)
{
	char *dir = get_string_var(CTOOLZ_DIR_VAR), *copy = NULL, *exp, *path;

	/* expand_twiddle() writes into its argument, so give it a copy. */
	malloc_strcpy(&copy, (dir && *dir) ? dir : DEFAULT_CTOOLZ_DIR);
	exp = expand_twiddle(copy);
	new_free(&copy);
	if (!exp)
		return NULL;
	/*
	 * expand_twiddle() cuts at BIG_BUFFER_SIZE/4 bytes; a cut path could
	 * name a missing file, which would read as "no pins".  Refuse instead.
	 */
	if (strlen(exp) >= BIG_BUFFER_SIZE/4)
	{
		new_free(&exp);
		return NULL;
	}
	path = m_sprintf("%s/tls_pins", exp);
	new_free(&exp);
	return path;
}

/*
 * SSL_connect() on a socket that is otherwise blocking, but with a total
 * deadline: the socket is non-blocking during the handshake and we wait
 * in select() for at most what is left of 'seconds' (30 if 0).  A peer
 * that stalls or drips bytes, or a signal (^C), ends the handshake.
 * Returns SSL_connect()'s last result; anything but 1 is a failure.
 */
int tls_connect_deadline(SSL *ssl, int fd, int seconds)
{
	time_t end = time(NULL) + (seconds > 0 ? seconds : 30);
	int flags = fcntl(fd, F_GETFL), r;

	fcntl(fd, F_SETFL, flags | O_NONBLOCK);
	for (;;)
	{
		fd_set fds;
		struct timeval tv;
		time_t left;
		int e;

		if ((r = SSL_connect(ssl)) == 1)
			break;
		e = SSL_get_error(ssl, r);
		if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)
			break;
		if ((left = end - time(NULL)) <= 0)
			break;
		FD_ZERO(&fds);
		FD_SET(fd, &fds);
		tv.tv_sec = left;
		tv.tv_usec = 0;
		if (select(fd + 1, e == SSL_ERROR_WANT_READ ? &fds : NULL,
				   e == SSL_ERROR_WANT_WRITE ? &fds : NULL, NULL, &tv) <= 0)
			break;
	}
	fcntl(fd, F_SETFL, flags);
	return r;
}

SSL_CTX *tls_client_ctx(void)
{
	SSL_CTX *ctx;

	if (!(ctx = SSL_CTX_new(TLS_client_method())))
		return NULL;
	if (SSL_CTX_set_default_verify_paths(ctx) != 1)
	{
		SSL_CTX_free(ctx);
		return NULL;
	}
	/*
	 * SSL_VERIFY_NONE lets the handshake finish even for a certificate
	 * that can only be trusted through a pin (self-signed).  OpenSSL
	 * still verifies the chain and the host name and records the result;
	 * tls_verify_peer() reads it and closes the connection unless it is
	 * good or a pin matches.  Nothing is sent before that check.
	 */
	SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
	/* fjutjur (FJU-57): the certificate is checked once; don't let it change */
	SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);
	return ctx;
}

/*
 * Set the name to verify and to send as SNI.  An IP address is checked
 * against the certificate's IP entries and not sent as SNI.
 * Returns 0, or -1 on failure.
 */
int tls_prepare(SSL *ssl, const char *host)
{
	unsigned char addr[sizeof(struct in6_addr)];
	X509_VERIFY_PARAM *param = SSL_get0_param(ssl);

	if (!host || !*host)
		return -1;
	if (inet_pton(AF_INET, host, addr) == 1 || inet_pton(AF_INET6, host, addr) == 1)
		return (X509_VERIFY_PARAM_set1_ip_asc(param, host) == 1) ? 0 : -1;

	X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
	if (SSL_set1_host(ssl, host) != 1)
		return -1;
	if (SSL_set_tlsext_host_name(ssl, host) != 1)
		return -1;
	return 0;
}

/*
 * Call after SSL_connect() has succeeded, before sending anything.
 * Returns 1 if the server may be used, 0 if the connection must be
 * closed.  Says why.  Never prints text that came from the server.
 */
int tls_verify_peer(SSL *ssl, const char *host, int port)
{
	unsigned char fp[32];
	unsigned int fplen = 0;
	char fps[96];
	char *path;
	X509 *cert;
	long vr;
	int pin, ok = 0;

#if OPENSSL_VERSION_NUMBER >= 0x30000000L
	cert = SSL_get1_peer_certificate(ssl);
#else
	cert = SSL_get_peer_certificate(ssl);
#endif
	if (!cert)
	{
		say("TLS: refusing %s:%d: the server sent no certificate", host, port);
		return 0;
	}
	if (X509_digest(cert, EVP_sha256(), fp, &fplen) != 1 || fplen != sizeof fp)
	{
		X509_free(cert);
		say("TLS: refusing %s:%d: could not compute the certificate fingerprint", host, port);
		return 0;
	}
	X509_free(cert);
	tls_format_fingerprint(fp, fps);

	path = pins_path();
	pin = path ? tls_pin_check(path, host, port, fp) : -2;
	vr = SSL_get_verify_result(ssl);

	switch (pin)
	{
		case 1:
			say("TLS: %s:%d certificate matches the pinned fingerprint", host, port);
			ok = 1;
			break;
		case -1:
			say("TLS: refusing %s:%d: the certificate does not match the pinned fingerprint in %s", host, port, path);
			say("TLS: the server's certificate fingerprint is %s", fps);
			say("TLS: the server may have changed its certificate, or someone may be intercepting the connection");
			say("TLS: check the new fingerprint with a source you trust before you change the pin");
			break;
		case -2:
			say("TLS: refusing %s:%d: %s can't be read, or its entry for this server is malformed", host, port, path ? path : "the pins file");
			break;
		default:
			if (vr == X509_V_OK)
			{
				say("TLS: %s:%d certificate verified", host, port);
				ok = 1;
				break;
			}
			say("TLS: refusing %s:%d: certificate verification failed: %s", host, port, X509_verify_cert_error_string(vr));
			say("TLS: the server's certificate fingerprint is %s", fps);
			say("TLS: if you trust this server, check that fingerprint with a source you trust (for example its operators)");
			say("TLS: and then add this line to %s:", path);
			say("TLS:   %s %d %s", host, port, fps);
			break;
	}
	new_free(&path);
	return ok;
}

#endif /* HAVE_LIBSSL && !TLS_UNIT_TEST */
