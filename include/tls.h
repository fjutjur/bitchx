/*
 * tls.h: certificate checks for TLS server connections
 * (fjutjur patch, FJU-57).  See the COPYRIGHT file.
 */

#ifndef TLS_H_
#define TLS_H_

/* Pure helpers (no OpenSSL objects); also used by the unit test. */
int	tls_parse_fingerprint(const char *, unsigned char [32]);
void	tls_format_fingerprint(const unsigned char [32], char [96]);
int	tls_pin_check(const char *, const char *, int, const unsigned char [32]);

#if defined(HAVE_LIBSSL) && !defined(IN_MODULE) && !defined(TLS_UNIT_TEST)
SSL_CTX	*tls_client_ctx(void);
int	tls_prepare(SSL *, const char *);
int	tls_verify_peer(SSL *, const char *, int);
int	tls_connect_deadline(SSL *, int, int);
#endif

#endif /* TLS_H_ */
