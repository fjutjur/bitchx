/*
 * tls.h: certificate checks for TLS server connections
 * (fjutjur patch, FJU-57).  See the COPYRIGHT file.
 */

#ifndef TLS_H_
#define TLS_H_

#include <stddef.h>

/* Pure helpers (no OpenSSL objects); also used by the unit test. */
int	tls_parse_fingerprint(const char *, unsigned char [32]);
void	tls_format_fingerprint(const unsigned char [32], char [96]);
int	tls_pin_check(const char *, const char *, int, const unsigned char [32]);

/* The pins file editor and the refusals of this session (/TLS PIN etc.) */
#define TLS_PIN_FIRST 2 /* add only if no different pin exists */
typedef void (*tls_pin_fn)(void *, int, const char *, int, const unsigned char *);
int	tls_pin_host_ok(const char *);
int	tls_pins_edit(const char *, const char *, int, const unsigned char *, int,
		      tls_pin_fn, void *, int *, char *, size_t);
int	tls_pins_list(const char *, tls_pin_fn, void *, char *, size_t);
void	tls_note_refusal(const char *, int, const unsigned char [32], int);
void	tls_forget_refusal(const char *, int);
int	tls_refusal_find(const char *, int, unsigned char [32], int *, int *);

#if defined(HAVE_LIBSSL) && !defined(IN_MODULE) && !defined(TLS_UNIT_TEST)
int	tls_require_tls12(SSL_CTX *);
SSL_CTX	*tls_client_ctx(void);
int	tls_prepare(SSL *, const char *);
int	tls_verify_peer(SSL *, const char *, int);
int	tls_connect_deadline(SSL *, int, int);
#endif

#endif /* TLS_H_ */
