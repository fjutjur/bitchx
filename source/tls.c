/*
 * tls.c: certificate checks for TLS server connections.
 * Distributed under the same terms as the rest of BitchX.
 * See the COPYRIGHT file.
 *
 * A connection is used only if its certificate matches a pin for the host
 * and port (CTOOLZ_DIR/tls_pins), or, with no pin, chains to the system
 * trust store and is valid for the name connected to.  See doc/tls.txt.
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
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/select.h>

#include "tls.h"

#define PIN_LINE_MAX 512
#define PINS_FILE_MAX (256 * 1024)

static int hexval(int c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	c = tolower(c);
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	return -1;
}

/* 64 hex digits, colons anywhere between, into 32 bytes; 0 or -1 */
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
 * One line, at most size-1 chars, no newline.  -1 EOF, 1 too long or
 * holding a NUL, 2 file budget used up, else 0.
 */
static int read_pin_line(FILE *f, char *buf, size_t size, size_t *remaining)
{
	size_t n = 0;
	int c, bad = 0;

	if ((c = getc(f)) == EOF)
		return -1;
	for (; c != EOF && c != '\n'; c = getc(f))
	{
		if (!*remaining)
			return 2;
		--*remaining;
		if (c == '\0' || n + 1 >= size)
			bad = 1;
		else
			buf[n++] = c;
	}
	if (c == '\n')
	{
		if (!*remaining)
			return 2;
		--*remaining;
	}
	buf[n] = '\0';
	return bad;
}

/*
 * Look host/port up in the pins file: 1 an entry matches fp, 0 no entry,
 * -1 entries but none matches, -2 unreadable or malformed.  Refuse on < 0.
 */
int tls_pin_check(const char *path, const char *host, int port, const unsigned char fp[32])
{
	char line[PIN_LINE_MAX];
	FILE *f;
	struct stat st;
	size_t remaining = PINS_FILE_MAX;
	int found = 0, result = 0, bad, fd;

	/* O_NONBLOCK: a FIFO here must not hang the client */
	if ((fd = open(path, O_RDONLY | O_NONBLOCK)) < 0)
	{
		/* A dangling symlink is an unreadable pins file, not no pins. */
		if (errno == ENOENT && lstat(path, &st) < 0 && errno == ENOENT)
			return 0;
		return -2;
	}
	if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) ||
	    st.st_size > PINS_FILE_MAX || !(f = fdopen(fd, "r")))
	{
		close(fd);
		return -2;
	}

	while ((bad = read_pin_line(f, line, sizeof line, &remaining)) >= 0)
	{
		char *h, *p, *fps, *extra, *end, *save = NULL;
		unsigned char want[32];
		long lport;

		if (bad)
		{
			result = -2;
			if (bad == 2)
				break;	/* also bounded if another process appends */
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

/*
 * Pins file editing: changed only when every line parses, written to a
 * new 0600 file, checked, renamed over; an fcntl() lock serializes clients.
 */

/* A host name as an entry may hold it: 1-255 printable ASCII, no '#'. */
int tls_pin_host_ok(const char *h)
{
	size_t n;

	for (n = 0; h[n]; n++)
		if ((unsigned char)h[n] <= ' ' || (unsigned char)h[n] > '~' || h[n] == '#')
			return 0;
	return n > 0 && n <= 255;
}

/*
 * Split one line as tls_pin_check() does: 0 blank or comment, 1 entry
 * (host has room for 256 bytes), -1 otherwise.
 */
static int parse_pin_entry(const char *line, size_t len, char *host, int *port, unsigned char fp[32])
{
	char buf[PIN_LINE_MAX], *h, *p, *fps, *extra, *end, *save = NULL, *c;
	long lport;

	if (len >= PIN_LINE_MAX || memchr(line, '\0', len))
		return -1;
	memcpy(buf, line, len);
	buf[len] = '\0';
	if ((c = strchr(buf, '#')))
		*c = '\0';
	if (!(h = strtok_r(buf, " \t\r\n", &save)))
		return 0;
	p = strtok_r(NULL, " \t\r\n", &save);
	fps = strtok_r(NULL, " \t\r\n", &save);
	extra = strtok_r(NULL, " \t\r\n", &save);
	if (!p || !fps || extra || !tls_pin_host_ok(h))
		return -1;
	errno = 0;
	lport = strtol(p, &end, 10);
	if (*end || errno || lport < 1 || lport > 65535)
		return -1;
	if (tls_parse_fingerprint(fps, fp) < 0)
		return -1;
	strcpy(host, h);		/* at most 255 bytes, see tls_pin_host_ok() */
	*port = (int)lport;
	return 1;
}

/* The whole file into a new buffer (caller frees).  errno EFBIG if too big. */
int tls_read_file(int fd, char **out, size_t *outlen)
{
	char *buf;
	size_t len = 0;
	ssize_t r;

	if (!(buf = malloc(PINS_FILE_MAX + 1)))
		return -1;
	while (len < PINS_FILE_MAX + 1)
	{
		if ((r = read(fd, buf + len, PINS_FILE_MAX + 1 - len)) < 0)
		{
			if (errno == EINTR)
				continue;
			free(buf);
			return -1;
		}
		if (r == 0)
			break;
		len += r;
	}
	if (len > PINS_FILE_MAX)
	{
		free(buf);
		errno = EFBIG;
		return -1;
	}
	*out = buf;
	*outlen = len;
	return 0;
}

/*
 * fn for every line: kind 1 an entry, kind -1 (host NULL) not one.
 * Stops at, and returns, a nonzero result.
 */
typedef int (*pin_line_fn)(void *, int, int, const char *, size_t, const char *, int, const unsigned char *);

static int scan_pins(const char *data, size_t len, pin_line_fn fn, void *arg)
{
	char host[256];
	unsigned char fp[32];
	size_t start, i, l;
	int lineno = 0, kind, port = 0, r;

	memset(fp, 0, sizeof fp);
	for (start = 0; start < len; start = i + 1)
	{
		for (i = start; i < len && data[i] != '\n'; i++)
			;
		l = i - start;
		lineno++;
		kind = parse_pin_entry(data + start, l, host, &port, fp);
		if ((r = fn(arg, lineno, kind, data + start, l + (i < len), kind == 1 ? host : NULL, port, fp)))
			return r;
	}
	return 0;
}

static void pin_err(char *err, size_t errlen, const char *fmt, const char *path, const char *what)
{
	snprintf(err, errlen, fmt, path, what);
}

/*
 * Open the pins file (or sasl.c's accounts file) for editing and lock it.  Returns the descriptor,
 * -2 if it doesn't exist and create is 0, or -1 with err set.
 */
int tls_open_locked(const char *path, int create, char *err, size_t errlen)
{
	struct stat st, now;
	struct flock fl;
	int fd, tries, waits;

	for (tries = 0; tries < 10; tries++)
	{
#ifdef O_NOFOLLOW
		fd = open(path, O_RDWR | O_NONBLOCK | (create ? O_CREAT : 0) | O_NOFOLLOW, 0600);
#else
		if (lstat(path, &st) == 0 && S_ISLNK(st.st_mode))
		{
			errno = ELOOP;
			fd = -1;
		}
		else
			fd = open(path, O_RDWR | O_NONBLOCK | (create ? O_CREAT : 0), 0600);
#endif
		if (fd < 0)
		{
			if (errno == ENOENT && !create)
				return -2;
			if (errno == ELOOP)
				pin_err(err, errlen, "%s is a symbolic link%s; edit it by hand", path, "");
			else
				pin_err(err, errlen, "can't open %s: %s", path, strerror(errno));
			return -1;
		}
		if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid())
		{
			pin_err(err, errlen, "%s is not a regular file of yours%s; edit it by hand", path, "");
			close(fd);
			return -1;
		}
		memset(&fl, 0, sizeof fl);
		fl.l_type = F_WRLCK;
		fl.l_whence = SEEK_SET;
		/* another client holds it only for a moment; wait up to 2 s */
		for (waits = 0; fcntl(fd, F_SETLK, &fl) < 0; waits++)
		{
			struct timeval tv;

			if ((errno != EACCES && errno != EAGAIN && errno != EINTR) || waits >= 20)
			{
				pin_err(err, errlen, "can't lock %s: %s", path, strerror(errno));
				close(fd);
				return -1;
			}
			tv.tv_sec = 0;
			tv.tv_usec = 100000;
			select(0, NULL, NULL, NULL, &tv);
		}
		/* still the file at path, not one another client renamed away? */
		if (lstat(path, &now) == 0 && now.st_dev == st.st_dev && now.st_ino == st.st_ino)
			return fd;
		close(fd);
	}
	pin_err(err, errlen, "%s keeps changing%s; try again", path, "");
	return -1;
}

/* Write data to a new file next to path; its name in *tmp (caller frees). */
int tls_write_tmp(const char *path, const char *data, size_t len, char **tmp, char *err, size_t errlen)
{
	size_t off = 0, n = strlen(path) + 8;
	ssize_t w;
	int fd;

	if (!(*tmp = malloc(n)))
	{
		pin_err(err, errlen, "can't write %s: %s", path, strerror(ENOMEM));
		return -1;
	}
	snprintf(*tmp, n, "%s.XXXXXX", path);
	if ((fd = mkstemp(*tmp)) < 0)
	{
		pin_err(err, errlen, "can't create a new file next to %s: %s", path, strerror(errno));
		free(*tmp);
		*tmp = NULL;
		return -1;
	}
	if (fchmod(fd, 0600) < 0)
		goto fail;
	while (off < len)
	{
		if ((w = write(fd, data + off, len - off)) < 0)
		{
			if (errno == EINTR)
				continue;
			goto fail;
		}
		off += w;
	}
	if (fsync(fd) < 0)
		goto fail;
	if (close(fd) < 0)
	{
		fd = -1;
		goto fail;
	}
	return 0;
fail:
	pin_err(err, errlen, "can't write %s: %s", *tmp, strerror(errno));
	if (fd >= 0)
		close(fd);
	unlink(*tmp);
	free(*tmp);
	*tmp = NULL;
	return -1;
}

struct pin_edit {
	const char *host;
	int port;			/* 0: any port (removing only) */
	const unsigned char *fp;	/* NULL: any fingerprint (removing only) */
	int add;
	int bad;			/* first line that is not a valid entry */
	int matches;			/* entries for host/port (and fp, if given) */
	int others;			/* adding: entries for host/port with another fp */
	char *out;
	size_t outlen;
	tls_pin_fn fn;
	void *arg;
};

static int pin_matches(const struct pin_edit *e, const char *host, int port, const unsigned char *fp)
{
	return host && !strcasecmp(host, e->host) && (!e->port || port == e->port)
		&& (!e->fp || !memcmp(fp, e->fp, 32));
}

static int edit_line(void *arg, int lineno, int kind, const char *line, size_t len, const char *host, int port, const unsigned char *fp)
{
	struct pin_edit *e = arg;

	if (kind < 0)
	{
		e->bad = lineno;
		return 1;
	}
	if (kind == 1 && pin_matches(e, host, port, fp))
	{
		e->matches++;
		if (!e->add)
			return 0;	/* drop the line */
	}
	else if (kind == 1 && e->add && !strcasecmp(host, e->host) && port == e->port)
		e->others++;
	memcpy(e->out + e->outlen, line, len);
	e->outlen += len;
	return 0;
}

static int report_line(void *arg, int lineno, int kind, const char *line, size_t len, const char *host, int port, const unsigned char *fp)
{
	struct pin_edit *e = arg;

	if (kind == 1 && pin_matches(e, host, port, fp) && e->fn)
		e->fn(e->arg, lineno, host, port, fp);
	return 0;
}

static int count_line(void *arg, int lineno, int kind, const char *line, size_t len, const char *host, int port, const unsigned char *fp)
{
	struct pin_edit *e = arg;

	if (kind < 0)
		e->bad = lineno;
	else if (kind == 1 && pin_matches(e, host, port, fp))
		e->matches++;
	return 0;
}

/*
 * The new file at tmp: every line valid, and the entry there once (adding)
 * or gone (removing); tls_pin_check() agrees where it can tell.
 */
static int pins_written_ok(const char *tmp, const struct pin_edit *want)
{
	static const unsigned char zero[32];
	struct pin_edit c;
	char *data;
	size_t len;
	int fd, r;

	if ((fd = open(tmp, O_RDONLY | O_NONBLOCK)) < 0)
		return 0;
	r = tls_read_file(fd, &data, &len);
	close(fd);
	if (r < 0)
		return 0;
	memset(&c, 0, sizeof c);
	c.host = want->host;
	c.port = want->port;
	c.fp = want->fp;
	scan_pins(data, len, count_line, &c);
	free(data);
	if (c.bad || c.matches != (want->add ? 1 : 0))
		return 0;
	if (want->add)
		return tls_pin_check(tmp, want->host, want->port, want->fp) == 1;
	if (want->port && want->fp)
		return tls_pin_check(tmp, want->host, want->port, want->fp) != 1;
	if (want->port)		/* no entry left for host/port: any fingerprint gives 0 */
		return tls_pin_check(tmp, want->host, want->port, zero) == 0;
	return 1;
}

/*
 * Add host port fp, or remove host's entries (port 0, fp NULL: any), under
 * the lock.  1 added, 0 already there, or the number removed; -1, err set.
 */
int tls_pins_edit(const char *path, const char *host, int port, const unsigned char *fp, int add,
		  tls_pin_fn fn, void *arg, int *others, char *err, size_t errlen)
{
	struct pin_edit e;
	char *data = NULL, *tmp = NULL, fps[96];
	size_t len;
	int fd, result = -1;

	memset(&e, 0, sizeof e);
	if (others)
		*others = 0;
	if (!tls_pin_host_ok(host) || port < (add ? 1 : 0) || port > 65535 || (add && !fp))
	{
		pin_err(err, errlen, "not a valid pin for %s%s", path, "");
		return -1;
	}
	if ((fd = tls_open_locked(path, add, err, errlen)) == -2)
		return 0;		/* removing: no file, no pins */
	if (fd < 0)
		return -1;
	if (tls_read_file(fd, &data, &len) < 0)
	{
		if (errno == EFBIG)
			pin_err(err, errlen, "%s is larger than 256 KB%s; edit it by hand", path, "");
		else
			pin_err(err, errlen, "can't read %s: %s", path, strerror(errno));
		goto done;
	}

	e.host = host;
	e.port = port;
	e.fp = fp;
	e.add = add;
	e.fn = fn;
	e.arg = arg;
	/* adding: the old contents, a newline, "host port fp\n" (at most 359 bytes) */
	if (!(e.out = malloc(len + 400)))
	{
		pin_err(err, errlen, "can't edit %s: %s", path, strerror(ENOMEM));
		goto done;
	}
	scan_pins(data, len, edit_line, &e);
	if (e.bad)
	{
		snprintf(err, errlen, "line %d of %s is not a valid entry; fix or remove it by hand first", e.bad, path);
		goto done;
	}
	if (add)
	{
		if (others)
			*others = e.others;
		if (e.matches)
		{
			result = 0;
			goto done;
		}
		if (add == TLS_PIN_FIRST && e.others)
		{
			snprintf(err, errlen, strchr(host, ':') ?
				"Different certificate already trusted; to add this one explicitly: /TLS ACCEPT [%s]:%d -ADD" :
				"Different certificate already trusted; to add this one explicitly: /TLS ACCEPT %s:%d -ADD", host, port);
			goto done;
		}
		if (e.outlen && e.out[e.outlen - 1] != '\n')
			e.out[e.outlen++] = '\n';
		tls_format_fingerprint(fp, fps);
		e.outlen += sprintf(e.out + e.outlen, "%s %d %s\n", host, port, fps);
	}
	else if (!e.matches)
	{
		result = 0;
		goto done;
	}

	if (tls_write_tmp(path, e.out, e.outlen, &tmp, err, errlen) < 0)
		goto done;
	/* read the new file back, strictly and the way a connection will */
	if (!pins_written_ok(tmp, &e))
	{
		pin_err(err, errlen, "the new %s did not read back as expected%s; nothing changed", path, "");
		unlink(tmp);
		goto done;
	}
	if (rename(tmp, path) < 0)
	{
		pin_err(err, errlen, "can't replace %s: %s", path, strerror(errno));
		unlink(tmp);
		goto done;
	}
	if (add)
		result = 1;
	else
	{
		result = e.matches;
		scan_pins(data, len, report_line, &e);
	}
done:
	free(tmp);
	free(data);
	free(e.out);
	close(fd);		/* drops the lock */
	return result;
}

struct pin_list {
	tls_pin_fn fn;
	void *arg;
	int n;
};

static int list_line(void *arg, int lineno, int kind, const char *line, size_t len, const char *host, int port, const unsigned char *fp)
{
	struct pin_list *l = arg;

	if (kind == 1)
		l->n++;
	if (kind && l->fn)
		l->fn(l->arg, lineno, host, kind == 1 ? port : 0, kind == 1 ? fp : NULL);
	return 0;
}

/* fn for every entry, host NULL for a bad line; count, -2 no file, -1 err */
int tls_pins_list(const char *path, tls_pin_fn fn, void *arg, char *err, size_t errlen)
{
	struct pin_list l;
	char *data;
	size_t len;
	int fd, r;

	struct stat st;

	if ((fd = open(path, O_RDONLY | O_NONBLOCK)) < 0)
	{
		if (errno == ENOENT)
			return -2;
		pin_err(err, errlen, "can't open %s: %s", path, strerror(errno));
		return -1;
	}
	if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode))
	{
		pin_err(err, errlen, "%s is not a regular file%s", path, "");
		close(fd);
		return -1;
	}
	r = tls_read_file(fd, &data, &len);
	if (r < 0)
	{
		if (errno == EFBIG)
			pin_err(err, errlen, "%s is larger than 256 KB%s", path, "");
		else
			pin_err(err, errlen, "can't read %s: %s", path, strerror(errno));
		close(fd);
		return -1;
	}
	close(fd);
	memset(&l, 0, sizeof l);
	l.fn = fn;
	l.arg = arg;
	scan_pins(data, len, list_line, &l);
	free(data);
	return l.n;
}

/* certificates refused this session, for /TLS PIN and ACCEPT; the last few */
#define TLS_REFUSALS	8

static struct tls_refusal {
	char host[256];
	int port;
	unsigned char fp[32];
	int used;
	int acceptable; /* identity/trust failure, not expiry or other TLS errors */
} tls_refusals[TLS_REFUSALS];
static unsigned int tls_refusal_next;

void tls_note_refusal(const char *host, int port, const unsigned char fp[32], int acceptable)
{
	struct tls_refusal *r = NULL;
	int i;

	if (!host || !tls_pin_host_ok(host) || port < 1 || port > 65535)
		return;
	for (i = 0; i < TLS_REFUSALS && !r; i++)
		if (tls_refusals[i].used && tls_refusals[i].port == port && !strcasecmp(tls_refusals[i].host, host))
			r = &tls_refusals[i];
	if (!r)
		r = &tls_refusals[tls_refusal_next++ % TLS_REFUSALS];
	strcpy(r->host, host);
	r->port = port;
	memcpy(r->fp, fp, 32);
	r->used = 1;
	r->acceptable = acceptable;
}

/* host:port was accepted: its last refusal is no longer "the certificate just refused". */
void tls_forget_refusal(const char *host, int port)
{
	int i;

	for (i = 0; i < TLS_REFUSALS; i++)
		if (tls_refusals[i].used && tls_refusals[i].port == port && !strcasecmp(tls_refusals[i].host, host))
			tls_refusals[i].used = 0;
}

/*
 * port > 0: 1 and the refused fingerprint in fp if host:port was refused,
 * else 0.  port 0: the number of ports host was refused on, the last one
 * found in *found_port and its fingerprint in fp.
 */
int tls_refusal_find(const char *host, int port, unsigned char fp[32], int *found_port, int *acceptable)
{
	int i, n = 0;

	for (i = 0; i < TLS_REFUSALS; i++)
	{
		if (!tls_refusals[i].used || strcasecmp(tls_refusals[i].host, host))
			continue;
		if (port && tls_refusals[i].port != port)
			continue;
		n++;
		if (acceptable)
			*acceptable = tls_refusals[i].acceptable;
		memcpy(fp, tls_refusals[i].fp, 32);
		if (found_port)
			*found_port = tls_refusals[i].port;
	}
	return n;
}

#ifndef TLS_UNIT_TEST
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
	/* expand_twiddle() cuts; a cut path would read as "no pins" */
	if (strlen(exp) >= BIG_BUFFER_SIZE/4)
	{
		new_free(&exp);
		return NULL;
	}
	path = m_sprintf("%s/tls_pins", exp);
	new_free(&exp);
	return path;
}

/* "host:port", or "[host]:port" for an IPv6 address (which has colons). */
void tls_hostport(char *buf, size_t size, const char *host, int port)
{
	if (port)
		snprintf(buf, size, strchr(host, ':') ? "[%s]:%d" : "%s:%d", host, port);
	else
		snprintf(buf, size, "%s", host);
}

/* The same as /server takes it: "host:port", or "host,port" for IPv6. */
void tls_server_arg(char *buf, size_t size, const char *host, int port)
{
	snprintf(buf, size, strchr(host, ':') ? "%s,%d" : "%s:%d", host, port);
}

/*
 * Split "host:port", "[host]:port", "host,port" or "host" (port 0) in
 * place.  0, or -1 if not a valid host (and port).
 */
int tls_split_hostport(char *arg, char **host, int *port)
{
	char *c, *end;
	long l;

	*port = 0;
	*host = arg;
	if (*arg == '[')
	{
		if (!(c = strchr(arg, ']')))
			return -1;
		*c++ = '\0';
		*host = arg + 1;
		if (!*c)
			return tls_pin_host_ok(*host) ? 0 : -1;
		if (*c++ != ':')
			return -1;
	}
	else if ((c = strchr(arg, ',')) || ((c = strchr(arg, ':')) && c == strrchr(arg, ':')))
		*c++ = '\0';
	else
		return tls_pin_host_ok(arg) ? 0 : -1;	/* no port, or a bare IPv6 address */

	if (!isdigit((unsigned char)*c))
		return -1;
	errno = 0;
	l = strtol(c, &end, 10);
	if (*end || errno || l < 1 || l > 65535)
		return -1;
	*port = (int)l;
	return tls_pin_host_ok(*host) ? 0 : -1;
}

/* A fingerprint as typed, or as openssl prints it ("Fingerprint=AB:CD:...") */
static int tls_read_fingerprint(const char *arg, unsigned char fp[32])
{
	const char *eq = strrchr(arg, '=');

	return tls_parse_fingerprint(eq ? eq + 1 : arg, fp);
}

static void tls_usage(void)
{
	say("Usage: /TLS ACCEPT host:port [-ADD]");
	say("       /TLS PIN host[:port] fingerprint, /TLS PINS, /TLS UNPIN host[:port] [fingerprint]");
	say("TLS: see doc/tls.txt (the pins file and how to check a fingerprint)");
}

static void tls_say_pin(void *arg, int lineno, const char *host, int port, const unsigned char *fp)
{
	char fps[96];

	if (!host)
	{
		say("TLS:   line %d: not a valid entry; BitchX may refuse servers because of it", lineno);
		return;
	}
	tls_format_fingerprint(fp, fps);
	say("TLS:   %s %d %s", host, port, fps);
}

static void tls_say_removed(void *arg, int lineno, const char *host, int port, const unsigned char *fp)
{
	char fps[96];

	tls_format_fingerprint(fp, fps);
	say("TLS: removed %s %d %s", host, port, fps);
}

static void tls_pin_cmd(const char *path, char *args, int accept)
{
	char *hp = next_arg(args, &args), *fparg = next_arg(args, &args), *host;
	char err[BIG_BUFFER_SIZE/2], where[300], srv[300], fps[96];
	unsigned char fp[32], sent[32];
	int port, n, others, acceptable, add = TLS_PIN_FIRST;

	/* openssl x509 -fingerprint prints "sha256 Fingerprint=AB:CD:..." */
	if (!accept && fparg && !my_stricmp(fparg, "sha256") && args && *args)
		fparg = next_arg(args, &args);
	if (!hp || (!accept && !fparg) || (accept && fparg && my_stricmp(fparg, "-ADD")) || (args && *args))
	{
		tls_usage();
		return;
	}
	if (tls_split_hostport(hp, &host, &port) < 0 || (accept && !port))
	{
		say("TLS: use a server name%s", accept ? " and explicit port (host:port)" : " (host or host:port)");
		return;
	}
	if (!accept && tls_read_fingerprint(fparg, fp) < 0)
	{
		say("TLS: not a SHA-256 fingerprint (64 hex digits, colons optional)");
		return;
	}
#ifndef HAVE_LIBSSL
	say("TLS: this BitchX was built without TLS (configure --with-ssl); there is nothing to pin");
	return;
#endif
	/* Never accept an arbitrary certificate or an ambiguous destination. */
	n = tls_refusal_find(host, port, sent, port ? NULL : &port, &acceptable);
	tls_hostport(where, sizeof where, host, port);
	tls_server_arg(srv, sizeof srv, host, port);
	if (n == 0)
	{
		say("TLS: no certificate from %s was refused in this session", where);
		if (port)
			say("TLS: connect with /server -SSL %s first", srv);
		else
			say("TLS: connect with /server -SSL first");
		return;
	}
	if (n > 1)
	{
		say(strchr(host, ':') ? "TLS: %s was refused on more than one port; say which: /TLS PIN %s,port <fingerprint>"
				      : "TLS: %s was refused on more than one port; say which: /TLS PIN %s:port <fingerprint>", host, host);
		return;
	}
	if (accept && !acceptable)
	{
		say("TLS: this failure cannot use /TLS ACCEPT; resolve the certificate error or verify a fingerprint independently for /TLS PIN");
		return;
	}
	if (accept)
		memcpy(fp, sent, sizeof fp);
	if (memcmp(fp, sent, 32))
	{
		say("TLS: that is not the fingerprint %s sent; nothing changed", where);
		return;
	}
	tls_format_fingerprint(fp, fps);
	if (!accept || fparg)
		add = 1; /* fingerprint supplied, or explicit ACCEPT -ADD */
	n = tls_pins_edit(path, host, port, fp, add, NULL, NULL, &others, err, sizeof err);
	if (n < 0)
	{
		say("TLS: %s", err);
		return;
	}
	tls_forget_refusal(host, port);
	if (n == 0)
		say("TLS: %s already has that pin in %s", where, path);
	else
		say("TLS: pinned: added \"%s %d %s\" to %s", host, port, fps, path);
	if (others)
		say("TLS: %s has %d other pin(s); /TLS PINS lists them, /TLS UNPIN %s <fingerprint> removes one", where, others, where);
	say("TLS: connect with /server -SSL %s", srv);
}

static void tls_unpin_cmd(const char *path, char *args)
{
	char *hp = next_arg(args, &args), *fparg = next_arg(args, &args), *host;
	char err[BIG_BUFFER_SIZE/2], where[300];
	unsigned char fp[32];
	int port, n;

	if (!hp || (args && *args))
	{
		tls_usage();
		return;
	}
	if (tls_split_hostport(hp, &host, &port) < 0)
	{
		say("TLS: not a server name (host or host:port)");
		return;
	}
	if (fparg && tls_read_fingerprint(fparg, fp) < 0)
	{
		say("TLS: not a SHA-256 fingerprint (64 hex digits, colons optional)");
		return;
	}
	tls_hostport(where, sizeof where, host, port);
	n = tls_pins_edit(path, host, port, fparg ? fp : NULL, 0, tls_say_removed, NULL, NULL, err, sizeof err);
	if (n < 0)
		say("TLS: %s; nothing changed", err);
	else if (n == 0)
		say("TLS: no pin for %s%s in %s", where, fparg ? " with that fingerprint" : "", path);
	else
		say("TLS: %d pin(s) removed from %s", n, path);
}

static void tls_pins_cmd(const char *path)
{
	char err[BIG_BUFFER_SIZE/2];
	int n;

	say("TLS: pins in %s:", path);
	n = tls_pins_list(path, tls_say_pin, NULL, err, sizeof err);
	if (n == -2)
		say("TLS:   none (no pins file)");
	else if (n < 0)
		say("TLS: %s", err);
	else if (n == 0)
		say("TLS:   none");
}

/* /TLS PIN, PINS, UNPIN: edit the pins file from the client */
BUILT_IN_COMMAND(tlscmd)
{
	char *sub = next_arg(args, &args), *path;

	if (!sub)
	{
		tls_usage();
		return;
	}
	if (!(path = pins_path()))
	{
		say("TLS: can't tell where the pins file is (the CTOOLZ_DIR setting)");
		return;
	}
	if (!my_stricmp(sub, "PIN") || !my_stricmp(sub, "ACCEPT"))
		tls_pin_cmd(path, args, !my_stricmp(sub, "ACCEPT"));
	else if (!my_stricmp(sub, "UNPIN"))
		tls_unpin_cmd(path, args);
	else if (!my_stricmp(sub, "PINS"))
		tls_pins_cmd(path);
	else
		tls_usage();
	new_free(&path);
}
#endif /* !TLS_UNIT_TEST */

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
/* a renegotiation could change the checked certificate */
#error "TLS certificate checks need SSL_OP_NO_RENEGOTIATION (OpenSSL 1.1.0h or later); configure --without-ssl"
#endif

/*
 * SSL_connect() on a blocking socket, bounded by 'seconds' (30 if 0):
 * a stalling peer or a signal ends it.  Anything but 1 is a failure.
 */
int tls_connect_deadline(SSL *ssl, int fd, int seconds)
{
	time_t end = time(NULL) + (seconds > 0 ? seconds : 30);
	int flags, r;

	/* Never enter a blocking handshake if changing the descriptor failed,
	 * and never let FD_SET write beyond its fixed-size storage. */
	if (fd < 0 || fd >= FD_SETSIZE)
	{
		errno = EINVAL;
		return -1;
	}
	if ((flags = fcntl(fd, F_GETFL)) < 0 ||
	    fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
		return -1;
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

/* TLS 1.2 at least (RFC 8996); keep a stricter system minimum.  0 or -1 */
int tls_require_tls12(SSL_CTX *ctx)
{
	if (SSL_CTX_get_min_proto_version(ctx) < TLS1_2_VERSION &&
	    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1)
		return -1;
	return 0;
}

SSL_CTX *tls_client_ctx(void)
{
	SSL_CTX *ctx;

	if (!(ctx = SSL_CTX_new(TLS_client_method())))
		return NULL;
	if (tls_require_tls12(ctx) < 0)
	{
		SSL_CTX_free(ctx);
		return NULL;
	}
	if (SSL_CTX_set_default_verify_paths(ctx) != 1)
	{
		SSL_CTX_free(ctx);
		return NULL;
	}
	/*
	 * SSL_VERIFY_NONE so pinned self-signed certificates get through; OpenSSL
	 * still records the result and tls_verify_peer() refuses unless good.
	 */
	SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
	/* the certificate is checked once; don't let it change */
	SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);
	return ctx;
}

/* the name to verify, and SNI unless it is an IP address; 0 or -1 */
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
 * After SSL_connect(), before anything is sent: 1 usable, 0 close it.
 * Says why; never prints text from the server.
 */
int tls_verify_peer(SSL *ssl, const char *host, int port)
{
	unsigned char fp[32];
	unsigned int fplen = 0;
	char fps[96], hp[300];
	char *path;
	X509 *cert;
	long vr;
	int pin, acceptable, ok = 0, nb, na;
	int dated = 0;	/* 1 expired, 2 not yet valid or unreadable dates */
	const char *also = "";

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
	vr = SSL_get_verify_result(ssl);
	/* each date is compared once, so ACCEPT and the message agree */
	nb = X509_cmp_current_time(X509_get0_notBefore(cert));
	na = X509_cmp_current_time(X509_get0_notAfter(cert));
	/* ACCEPT is for unknown identities, not every possible TLS failure. */
	acceptable = (vr == X509_V_OK || vr == X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT ||
		vr == X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN || vr == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT ||
		vr == X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY || vr == X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE ||
		vr == X509_V_ERR_HOSTNAME_MISMATCH || vr == X509_V_ERR_IP_ADDRESS_MISMATCH) &&
		nb < 0 && na > 0;
	/*
	 * For the message only.  OpenSSL reports one verification error; for
	 * a self-signed or unknown-issuer certificate that has also expired
	 * that can be the issuer error alone, and the user must see why ACCEPT
	 * is not offered.
	 */
	if (vr == X509_V_ERR_CERT_HAS_EXPIRED)
		dated = 1;
	else if (vr == X509_V_ERR_CERT_NOT_YET_VALID || vr == X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD ||
		 vr == X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD)
		dated = 2;
	else if (vr != X509_V_OK && na < 0)
	{
		dated = 1;
		also = " (also expired)";
	}
	else if (vr != X509_V_OK && nb > 0)
	{
		dated = 2;
		also = " (also not yet valid)";
	}
	else if (vr != X509_V_OK && (!na || !nb))
	{
		dated = 2;
		also = " (also unreadable validity dates)";
	}
	X509_free(cert);
	tls_format_fingerprint(fp, fps);
	tls_hostport(hp, sizeof hp, host, port);

	path = pins_path();
	pin = path ? tls_pin_check(path, host, port, fp) : -2;

	switch (pin)
	{
		case 1:
			say("TLS: %s:%d certificate matches the pinned fingerprint", host, port);
			ok = 1;
			break;
		case -1:
			say("TLS: refusing %s:%d: the certificate does not match the pinned fingerprint in %s", host, port, path);
			say("TLS: fingerprint %s", fps);
			if (dated)
				say("TLS: certificate verification: %s%s", X509_verify_cert_error_string(vr), also);
			say("TLS: the server may have changed its certificate, or someone may be intercepting the connection");
			say("TLS: check the new fingerprint with a source you trust before you change the pin:");
			say("TLS: /TLS PIN %s <fingerprint> adds it, /TLS UNPIN %s <old fingerprint> removes the old one", hp, hp);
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
			say("TLS: refusing %s:%d: %s%s", host, port, X509_verify_cert_error_string(vr), also);
			if (vr == X509_V_ERR_HOSTNAME_MISMATCH)
				say("TLS: %s may be a round-robin name: connect to one server by its own name", host);
			say("TLS: fingerprint %s", fps);
			say("TLS: to connect anyway, pin it: /TLS PIN %s <fingerprint>", hp);
			/* case 1 above: a matching pin is accepted whatever vr says */
			say("TLS: a pin trusts this exact certificate%s; check it with the operators if you can",
				acceptable ? "" : !dated ? " despite this error" :
				dated == 1 ? ", expired or not" : ", whatever its dates");
			break;
	}
	if (!ok && pin != -2)
	{
		if (acceptable)
			say("TLS: %s: /TLS ACCEPT %s%s",
				pin == -1 ? "add this certificate and keep the existing pins" :
				"save this certificate without typing its fingerprint", hp, pin == -1 ? " -ADD" : "");
		tls_note_refusal(host, port, fp, acceptable);
	}
	new_free(&path);
	if (ok)
		tls_forget_refusal(host, port);
	return ok;
}

#endif /* HAVE_LIBSSL && !TLS_UNIT_TEST */
