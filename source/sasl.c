/*
 * sasl.c: services accounts for SASL PLAIN (/SASL).
 * Distributed under the same terms as the rest of BitchX.
 * See the COPYRIGHT file.
 *
 * Accounts are kept in CTOOLZ_DIR/sasl, mode 0600, one per line:
 *
 *	host port account password
 *
 * The password is the rest of the line after one blank and may hold blanks.
 * An account is only used on a TLS connection to exactly that host and port
 * whose certificate was accepted.  It is read when a connection registers
 * and dropped from memory when the login is over.  See doc/tls.txt.
 */

#include "irc.h"
#include "struct.h"
#include "ircaux.h"
#include "output.h"
#include "vars.h"
#include "server.h"
#include "screen.h"
#include "tls.h"
#define MAIN_SOURCE
#include "modval.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>

#define SASL_DEFAULT_PORT	6697
#define SASL_ACCOUNT_MAX	128
/* p_authenticate() builds account, NUL, account, NUL, password in 512 bytes */
#define SASL_PASS_MAX		(IRCD_BUFFER_SIZE - 2 * SASL_ACCOUNT_MAX)
#define SASL_LINE_MAX		(256 + 8 + SASL_ACCOUNT_MAX + SASL_PASS_MAX)

typedef struct {
	char host[256];
	int port;
	char account[SASL_ACCOUNT_MAX];
	char pass[SASL_PASS_MAX];
} SaslEntry;

/* Clear memory that held a password; the compiler must not skip it. */
static void sasl_wipe(void *mem, size_t len)
{
	volatile char *p = mem;

	while (len--)
		*p++ = 0;
}

static void sasl_free(char *data, size_t len)
{
	if (data)
		sasl_wipe(data, len);
	free(data);
}

/* Caller frees the result. */
static char *sasl_path(void)
{
	char *dir = get_string_var(CTOOLZ_DIR_VAR), *copy = NULL, *exp, *path = NULL;

	/* expand_twiddle() writes into its argument, so give it a copy. */
	malloc_strcpy(&copy, (dir && *dir) ? dir : DEFAULT_CTOOLZ_DIR);
	exp = expand_twiddle(copy);
	new_free(&copy);
	/* expand_twiddle() cuts long paths */
	if (exp && strlen(exp) < BIG_BUFFER_SIZE/4)
		path = m_sprintf("%s/sasl", exp);
	new_free(&exp);
	return path;
}

/* No control characters: they would break the line here or on the server. */
static int sasl_text_ok(const char *s, size_t max)
{
	size_t n;

	for (n = 0; s[n]; n++)
		if ((unsigned char)s[n] < ' ' || s[n] == 0x7f)
			return 0;
	return n > 0 && n < max;
}

static int sasl_account_ok(const char *s)
{
	return sasl_text_ok(s, SASL_ACCOUNT_MAX) && !strchr(s, ' ');
}

/* One line: 0 blank or comment, 1 an entry, -1 neither. */
static int sasl_parse_line(const char *line, size_t len, SaslEntry *e)
{
	char buf[SASL_LINE_MAX], *field[4], *p = buf, *end;
	long port;
	int i, result = -1;

	if (len && line[len - 1] == '\r')
		len--;
	if (len >= sizeof buf || memchr(line, '\0', len))
		return -1;
	memcpy(buf, line, len);
	buf[len] = '\0';
	p += strspn(p, " \t");
	if (!*p || *p == '#')
		return 0;
	for (i = 0; i < 3; i++)
	{
		field[i] = p;
		p += strcspn(p, " \t");
		if (!*p)
			goto done;
		*p++ = '\0';
		if (i < 2)		/* blanks may start a password */
			p += strspn(p, " \t");
	}
	field[3] = p;
	errno = 0;
	port = strtol(field[1], &end, 10);
	if (*end || errno || port < 1 || port > 65535 || !tls_pin_host_ok(field[0]) ||
	    !sasl_account_ok(field[2]) || !sasl_text_ok(field[3], SASL_PASS_MAX))
		goto done;
	strlcpy(e->host, field[0], sizeof e->host);
	e->port = (int)port;
	strlcpy(e->account, field[2], sizeof e->account);
	strlcpy(e->pass, field[3], sizeof e->pass);
	result = 1;
done:
	sasl_wipe(buf, sizeof buf);
	return result;
}

/* The next line of data from *pos, its length without the newline in *len. */
static const char *sasl_next_line(const char *data, size_t size, size_t *pos, size_t *len)
{
	const char *line = data + *pos, *nl;

	if (*pos >= size)
		return NULL;
	nl = memchr(line, '\n', size - *pos);
	*len = nl ? (size_t)(nl - line) : size - *pos;
	*pos += *len + (nl != NULL);
	return line;
}

/* Read the accounts file: 1, 0 if there is none, -1 with err set. */
static int sasl_read(const char *path, char **data, size_t *len, char *err, size_t errlen)
{
	struct stat st;
	int fd;

	if ((fd = open(path, O_RDONLY | O_NONBLOCK)) < 0)
	{
		if (errno == ENOENT)
			return 0;
		snprintf(err, errlen, "can't open %s: %s", path, strerror(errno));
		return -1;
	}
	if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid())
		snprintf(err, errlen, "%s is not a regular file of yours", path);
	else if (st.st_mode & 077)
		snprintf(err, errlen, "%s holds passwords but other users have access to it; chmod 600 it", path);
	else if (tls_read_file(fd, data, len) < 0)
		snprintf(err, errlen, "can't read %s: %s", path, strerror(errno));
	else
	{
		close(fd);
		return 1;
	}
	close(fd);
	return -1;
}

/*
 * Find the account for host and port: 1 found, 0 none, -1 with err set.
 * If only other ports of the host have one, 0 and *other is such a port.
 */
static int sasl_find(const char *host, int port, SaslEntry *e, int *other, char *err, size_t errlen)
{
	char *path, *data = NULL;
	const char *line;
	size_t size = 0, pos = 0, len;
	int kind, lineno = 0, bad = 0, result;

	*other = 0;
	if (!(path = sasl_path()))
	{
		snprintf(err, errlen, "can't tell where the accounts file is (the CTOOLZ_DIR setting)");
		return -1;
	}
	if ((result = sasl_read(path, &data, &size, err, errlen)) == 1)
	{
		result = 0;
		while (!result && (line = sasl_next_line(data, size, &pos, &len)))
		{
			lineno++;
			if ((kind = sasl_parse_line(line, len, e)) < 0 && !bad)
				bad = lineno;
			if (kind != 1 || my_stricmp(e->host, host))
				continue;
			if (e->port == port)
				result = 1;
			else
				*other = e->port;
		}
		if (!result && bad)
		{
			snprintf(err, errlen, "line %d of %s is not a valid entry", bad, path);
			result = -1;
		}
		sasl_free(data, size);
	}
	new_free(&path);
	return result;
}

/*
 * Called when a connection registers.  Silent: a message can run a hook
 * that removes the server.  sasl_welcome() explains.
 */
void sasl_prepare(int server)
{
	SaslEntry e;
	char err[BIG_BUFFER_SIZE/2];
	int other;

	set_server_sasl(server, NULL, NULL);
	if (is_server_tls_verified(server) &&
	    sasl_find(get_server_name(server), get_server_port(server), &e, &other, err, sizeof err) == 1)
		set_server_sasl(server, e.account, e.pass);
	sasl_wipe(&e, sizeof e);
}

/* Called when the server has let us in: say so if a login did not happen. */
void sasl_welcome(int server)
{
	SaslEntry e;
	char err[BIG_BUFFER_SIZE/2], *account = NULL, *host = NULL;
	int other = 0, found, port;

	if (server < 0)
		return;
	malloc_strcpy(&host, get_server_name(server));
	port = get_server_port(server);
	if (get_server_sasl_nick(server))
	{
		malloc_strcpy(&account, get_server_sasl_nick(server));
		set_server_sasl(server, NULL, NULL);
		say("SASL: NOT logged in to %s as %s; the server refused or does not offer SASL PLAIN", host, account);
		new_free(&account);
	}
	else
	{
		found = sasl_find(host, port, &e, &other, err, sizeof err);
		if (found < 0)
			say("SASL: not logged in: %s", err);
		else if ((found || other) && !is_server_tls_verified(server))
			say("SASL: not logged in to %s: SASL PLAIN requires a verified TLS server connection; credentials were not sent", host);
		else if (!found && other)
			say("SASL: not logged in: the account for %s is for port %d, not %d", host, other, port);
		sasl_wipe(&e, sizeof e);
	}
	new_free(&host);
}

/*
 * Replace host's entry for port by add, or with add NULL remove its entries
 * (port 0: all).  The number of entries replaced or removed, or -1, err set.
 */
static int sasl_edit(const char *path, const char *host, int port, const SaslEntry *add, char *err, size_t errlen)
{
	SaslEntry e;
	char *data = NULL, *out = NULL, *tmp = NULL;
	const char *line;
	size_t size = 0, pos = 0, len, outsize = 0, outlen = 0;
	int fd, kind, lineno = 0, matches = 0, result = -1;

	if ((fd = tls_open_locked(path, add != NULL, err, errlen)) == -2)
		return 0;
	if (fd < 0)
		return -1;
	if (tls_read_file(fd, &data, &size) < 0)
	{
		snprintf(err, errlen, "can't read %s: %s", path, strerror(errno));
		goto done;
	}
	outsize = size + 1 + SASL_LINE_MAX + 1;
	if (!(out = malloc(outsize)))
	{
		snprintf(err, errlen, "can't edit %s: %s", path, strerror(ENOMEM));
		goto done;
	}
	while ((line = sasl_next_line(data, size, &pos, &len)))
	{
		lineno++;
		if ((kind = sasl_parse_line(line, len, &e)) < 0)
		{
			snprintf(err, errlen, "line %d of %s is not a valid entry; fix or remove it by hand first", lineno, path);
			goto done;
		}
		if (kind == 1 && !my_stricmp(e.host, host) && (!port || e.port == port))
		{
			matches++;
			continue;
		}
		memcpy(out + outlen, line, len);
		outlen += len;
		out[outlen++] = '\n';
	}
	if (add)
		outlen += snprintf(out + outlen, outsize - outlen, "%s %d %s %s\n",
			add->host, add->port, add->account, add->pass);
	if ((add || matches) && tls_write_tmp(path, out, outlen, &tmp, err, errlen) < 0)
		goto done;
	if (tmp && rename(tmp, path) < 0)
	{
		snprintf(err, errlen, "can't replace %s: %s", path, strerror(errno));
		unlink(tmp);
		goto done;
	}
	result = matches;
done:
	sasl_wipe(&e, sizeof e);
	free(tmp);
	sasl_free(data, size);
	sasl_free(out, outsize);
	close(fd);		/* drops the lock */
	return result;
}

static void sasl_usage(void)
{
	say("Usage: /SASL ADD host[:port] account, /SASL LIST, /SASL REMOVE host[:port]");
	say("SASL: ADD asks for the password; the port is %d unless you give one (see doc/tls.txt)", SASL_DEFAULT_PORT);
}

/* The answer to the password prompt; data is "host port account". */
static void sasl_password_line(char *data, char *line)
{
	SaslEntry e;
	char err[BIG_BUFFER_SIZE/2], where[300], srv[300], *path, *host, *port, *account;
	int n;

	host = next_arg(data, &data);
	port = next_arg(data, &data);
	account = next_arg(data, &data);
	if (!host || !port || !account)
		return;
	if (!line || !*line)
	{
		say("SASL: no password given; nothing changed");
		return;
	}
	if (!sasl_text_ok(line, sizeof e.pass))
	{
		say("SASL: the password is too long or holds control characters; nothing changed");
		return;
	}
	if (!(path = sasl_path()))
	{
		say("SASL: can't tell where the accounts file is (the CTOOLZ_DIR setting)");
		return;
	}
	strlcpy(e.host, host, sizeof e.host);
	e.port = atoi(port);
	strlcpy(e.account, account, sizeof e.account);
	strlcpy(e.pass, line, sizeof e.pass);
	n = sasl_edit(path, e.host, e.port, &e, err, sizeof err);
	sasl_wipe(e.pass, sizeof e.pass);
	if (n < 0)
		say("SASL: %s; nothing changed", err);
	else
	{
		tls_hostport(where, sizeof where, e.host, e.port);
		tls_server_arg(srv, sizeof srv, e.host, e.port);
		say("SASL: %s account %s for %s in %s", n ? "replaced the entry with" : "saved", e.account, where, path);
		say("SASL: it is used from the next connection: /server -SSL %s", srv);
	}
	new_free(&path);
}

/* "host[:[+]port]" in place; the + that marks TLS elsewhere is optional. */
static int sasl_split_host(char *arg, char **host, int *port)
{
	char *plus = strchr(arg, '+');

	if (plus && plus > arg && (plus[-1] == ':' || plus[-1] == ','))
		memmove(plus, plus + 1, strlen(plus));
	if (tls_split_hostport(arg, host, port) < 0)
	{
		say("SASL: not a server name (host or host:port)");
		return -1;
	}
	return 0;
}

static void sasl_add(char *args)
{
	char *hp = next_arg(args, &args), *account = next_arg(args, &args), *host, *data;
	int port;

	if (!hp || !account)
	{
		sasl_usage();
		return;
	}
	if (args && *args)
	{
		/* It would stay in the input history. */
		say("SASL: don't type the password on the command line; /SASL ADD asks for it");
		return;
	}
#ifndef HAVE_LIBSSL
	say("SASL: this BitchX was built without TLS (configure --with-ssl), which SASL PLAIN requires");
	return;
#endif
	if (sasl_split_host(hp, &host, &port) < 0)
		return;
	if (!sasl_account_ok(account))
	{
		say("SASL: not a valid account name");
		return;
	}
	if (dumb_mode)
	{
		say("SASL: can't ask for a password in dumb mode; see doc/tls.txt for the accounts file");
		return;
	}
	if (!port)
		port = SASL_DEFAULT_PORT;
	say("SASL: enter the password of account %s on %s (it is not shown; empty cancels)", account, host);
	data = m_sprintf("%s %d %s", host, port, account);
	add_wait_prompt("SASL password: ", sasl_password_line, data, WAIT_PROMPT_LINE, 0);
	new_free(&data);
}

static void sasl_remove(const char *path, char *args)
{
	char *hp = next_arg(args, &args), *host, err[BIG_BUFFER_SIZE/2], where[300];
	int port, n;

	if (!hp || (args && *args))
	{
		sasl_usage();
		return;
	}
	if (sasl_split_host(hp, &host, &port) < 0)
		return;
	tls_hostport(where, sizeof where, host, port);
	n = sasl_edit(path, host, port, NULL, err, sizeof err);
	if (n < 0)
		say("SASL: %s; nothing changed", err);
	else if (n == 0)
		say("SASL: no account for %s in %s", where, path);
	else
		say("SASL: %d account(s) removed from %s", n, path);
}

static void sasl_list(const char *path)
{
	SaslEntry e;
	char err[BIG_BUFFER_SIZE/2], *data = NULL;
	const char *line;
	size_t size = 0, pos = 0, len;
	int kind, lineno = 0, n = 0;

	say("SASL: accounts in %s:", path);
	if (sasl_read(path, &data, &size, err, sizeof err) < 0)
	{
		say("SASL: %s", err);
		return;
	}
	while (data && (line = sasl_next_line(data, size, &pos, &len)))
	{
		lineno++;
		if (!(kind = sasl_parse_line(line, len, &e)))
			continue;
		n++;
		if (kind < 0)
			say("SASL:   line %d: not a valid entry", lineno);
		else
			say("SASL:   %s %d %s", e.host, e.port, e.account);
	}
	if (!n)
		say("SASL:   none");
	sasl_wipe(&e, sizeof e);
	sasl_free(data, size);
}

/* /SASL ADD, LIST, REMOVE: edit the accounts file from the client */
BUILT_IN_COMMAND(saslcmd)
{
	char *sub = next_arg(args, &args), *path;

	(void)command;
	(void)subargs;
	(void)helparg;
	if (!sub)
	{
		sasl_usage();
		return;
	}
	if (!(path = sasl_path()))
	{
		say("SASL: can't tell where the accounts file is (the CTOOLZ_DIR setting)");
		return;
	}
	if (!my_stricmp(sub, "ADD"))
		sasl_add(args);
	else if (!my_stricmp(sub, "REMOVE"))
		sasl_remove(path, args);
	else if (!my_stricmp(sub, "LIST"))
		sasl_list(path);
	else
		sasl_usage();
	new_free(&path);
}
