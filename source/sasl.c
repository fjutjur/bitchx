/*
 * sasl.c: logging in to a services account while connecting (SASL PLAIN).
 * Distributed under the same terms as the rest of BitchX.
 * See the COPYRIGHT file.
 *
 * /SERVER -SASL gives a server an account for this session.  The password
 * is asked for once the server's certificate is accepted and it has agreed
 * to SASL, and is then kept in memory for reconnects.  Accounts to keep
 * for later sessions are in CTOOLZ_DIR/sasl, mode 0600, one per line:
 *
 *	[stay] host port account [password]
 *
 * The password is the rest of the line after one blank and may hold blanks.
 * An account is only used on a TLS connection to exactly that host and port
 * whose certificate was accepted.  Without "stay", a connection that could
 * not log in is closed: it may show an address the account hides.
 * See doc/tls.txt.
 */

#include "irc.h"
#include "struct.h"
#include "ircaux.h"
#include "output.h"
#include "vars.h"
#include "server.h"
#include "screen.h"
#include "window.h"
#include "tls.h"
#define MAIN_SOURCE
#include "modval.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>

#define SASL_ACCOUNT_MAX	128
/* p_authenticate() builds account, NUL, account, NUL, password in 512 bytes */
#define SASL_PASS_MAX		(IRCD_BUFFER_SIZE - 2 * SASL_ACCOUNT_MAX)
#define SASL_LINE_MAX		(8 + 256 + 8 + SASL_ACCOUNT_MAX + SASL_PASS_MAX)

typedef struct {
	char host[256];
	int port;
	int stay;			/* keep a connection without the login */
	char account[SASL_ACCOUNT_MAX];
	char pass[SASL_PASS_MAX];	/* empty: ask */
} SaslEntry;

/* How far the login on the current connection is. */
enum sasl_state {
	SASL_IDLE,
	SASL_BLOCKED,			/* can't be tried, see why */
	SASL_ASKED,			/* CAP REQ sent */
	SASL_STARTED,			/* AUTHENTICATE PLAIN sent */
	SASL_SENT,			/* the password too */
	SASL_DONE,
	SASL_WITHOUT			/* failed; connected without it */
};

/*
 * An account in use this session.  Kept here and not in Server: modules
 * know the size of that.
 */
typedef struct sasl_login {
	struct sasl_login *next;
	SaslEntry e;
	int from_file;			/* the account is the file's */
	int pass_from_file;
	int save;			/* save the password once it worked */
	char refused[SASL_PASS_MAX];	/* the file's password, if wrong: ask */
	char why[BIG_BUFFER_SIZE/2];	/* SASL_BLOCKED: the reason */
	enum sasl_state state;
} SaslLogin;

static SaslLogin *sasl_logins = NULL;
static char sasl_why[BIG_BUFFER_SIZE/2];	/* the file's problem, no account known */
static char sasl_told[BIG_BUFFER_SIZE/2];	/* the last one shown */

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

int sasl_account_ok(const char *s)
{
	return sasl_text_ok(s, SASL_ACCOUNT_MAX) && !strchr(s, ' ');
}

/*
 * A plain host name or address.  "[host]", "+host" and "host:port" are
 * easy to write here but never match a server: the line would be ignored
 * and the login left out without a word.
 */
static int sasl_host_ok(const char *host)
{
	const char *colon = strchr(host, ':');

	return tls_pin_host_ok(host) && !strpbrk(host, "[],+") &&
		(!colon || strchr(colon + 1, ':'));	/* or IPv6 */
}

/* One line: 0 blank or comment, 1 an entry, -1 neither. */
static int sasl_parse_line(const char *line, size_t len, SaslEntry *e)
{
	char buf[SASL_LINE_MAX], *field[4], *p = buf, *end;
	long port;
	int i, stay = 0, result = -1;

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
		if (!*p && i < 2)
			goto done;
		if (*p)
			*p++ = '\0';
		if (i < 2)		/* blanks may start a password */
			p += strspn(p, " \t");
		/* a host named "stay" is followed by its port */
		if (i == 0 && !stay && !strcmp(field[0], "stay") &&
		    strspn(p, "0123456789") != strcspn(p, " \t"))
		{
			stay = 1;
			i = -1;
		}
	}
	field[3] = p;
	errno = 0;
	port = strtol(field[1], &end, 10);
	if (*end || errno || port < 1 || port > 65535 || !sasl_host_ok(field[0]) ||
	    !sasl_account_ok(field[2]) || (*field[3] && !sasl_text_ok(field[3], SASL_PASS_MAX)))
		goto done;
	strlcpy(e->host, field[0], sizeof e->host);
	e->port = (int)port;
	e->stay = stay;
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

/*
 * Read the accounts file: 1, 0 if there is none, -1 with err set.  2 with
 * err set if others have access to it: its passwords must not be used, but
 * it still says which servers need a login.
 */
static int sasl_read(const char *path, char **data, size_t *len, char *err, size_t errlen)
{
	struct stat st;
	int fd, result = -1;

	if ((fd = open(path, O_RDONLY | O_NONBLOCK)) < 0)
	{
		if (errno == ENOENT)
			return 0;
		snprintf(err, errlen, "can't open %s: %s", path, strerror(errno));
		return -1;
	}
	if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_uid != geteuid())
		snprintf(err, errlen, "%s is not a regular file of yours", path);
	else if (tls_read_file(fd, data, len) < 0)
		snprintf(err, errlen, "can't read %s: %s", path, strerror(errno));
	else if (st.st_mode & 077)
	{
		snprintf(err, errlen, "%s holds passwords but other users have access to it; chmod 600 it", path);
		result = 2;
	}
	else
		result = 1;
	close(fd);
	return result;
}

/*
 * Is this line, which is not a valid entry, meant for host and port?  Also
 * if the server is written as /SERVER takes it, "host:port".
 */
static int sasl_line_names(const char *line, size_t len, const char *host, int port)
{
	static const char between[] = " \t:,]+";
	size_t hostlen = strlen(host);
	const char *end = line + len;
	int p = 0;

#define SKIP(set) while (line < end && *line && strchr(set, *line)) line++
	SKIP(" \t");
	if (end - line > 4 && !my_strnicmp(line, "stay", 4) && (line[4] == ' ' || line[4] == '\t'))
	{
		line += 4;
		SKIP(" \t");
	}
	SKIP("+[");
	if ((size_t)(end - line) < hostlen || my_strnicmp(line, host, hostlen))
		return 0;
	line += hostlen;
	if (line < end && *line != '\r' && !(*line && strchr(between, *line)))
		return 0;
	/* unless it is clearly another port's */
	SKIP(between);
#undef SKIP
	for (; line < end && isdigit((unsigned char)*line) && p < 65536; line++)
		p = p * 10 + *line - '0';
	return !p || p > 65535 || p == port ||
		(line < end && *line != ' ' && *line != '\t' && *line != '\r');
}

/*
 * Find the account for host and port: 1 found, 0 none, -1 with err set.
 * 2 with err set if there is one but its line or the file can't be used.
 */
static int sasl_find(const char *host, int port, SaslEntry *e, char *err, size_t errlen)
{
	char *path, *data = NULL;
	const char *line;
	size_t size = 0, pos = 0, len;
	int kind, lineno = 0, bad = 0, file, result = 0;

	if (!(path = sasl_path()))
	{
		snprintf(err, errlen, "can't tell where the accounts file is (the CTOOLZ_DIR setting)");
		return -1;
	}
	if ((file = sasl_read(path, &data, &size, err, errlen)) > 0)
	{
		while (!result && (line = sasl_next_line(data, size, &pos, &len)))
		{
			lineno++;
			if ((kind = sasl_parse_line(line, len, e)) < 0)
			{
				if (!bad)
					bad = lineno;
				if (sasl_line_names(line, len, host, port))
				{
					snprintf(err, errlen, "line %d of %s is not a valid entry", lineno, path);
					strlcpy(e->host, host, sizeof e->host);
					e->port = port;
					e->stay = 0;
					strlcpy(e->account, "(unknown)", sizeof e->account);
					result = 2;
				}
			}
			if (kind == 1 && e->port == port && !my_stricmp(e->host, host))
				result = file;
		}
		if (!result && bad)
		{
			snprintf(err, errlen, "line %d of %s is not a valid entry", bad, path);
			result = -1;
		}
		else if (!result && file == 2)
			result = -1;
		if (result == 2)
			sasl_wipe(e->pass, sizeof e->pass);
		sasl_free(data, size);
	}
	else
		result = file;
	new_free(&path);
	return result;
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
		outlen += snprintf(out + outlen, outsize - outlen, "%s%s %d %s %s\n",
			add->stay ? "stay " : "", add->host, add->port, add->account, add->pass);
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

static SaslLogin *sasl_login_find(const char *host, int port)
{
	SaslLogin *l;

	for (l = sasl_logins; l; l = l->next)
		if (host && l->e.port == port && !my_stricmp(l->e.host, host))
			break;
	return l;
}

static SaslLogin *sasl_login(int server)
{
	return server < 0 ? NULL : sasl_login_find(get_server_name(server), get_server_port(server));
}

/* Forget the account of host for port (0: any port).  How many it had. */
int sasl_forget(const char *host, int port)
{
	SaslLogin **at, *gone;
	int n = 0;

	for (at = &sasl_logins; (gone = *at); )
	{
		if (!host || (port && gone->e.port != port) || my_stricmp(gone->e.host, host))
		{
			at = &gone->next;
			continue;
		}
		*at = gone->next;
		sasl_wipe(gone, sizeof *gone);
		new_free((char **)&gone);
		n++;
	}
	return n;
}

static SaslLogin *sasl_login_new(const char *host, int port)
{
	SaslLogin *l = new_malloc(sizeof *l);

	memset(l, 0, sizeof *l);
	strlcpy(l->e.host, host, sizeof l->e.host);
	l->e.port = port;
	l->next = sasl_logins;
	sasl_logins = l;
	return l;
}

/* /SERVER -SASL account [-STAY] [-SAVEPASS]: from the next connection on. */
void sasl_want(int server, const char *account, int stay, int save)
{
	SaslLogin *l;
	char *host;

	if (server < 0 || !(host = get_server_name(server)) || strlen(host) >= sizeof l->e.host)
		return;
	if (!(l = sasl_login(server)))
		l = sasl_login_new(host, get_server_port(server));
	if (strcmp(l->e.account, account))
	{
		sasl_wipe(l->e.pass, sizeof l->e.pass);
		sasl_wipe(l->refused, sizeof l->refused);
		strlcpy(l->e.account, account, sizeof l->e.account);
	}
	l->from_file = 0;
	l->e.stay = stay;
	l->save = save;
}

/*
 * Called when a connection registers: 1 if it should ask for SASL.  Silent:
 * a message can run a hook that removes the server.  sasl_welcome() explains.
 */
int sasl_prepare(int server)
{
	SaslLogin *l = sasl_login(server);
	SaslEntry e;
	int found = 0;

	set_server_sasl(server, NULL, NULL);
	*sasl_why = '\0';
	if (!l || l->from_file || !*l->e.pass)
	{
		found = sasl_find(get_server_name(server), get_server_port(server), &e, sasl_why, sizeof sasl_why);
		if (l && l->from_file && !found && !*l->e.pass)
		{
			/* no longer in the file */
			sasl_forget(l->e.host, l->e.port);
			l = NULL;
		}
		if (found > 0 && !l)
			(l = sasl_login_new(e.host, e.port))->from_file = 1;
		if (found > 0 && l->from_file)
		{
			/* a password typed for the same account stays */
			if (strcmp(l->e.account, e.account))
			{
				sasl_wipe(l->e.pass, sizeof l->e.pass);
				sasl_wipe(l->refused, sizeof l->refused);
			}
			strlcpy(l->e.account, e.account, sizeof l->e.account);
			l->e.stay = e.stay;
		}
		/* With "stay", try a refused one again and don't wait at a
		 * prompt: the services may just have been down.  But not in
		 * place of one that was typed since. */
		if (found == 1 && *e.pass && !strcmp(l->e.account, e.account) &&
		    ((l->from_file && l->e.stay && !*l->e.pass) || strcmp(l->refused, e.pass)))
		{
			strlcpy(l->e.pass, e.pass, sizeof l->e.pass);
			l->pass_from_file = 1;
		}
		sasl_wipe(&e, sizeof e);
	}
	if (!l)
		return 0;
	if (!is_server_tls_verified(server))
	{
		strlcpy(l->why, "it needs TLS with an accepted certificate; the password was not sent", sizeof l->why);
		l->state = SASL_BLOCKED;
	}
	else if (!*l->e.pass && l->from_file && (found == 2 || found < 0))
	{
		/* a login is needed, but the file can't be used (any more) */
		strlcpy(l->why, sasl_why, sizeof l->why);
		l->state = SASL_BLOCKED;
	}
	else
	{
		set_server_sasl(server, l->e.account, l->e.pass);
		l->state = SASL_ASKED;
	}
	return l->state == SASL_ASKED;
}

/* The login is over: drop what this connection does not need any more. */
static void sasl_finish(int server, SaslLogin *l, enum sasl_state state)
{
	set_server_sasl(server, NULL, NULL);
	l->state = state;
	if (l->pass_from_file)		/* it is read again when needed */
	{
		sasl_wipe(l->e.pass, sizeof l->e.pass);
		l->pass_from_file = 0;
	}
}

/*
 * Close the connection from inside one of its lines.  Messages and window
 * changes can run hooks that move or remove servers, hence the stamps.
 */
static void sasl_close(int server)
{
	unsigned long closed = next_server_slot_stamp();

	close_server(server, empty_string);
	if ((server = find_server_slot(closed)) >= 0)
		from_server = server;
}

/* Not logged in.  Returns 1 if the connection is gone. */
static int sasl_failed(int server, const char *why)
{
	unsigned long stamp = server_connection_stamp(server);
	SaslLogin *l = sasl_login(server);
	char where[300], srv[300], text[BIG_BUFFER_SIZE/2], account[SASL_ACCOUNT_MAX];
	int stay, held;

	if (!l || !stamp)
		return 0;
	stay = l->e.stay;
	held = l->state != SASL_BLOCKED;	/* the server waits for CAP END */
	strlcpy(text, why, sizeof text);	/* may be l->why */
	strlcpy(account, l->e.account, sizeof account);
	tls_hostport(where, sizeof where, l->e.host, l->e.port);
	tls_server_arg(srv, sizeof srv, l->e.host, l->e.port);
	sasl_finish(server, l, SASL_WITHOUT);
	if (stay)
	{
		if (held)
			my_send_to_server(server, "CAP END");
		say("SASL: NOT logged in to %s as %s: %s", where, account, text);
		return find_server_connection(stamp) < 0;
	}
	say("SASL: NOT logged in to %s as %s: %s", where, account, text);
	if ((server = find_server_connection(stamp)) < 0)
		return 1;
	sasl_close(server);
	window_check_servers(from_server);
	say("SASL: disconnected, as your address could be visible without the login");
	if (*account == '(')		/* the line did not say */
		say("SASL: correct the line, or use /server -SASL account %s", srv);
	else
		say("SASL: /server -SSL %s tries again; add -SASL %s -STAY to stay connected anyway", srv, account);
	return 1;
}

/* The answer to the password prompt; data is "host port account". */
static void sasl_password_line(char *data, char *line)
{
	SaslLogin *l;
	char *host = next_arg(data, &data), *port = next_arg(data, &data), *account = next_arg(data, &data);
	int server, old_match = server_match_exact;

	if (!host || !port || !account)
		return;
	if (!line || !*line)
	{
		say("SASL: no password given; not connecting");
		return;
	}
	if (!sasl_text_ok(line, SASL_PASS_MAX))
	{
		say("SASL: the password is too long or holds control characters; not connecting");
		return;
	}
	server_match_exact = 1;
	server = find_in_server_list(host, atoi(port));
	server_match_exact = old_match;
	l = sasl_login_find(host, atoi(port));
	if (server < 0 || !l || strcmp(l->e.account, account))
	{
		say("SASL: %s no longer uses account %s; the password was dropped", host, account);
		return;
	}
	strlcpy(l->e.pass, line, sizeof l->e.pass);
	l->pass_from_file = 0;
	if (!is_server_open(server))
		connect_to_server_by_refnum(server, -1);
}

/*
 * The server takes SASL but there is no password yet.  Close and ask, as
 * for a server password: it would not wait for the answer.
 */
static void sasl_ask(int server)
{
	unsigned long stamp = server_connection_stamp(server);
	SaslLogin *l = sasl_login(server);
	char *data = NULL, where[300], account[SASL_ACCOUNT_MAX];

	if (dumb_mode)
	{
		sasl_failed(server, "there is no saved password, and dumb mode can't ask for one");
		return;
	}
	tls_hostport(where, sizeof where, l->e.host, l->e.port);
	strlcpy(account, l->e.account, sizeof account);
	data = m_sprintf("%s %d %s", l->e.host, l->e.port, l->e.account);
	sasl_finish(server, l, SASL_IDLE);
	say("SASL: enter the password of account %s on %s (it is not shown; empty cancels)", account, where);
	if ((server = find_server_connection(stamp)) >= 0)
	{
		sasl_close(server);
		add_wait_prompt("SASL password: ", sasl_password_line, data, WAIT_PROMPT_LINE, 0);
	}
	new_free(&data);
}

/* CAP ACK (ok) or NAK for sasl */
void sasl_cap(int server, int ok)
{
	SaslLogin *l = sasl_login(server);

	/* only the answer to our own request, and only once */
	if (!l || l->state != SASL_ASKED || is_server_connected(server))
		return;
	if (!ok)
		sasl_failed(server, "the server does not offer it");
	else if (!*l->e.pass)
		sasl_ask(server);
	else
	{
		/* it may have been typed since sasl_prepare() */
		set_server_sasl(server, l->e.account, l->e.pass);
		l->state = SASL_STARTED;
		my_send_to_server(server, "AUTHENTICATE PLAIN");
	}
}

/* AUTHENTICATE + from the server: 1 if the password may be sent, once. */
int sasl_may_send(int server)
{
	SaslLogin *l = sasl_login(server);

	if (!l || l->state != SASL_STARTED || is_server_connected(server) ||
	    !is_server_tls_verified(server))
		return 0;
	l->state = SASL_SENT;
	return 1;
}

/* Clear memory that held the payload, see p_authenticate(). */
void sasl_clear(void *mem, size_t len)
{
	sasl_wipe(mem, len);
}

/* Has this connection asked for SASL, or gone on without it? */
int sasl_active(int server)
{
	SaslLogin *l = sasl_login(server);

	return l && l->state != SASL_IDLE;
}

/*
 * Must a connection to this server log in?  Then next_server() does not
 * replace it by one that connects without.
 */
int sasl_needed(int server)
{
	SaslLogin *l = sasl_login(server);
	SaslEntry e;
	char err[BIG_BUFFER_SIZE/2];
	int found;

	if (server < 0 || server >= server_list_size())
		return 0;
	if (l)
		return !l->e.stay;
	found = sasl_find(get_server_name(server), get_server_port(server), &e, err, sizeof err);
	sasl_wipe(e.pass, sizeof e.pass);
	return found > 0 && !e.stay;
}

/*
 * A server refused us and "next" is the one to try now.  needed: that
 * server's sasl_needed(), from before it was removed.
 */
int sasl_may_replace(int needed, int next)
{
	if (!needed || sasl_needed(next))
		return 1;
	say("SASL: not going on to the next server, which has no account to log in with");
	return 0;
}

/* The connection is gone. */
void sasl_closed(int server)
{
	SaslLogin *l = sasl_login(server);

	set_server_sasl(server, NULL, NULL);
	if (l && l->state != SASL_IDLE)
		sasl_finish(server, l, SASL_IDLE);
}

/* Save the account that just logged in, for -SAVEPASS. */
static void sasl_save(const SaslEntry *e)
{
	char err[BIG_BUFFER_SIZE/2], where[300], *path;

	if (!(path = sasl_path()))
	{
		say("SASL: password not saved: can't tell where the accounts file is (the CTOOLZ_DIR setting)");
		return;
	}
	tls_hostport(where, sizeof where, e->host, e->port);
	if (sasl_edit(path, e->host, e->port, e, err, sizeof err) < 0)
		say("SASL: password not saved: %s", err);
	else
		say("SASL: saved account %s for %s, with its password in clear text, in %s", e->account, where, path);
	new_free(&path);
}

/* 902 to 907: how the login went */
void sasl_result(int server, int numeric)
{
	SaslLogin *l = sasl_login(server);
	SaslEntry e;

	if (!l || is_server_connected(server) ||
	    (l->state != SASL_STARTED && l->state != SASL_SENT))
		return;
	if (numeric == 903 || numeric == 907)
	{
		if (l->state != SASL_SENT)
			return;
		if (l->save)
		{
			l->save = 0;
			e = l->e;
			sasl_finish(server, l, SASL_DONE);
			my_send_to_server(server, "CAP END");
			sasl_save(&e);
			sasl_wipe(&e, sizeof e);
			return;
		}
		sasl_finish(server, l, SASL_DONE);
		my_send_to_server(server, "CAP END");
		return;
	}
	if (numeric == 904)
	{
		if (l->pass_from_file)
		{
			strlcpy(l->refused, l->e.pass, sizeof l->refused);
			sasl_failed(server, "the server did not accept the saved password");
		}
		else
		{
			sasl_wipe(l->e.pass, sizeof l->e.pass);		/* ask again */
			sasl_failed(server, "the server did not accept the password");
		}
	}
	else
		sasl_failed(server, numeric == 902 ? "the account can't be used" : "the server ended the login");
}

/*
 * The server has let us in.  1 if that was without a login that was needed,
 * and the connection is closed for it.
 */
int sasl_welcome(int server)
{
	SaslLogin *l = sasl_login(server);

	if (l && l->state == SASL_BLOCKED)
		return sasl_failed(server, l->why);
	if (l && l->state != SASL_IDLE && l->state != SASL_DONE && l->state != SASL_WITHOUT)
	{
		l->state = SASL_BLOCKED;
		return sasl_failed(server, "the server does not offer it");
	}
	/* a broken file concerns every server: once is enough */
	if (!l && *sasl_why && strcmp(sasl_why, sasl_told))
	{
		unsigned long stamp = server_connection_stamp(server);

		strlcpy(sasl_told, sasl_why, sizeof sasl_told);
		say("SASL: accounts not used: %s", sasl_told);
		return find_server_connection(stamp) < 0;
	}
	return 0;
}

/*
 * Close connections that are logging in with an account about to go: they
 * would wait for ever, or go on without the login.
 */
static void sasl_abandon(const char *host, int port)
{
	SaslLogin *l;
	int i;

	for (i = 0; i < server_list_size(); i++)
	{
		if (!(l = sasl_login(i)) || (port && l->e.port != port) || my_stricmp(l->e.host, host) ||
		    !is_server_open(i) || is_server_connected(i) || !sasl_active(i))
			continue;
		close_server(i, empty_string);
		window_check_servers(i);
	}
}

/* /SERVER -NOSASL host[:port]: forget the account, saved or not */
void sasl_remove(char *arg)
{
	char *host, *plus, *path, err[BIG_BUFFER_SIZE/2], where[300];
	int port, n, known;

	/* the + that marks TLS elsewhere is optional */
	if (arg && (plus = strchr(arg, '+')) && plus > arg && (plus[-1] == ':' || plus[-1] == ','))
		memmove(plus, plus + 1, strlen(plus));
	if (!arg || tls_split_hostport(arg, &host, &port) < 0)
	{
		say("Usage: /SERVER -NOSASL host[:port]");
		return;
	}
	tls_hostport(where, sizeof where, host, port);
	sasl_abandon(host, port);
	known = sasl_forget(host, port);
	if (!(path = sasl_path()))
	{
		say("SASL: can't tell where the accounts file is (the CTOOLZ_DIR setting)");
		return;
	}
	if ((n = sasl_edit(path, host, port, NULL, err, sizeof err)) < 0)
		say("SASL: %s; the file was not changed", err);
	else if (n)
		say("SASL: %d saved account(s) for %s removed from %s", n, where, path);
	else if (known)
		say("SASL: %s: the account is forgotten", where);
	else
		say("SASL: no account for %s", where);
	new_free(&path);
}
