/*
 * The real client inside a libFuzzer process.
 *
 * tests/fuzz/build.sh renames the client's main() to bitchx_main() and links
 * every client object with one target.  bitchx_main() runs as it would for a
 * user, and is left with longjmp() at its last call before the main loop.
 *
 * Nothing leaves the process: the linker sends connect(), sendto(), name
 * lookups, fork() and friends to the __wrap_ functions below, and HOME is a
 * temporary directory.
 */
#include "irc.h"
#include "struct.h"
#include "server.h"
#include "commands.h"
#include "dcc.h"
#include "flood.h"
#include "ircaux.h"
#include "misc.h"
#include "names.h"
#include "output.h"
#include "parse.h"
#include "timer.h"
#include "vars.h"
#include "whowas.h"
#include "window.h"
#include "screen.h"
#include "client.h"

#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <locale.h>
#include <netdb.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>

/* The client's headers route these through its function table. */
#undef malloc
#undef free
#undef exit

int bitchx_main(int, char **, char **);
extern char **environ;
extern int parsing_server_index;
extern time_t now;
extern int run_level;
void remove_from_server_list(int);
char **pmatch_cmd_alias(char *, int *);
char **pmatch_assign_alias(char *, int *);

static char home[] = "/tmp/bitchx-fuzz-XXXXXX";
static char directory[sizeof home + 8];
static char downloads[sizeof home + 8];
static pid_t owner;
static jmp_buf started;
static int starting;
/* One hour passes per input, so that nothing timed with time() spans two. */
static time_t fuzz_clock = 1766000000;

void fuzz_fail(const char *what)
{
	fprintf(stderr, "FUZZ: %s\n", what);
	abort();
}

/* ---- the outside world ---- */

/* The last connection made.  The client asks for the peer right after
 * connect(), so one is enough. */
static struct sockaddr_storage peer;
static socklen_t peer_length;
static int peer_fd = -1;

/* As a TCP connection that is accepted and then stays silent. */
int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
	if (len > sizeof peer)
		len = sizeof peer;
	memcpy(&peer, addr, len);
	peer_length = len;
	peer_fd = fd;
	return 0;
}

int __real_getpeername(int, struct sockaddr *, socklen_t *);
int __wrap_getpeername(int fd, struct sockaddr *addr, socklen_t *len)
{
	if (fd != peer_fd)
		return __real_getpeername(fd, addr, len);
	memcpy(addr, &peer, *len < peer_length ? *len : peer_length);
	*len = peer_length;
	return 0;
}

/* The client's own resolver: the query seems sent, and is answered only by
 * fuzz_dns_answer(). */
static uint8_t query_id[2];
static const uint8_t *answer;
static size_t answer_length;

ssize_t __wrap_sendto(int fd, const void *data, size_t length, int flags,
	const struct sockaddr *addr, socklen_t len)
{
	if (length >= sizeof query_id)
		memcpy(query_id, data, sizeof query_id);
	return length;
}

void fuzz_dns_answer(const uint8_t *packet, size_t length)
{
	answer = packet;
	answer_length = length;
}

ssize_t __real_recv(int, void *, size_t, int);
ssize_t __wrap_recv(int fd, void *buffer, size_t size, int flags)
{
	size_t length = answer_length < size ? answer_length : size;

	if (!answer)
		return __real_recv(fd, buffer, size, flags);
	/* Nothing of the last input's packet stays behind this one. */
	memset(buffer, 0, size);
	memcpy(buffer, answer, length);
	memcpy(buffer, query_id, length < sizeof query_id ? length : sizeof query_id);
	answer = NULL;
	return length;
}

/* The files here need not outlive the process, and a real one is slow. */
int __wrap_fsync(int fd)
{
	return 0;
}

struct hostent *__wrap_gethostbyname(const char *name)
{
	h_errno = HOST_NOT_FOUND;
	return NULL;
}

struct hostent *__wrap_gethostbyaddr(const void *addr, socklen_t len, int type)
{
	h_errno = HOST_NOT_FOUND;
	return NULL;
}

int __wrap_getaddrinfo(const char *node, const char *service,
	const struct addrinfo *hints, struct addrinfo **res)
{
	return EAI_NONAME;
}

int __wrap_getnameinfo(const struct sockaddr *addr, socklen_t len, char *host,
	socklen_t hostlen, char *serv, socklen_t servlen, int flags)
{
	return EAI_NONAME;
}

/* No input from the network may start a program. */
pid_t __wrap_fork(void)
{
	fuzz_fail("the client called fork()");
	return -1;
}

/* alarm() and libFuzzer's -timeout share one timer: the client's alarm(0)
 * after a connect() would end the watch for hangs. */
unsigned int __wrap_alarm(unsigned int seconds)
{
	return 0;
}

time_t __wrap_time(time_t *out)
{
	if (out)
		*out = fuzz_clock;
	return fuzz_clock;
}

/* The last call in main() that is not in irc.c; see fuzz_start_client(). */
void __real_BX_set_input_prompt(Window *, char *, int);
void __wrap_BX_set_input_prompt(Window *win, char *prompt, int unused)
{
	__real_BX_set_input_prompt(win, prompt, unused);
	if (starting && run_level == 1)
		longjmp(started, 1);
}

/* A timer does not own the argument of its callback: the callback frees it.
 * No timer goes off here, so the arguments are kept for forget_timers(). */
static char **timer_args;
static size_t timer_count, timer_room;

char *__real_BX_add_timer(int, char *, double, long, int (*)(void *, char *),
	char *, char *, int, char *);
char *__wrap_BX_add_timer(int update, char *refnum, double when, long events,
	int (*callback)(void *, char *), char *what, char *subargs, int winref,
	char *whom)
{
	char *ref = __real_BX_add_timer(update, refnum, when, events, callback,
		what, subargs, winref, whom);

	if (ref && callback && what)
	{
		if (timer_count == timer_room)
		{
			timer_room = timer_room ? 2 * timer_room : 64;
			timer_args = realloc(timer_args, timer_room * sizeof *timer_args);
			if (!timer_args)
				fuzz_fail("out of memory");
		}
		timer_args[timer_count++] = what;
	}
	return ref;
}

static void forget_timers(void)
{
	size_t i;

	BX_delete_all_timers();
	/* new_free() uses its argument twice. */
	for (i = 0; i < timer_count; i++)
		new_free(&timer_args[i]);
	timer_count = 0;
}

/* ---- start-up ---- */

static int remove_entry(const char *path, const struct stat *st, int type, struct FTW *ftw)
{
	return remove(path);
}

static int remove_download(const char *path, const struct stat *st, int type, struct FTW *ftw)
{
	return ftw->level ? remove(path) : 0;
}

static void remove_home(void)
{
	if (getpid() == owner)
		nftw(home, remove_entry, 16, FTW_DEPTH | FTW_PHYS);
}

const char *fuzz_directory(void)
{
	return directory;
}

void fuzz_command(const char *command)
{
	char *copy = strdup(command);

	from_server = primary_server;
	BX_parse_line(NULL, copy, empty_string, 0, 0, 1);
	free(copy);
}

void fuzz_start_client(void)
{
	static char *argv[] = { "BitchX", "-d", "-N", "-A", "-q", "-b", "-n", "fuzz", NULL };
	static const int signals[] = { SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGALRM,
		SIGUSR1, SIGCHLD, SIGPIPE };
	const int show = getenv("FUZZ_SHOW") != NULL;
	int quiet, idle[2];
	size_t i;

	owner = getpid();
	if (!mkdtemp(home))
		fuzz_fail("no temporary directory");
	atexit(remove_home);
	snprintf(directory, sizeof directory, "%s/.BitchX", home);
	mkdir(directory, 0700);
	snprintf(downloads, sizeof downloads, "%s/dl", home);
	mkdir(downloads, 0700);

	clearenv();
	setenv("HOME", home, 1);
	setenv("IRCLIB", home, 1);
	setenv("IRCPATH", home, 1);
	setenv("TERM", "xterm", 1);
	if (!setlocale(LC_ALL, "C.UTF-8"))
		fuzz_fail("the C.UTF-8 locale is missing");

	/* libFuzzer and the sanitizers report on stderr; with FUZZ_SHOW set
	 * the client's own output goes there too. */
	quiet = show ? dup(2) : open("/dev/null", O_WRONLY);
	if (quiet < 0 || pipe(idle))
		fuzz_fail("no descriptors");
	dup2(quiet, 1);
	close(quiet);
	/* An open stdin with nothing to read: at EOF the client would exit. */
	dup2(idle[0], 0);
	close(idle[0]);

	starting = 1;
	if (!setjmp(started))
	{
		bitchx_main(8, argv, environ);
		fuzz_fail("the client's main() returned");
	}
	starting = 0;
	run_level = 2;

	/* The client's handlers would swallow libFuzzer's timeout and interrupt. */
	for (i = 0; i < sizeof signals / sizeof *signals; i++)
		signal(signals[i], SIG_DFL);
	signal(SIGPIPE, SIG_IGN);

	/* An entry that stays: the client exits when its server list is empty. */
	BX_add_to_server_list("idle.invalid", 6667, NULL, "fuzz", NULL, 0, 1);

	fuzz_command("/set AUTO_RECONNECT OFF");
	fuzz_command("/set FLOOD_PROTECTION OFF");
	fuzz_command("/set CTCP_FLOOD_PROTECTION OFF");
	fuzz_command("/set NO_CTCP_FLOOD OFF");
	fuzz_command("/set AUTO_AWAY OFF");
	BX_set_string_var(DCC_DLDIR_VAR, downloads);
}

/* ---- one connection ---- */

static Server *server(int refnum)
{
	return BX_get_server_list() + refnum;
}

void fuzz_connect(void)
{
	static const char *const login[] = {
		":irc.test 001 fuzz :Welcome",
		":irc.test 004 fuzz irc.test test-1 iow ovbnt",
		":irc.test 005 fuzz CHANTYPES=#& PREFIX=(ov)@+ :are supported",
		":irc.test 376 fuzz :End of MOTD",
		":fuzz!me@home.test JOIN :#chan",
		":irc.test 353 fuzz = #chan :@fuzz +peer other",
		":irc.test 366 fuzz #chan :End of NAMES",
	};
	size_t i;
	int refnum;

	fuzz_clock += 3600;
	now = fuzz_clock;

	BX_add_to_server_list("irc.test", 6667, NULL, "fuzz", NULL, 0, 1);
	refnum = from_server;
	server(refnum)->read = server(refnum)->write = open("/dev/null", O_RDWR);
	server(refnum)->login_flags = SF_LOGGED_IN;
	server(refnum)->old_server = server(refnum)->req_server = -1;
	server(refnum)->server_change_refnum = -1;
	BX_set_server_nickname(refnum, "fuzz");
	primary_server = refnum;
	current_window->server = refnum;

	for (i = 0; i < sizeof login / sizeof *login; i++)
		fuzz_server_line(login[i], strlen(login[i]));
}

/* What do_server() does around parse_server(). */
void fuzz_server_line(const char *line, size_t length)
{
	/* parse_server() is given a buffer of this size and may use all of it. */
	static char buffer[BIG_BUFFER_SIZE + 1];

	if (primary_server < 0 || !BX_is_server_open(primary_server))
		return;
	if (length > BIG_BUFFER_SIZE)
		length = BIG_BUFFER_SIZE;
	memcpy(buffer, line, length);
	buffer[length] = 0;

	last_server = from_server = parsing_server_index = primary_server;
	parse_server(buffer);
	parsing_server_index = -1;
	BX_reset_display_target();
	from_server = primary_server;
	dcc_reap();
}

/* Closing a connection leaves all of this behind.  It would pile up, and an
 * input could fail only because of the ones before it. */
static void forget_connections(int servers)
{
	time_t when = fuzz_clock;
	char *channel;
	int i;

	forget_timers();
	for (i = -1; i < servers; i++)
		while ((channel = get_chan_from_join_list(i)))
			remove_from_join_list(channel, i);
	/* Channels and users that left, in netsplits too. */
	clear_whowas();
	/* DNS queries run out of retries.  Their channels are gone, so the
	 * callbacks find nothing to do. */
	while ((when = ar_timeout(when, NULL, 0, NULL)))
		;
}

/* The client starts without any, and only a script or the user makes them. */
void fuzz_check_aliases(void)
{
	static char all[] = "*";
	int aliases, variables;

	/* No list is returned when there are none, so nothing to free. */
	pmatch_cmd_alias(all, &aliases);
	pmatch_assign_alias(all, &variables);
	if (aliases || variables)
		fuzz_fail("the input made an alias or a variable");
}

void fuzz_disconnect(void)
{
	const int servers = BX_server_list_size();
	int i;

	close_all_dcc();
	dcc_reap();
	/* BX_close_server() frees the other lists of servers, but not this. */
	for (i = 0; i < servers; i++)
		clear_link(&server(i)->split_link);
	while (BX_server_list_size() > 1)
	{
		BX_close_server(1, empty_string);
		remove_from_server_list(1);
	}
	primary_server = from_server = -1;
	current_window->server = -1;
	forget_connections(servers);
	clean_flood_list();
	/* The next input must not find this one's files. */
	nftw(downloads, remove_download, 16, FTW_DEPTH | FTW_PHYS);
	fuzz_check_aliases();
}
