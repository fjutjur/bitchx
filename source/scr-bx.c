
/*
 * Copyright Colten Edwards (July 1/1998).
 * This code is for the purpose of re-attaching to a detached BitchX session.
 * The idea for this program was by kasper@efnet after I mentioned the trouble
 * I was having reconnecting to a detached terminal.
 */
 
 /* 
  * Version 1.0 released with BitchX 75
  * $Id$
  */

#include "irc.h"
#include "struct.h"

#include <sys/types.h>
#include <sys/stat.h>
#include <pwd.h>
#ifdef USING_CURSES
#include <curses.h>
#endif
#include <stdarg.h>
#include <string.h>
#include "ircterm.h"
#include "screen.h"
#include "ircaux.h"
#include "vars.h"
#define STERM_C
#include "modval.h"

#include <sys/ioctl.h>
#include <sys/file.h>

#ifdef HAVE_SYS_UN_H
#include <sys/un.h>
#endif

#ifdef MEM_DEBUG
#include <dmalloc.h>
#endif

#ifdef TRANSLATE
char translation = 0;
unsigned char   transToClient[256];    /* Server to client translation. */
#endif

int dumb_mode = 0;
int already_detached = 1;
int do_check_pid = 0;
char *my_path;

#include "reattach.h"

struct param parm;                                                
char *old_pass = NULL;
Screen *output_screen = NULL, *last_input_screen = NULL, *main_screen = NULL;
char empty_string[] = "";
int foreground = 0;
int use_input = 1;
int use_flow_control = 0;

#ifdef CLOAKED
extern char **Argv;             /* pointer to argument vector */
extern char *LastArgv;          /* end of argv */
#endif


char	*n_m_strdup (const char *str, const char *module, const char *file, const int line)
{
	char *ptr;
	if (!str)
		str = empty_string;
	ptr = (char *)malloc(strlen(str) + 1);
	return strcpy(ptr, str);
}

void ircpanic(char *string, ...)
{
	return;
}

int get_int_var(enum VAR_TYPES var)
{
	return 1;
}

char *my_ltoa(long foo)
{
	static char buffer[BIG_BUFFER_SIZE/8+1];
	char *pos = buffer + BIG_BUFFER_SIZE/8-1;
	unsigned long absv;
	int negative;

	absv = (foo < 0) ? (unsigned long)-foo : (unsigned long)foo;
	negative = (foo < 0) ? 1 : 0;

	buffer[BIG_BUFFER_SIZE/8] = 0;
	for (; absv > 9; absv /= 10)
		*pos-- = (absv % 10) + '0';
	*pos = (absv) + '0';

	if (negative)
		*--pos = '-';

	return pos;
}

char *lower(char *str)
{
register char   *ptr = NULL;

	if (str)
	{
		ptr = str;
		for (; *str; str++)
		{
			if (isupper(*str))
				*str = tolower(*str);
		}
	}
	return (ptr);
}

#ifndef HAVE_GETPASS
char *getpass(char *);
char *get_string_var(int var)
{
	return NULL;
}
#endif

#ifdef WINNT
void refresh_screen(int i, char *u)
{
	return;
}
#endif

char *find_tty_name(char *name)
{
static char tty[20];
char *q, *s;
	*tty = 0;
	if ((q = strrchr(name, '/')))
	{
		q++;
		if ((q = strchr(q, '.')))
		{
			q++;
			if ((s = strchr(q, '.')))
				{
				size_t n = (size_t)(s - q);
				if (n >= sizeof tty) n = sizeof tty - 1;
				memcpy(tty, q, n);
				tty[n] = 0;
			}
		}
	}
	return tty;
}

char *find_tty_path(char *name)
{
static char ttypath[200];
char *q;
	*ttypath = 0;
	if ((q = strrchr(name, '/')))
		{
		size_t n = (size_t)(q - name);
		if (n >= sizeof ttypath) n = sizeof ttypath - 1;
		memcpy(ttypath, name, n);
		ttypath[n] = 0;
	}
	return ttypath;
}

void display_socket_list(const char *path, int unl, char *arg)
{
	DIR	*dptr;
	struct dirent *dir;
	struct stat st;
	char buffer[2000];
	int count = 0;
	int doit = 0;

	if (!path || !(dptr = opendir(path)))
	{
		fprintf(stderr, "Cannot use reconnect directory: %s\n", strerror(errno));
		exit(1);
	}
	while ((dir = readdir(dptr)))
	{
		doit = 0;
		if (!dir->d_ino)
			continue;
		if (dir->d_name[0] == '.')
			continue;
		if (snprintf(buffer, sizeof buffer, "%s/%s", path, dir->d_name) >= sizeof buffer)
			continue;
		if ((lstat(buffer, &st) == -1) || !S_ISREG(st.st_mode) || st.st_uid != getuid())
			continue;
		if (arg && strstr(dir->d_name, arg))
			doit++;
		if (!count && !unl)
			fprintf(stderr, "There is more than one sockets available - \r\n");
		else if (!count)
			fprintf(stderr, "unlinking the following\r\n");
		count++;
		if (unl)
		{
			if (!((st.st_mode & 0700) == 0600) || doit)
			{
				fprintf(stderr, "%30s\r\n", dir->d_name);
				unlink(buffer);
			}
		} 
		else if ((!doit && !arg) || (doit && arg))
			fprintf(stderr, "%30s %s\r\n", dir->d_name, ((st.st_mode & 0700) == 0600) ? "detached":"Attached or dead");
	}
	if (!count)
		fprintf(stderr, "No sockets to attach to.\r\n");
	closedir(dptr);
	exit(1);
}

char *find_detach_socket(const char *path, char *name)
{
	const size_t path_len = path ? strlen(path) : 0;
	DIR	*dptr;
	struct	dirent	*dir;
	struct	stat	st;
	char *ret = NULL;
	char *path_name = NULL;
	int count = 0;

	if (!path || !(dptr = opendir(path)))
		return NULL;

	/* Count matching detach sockets */
	while ((dir = readdir(dptr)))
	{
		if (!dir->d_ino)
			continue;
		if (dir->d_name[0] == '.')
			continue;

		if (name && !strstr(dir->d_name, name))
			continue;

		{
			char *next = realloc(path_name, path_len + 2 + strlen(dir->d_name));
			if (!next)
			{
				free(path_name);
				free(ret);
				closedir(dptr);
				return NULL;
			}
			path_name = next;
		}
		sprintf(path_name, "%s/%s", path, dir->d_name);

		if (lstat(path_name, &st) == -1)
			continue;

		if (((st.st_mode & 0777) == 0600) && (st.st_uid == getuid()) && S_ISREG(st.st_mode) && st.st_nlink == 1)
		{
			count++;
			free(ret);
			ret = path_name;
			path_name = NULL;
		}
	}
	free(path_name);
	closedir(dptr);

	switch (count)
	{
		default:
			display_socket_list(path, 0, name);
			/* fallthrough */
		case 0:
			free(ret);
			ret = NULL;
			break;
		case 1:
			break;
	}
	return ret;
}

void charset_ibmpc (void)
{
	fwrite("\033(U", 3, 1, stdout);	/* switch to IBM code page 437 */
}

SIGNAL_HANDLER(handle_pipe)
{
	
	term_cr();
	term_clear_to_eol();
	term_reset2();
	fprintf(stdout, "\rdetached from %s. To re-attach type scr-bx %s\n\r", ttyname(0), old_pass? "password":"");
	fflush(stdout);
	exit(0);
}

SIGNAL_HANDLER(handle_hup)
{
	term_cr();
	term_clear_to_eol();
	term_reset2();
	fprintf(stdout, "\r");
	fflush(stdout);
	exit(0);
}

volatile int ctrl_c = 0;

SIGNAL_HANDLER(handle_ctrlc)
{
	ctrl_c++;
}

/* set's socket options */
void set_socket_options (int s)
{
	int	opt = 1;
	int	optlen = sizeof(opt);
#ifndef NO_STRUCT_LINGER
	struct linger	lin;

	lin.l_onoff = lin.l_linger = 0;
	setsockopt(s, SOL_SOCKET, SO_LINGER, (char *)&lin, optlen);
#endif

	setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (char *)&opt, optlen);
	opt = 1;
	setsockopt(s, SOL_SOCKET, SO_KEEPALIVE, (char *)&opt, optlen);
}


char *get_cookie(char *name, int *cookie_fd)
{
	static char cookie[30];
	struct stat st;
	int fd;
	size_t used = 0;

	memset(cookie, 0, sizeof cookie);
	*cookie_fd = -1;
#ifdef O_NOFOLLOW
	fd = open(name, O_RDWR | O_NOFOLLOW | O_NONBLOCK);
#else
	/* Refuse platforms that cannot protect the final component. */
	errno = ENOSYS;
	return cookie;
#endif
	if (fd < 0)
		return cookie;
	if (flock(fd, LOCK_EX | LOCK_NB) < 0 ||
		fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) ||
		st.st_uid != getuid() || st.st_nlink != 1 || (st.st_mode & 0777) != 0600)
		goto bad;
	while (used < sizeof cookie)
	{
		ssize_t n = read(fd, cookie + used, sizeof cookie - used);
		if (n < 0 && errno == EINTR)
			continue;
		if (n < 0)
			goto bad;
		if (!n)
			break;
		used += n;
	}
	/* The historical cookie is base64(21 random bytes), then newline. */
	if (used != 29 || cookie[28] != '\n')
		goto bad;
	cookie[28] = 0;
	if (strspn(cookie, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") != 28)
		goto bad;
	/* Hold the lock until the response arrives. The mode excludes another
	 * helper at discovery, including an old helper that does not lock. */
	if (fchmod(fd, 0700) < 0)
		goto bad;
	*cookie_fd = fd;
	return cookie;
bad:
	close(fd);
	memset(cookie, 0, sizeof cookie);
	return cookie;
}

void reattach_tty(char *tty, char *password)
{
	int s = -1;
	int cookie_fd = -1;
	char *name;
	struct sockaddr_in addr;
	int len = 0;
	fd_set rd_fd;
	struct timeval tm = {0};
	char chr_c[] = "\003";

	/* 
	 * this buffer has to be big enough to handle a full screen of 
	 * information from the detached process.
	 */
	unsigned char buffer[6 * BIG_BUFFER_SIZE+1];
	char *p;
	int port = 0;
#if defined (TIOCGWINSZ)
	struct winsize window;
#endif
	const char *socket_path = init_socketpath();

	memset(&parm, 0, sizeof(struct param));

	if (!(name = find_detach_socket(socket_path, tty)))
	{
		fprintf(stderr, "No detached process to attach to.\r\n");
		_exit(1);
	}

	strcpy(parm.cookie, get_cookie(name, &cookie_fd)); /* at most 28 bytes */
	if (!*parm.cookie)
		goto attach_failed;
	p = strrchr(name, '/');
	if (p)
	{
		char *end;
		unsigned long value;
		errno = 0;
		value = strtoul(p + 1, &end, 10);
		if (!errno && end != p + 1 && *end == '.' && value > 0 && value <= 65535)
			port = (int)value;
	}
	if (!port)
	{
		fprintf(stderr, "Invalid reconnect port\n");
		goto attach_failed;
	}
	if ((s = socket(AF_INET, SOCK_STREAM, 0)) < 0)
		goto attach_failed;

	set_socket_options(s);
	memset(&addr, 0, sizeof(struct sockaddr_in));
	addr.sin_port = htons(port);
	addr.sin_family = AF_INET;
	/* The listener is loopback-only; do not resolve a potentially altered
	 * localhost name before transmitting its authentication cookie. */
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	if (connect(s, (struct sockaddr *)&addr, sizeof(addr)) < 0)
	{
		fprintf(stderr, "connection refused for %s\r\n", name);
		goto attach_failed;
	}

	parm.pid = getpid();
	parm.pgrp = getpgrp();
	parm.uid = getuid();
	{
		const char *tty_name = ttyname(0);
		const char *term_name = getenv("TERM");
		if (!tty_name || strlen(tty_name) >= sizeof parm.tty ||
			(term_name && strlen(term_name) >= sizeof parm.termid) ||
			(password && strlen(password) >= sizeof parm.password))
		{
			fprintf(stderr, "Invalid terminal or password length\n");
			goto attach_failed;
		}
		strcpy(parm.tty, tty_name);
		if (term_name) strcpy(parm.termid, term_name);
		if (password) strcpy(parm.password, password);
	}
	fprintf(stderr, "attempting to wakeup %s\r\n", find_tty_name(name));
#if defined (TIOCGWINSZ)
	if (ioctl(0, TIOCGWINSZ, &window) > -1)
	{
		parm.cols = window.ws_col;
		parm.rows = window.ws_row;
	}
	else
#endif
	{
		parm.cols = 79;
		parm.rows = 25;
	}
	if (!parm.cols) parm.cols = 79;
	if (!parm.rows) parm.rows = 25;
	if (!bx_attach_valid(&parm) ||
		bx_attach_transfer(s, &parm, sizeof parm, 1, 5) < 0 ||
		bx_attach_transfer(s, &parm, sizeof parm, 0, 15) < 0 ||
		!bx_attach_valid(&parm))
	{
		fprintf(stderr, "[1;37merror[0;37m reconnecting to %s\r\n", find_tty_name(name));
		goto attach_failed;
	}
	unlink(name);
	close(cookie_fd);
	cookie_fd = -1;

	term_init(parm.termid);
	set_term_eight_bit(1);
	charset_ibmpc();
	term_clear_screen();
	term_resize();
	term_move_cursor(0,0);

	my_signal(SIGPIPE, handle_pipe, 0);
	my_signal(SIGINT,  handle_ctrlc, 0);
	my_signal(SIGHUP,  handle_hup, 0);

	/*
	 * according to MHacker we need to set errno to 0 under BSD.
	 * for some reason we get a address in use from a socket 
	 *
	 */
	errno = 0;
	while (1)
	{
		FD_ZERO(&rd_fd);
		FD_SET(0, &rd_fd);
		FD_SET(s, &rd_fd);
		tm.tv_sec = 2;
		
		switch(select(s+1, &rd_fd, NULL, NULL, &tm))
		{
			case -1:
				if (ctrl_c)
				{
					write(s, chr_c, 1);
					ctrl_c = 0;
				}
				else if (errno != EINTR)
				{
					close(s);
					_exit(1);
				}
				break;
			case 0:
				break;
			default:
			{
				if (FD_ISSET(0, &rd_fd))
				{
					len = read(0, buffer, sizeof(buffer)-1);
					if (len > 0)
						write(s, buffer, len);
				}
				if (FD_ISSET(s, &rd_fd))
				{
					len = read(s, buffer, sizeof(buffer)-1);
					if (len > 0)
						write(1, buffer, len);
					else if (len == 0)
					{
						term_reset2();
						close(s);
						exit(0);
					}
				}
			}
		}
	}
	close(s);
	fprintf(stderr, "Never should have got here");
	_exit(1);			 

	return; /* error return */

attach_failed:
	if (s >= 0) close(s);
	if (cookie_fd >= 0)
	{
		/* A refused or timed-out handshake must remain attachable. */
		if (fchmod(cookie_fd, 0600) < 0)
			fprintf(stderr, "Cannot restore reconnect cookie: %s\n", strerror(errno));
		close(cookie_fd);
	}
	free(name);
	_exit(1);
}

const char *init_socketpath(void)
{
	static char socket_path[BIG_BUFFER_SIZE];

	return bx_attach_socketpath(my_path, socket_path, sizeof socket_path);
}

char *old_tty = NULL;
void parse_args(int argc, char **argv)
{
int ac = 1;
int disp_sock = 0;

	for (; ac < argc; ac++)
	{
		
		if (!strncasecmp(argv[ac], "tty", 3))
		{
			old_tty = malloc(strlen(argv[ac])+1);
			strcpy(old_tty, argv[ac]);
		}
		else if (argv[ac][0] == '-' && argv[ac][1] == 'p')
		{
			char *pass;
			pass = getpass("Enter password : ");
			if (!pass) exit(1);
			old_pass = malloc(strlen(pass)+1);
			strcpy(old_pass, pass);
		}
		else if (argv[ac][0] == '-' && argv[ac][1] == 'h')
		{
			char *p;
			if ((p = strrchr(argv[0], '/')))
				p++;
			else
				p = argv[0];
			fprintf(stderr, "Usage %s: [tty] [-p] [-h] [-l]\r\n\t\ttty is the name of a tty\r\n\t\t-p to specify a password\r\n\t\t-l to list available sockets\r\n\t\t-w to wipe out dead sockets\r\n", p);
			exit(0);
		}
		else if (argv[ac][0] == '-' && argv[ac][1] == 'l')
			disp_sock = 1;
		else if (argv[ac][0] == '-' && argv[ac][1] == 'w')
			disp_sock = 2;
		else if (!old_tty)
		{
			old_tty = malloc(strlen(argv[ac])+1);
			strcpy(old_tty, argv[ac]);
		}
	}
	if (disp_sock)
		display_socket_list(init_socketpath(), disp_sock - 1, old_tty);
}


int main(int argc, char **argv)
{
#ifdef MEM_DEBUG
	dmalloc_debug(0x1df47dfb);
#endif
	my_path = getenv("HOME");
	if (!my_path || !*my_path)
	{
		fprintf(stderr, "HOME is not set\n");
		return 1;
	}
	parse_args(argc, argv);
	if (chdir(my_path) < 0)
	{
		perror("HOME");
		return 1;
	}
	reattach_tty(old_tty, old_pass);
	return 0;
}
