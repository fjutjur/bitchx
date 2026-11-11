/*
 * wserv.c - little program to be a pipe between a screen or
 * xterm window to the calling ircII process.
 *
 * Written by Troy Rollo, Copyright 1992 Troy Rollo
 * Finished by Matthew Green, Copyright 1993 Matthew Green
 * Support for 4.4BSD by Jeremy Nelson, Copyright 1997 EPIC Software Labs
 *
 * Works by opening up the unix domain socket that ircII bind's
 * before calling wserv, and which ircII also deleted after the
 * connection has been made.
 */

#if 0
static	char	rcsid[] = "@(#)$Id$";
#endif

#include "defs.h"
#include "config.h"
#include "irc.h"
#include "struct.h"

#include "ircterm.h"
#include "ircaux.h"
#include "vars.h"
#define WTERM_C
#include "modval.h"
#include <errno.h>
#include <sys/uio.h>

static int sock;
static char buffer[256];

static void my_exit(int);
static int write_all(int, const char *, int);
static void sigint_handler(int value);

#ifdef CLOAKED
extern char **Argv;
extern char *LastArgv;
#endif

int main (int argc, char **argv)
{
	fd_set		reads;
	int		nread;
	unsigned short 	port = 0;
	char 		*host;
	char		*tmp;
	int		t;
	char		stuff[100];
	        
#ifndef WINNT
	my_signal(SIGWINCH, SIG_IGN, 0);
#endif
	my_signal(SIGHUP, SIG_IGN, 0);
	my_signal(SIGQUIT, SIG_IGN, 0);
	my_signal(SIGINT, sigint_handler, 0);

	if (argc != 2 || argv[1][0] != '/')
		my_exit(1);

	host = argv[1];

	sock = connect_by_number(host, &port, SERVICE_CLIENT, PROTOCOL_TCP, 0);
	if (sock < 0)
		my_exit(23);

	/*
	 * first line from a wserv program is the tty.  this is so ircii
	 * can grab the size of the tty, and have it changed.
	 */
	tmp = ttyname(0);
	snprintf(stuff, sizeof stuff, "%s\n", tmp);
	t = write(sock, stuff, strlen(stuff));
	term_init(NULL);
	printf("t is %d", t);

	/*
	 * The select call..  reads from the socket, and from the window..
	 * and pipes the output from out to the other..  nice and simple
	 */
	for (;;)
	{
		FD_ZERO(&reads);
		FD_SET(0, &reads);
		FD_SET(sock, &reads);
		if (select(sock + 1, &reads, NULL, NULL, NULL) <= 0)
		{
			if (errno == EINTR)
				continue;
			else
				break;
		}

		if (FD_ISSET(0, &reads))
		{
			nread = read(0, buffer, sizeof buffer);
			if (nread <= 0 || write_all(sock, buffer, nread))
				my_exit(3);
		}
		if (FD_ISSET(sock, &reads))
		{
			nread = read(sock, buffer, sizeof buffer);
			if (nread <= 0 || write_all(1, buffer, nread))
				my_exit(4);
		}
	}

	my_exit(8);
}

/*
 * write_all: relay the whole buffer.  A short or interrupted write must
 * not drop part of what passes between the window and the client; when
 * the other side is gone there is nothing left to relay.
 */
static int write_all(int fd, const char *buf, int len)
{
	int	n;

	while (len > 0)
	{
		if ((n = write(fd, buf, len)) < 0)
		{
			if (errno == EINTR)
				continue;
			return -1;
		}
		/* no progress is a failure, not a reason to try forever */
		if (n == 0)
		{
			errno = EIO;
			return -1;
		}
		buf += n;
		len -= n;
	}
	return 0;
}

static void sigint_handler(int value)
{
	/* send a ^C */
	static const char ctrl_c = 3;
	write(sock, &ctrl_c, 1);
}

static void my_exit(int value)
{
	printf("exiting with %d!\n", value);
	printf("errno is %d (%s)\n", errno, strerror(errno));
	exit(value);
}

/* These are here so we can link with network.o */
char *LocalHostName = NULL;
struct sockaddr_foobar LocalHostAddr;
char empty_string[] = "";
int get_int_var (enum VAR_TYPES unused) { return 5; }
void set_socket_options (int s) { }

/* End of file */
