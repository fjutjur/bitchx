/*
 * network.c -- handles stuff dealing with connecting and name resolving
 *
 * Written by Jeremy Nelson in 1995
 * See the COPYRIGHT file or do /help ircii copyright
 */
#define SET_SOURCE_SOCKET

#include "irc.h"
static char cvsrevision[] = "$Id$";
CVS_REVISION(network_c)
#include "struct.h"

#include "ircaux.h"
#include "output.h"
#include "vars.h"

#include "struct.h"

#define MAIN_SOURCE
#include "modval.h"
#include <poll.h>

#ifdef HAVE_SYS_UN_H
#include <sys/un.h>
#endif

#ifdef HAVE_SYS_FILIO_H
#include <sys/filio.h>
#endif
#include <time.h>
#ifdef PARANOID
/* NaiL^d0d: no hijack please, we need random bytes, in stdlib.h */
#include <stdlib.h>
#endif

extern char hostname[NAME_LEN+1];
#ifndef WTERM_C
extern int  use_socks;
#else
#define use_socks 0
#endif
char *socks_user = NULL;

#ifndef WTERM_C

/*
 * Stuff pertaining to bouncing through socks proxies.
 *
 * written by Joshua J. Drake
 * on Nov. 4, 1998
 * last modified, nov. 14
 */
#define SOCKS_PORT	1080
#define SOCKS4_VERSION	4
#define SOCKS5_VERSION	5

/* auth types */
#define AUTH_NONE       0x00
#define AUTH_GSSAPI     0x01
#define AUTH_PASSWD     0x02
#define AUTH_CHAP       0x03

/* auth errors */
#define AUTH_OK        0
#define AUTH_FAIL      -1

/* commands */
#define SOCKS_CONNECT   1
#define SOCKS_BIND      2
#define SOCKS_UDP       3
#define SOCKS_PING      0x80
#define SOCKS_TRACER    0x81
#define SOCKS_ANY       0xff

/* errors */
#define SOCKS5_NOERR            0x00
#define SOCKS5_RESULT           0x00
#define SOCKS5_FAIL             0x01
#define SOCKS5_AUTHORIZE        0x02
#define SOCKS5_NETUNREACH       0x03
#define SOCKS5_HOSTUNREACH      0x04
#define SOCKS5_CONNREF          0x05
#define SOCKS5_TTLEXP           0x06
#define SOCKS5_BADCMND          0x07
#define SOCKS5_BADADDR          0x08

/* flags */
#define SOCKS5_FLAG_NONAME      0x01
#define SOCKS5_FLAG_VERBOSE     0x02
#define SOCKS5_IPV4ADDR         0x01
#define SOCKS5_HOSTNAME         0x03
#define SOCKS5_IPV6ADDR         0x04

char *socks4_error(char cd)
{
	switch (cd)
	{
		case 91:
			return "rejected or failed";
			break;
		case 92:
			return "no identd";
			break;
		case 93:
			return "identd response != username";
			break;
		default:
			return "Unknown error";
	}
}

char *socks5_error(char cd)
{
	switch (cd)
	{
		case SOCKS5_FAIL:
			return "Rejected or failed";
			break;
		case SOCKS5_AUTHORIZE:
			return "Connection not allowed by ruleset";
			break;
		case SOCKS5_NETUNREACH:
			return "Network unreachable";
			break;
		case SOCKS5_HOSTUNREACH:
			return "Host unreachable";
			break;
		case SOCKS5_CONNREF:
			return "Connection refused";
			break;
		case SOCKS5_TTLEXP:
			return "Time to live expired";
			break;
		case SOCKS5_BADCMND:
			return "Bad command";
			break;
		case SOCKS5_BADADDR:
			return "Bad address";
			break;
		default:
			return "Unknown error";
	}
}

#endif
#if !defined(WTERM_C) || defined(IPV6)

/* A single deadline covers the whole proxy exchange, including short I/O.
 * The socket is nonblocking while poll waits, so a slow peer cannot trap
 * a later read or write past the deadline.  Blocking connects use it too. */
typedef struct {
	int fd, flags;
	struct timespec end;
} SocksIO;

/* The time left before the deadline in *wait; 0 once it has passed. */
static int socks_time_left(const struct timespec *end, struct timeval *wait)
{
	struct timespec now;
	if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
		return 0;
	wait->tv_sec = end->tv_sec - now.tv_sec;
	wait->tv_usec = (end->tv_nsec - now.tv_nsec) / 1000;
	if (wait->tv_usec < 0)
	{
		wait->tv_usec += 1000000;
		wait->tv_sec--;
	}
	return wait->tv_sec > 0 || (!wait->tv_sec && wait->tv_usec > 0);
}

static int socks_begin(SocksIO *sx, int fd, const struct timespec *end)
{
	if (fd < 0)
		return -1;
	sx->fd = fd;
	sx->end = *end;
#if defined(O_NONBLOCK) || defined(O_NDELAY)
	sx->flags = fcntl(fd, F_GETFL);
	if (sx->flags < 0 || fcntl(fd, F_SETFL, sx->flags |
#ifdef O_NONBLOCK
		O_NONBLOCK
#else
		O_NDELAY
#endif
		) < 0)
		return -1;
#else
	sx->flags = 0;
	{
		int enabled = 1;
		if (ioctl(fd, FIONBIO, &enabled) < 0)
			return -1;
	}
#endif
	return 0;
}

static int socks_end(SocksIO *sx, int ok)
{
	int saved_errno = errno, rc;
#if defined(O_NONBLOCK) || defined(O_NDELAY)
	rc = fcntl(sx->fd, F_SETFL, sx->flags);
#else
	int enabled = 0;
	rc = ioctl(sx->fd, FIONBIO, &enabled);
#endif
	if (rc < 0)
		return 0;
	errno = saved_errno;
	return ok;
}

/* Wait until the socket is ready, or the deadline passes.  The time left
 * is taken again after every interruption. */
static int socks_wait(SocksIO *sx, int writing)
{
	for (;;)
	{
		struct timeval wait;
		struct pollfd ready;
		int n;
		if (!socks_time_left(&sx->end, &wait))
			return errno = ETIMEDOUT, -1;
		/* poll(), not select(): the descriptor may be above FD_SETSIZE. */
		ready.fd = sx->fd;
		ready.events = writing ? POLLOUT : POLLIN;
		n = poll(&ready, 1, wait.tv_sec * 1000 + (wait.tv_usec + 999) / 1000);
		if (n > 0)
			return 0;
		if (!n)
			return errno = ETIMEDOUT, -1;
		if (errno != EINTR)
			return -1;
	}
}

/*
 * Connect without blocking past the deadline.  An alarm cannot bound a
 * blocking connect: it has whole seconds only, alarm(0) cancels it, and a
 * signal that arrives before connect() leaves it unbounded.
 */
static int socks_connect_proxy(int fd, struct sockaddr *to, socklen_t to_len, const struct timespec *end)
{
	SocksIO sx;
	struct timeval left;
	int ok = 0, error = 0;
	socklen_t len = sizeof error;
	if (!socks_time_left(end, &left))
		return errno = ETIMEDOUT, 0;
	if (socks_begin(&sx, fd, end) < 0)
		return 0;
	if (!connect(fd, to, to_len))
		ok = 1;
	else if ((errno == EINPROGRESS || errno == EINTR) && !socks_wait(&sx, 1))
	{
		if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) < 0)
			;
		else if (error)
			errno = error;
		else
			ok = 1;
	}
	return socks_end(&sx, ok);
}

#endif
#ifndef WTERM_C

/* CONNECT_TIMEOUT goes up to INT_MAX, more than a 32-bit time_t can add
 * to the clock.  No proxy exchange needs more than a day. */
#define SOCKS_MAX_SECONDS 86400

/* The deadline for everything done through the proxy for one connection:
 * the connects to it and the SOCKS5 and SOCKS4 exchanges together. */
static int socks_deadline(struct timespec *end)
{
	int seconds = get_int_var(CONNECT_TIMEOUT_VAR);
	/* The largest time_t; it is a signed type wherever this builds. */
	const time_t time_max = (time_t)((((time_t)1 << (sizeof(time_t) * CHAR_BIT - 2)) - 1) * 2 + 1);
	if (seconds <= 0)
		seconds = 30;
	else if (seconds > SOCKS_MAX_SECONDS)
		seconds = SOCKS_MAX_SECONDS;
	if (clock_gettime(CLOCK_MONOTONIC, end) < 0)
		return -1;
	if (end->tv_sec > time_max - seconds)
		return errno = ERANGE, -1;
	end->tv_sec += seconds;
	return 0;
}

static int socks_transfer(SocksIO *sx, void *data, size_t len, int writing)
{
	size_t used = 0;
	while (used < len)
	{
		ssize_t n;
		if (socks_wait(sx, writing) < 0)
			return -1;
		if (writing)
			n = send(sx->fd, (char *)data + used, len - used,
#ifdef MSG_NOSIGNAL
				MSG_NOSIGNAL
#else
				0
#endif
			);
		else
			n = recv(sx->fd, (char *)data + used, len - used, 0);
		if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
			continue;
		if (n <= 0)
		{
			if (!n) errno = ECONNRESET;
			return -1;
		}
		used += n;
	}
	return 0;
}

/*
 * try to negotiate a SOCKS4 connection.
 *
 */
static int socks4_exchange(int s, struct sockaddr_in *server, const struct timespec *end)
{
	SocksIO sx;
	unsigned char req[8 + NAME_LEN + 1] = {SOCKS4_VERSION, SOCKS_CONNECT};
	unsigned char reply[8];
	const char *user = socks_user ? socks_user : getenv("USER");
	size_t user_len;
	int ok = 0;
	if (!user) user = username;
	user_len = strlen(user);
	if (user_len > NAME_LEN) user_len = NAME_LEN;
	memcpy(req + 2, &server->sin_port, 2);
	memcpy(req + 4, &server->sin_addr, 4);
	memcpy(req + 8, user, user_len);
	if (socks_begin(&sx, s, end) < 0)
		return 0;
	if (socks_transfer(&sx, req, 9 + user_len, 1) < 0 ||
	    socks_transfer(&sx, reply, sizeof reply, 0) < 0)
		bitchsay("Cannot exchange SOCKS4 proxy frames: %s", strerror(errno));
	else if (reply[0] != 0)
		bitchsay("Invalid SOCKS4 proxy response");
	else if (reply[1] != 90)
		bitchsay("Cannot connect to SOCKS4 proxy: %s", socks4_error(reply[1]));
	else
		ok = 1;
	return socks_end(&sx, ok);
}

int socks4_connect(int s, int portnum, struct sockaddr_in *server)
{
	struct timespec end;
	(void)portnum;
	if (socks_deadline(&end) < 0)
		return 0;
	return socks4_exchange(s, server, &end);
}

/*
 * try to negotiate a SOCKS5 connection. (with the socket/username, to the server)
 */
static int socks5_exchange(int s, struct sockaddr_foobar *server, const struct timespec *end)
{
	SocksIO sx;
	unsigned char method[3] = {SOCKS5_VERSION, 1, AUTH_NONE};
	unsigned char choice[2], req[22] = {SOCKS5_VERSION, SOCKS_CONNECT, 0, SOCKS5_IPV4ADDR};
	unsigned char reply[4], addr[16], namelen;
	char domain[255];
	unsigned short port;
	size_t req_len;
	int ok = 0;
	if (server->sf_family == AF_INET)
	{
		memcpy(req + 4, &server->sf_addr, 4);
		memcpy(req + 8, &server->sf_port, 2);
		req_len = 10;
	}
#ifdef IPV6
	else if (server->sf_family == AF_INET6)
	{
		req[3] = SOCKS5_IPV6ADDR;
		memcpy(req + 4, &server->sf_addr6, 16);
		memcpy(req + 20, &server->sf_port, 2);
		req_len = 22;
	}
#endif
	else
	{
		bitchsay("Cannot use SOCKS5 proxy for this address family");
		return 0;
	}
	if (socks_begin(&sx, s, end) < 0)
		return 0;
	if (socks_transfer(&sx, method, sizeof method, 1) < 0 ||
	    socks_transfer(&sx, choice, sizeof choice, 0) < 0)
	{
		bitchsay("Cannot exchange SOCKS5 proxy method: %s", strerror(errno));
		goto done;
	}
	if (choice[0] != SOCKS5_VERSION)
	{
		bitchsay("Invalid SOCKS5 proxy version");
		goto done;
	}
	if (choice[1] != AUTH_NONE)
	{
		bitchsay("Cannot use SOCKS5 proxy, server wants type %x authentication", choice[1]);
		goto done;
	}
	if (socks_transfer(&sx, req, req_len, 1) < 0 ||
	    socks_transfer(&sx, reply, sizeof reply, 0) < 0)
	{
		bitchsay("Cannot exchange SOCKS5 proxy frames: %s", strerror(errno));
		goto done;
	}
	if (reply[0] != SOCKS5_VERSION || reply[2] != 0)
	{
		bitchsay("Invalid SOCKS5 proxy response");
		goto done;
	}
	if (reply[1] != SOCKS5_NOERR)
	{
		bitchsay("Cannot use SOCKS5 proxy, server failed: %s", socks5_error(reply[1]));
		goto done;
	}
	switch (reply[3])
	{
		case SOCKS5_IPV4ADDR:
			if (socks_transfer(&sx, addr, 4, 0) < 0) goto bad_body;
			break;
		case SOCKS5_HOSTNAME:
			if (socks_transfer(&sx, &namelen, 1, 0) < 0) goto bad_body;
			if (!namelen) { errno = EINVAL; goto bad_body; }
			if (socks_transfer(&sx, domain, namelen, 0) < 0) goto bad_body;
			break;
		case SOCKS5_IPV6ADDR:
			if (socks_transfer(&sx, addr, 16, 0) < 0) goto bad_body;
			break;
		default:
			bitchsay("Invalid SOCKS5 proxy address type %u", reply[3]);
			goto done;
	}
	if (socks_transfer(&sx, &port, 2, 0) < 0) goto bad_body;
	port = ntohs(port);
	if (reply[3] == SOCKS5_IPV4ADDR)
	{
		struct in_addr ip;
		memcpy(&ip, addr, 4);
		bitchsay("SOCKS5 bounce successful, your address will be: %s:%u", inet_ntoa(ip), port);
	}
	else if (reply[3] == SOCKS5_HOSTNAME)
		/* The name is whatever bytes the proxy chose to send, terminal
		 * controls included: it is read off the wire and not shown. */
		bitchsay("SOCKS5 bounce successful, proxy gave a host name, port %u", port);
	else
		bitchsay("SOCKS5 bounce successful. [ipv6]");
	ok = 1;
	goto done;
bad_body:
	bitchsay("Incomplete SOCKS5 proxy address: %s", strerror(errno));
done:
	return socks_end(&sx, ok);
}

int socks5_connect(int s, int portnum, struct sockaddr_foobar *server)
{
	struct timespec end;
	(void)portnum;
	if (socks_deadline(&end) < 0)
		return 0;
	return socks5_exchange(s, server, &end);
}

int handle_socks(int fd, struct sockaddr_foobar addr, char *host, int portnum)
{
	struct sockaddr_in proxy;
	struct hostent *hp;
	struct timespec end;
	struct timeval left;
                
	memset(&proxy, 0, sizeof(proxy));
	if (!(hp = gethostbyname(host)))
	{
		bitchsay("Unable to resolve SOCKS proxy host address: %s", host);
		/* The caller's socket is ours to close on every failure. */
		close(fd);
		return -1;
	}
	memcpy(&proxy.sin_addr, hp->h_addr, hp->h_length);
	proxy.sin_family = AF_INET;
	proxy.sin_port = htons(portnum);
	if (socks_deadline(&end) < 0)
	{
		bitchsay("Unable to connect to SOCKS5 proxy: %s", strerror(errno));
		close(fd);
		return -1;
	}
	if (!socks_connect_proxy(fd, (struct sockaddr *)&proxy, sizeof proxy, &end))
	{
		bitchsay("Unable to connect to SOCKS5 proxy: %s", strerror(errno));
		close(fd);
		return -1;
	}
	if (!socks5_exchange(fd, &addr, &end))
	{
		/* The caller bound the first socket to the local address the
		 * user chose; the SOCKS4 attempt must leave from it as well. */
		struct sockaddr_in local;
		socklen_t local_len = sizeof local;
		int named = !getsockname(fd, (struct sockaddr *)&local, &local_len) &&
			local.sin_family == AF_INET;
		close(fd);
		/* SOCKS4 has no IPv6 address form.  Give up; the caller must
		 * not connect directly when a proxy was asked for. */
		if (addr.sf_family != AF_INET)
		{
			bitchsay("Not trying SOCKS4: it cannot carry an IPv6 address");
			return -1;
		}
		/* The SOCKS4 attempt gets what is left of the same deadline, not
		 * a new one: a proxy that stalls must not hold the client twice. */
		if (!socks_time_left(&end, &left))
		{
			bitchsay("SOCKS proxy did not answer in time");
			return -1;
		}
		if ((fd = socket(AF_INET, SOCK_STREAM, 0)) == -1)
		{
			bitchsay("Unable to get socket: %s", strerror(errno));
			return -1;
		}
		if (LocalHostName)
		{
			local.sin_port = 0;
			if (!named)
				errno = EADDRNOTAVAIL;
			if (!named || bind(fd, (struct sockaddr *)&local, sizeof local) < 0)
			{
				bitchsay("Unable to use the local address for SOCKS4: %s", strerror(errno));
				close(fd);
				return -1;
			}
		}
		if (!socks_connect_proxy(fd, (struct sockaddr *)&proxy, sizeof proxy, &end))
		{
			bitchsay("Unable to connect to SOCKS4 proxy: %s", strerror(errno));
			close(fd);
			return -1;
		}
		if (!socks4_exchange(fd, &addr.sins.sin, &end))
		{
			close(fd);
			return -1;
		}
	}
	return fd;
}
#endif


#ifdef IPV6
/*
 * A name can resolve to several addresses, and the first is not always the
 * one that answers (an IPv6 address without a working route, a service that
 * listens on IPv4 only).  These are the addresses of a pending nonblocking
 * connect that have not been tried yet.
 */
struct connect_alt {
	struct addrinfo *list;		/* from getaddrinfo() */
	struct addrinfo *next;		/* first address not tried yet */
	unsigned short port;
};

/*
 * Open a socket for one resolved address and connect it, or start to.
 * A blocking connect with "end" waits until then at the latest.  Returns
 * the descriptor or an error of connect_by_number(), with errno from the
 * call that failed.
 */
static int connect_address(struct addrinfo *res, unsigned short port, int nonblocking, const struct timespec *end)
{
	struct sockaddr_foobar server;
	struct addrinfo hints = { 0 };
	struct addrinfo *local;
	int fd, saved_errno;

	if (res->ai_addrlen > sizeof server)
		return errno = EAFNOSUPPORT, -1;
	if ((fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol)) < 0)
		return -1;
	set_socket_options(fd);

	memset(&server, 0, sizeof server);
	memcpy(&server, res->ai_addr, res->ai_addrlen);
	server.sf_port = htons(port);

	hints.ai_family = res->ai_family;
	if (LocalHostName)
	{
		int retval = -1;

		/*
		 * The user chose the address to connect from.  A destination
		 * in a family that address does not have, or one it cannot be
		 * bound for, is not connected to from the default address
		 * instead: this address fails and the caller goes on to the
		 * next, if there is one.
		 */
		saved_errno = EADDRNOTAVAIL;
		if (!getaddrinfo(LocalHostName, NULL, &hints, &local) && local)
		{
			retval = bind(fd, (struct sockaddr *) local->ai_addr, local->ai_addrlen);
			saved_errno = errno;
			freeaddrinfo(local);
		}
		if (retval)
			return close(fd), errno = saved_errno, -2;
	}
#ifdef NON_BLOCKING_CONNECTS
	if (nonblocking && set_non_blocking(fd) < 0)
		return close(fd), -4;
#endif
	if (!nonblocking && end ? !socks_connect_proxy(fd, (struct sockaddr *)&server, res->ai_addrlen, end) :
	    connect(fd, (struct sockaddr *)&server, res->ai_addrlen) < 0 && errno != EINPROGRESS)
	{
		saved_errno = errno;
		return close(fd), errno = saved_errno, -4;
	}
	return fd;
}
#endif

void connect_alt_free(struct connect_alt **alt)
{
#ifdef IPV6
	if (*alt)
	{
		freeaddrinfo((*alt)->list);
		free(*alt);
	}
#endif
	*alt = NULL;
}

/*
 * The pending connect on fd, a descriptor from connect_by_number_alt(),
 * failed or took its share of the time: start a nonblocking connect to the
 * next address that will take one.  The new socket replaces the old one
 * under the same descriptor number, so whatever the caller keeps by that
 * number stays valid.  Returns 0, or -1 when no address is left; fd is
 * then still the old socket.
 */
int connect_next_address(int fd, struct connect_alt **alt)
{
#ifdef IPV6
	int new_fd;

	while (*alt && (*alt)->next)
	{
		struct addrinfo *res = (*alt)->next;

		(*alt)->next = res->ai_next;
		if ((new_fd = connect_address(res, (*alt)->port, 1, NULL)) < 0)
			continue;
		if (!(*alt)->next)
			connect_alt_free(alt);
		if (dup2(new_fd, fd) < 0)
		{
			close(new_fd);
			break;
		}
		close(new_fd);
		return 0;
	}
#endif
	connect_alt_free(alt);
	return -1;
}

/* How many addresses connect_next_address() could still try. */
int connect_alt_left(struct connect_alt *alt)
{
	int left = 0;
#ifdef IPV6
	struct addrinfo *res;

	for (res = alt ? alt->next : NULL; res; res = res->ai_next)
		left++;
#endif
	return left;
}

/*
 * connect_by_number:  Wheeeee. Yet another monster function i get to fix
 * for the sake of it being inadequate for extension.
 *
 * we now take four arguments:
 *
 *	- hostname - name of the host (pathname) to connect to (if applicable)
 *	- portnum - port number to connect to or listen on (0 if you don't care)
 *	- service -	0 - set up a listening socket
 *			1 - set up a connecting socket
 *	- protocol - 	0 - use the TCP protocol
 *			1 - use the UDP protocol
 *
 *
 * Returns:
 *	Non-negative number -- new file descriptor ready for use
 *	-1 -- could not open a new file descriptor or 
 *		an illegal value for the protocol was specified
 *	-2 -- call to bind() failed
 *	-3 -- call to listen() failed.
 *	-4 -- call to connect() failed
 *	-5 -- call to getsockname() failed
 *	-6 -- the name of the host could not be resolved
 *	-7 -- illegal or unsupported request
 *	-8 -- no socks access
 *
 *
 * Credit: I couldnt have put this together without the help of BSD4.4-lite
 * User SupplimenTary Document #20 (Inter-process Communications tutorial)
 */
int BX_connect_by_number(char *hostn, unsigned short *portnum, int service, int protocol, int nonblocking)
{
	return connect_by_number_alt(hostn, portnum, service, protocol, nonblocking, NULL);
}

/*
 * The same, for a caller that can go on to the other addresses of the host
 * when a nonblocking connect fails later.  If "alt" is not NULL it receives
 * the addresses not tried yet (or NULL) for connect_next_address(); free
 * it with connect_alt_free().  A blocking connect tries every address here.
 */
int connect_by_number_alt(char *hostn, unsigned short *portnum, int service, int protocol, int nonblocking, struct connect_alt **alt)
{
	int fd = -1;
	int is_unix = (hostn && *hostn == '/');
	int sock_type, proto_type;

#if !defined(HAVE_SYS_UN_H)
	if (is_unix)
		return -7;
#endif

	sock_type = (is_unix) ? AF_UNIX : AF_INET;

	proto_type = (protocol == PROTOCOL_TCP) ? SOCK_STREAM : SOCK_DGRAM;

	if (alt)
		*alt = NULL;

	if ((fd = socket(sock_type, proto_type, 0)) < 0)
		return -1;

	set_socket_options (fd);

	/* Unix domain server */
#ifdef HAVE_SYS_UN_H
	if (is_unix)
	{
		struct sockaddr_un name;

		memset(&name, 0, sizeof(struct sockaddr_un));
		name.sun_family = AF_UNIX;
		if (strlen(hostn) >= sizeof name.sun_path)
			return close(fd), -7;
		strcpy(name.sun_path, hostn);
#ifdef HAVE_SUN_LEN
# ifdef SUN_LEN
		name.sun_len = SUN_LEN(&name);
# else
		name.sun_len = strlen(hostn) + 1;
# endif
#endif

		if (is_unix && (service == SERVICE_SERVER))
		{
			if (bind(fd, (struct sockaddr *)&name, strlen(name.sun_path) + sizeof(name.sun_family)))
				return close(fd), -2;
			if (protocol == PROTOCOL_TCP)
				if (listen(fd, 4) < 0)
					return close(fd), -3;
		}

		/* Unix domain client */
		else if (service == SERVICE_CLIENT)
		{
			alarm(get_int_var(CONNECT_TIMEOUT_VAR));
			if (connect (fd, (struct sockaddr *)&name, strlen(name.sun_path) + 2) < 0)
			{
				alarm(0);
				return close(fd), -4;
			}
			alarm(0);
		}
	}
	else
#endif

	/* Inet domain server */
	if (!is_unix && (service == SERVICE_SERVER))
	{
		socklen_t length;
#ifdef IP_PORTRANGE
		int ports;
#endif
		/* Even on an IPv6 client this opens up a IPv4 socket... for now.
		 * (Some OSes need two sockets to be able to accept both IPv4 and
		 * IPv6 connections). */
		struct sockaddr_in name;

		memset(&name, 0, sizeof name);
		name.sin_family = AF_INET;

		if (hostn)
			inet_aton(hostn, &name.sin_addr);
		else
			name.sin_addr.s_addr = htonl(INADDR_ANY);

		name.sin_port = htons(*portnum);
#ifdef PARANOID
		name.sin_port += (unsigned short)(rand() & 255);
#endif
		
#ifdef IP_PORTRANGE
		if (getenv("EPIC_USE_HIGHPORTS"))
		{
			ports = IP_PORTRANGE_HIGH;
			setsockopt(fd, IPPROTO_IP, IP_PORTRANGE, 
					(char *)&ports, sizeof(ports));
		}
#endif

		if (bind(fd, (struct sockaddr *)&name, sizeof(name)))
			return close(fd), -2;

		length = sizeof (name);
		if (getsockname(fd, (struct sockaddr *)&name, &length))
			return close(fd), -5;

		*portnum = ntohs(name.sin_port);

		if (protocol == PROTOCOL_TCP)
			if (listen(fd, 4) < 0)
				return close(fd), -3;
#ifdef NON_BLOCKING_CONNECTS
		if (nonblocking && set_non_blocking(fd) < 0)
			return close(fd), -4;
#endif
	}

	/* Inet domain client */
	else if (!is_unix && (service == SERVICE_CLIENT))
	{
		struct sockaddr_foobar server;
		socklen_t server_len;
#ifdef IPV6
		struct addrinfo hints = { 0 };
		struct addrinfo *res_list, *res;
		int timeout = get_int_var(CONNECT_TIMEOUT_VAR);
		int left = 0, saved_errno = 0;
		struct timespec end;
#else
		struct hostent *hp;
		struct sockaddr_in localaddr;
		if (LocalHostName)
		{
			/* A local address that did not resolve is no address: binding
			 * to it would mean "any", the interface the user asked not
			 * to connect from. */
			if (LocalHostAddr.sf_addr.s_addr == htonl(INADDR_ANY))
				return close(fd), errno = EADDRNOTAVAIL, -2;
			memset(&localaddr, 0, sizeof(struct sockaddr_in));
			localaddr.sin_family = AF_INET;
			localaddr.sin_addr = LocalHostAddr.sf_addr;
			localaddr.sin_port = 0;
			if (bind(fd, (struct sockaddr *)&localaddr, sizeof(localaddr)))
				return close(fd), -2;
		}
#endif

		memset(&server, 0, sizeof server);

#ifdef IPV6
		hints.ai_family = AF_UNSPEC;
		hints.ai_flags = AI_ADDRCONFIG;
		hints.ai_socktype = proto_type;

		if (getaddrinfo(hostn, NULL, &hints, &res_list) != 0)
			return close(fd), -6;

		close(fd);
		fd = -1;
		/*
		 * A connect through a SOCKS proxy is made below, to the first
		 * address.  Otherwise try the addresses in the order the resolver
		 * gave them.  A blocking connect shares CONNECT_TIMEOUT between
		 * the addresses left, so that one address that never answers
		 * cannot use all of it.  A nonblocking connect returns as soon
		 * as one has started; the caller goes on from there.
		 */
		if (!use_socks)
		{
#ifndef NON_BLOCKING_CONNECTS
			nonblocking = 0;
#endif
			for (res = res_list; res; res = res->ai_next)
				left++;
			/* No connect needs more than a day; a 32-bit time_t could
			 * not hold the clock plus CONNECT_TIMEOUT's largest values. */
			if (timeout > 86400)
				timeout = 86400;
			if (timeout > 0 && !nonblocking)
			{
				if (clock_gettime(CLOCK_MONOTONIC, &end) < 0)
					timeout = 0;
				else
					end.tv_sec += timeout;
			}

			for (res = res_list; res; res = res->ai_next, left--)
			{
				struct timespec share, *until = NULL;

				if (timeout > 0 && !nonblocking)
				{
					struct timespec now;
					double rest;

					if (clock_gettime(CLOCK_MONOTONIC, &now) < 0 ||
					    (rest = (end.tv_sec - now.tv_sec) +
						    (end.tv_nsec - now.tv_nsec) / 1e9) <= 0)
					{
						fd = -4;
						saved_errno = ETIMEDOUT;
						break;
					}
					/* An equal share of what is left, to the nanosecond. */
					rest /= left;
					share = now;
					share.tv_sec += (time_t)rest;
					share.tv_nsec += (long)((rest - (time_t)rest) * 1e9);
					if (share.tv_nsec >= 1000000000)
					{
						share.tv_nsec -= 1000000000;
						share.tv_sec++;
					}
					until = &share;
				}
				fd = connect_address(res, *portnum, nonblocking, until);
				saved_errno = errno;
				if (fd >= 0)
					break;
			}

			if (fd >= 0 && nonblocking && alt && res->ai_next &&
			    (*alt = malloc(sizeof **alt)))
			{
				(*alt)->list = res_list;
				(*alt)->next = res->ai_next;
				(*alt)->port = *portnum;
			}
			else
				freeaddrinfo(res_list);
			errno = saved_errno;
			return fd;
		}

		for (res = res_list; res; res = res->ai_next)
		{
			fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
			if (fd >= 0)
				break;
		}

		if (fd < 0)
		{
			freeaddrinfo(res_list);
			return -1;
		}
		set_socket_options(fd);

		memcpy(&server, res->ai_addr, res->ai_addrlen);
		server_len = res->ai_addrlen;
		server.sf_port = htons(*portnum);

		memset(&hints, 0, sizeof hints);
		hints.ai_family = res->ai_family;
		freeaddrinfo(res_list);
#if !defined(WTERM_C)
		/*
		 * Through a proxy, the socket connects to the proxy, over IPv4.
		 * Make it in that family before the local address is bound, so
		 * that the address bound is the one the proxy will see.
		 */
		if (use_socks && get_string_var(SOCKS_HOST_VAR) && hints.ai_family != AF_INET)
		{
			close(fd);
			if ((fd = socket(AF_INET, SOCK_STREAM, 0)) < 0)
				return -1;
			set_socket_options(fd);
			hints.ai_family = AF_INET;
		}
#endif
 
		if (LocalHostName)
		{
			int retval = -1;

			/*
			 * The user chose the address to connect from.  If it has no
			 * address in the family of the destination, or cannot be
			 * bound, fail: connecting unbound would show the server (and
			 * DCC peers) the default address instead.
			 */
			if (!getaddrinfo(LocalHostName, NULL, &hints, &res) && res)
			{
				retval = bind(fd, (struct sockaddr *) res->ai_addr, res->ai_addrlen);
				freeaddrinfo(res);
			}
			else
				errno = EADDRNOTAVAIL;

			if (retval)	
				return close(fd), -2;
		}
#else
		/*
		 * fjutjur (FJU-57): a name merely ending in a digit ("irc1") is
		 * not an address; inet_aton() failed and left 0.0.0.0, which
		 * connects to this host.  Resolve anything inet_aton() rejects.
		 */
		if (!*hostn || !isdigit((unsigned char)hostn[strlen(hostn)-1]) ||
		    !inet_aton(hostn, (struct in_addr *)&server.sf_addr))
		{
			if (!(hp = gethostbyname(hostn)))
	  			return close(fd), -6;
			memcpy(&server.sf_addr, hp->h_addr, hp->h_length);
		}
		server.sf_family = AF_INET;
		server.sf_port = htons(*portnum);
		server_len = sizeof server.sins.sin;
#endif /* IPV6 */
		

#ifdef NON_BLOCKING_CONNECTS
		if (!use_socks && nonblocking && set_non_blocking(fd) < 0)
			return close(fd), -4;
#endif

#if !defined(WTERM_C)

		if (use_socks && get_string_var(SOCKS_HOST_VAR))
		{

			fd = handle_socks(fd, server, get_string_var(SOCKS_HOST_VAR), get_int_var(SOCKS_PORT_VAR));
			if (fd == -1)
				return -4;
			else
				return fd;
		}
#endif
		alarm(get_int_var(CONNECT_TIMEOUT_VAR));
		if (connect(fd, (struct sockaddr *)&server, server_len) < 0 && errno != EINPROGRESS)
		{
			alarm(0);
			return close(fd), -4;
		}
		alarm(0);
	}

	/* error */
	else
		return close(fd), -7;

	return fd;
}

int	lame_resolv (const char *hostname, struct sockaddr_foobar *buffer)
{
#ifdef IPV6
	struct addrinfo *res;
	if (getaddrinfo(hostname, NULL, NULL, &res) || !res)
		return -1;
	if (res->ai_addrlen > sizeof *buffer)
	{
		freeaddrinfo(res);
		return -1;
	}

	memmove(buffer, res->ai_addr, res->ai_addrlen);
	freeaddrinfo(res);
	return 0;
#else
	struct hostent 	*hp;

	if (!(hp = gethostbyname(hostname)))
		return -1;

	buffer->sf_family = AF_INET;
	memmove(&buffer->sf_addr, hp->h_addr, hp->h_length);
	return 0;
#endif	
}

#ifdef IPV6

extern struct sockaddr_foobar *BX_lookup_host (const char *host)
{
	static struct sockaddr_foobar sf;
	struct addrinfo *res;
	
	if (!getaddrinfo(host, NULL, NULL, &res) && res)
	{
		/* An IPv4 result is shorter than sf: copy what is there. */
		if (res->ai_addrlen > sizeof sf)
		{
			freeaddrinfo(res);
			return NULL;
		}
		memset(&sf, 0, sizeof sf);
		memcpy(&sf, res->ai_addr, res->ai_addrlen);
		freeaddrinfo(res);

		return &sf;
	}

	return NULL;
}

extern char *BX_host_to_ip (const char *host)
{
	struct addrinfo *res;
	struct sockaddr_foobar *sf;
	static char ip[128];
	
	if (!getaddrinfo(host, NULL, NULL, &res) && res)
	{
		sf = (struct sockaddr_foobar*) res->ai_addr;
		inet_ntop(sf->sf_family, (sf->sf_family == AF_INET) ?
		  (void*) &sf->sf_addr : (void*) &sf->sf_addr6, ip, 128);
		freeaddrinfo(res);

		return ip;
	}
	else
		return empty_string;
}

extern char *BX_ip_to_host (const char *ip)
{
	static char host[128];
	struct addrinfo hints = { 0 };
	struct addrinfo *res;

	hints.ai_family = AF_UNSPEC;
	hints.ai_flags = AI_NUMERICHOST;

	if (getaddrinfo(ip, NULL, &hints, &res) == 0)
	{
		if (!res || getnameinfo(res->ai_addr, res->ai_addrlen, host, 128, NULL, 0, 0))
			strlcpy(host, ip, sizeof host);
		freeaddrinfo(res);
	}
	else
		strlcpy(host, ip, sizeof host);

	return host;
}

extern char *BX_one_to_another (const char *what)
{
	if (!*what)
		return empty_string;
	if (isdigit((unsigned char)what[strlen(what)-1]) || strchr(what, ':'))
		return ip_to_host (what);
	else
		return host_to_ip (what);
}

#else

extern struct sockaddr_foobar *BX_lookup_host (const char *host)
{
	struct hostent *he;
	static struct sockaddr_foobar sf;

	alarm(1);
	he = gethostbyname(host);
	alarm(0);
	if (he)
	{
		sf.sf_family = AF_INET;
		memcpy(&sf.sf_addr, he->h_addr, sizeof(struct in_addr));
		return &sf;
	}
	else
		return NULL;
}

extern char *BX_host_to_ip (const char *host)
{
	struct hostent *hep = gethostbyname(host);
	static char ip[30];

	return (hep ? snprintf(ip, sizeof ip, "%u.%u.%u.%u",	
					hep->h_addr[0] & 0xff,
					hep->h_addr[1] & 0xff,
					hep->h_addr[2] & 0xff,
					hep->h_addr[3] & 0xff),
					ip : empty_string);
}

extern char *BX_ip_to_host (const char *ip)
{
	struct in_addr ia;
	struct hostent *he;
	static char host[101];
	
	ia.s_addr = inet_addr(ip);
	he = gethostbyaddr((char*) &ia, sizeof(struct in_addr), AF_INET);

	return (he ? strncpy(host, he->h_name, 100): empty_string);
}

extern char *BX_one_to_another (const char *what)
{

	if (!*what)
		return empty_string;
	if (!isdigit((unsigned char)what[strlen(what)-1]))
		return host_to_ip (what);
	else
		return ip_to_host (what);
}

#endif

/*
 * It is possible for a race condition to exist; such that select()
 * indicates that a listen()ing socket is able to receive a new connection
 * and that a later accept() call will still block because the connection
 * has been closed in the interim.  This wrapper for accept() attempts to
 * defeat this by making the accept() call nonblocking.
 */
int	my_accept (int s, struct sockaddr *addr, socklen_t *addrlen)
{
	int	retval;
	set_non_blocking(s);
	retval = accept(s, addr, addrlen);
	set_blocking(s);
	return retval;
}



int BX_set_non_blocking(int fd)
{
#ifdef NON_BLOCKING_CONNECTS
	int	res;

#if defined(NBLOCK_POSIX)
	int nonb = 0;
	nonb |= O_NONBLOCK;
#elif defined(NBLOCK_BSD)
	int nonb = 0;
	nonb |= O_NDELAY;
#elif defined(NBLOCK_SYSV)
	res = 1;

	if (ioctl (fd, FIONBIO, &res) < 0)
		return -1;
#else
#error no idea how to set an fd to non-blocking
#endif
#if (defined(NBLOCK_POSIX) || defined(NBLOCK_BSD)) && !defined(NBLOCK_SYSV)
	if ((res = fcntl(fd, F_GETFL, 0)) == -1)
		return -1;
	else if (fcntl(fd, F_SETFL, res | nonb) == -1)
		return -1;
#endif
#endif
	return 0;
}

int BX_set_blocking(int fd)
{
#ifdef NON_BLOCKING_CONNECTS
	int	res;

#if defined(NBLOCK_POSIX)
	int nonb = 0;
	nonb |= O_NONBLOCK;
#elif defined(NBLOCK_BSD)
	int nonb = 0;
	nonb |= O_NDELAY;
#elif defined(NBLOCK_SYSV)
	res = 0;

	if (ioctl (fd, FIONBIO, &res) < 0)
		return -1;
#else
#error no idea how to return an fd blocking
#endif
#if (defined(NBLOCK_POSIX) || defined(NBLOCK_BSD)) && !defined(NBLOCK_SYSV)
	if ((res = fcntl(fd, F_GETFL, 0)) == -1)
		return -1;
	else if (fcntl(fd, F_SETFL, res &~ nonb) == -1)
		return -1;
#endif
#endif
	return 0;
}


