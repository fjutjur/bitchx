/* Address fallback in connect_by_number(), loopback only.  Linked with
 * fake_addresses.c: "fallback.test" is ::1 and then 127.0.0.1. */
#undef NDEBUG
#include "../source/network.c"
#include <assert.h>
#include <signal.h>
#include <stdarg.h>

char hostname[NAME_LEN + 1];
char username[NAME_LEN + 1] = "review";
char *LocalHostName;
struct sockaddr_foobar LocalHostAddr;
int use_socks;
static Function_ptr functions[SET_NON_BLOCKING + GET_INT_VAR + 1];
Function_ptr *global = functions;
static int timeout;
static char name[] = "fallback.test";

static int timeout_var(enum VAR_TYPES var)
{
	(void)var;
	return timeout;
}

void set_socket_options(int s)
{
	(void)s;
}

static void alarmed(int sig)
{
	(void)sig;
}

static double seconds(void)
{
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	return now.tv_sec + now.tv_nsec / 1e9;
}

/* A listener on one loopback address.  With "silent" its accept queue is
 * kept full, so that a connect to it stays pending. */
static int listener(int family, unsigned short *port, int silent)
{
	struct sockaddr_foobar addr;
	socklen_t len = family == AF_INET ? sizeof addr.sins.sin : sizeof addr.sins.sin6;
	int fd = socket(family, SOCK_STREAM, 0), i, rc;

	assert(fd >= 0);
	memset(&addr, 0, sizeof addr);
	addr.sf_family = family;
	addr.sf_port = htons(*port);
	if (family == AF_INET)
		addr.sf_addr.s_addr = htonl(INADDR_LOOPBACK);
	else
		addr.sf_addr6 = in6addr_loopback;
	if (bind(fd, (struct sockaddr *)&addr, len) < 0)
		return close(fd), -1;
	rc = getsockname(fd, (struct sockaddr *)&addr, &len);
	assert(rc == 0);
	*port = ntohs(addr.sf_port);
	rc = listen(fd, 1);
	assert(rc == 0);
	for (i = 0; silent && i < 8; i++)
	{
		int filler = socket(family, SOCK_STREAM, 0);
		assert(filler >= 0);
		rc = fcntl(filler, F_SETFL, O_NONBLOCK);
		assert(rc == 0);
		connect(filler, (struct sockaddr *)&addr, len);
	}
	return fd;
}

/* The same port on both addresses: IPv4 answers, IPv6 is silent or closed. */
static void peers(unsigned short *port, int *v4, int *v6, int silent)
{
	for (;;)
	{
		*port = 0;
		*v4 = listener(AF_INET, port, 0);
		assert(*v4 >= 0);
		if (!silent)
		{
			*v6 = -1;
			return;
		}
		if ((*v6 = listener(AF_INET6, port, 1)) >= 0)
			return;
		close(*v4);
	}
}

static int family_of_peer(int fd)
{
	struct sockaddr_foobar peer;
	socklen_t len = sizeof peer;

	if (getpeername(fd, (struct sockaddr *)&peer, &len) < 0)
		return -1;
	return peer.sf_family;
}

static int wait_error(int fd, int wait_seconds)
{
	struct timeval wait = {wait_seconds, 0};
	fd_set ready;
	int error = 0, rc;
	socklen_t len = sizeof error;

	FD_ZERO(&ready);
	FD_SET(fd, &ready);
	if (select(fd + 1, NULL, &ready, NULL, &wait) != 1)
		return -1;
	rc = getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len);
	assert(rc == 0);
	return error;
}

static void blocking(void)
{
	unsigned short port, closed;
	int v4, v6, fd, rc;
	double start, elapsed;

	/* Refused on ::1, accepted on 127.0.0.1. */
	timeout = 10;
	peers(&port, &v4, &v6, 0);
	fd = BX_connect_by_number(name, &port, SERVICE_CLIENT, PROTOCOL_TCP, 0);
	assert(fd >= 0);
	rc = family_of_peer(fd);
	assert(rc == AF_INET);
	rc = fcntl(fd, F_GETFL);
	assert(rc >= 0 && !(rc & O_NONBLOCK));
	close(fd);
	closed = port;
	close(v4);

	/* Refused on both: the error of the last address is reported. */
	errno = 0;
	fd = BX_connect_by_number(name, &closed, SERVICE_CLIENT, PROTOCOL_TCP, 0);
	assert(fd == -4);
	assert(errno == ECONNREFUSED);

	/* No answer on ::1: it gets half of CONNECT_TIMEOUT, then 127.0.0.1. */
	timeout = 4;
	peers(&port, &v4, &v6, 1);
	start = seconds();
	fd = BX_connect_by_number(name, &port, SERVICE_CLIENT, PROTOCOL_TCP, 0);
	assert(fd >= 0);
	rc = family_of_peer(fd);
	assert(rc == AF_INET);
	elapsed = seconds() - start;
	assert(elapsed > 1.5 && elapsed < 3.5);
	close(fd);
	close(v4);

	/* No answer anywhere: give up when CONNECT_TIMEOUT has passed. */
	v4 = listener(AF_INET, &port, 1);
	assert(v4 >= 0);
	start = seconds();
	fd = BX_connect_by_number(name, &port, SERVICE_CLIENT, PROTOCOL_TCP, 0);
	assert(fd == -4);
	elapsed = seconds() - start;
	assert(elapsed > 3.5 && elapsed < 5.5);
	close(v4);
	close(v6);
}

/* With a local address set, a destination in a family that address does
 * not have is passed over, never connected to unbound. */
static void bound(void)
{
	static char local4[] = "127.0.0.1", local6[] = "::1";
	struct sockaddr_foobar from;
	socklen_t len = sizeof from;
	unsigned short port;
	int v4, v6, fd, rc;

	timeout = 10;
	/* Both addresses listen; only 127.0.0.1 can be reached from 127.0.0.1. */
	for (;;)
	{
		port = 0;
		v4 = listener(AF_INET, &port, 0);
		assert(v4 >= 0);
		if ((v6 = listener(AF_INET6, &port, 0)) >= 0)
			break;
		close(v4);
	}
	LocalHostName = local4;
	fd = BX_connect_by_number(name, &port, SERVICE_CLIENT, PROTOCOL_TCP, 0);
	assert(fd >= 0);
	rc = family_of_peer(fd);
	assert(rc == AF_INET);
	rc = getsockname(fd, (struct sockaddr *)&from, &len);
	assert(rc == 0);
	assert(from.sf_family == AF_INET && from.sf_addr.s_addr == htonl(INADDR_LOOPBACK));
	close(fd);
	close(v6);
	close(accept(v4, NULL, NULL));

	/* Only 127.0.0.1 listens, and the local address is IPv6: ::1 is
	 * refused, 127.0.0.1 is not tried from another address. */
	LocalHostName = local6;
	errno = 0;
	fd = BX_connect_by_number(name, &port, SERVICE_CLIENT, PROTOCOL_TCP, 0);
	assert(fd == -2);
	assert(errno == EADDRNOTAVAIL);
	rc = fcntl(v4, F_SETFL, O_NONBLOCK);
	assert(rc == 0);
	rc = accept(v4, NULL, NULL);
	assert(rc == -1 && errno == EAGAIN);
	close(v4);
	LocalHostName = NULL;
}

#ifdef NON_BLOCKING_CONNECTS
static void nonblocking(void)
{
	struct connect_alt *alt = NULL;
	unsigned short port;
	int v4, v6, fd, rc;

	timeout = 10;
	peers(&port, &v4, &v6, 0);
	fd = connect_by_number_alt(name, &port, SERVICE_CLIENT, PROTOCOL_TCP, 1, &alt);
	assert(fd >= 0);
	rc = fcntl(fd, F_GETFL);
	assert(rc >= 0 && (rc & O_NONBLOCK));
	if (alt)
	{
		/* The refusal arrives later; the caller asks for the next address. */
		assert(connect_alt_left(alt) == 1);
		rc = wait_error(fd, 5);
		assert(rc == ECONNREFUSED);
		rc = connect_next_address(fd, &alt);
		assert(rc == 0);
		rc = fcntl(fd, F_GETFL);
		assert(rc >= 0 && (rc & O_NONBLOCK));
	}
	/* Otherwise ::1 was refused at once and 127.0.0.1 is already under way. */
	assert(alt == NULL && connect_alt_left(alt) == 0);
	rc = wait_error(fd, 5);
	assert(rc == 0);
	rc = family_of_peer(fd);
	assert(rc == AF_INET);
	rc = connect_next_address(fd, &alt);
	assert(rc == -1);
	rc = family_of_peer(fd);
	assert(rc == AF_INET);
	close(fd);
	close(v4);

	/* A pending connect to ::1 is abandoned for 127.0.0.1 by the caller. */
	peers(&port, &v4, &v6, 1);
	fd = connect_by_number_alt(name, &port, SERVICE_CLIENT, PROTOCOL_TCP, 1, &alt);
	assert(fd >= 0 && alt);
	rc = wait_error(fd, 1);
	assert(rc == -1);
	rc = connect_next_address(fd, &alt);
	assert(rc == 0 && alt == NULL);
	rc = wait_error(fd, 5);
	assert(rc == 0);
	rc = family_of_peer(fd);
	assert(rc == AF_INET);
	close(fd);
	close(v4);

	/* The last address fails too: nothing is left, nothing is leaked. */
	fd = connect_by_number_alt(name, &port, SERVICE_CLIENT, PROTOCOL_TCP, 1, &alt);
	assert(fd >= 0 && alt);
	if (connect_next_address(fd, &alt) == 0)
	{
		rc = wait_error(fd, 5);
		assert(rc == ECONNREFUSED);
	}
	assert(alt == NULL);
	close(fd);
	close(v6);

	/* One address only: there is nothing to hand back. */
	port = 1;
	fd = connect_by_number_alt("127.0.0.1", &port, SERVICE_CLIENT, PROTOCOL_TCP, 1, &alt);
	assert(alt == NULL);
	if (fd >= 0)
		close(fd);
	connect_alt_free(&alt);
}
#else
/* Without nonblocking connects every address is tried before the call
 * returns, and there is never anything to hand back. */
static void nonblocking(void)
{
	struct connect_alt *alt = NULL;
	unsigned short port;
	int v4, v6, fd, rc;

	timeout = 10;
	peers(&port, &v4, &v6, 0);
	fd = connect_by_number_alt(name, &port, SERVICE_CLIENT, PROTOCOL_TCP, 1, &alt);
	assert(fd >= 0 && alt == NULL);
	rc = family_of_peer(fd);
	assert(rc == AF_INET);
	rc = fcntl(fd, F_GETFL);
	assert(rc >= 0 && !(rc & O_NONBLOCK));
	rc = connect_next_address(fd, &alt);
	assert(rc == -1);
	close(fd);
	close(v4);
}
#endif

int main(void)
{
	struct sigaction sa;
	int rc;

	memset(&sa, 0, sizeof sa);
	sa.sa_handler = alarmed;
	rc = sigaction(SIGALRM, &sa, NULL);
	assert(rc == 0);
	functions[GET_INT_VAR] = (Function_ptr)timeout_var;
	functions[SET_NON_BLOCKING] = (Function_ptr)BX_set_non_blocking;
	blocking();
	bound();
	nonblocking();
#ifdef NON_BLOCKING_CONNECTS
	puts("connect address fallback, blocking and nonblocking: PASS");
#else
	puts("connect address fallback, blocking (this build has no nonblocking connects): PASS");
#endif
	return 0;
}
