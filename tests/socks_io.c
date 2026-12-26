/* Loopback SOCKS protocol tests. See COPYRIGHT for the project license. */
#include "../source/network.c"
#include <assert.h>
#include <stdarg.h>
#include <sys/wait.h>

char hostname[NAME_LEN + 1];
char username[NAME_LEN + 1] = "review";
int use_socks;
char *LocalHostName;
static Function_ptr functions[GET_INT_VAR + 1];
Function_ptr *global = functions;

static int connect_timeout = 2;

static int timeout_var(enum VAR_TYPES var)
{
	(void)var;
	return connect_timeout;
}

/* Everything the client would have shown the user. */
static char said[8192];

static void capture(const char *format, ...)
{
	size_t used = strlen(said);
	va_list ap;
	va_start(ap, format);
	vsnprintf(said + used, sizeof said - used, format, ap);
	va_end(ap);
}

static double seconds(void)
{
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	return now.tv_sec + now.tv_nsec / 1e9;
}

/* Hold the connection without answering until the client gives up. */
static void stall(int fd)
{
	char c;
	while (read(fd, &c, 1) > 0)
		;
}

void set_socket_options(int s)
{
	(void)s;
}

static void exact(int fd, void *buffer, size_t len)
{
	size_t used = 0;
	while (used < len)
	{
		ssize_t n = read(fd, (char *)buffer + used, len - used);
		assert(n > 0);
		used += n;
	}
}

static void pieces(int fd, const unsigned char *buffer, size_t len)
{
	size_t i;
	for (i = 0; i < len; i++)
	{
		assert(write(fd, buffer + i, 1) == 1);
		usleep(1000);
	}
}

enum case_id {
	S4_OK, S4_SHORT, S4_VERSION, S4_STATUS,
	S5_OK, S5_EMPTY, S5_METHOD, S5_STATUS, S5_REPLY_VERSION,
	S5_DOMAIN_255, S5_DOMAIN_SHORT, S5_DOMAIN_ZERO, S5_IPV6,
	S5_ATYP, S5_RESERVED, S5_STALL, S5_DOMAIN_HOSTILE, S5_DRIP
};

/* A "host name" made of line breaks and terminal controls. */
static const unsigned char hostile[] = "\r\n\033[2J\033]0;owned\007\001evil\177";

static void serve(int fd, enum case_id which)
{
	unsigned char frame[10], reply[8] = {0, 90, 0, 0, 0, 0, 0, 0};
	if (which <= S4_STATUS)
	{
		unsigned char c;
		exact(fd, frame, 8);
		assert(frame[0] == 4 && frame[1] == 1);
		assert(frame[4] == 127 && frame[5] == 0 && frame[6] == 0 && frame[7] == 1);
		do { exact(fd, &c, 1); } while (c);
		if (which == S4_SHORT) { pieces(fd, reply, 2); return; }
		if (which == S4_VERSION) reply[0] = 4;
		if (which == S4_STATUS) reply[1] = 91;
		pieces(fd, reply, sizeof reply);
		return;
	}
	if (which == S5_EMPTY)
		return;
	exact(fd, frame, 3);
	assert(frame[0] == 5 && frame[1] == 1 && frame[2] == 0);
	frame[0] = which == S5_METHOD ? 4 : 5;
	frame[1] = 0;
	pieces(fd, frame, 2);
	if (which == S5_METHOD)
		return;
	exact(fd, frame, 10);
	assert(frame[0] == 5 && frame[1] == 1 && frame[2] == 0 && frame[3] == 1);
	assert(frame[4] == 127 && frame[5] == 0 && frame[6] == 0 && frame[7] == 1);
	if (which == S5_STALL) { pieces(fd, frame, 1); stall(fd); return; }
	if (which == S5_DRIP)
	{
		/* A valid reply, one byte every half second: each read makes
		 * progress, the exchange as a whole must still end on time. */
		const unsigned char slow[10] = {5, 0, 0, 1, 127, 0, 0, 1, 0x1a, 0x0b};
		size_t i;
		for (i = 0; i < sizeof slow && write(fd, slow + i, 1) == 1; i++)
			usleep(500000);
		return;
	}
	reply[0] = which == S5_REPLY_VERSION ? 4 : 5;
	reply[1] = which == S5_STATUS ? 2 : 0;
	reply[2] = which == S5_RESERVED ? 1 : 0;
	reply[3] = which == S5_ATYP ? 9 : which == S5_IPV6 ? 4 :
		(which == S5_DOMAIN_255 || which == S5_DOMAIN_SHORT || which == S5_DOMAIN_ZERO ||
		 which == S5_DOMAIN_HOSTILE ? 3 : 1);
	pieces(fd, reply, 4);
	if (which == S5_STATUS || which == S5_REPLY_VERSION || which == S5_ATYP || which == S5_RESERVED)
		return;
	if (which == S5_DOMAIN_HOSTILE)
	{
		unsigned char len = sizeof hostile - 1;
		pieces(fd, &len, 1);
		pieces(fd, hostile, len);
	}
	else if (which == S5_DOMAIN_255 || which == S5_DOMAIN_SHORT || which == S5_DOMAIN_ZERO)
	{
		unsigned char domain[255];
		unsigned char len = which == S5_DOMAIN_ZERO ? 0 : 255;
		memset(domain, 'a', sizeof domain);
		pieces(fd, &len, 1);
		if (which == S5_DOMAIN_ZERO) return;
		if (which == S5_DOMAIN_SHORT) { pieces(fd, domain, 25); return; }
		pieces(fd, domain, sizeof domain);
	}
	else if (which == S5_IPV6)
	{
		unsigned char ip[16] = {0};
		ip[15] = 1;
		pieces(fd, ip, sizeof ip);
	}
	else
	{
		const unsigned char ip[4] = {127, 0, 0, 1};
		pieces(fd, ip, sizeof ip);
	}
	{
		const unsigned char port[3] = {0x1a, 0x0b, 'X'};
		pieces(fd, port, which == S5_OK ? 3 : 2);
	}
}

static void run_fallback(void)
{
	int listener, client, accepted, result, status;
	struct sockaddr_in addr;
	struct sockaddr_foobar target;
	socklen_t len = sizeof addr;
	pid_t child;
	unsigned char method[3], bad_choice[2] = {4, 0};
	listener = socket(AF_INET, SOCK_STREAM, 0);
	assert(listener >= 0);
	memset(&addr, 0, sizeof addr);
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	assert(bind(listener, (struct sockaddr *)&addr, sizeof addr) == 0);
	assert(getsockname(listener, (struct sockaddr *)&addr, &len) == 0);
	assert(listen(listener, 2) == 0);
	child = fork();
	assert(child >= 0);
	if (!child)
	{
		accepted = accept(listener, NULL, NULL);
		assert(accepted >= 0);
		exact(accepted, method, sizeof method);
		pieces(accepted, bad_choice, sizeof bad_choice);
		close(accepted);
		accepted = accept(listener, NULL, NULL);
		assert(accepted >= 0);
		serve(accepted, S4_OK);
		close(accepted);
		_exit(0);
	}
	client = socket(AF_INET, SOCK_STREAM, 0);
	assert(client >= 0);
	memset(&target, 0, sizeof target);
	target.sf_family = AF_INET;
	target.sf_addr.s_addr = htonl(INADDR_LOOPBACK);
	target.sf_port = htons(6667);
	result = handle_socks(client, target, "127.0.0.1", ntohs(addr.sin_port));
	assert(result >= 0);
	close(result);
	close(listener);
	assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static void run_case(enum case_id which, int success)
{
	int listener, client, accepted, status, flags;
	struct sockaddr_in addr;
	struct sockaddr_foobar target;
	socklen_t len = sizeof addr;
	pid_t child;
	unsigned char extra;
	double started;
	listener = socket(AF_INET, SOCK_STREAM, 0);
	assert(listener >= 0);
	memset(&addr, 0, sizeof addr);
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	assert(bind(listener, (struct sockaddr *)&addr, sizeof addr) == 0);
	assert(getsockname(listener, (struct sockaddr *)&addr, &len) == 0);
	assert(listen(listener, 1) == 0);
	child = fork();
	assert(child >= 0);
	if (!child)
	{
		accepted = accept(listener, NULL, NULL);
		assert(accepted >= 0);
		serve(accepted, which);
		close(accepted);
		_exit(0);
	}
	client = socket(AF_INET, SOCK_STREAM, 0);
	assert(client >= 0);
	assert(connect(client, (struct sockaddr *)&addr, sizeof addr) == 0);
	flags = fcntl(client, F_GETFL);
	assert(flags >= 0);
	memset(&target, 0, sizeof target);
	target.sf_family = AF_INET;
	target.sf_addr.s_addr = htonl(INADDR_LOOPBACK);
	target.sf_port = htons(6667);
	said[0] = 0;
	started = seconds();
	assert((which <= S4_STATUS ? socks4_connect(client, 0, &target.sins.sin) :
		socks5_connect(client, 0, &target)) == success);
	/* CONNECT_TIMEOUT is 2 here: no sooner, and not much later. */
	if (which == S5_STALL || which == S5_DRIP)
		assert(seconds() - started > 1.8 && seconds() - started < 3.2);
	assert(fcntl(client, F_GETFL) == flags);
	/* Nothing a proxy sends may reach the screen as control bytes. */
	for (size_t i = 0; said[i]; i++)
		assert((unsigned char)said[i] >= ' ' && said[i] != 127);
	assert(!strstr(said, "evil") && !strstr(said, "aaaa"));
	if (which == S5_DOMAIN_HOSTILE)
		assert(strstr(said, "bounce successful"));
	if (which == S5_OK)
	{
		exact(client, &extra, 1);
		assert(extra == 'X'); /* The parser consumed exactly its reply. */
	}
	close(client);
	close(listener);
	assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

/* A proxy that stalls SOCKS5 gets no second CONNECT_TIMEOUT for SOCKS4. */
static void run_deadline(void)
{
	int listener, client, accepted, status;
	struct sockaddr_in addr;
	struct sockaddr_foobar target;
	socklen_t len = sizeof addr;
	pid_t child;
	double started;
	listener = socket(AF_INET, SOCK_STREAM, 0);
	assert(listener >= 0);
	memset(&addr, 0, sizeof addr);
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	assert(bind(listener, (struct sockaddr *)&addr, sizeof addr) == 0);
	assert(getsockname(listener, (struct sockaddr *)&addr, &len) == 0);
	assert(listen(listener, 2) == 0);
	child = fork();
	assert(child >= 0);
	if (!child)
	{
		struct timeval wait = {4, 0};
		fd_set ready;
		accepted = accept(listener, NULL, NULL);
		assert(accepted >= 0);
		stall(accepted);
		close(accepted);
		/* Stall a SOCKS4 attempt too, should one be made. */
		FD_ZERO(&ready);
		FD_SET(listener, &ready);
		if (select(listener + 1, &ready, NULL, NULL, &wait) == 1 &&
		    (accepted = accept(listener, NULL, NULL)) >= 0)
			stall(accepted);
		_exit(0);
	}
	client = socket(AF_INET, SOCK_STREAM, 0);
	assert(client >= 0);
	memset(&target, 0, sizeof target);
	target.sf_family = AF_INET;
	target.sf_addr.s_addr = htonl(INADDR_LOOPBACK);
	target.sf_port = htons(6667);
	started = seconds();
	assert(handle_socks(client, target, "127.0.0.1", ntohs(addr.sin_port)) == -1);
	assert(seconds() - started > 1.8 && seconds() - started < 3.2);
	close(listener);
	kill(child, SIGTERM);
	assert(waitpid(child, &status, 0) == child);
}

/* A proxy name that does not resolve: the socket handed in is closed.  A
 * label of more than 63 bytes is refused before any query is sent. */
static void run_unresolved(void)
{
	char name[80];
	struct sockaddr_foobar target;
	int client = socket(AF_INET, SOCK_STREAM, 0);
	assert(client >= 0);
	memset(name, 'a', 70);
	strcpy(name + 70, ".invalid");
	memset(&target, 0, sizeof target);
	target.sf_family = AF_INET;
	target.sf_addr.s_addr = htonl(INADDR_LOOPBACK);
	target.sf_port = htons(6667);
	assert(handle_socks(client, target, name, 1080) == -1);
	assert(fcntl(client, F_GETFD) == -1 && errno == EBADF);
}

#ifdef IPV6
/* An IPv6 destination goes to the proxy as a SOCKS5 IPv6 address, over the
 * IPv4 socket the caller made for the proxy.  If SOCKS5 fails there is no
 * SOCKS4 retry. */
static void run_ipv6(int refuse)
{
	int listener, client, accepted, result, status;
	struct sockaddr_in addr;
	struct sockaddr_foobar target;
	socklen_t len = sizeof addr;
	pid_t child;
	listener = socket(AF_INET, SOCK_STREAM, 0);
	assert(listener >= 0);
	memset(&addr, 0, sizeof addr);
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	assert(bind(listener, (struct sockaddr *)&addr, sizeof addr) == 0);
	assert(getsockname(listener, (struct sockaddr *)&addr, &len) == 0);
	assert(listen(listener, 2) == 0);
	child = fork();
	assert(child >= 0);
	if (!child)
	{
		unsigned char frame[22], choice[2] = {5, 0};
		const unsigned char ok[10] = {5, 0, 0, 1, 127, 0, 0, 1, 0x1a, 0x0b};
		const unsigned char failed[4] = {5, 1, 0, 1};
		struct timeval wait = {1, 0};
		fd_set ready;
		int i;
		accepted = accept(listener, NULL, NULL);
		assert(accepted >= 0);
		exact(accepted, frame, 3);
		pieces(accepted, choice, sizeof choice);
		exact(accepted, frame, sizeof frame);
		assert(frame[0] == 5 && frame[1] == 1 && frame[2] == 0 && frame[3] == 4);
		for (i = 4; i < 19; i++)
			assert(frame[i] == 0);
		assert(frame[19] == 1 && frame[20] == 0x1a && frame[21] == 0x0b);
		if (!refuse)
		{
			pieces(accepted, ok, sizeof ok);
			close(accepted);
			_exit(0);
		}
		pieces(accepted, failed, sizeof failed);
		close(accepted);
		FD_ZERO(&ready);
		FD_SET(listener, &ready);
		_exit(select(listener + 1, &ready, NULL, NULL, &wait) != 0);
	}
	client = socket(AF_INET, SOCK_STREAM, 0);
	assert(client >= 0);
	memset(&target, 0, sizeof target);
	target.sf_family = AF_INET6;
	target.sf_addr6 = in6addr_loopback;
	target.sf_port = htons(6667);
	result = handle_socks(client, target, "127.0.0.1", ntohs(addr.sin_port));
	if (refuse)
		assert(result == -1);
	else
	{
		assert(result >= 0);
		close(result);
	}
	assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	close(listener);
}
#endif

static void run_large_write(void)
{
	int listener, client, accepted, status, small = 1024;
	struct sockaddr_in addr;
	socklen_t len = sizeof addr;
	pid_t child;
	SocksIO sx;
	struct timespec end;
	char data[100000];
	listener = socket(AF_INET, SOCK_STREAM, 0);
	assert(listener >= 0);
	memset(&addr, 0, sizeof addr);
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	assert(bind(listener, (struct sockaddr *)&addr, sizeof addr) == 0);
	assert(getsockname(listener, (struct sockaddr *)&addr, &len) == 0);
	assert(listen(listener, 1) == 0);
	child = fork();
	assert(child >= 0);
	if (!child)
	{
		accepted = accept(listener, NULL, NULL);
		assert(accepted >= 0);
		exact(accepted, data, sizeof data);
		for (size_t i = 0; i < sizeof data; i++) assert(data[i] == 'Z');
		close(accepted);
		_exit(0);
	}
	client = socket(AF_INET, SOCK_STREAM, 0);
	assert(client >= 0);
	assert(setsockopt(client, SOL_SOCKET, SO_SNDBUF, &small, sizeof small) == 0);
	assert(connect(client, (struct sockaddr *)&addr, sizeof addr) == 0);
	memset(data, 'Z', sizeof data);
	assert(socks_deadline(&end) == 0);
	assert(socks_begin(&sx, client, &end) == 0);
	assert(socks_transfer(&sx, data, sizeof data, 1) == 0);
	assert(socks_end(&sx, 1) == 1);
	close(client);
	close(listener);
	assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

static int loopback_listener(struct sockaddr_in *addr, int backlog)
{
	socklen_t len = sizeof *addr;
	int listener = socket(AF_INET, SOCK_STREAM, 0);
	assert(listener >= 0);
	memset(addr, 0, sizeof *addr);
	addr->sin_family = AF_INET;
	addr->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	assert(bind(listener, (struct sockaddr *)addr, sizeof *addr) == 0);
	assert(getsockname(listener, (struct sockaddr *)addr, &len) == 0);
	assert(listen(listener, backlog) == 0);
	return listener;
}

/* Fill the accept queue of a listener with backlog 1, so that the next
 * connect to it stays pending: the kernel drops its SYN. */
static void fill_queue(const struct sockaddr_in *addr, int fillers[8])
{
	struct timeval none = {0, 250000};
	fd_set ready;
	int i, probe;
	for (i = 0; i < 7; i++)
	{
		fillers[i] = socket(AF_INET, SOCK_STREAM, 0);
		assert(fillers[i] >= 0);
		assert(fcntl(fillers[i], F_SETFL, O_NONBLOCK) == 0);
		assert(connect(fillers[i], (const struct sockaddr *)addr, sizeof *addr) == 0 ||
		       errno == EINPROGRESS);
	}
	probe = fillers[7] = socket(AF_INET, SOCK_STREAM, 0);
	assert(probe >= 0);
	assert(fcntl(probe, F_SETFL, O_NONBLOCK) == 0);
	assert(connect(probe, (const struct sockaddr *)addr, sizeof *addr) < 0 && errno == EINPROGRESS);
	FD_ZERO(&ready);
	FD_SET(probe, &ready);
	assert(select(probe + 1, NULL, &ready, NULL, &none) == 0);
}

/* A child that outlives a failed check ends by itself. */
static void child_watchdog(void)
{
	signal(SIGALRM, SIG_DFL);
	alarm(10);
}

static void ignore_signal(int sig)
{
	(void)sig;
}

/* As in the client: a signal interrupts a blocking call, it is not restarted. */
static void catch_signal(int sig)
{
	struct sigaction sa;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = ignore_signal;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0;
	assert(sigaction(sig, &sa, NULL) == 0);
}

/* SOCKS5 is refused with a fraction of a second left, and the connect for
 * SOCKS4 does not complete: the attempt still ends at the deadline. */
static void run_retry_deadline(void)
{
	int listener, client, accepted, status;
	struct sockaddr_in addr;
	struct sockaddr_foobar target;
	pid_t child;
	double started;
	listener = loopback_listener(&addr, 1);
	child = fork();
	assert(child >= 0);
	if (!child)
	{
		unsigned char method[3], refuse[2] = {5, 0xff};
		int fillers[8];
		double accepted_at;
		child_watchdog();
		accepted = accept(listener, NULL, NULL);
		assert(accepted >= 0);
		accepted_at = seconds();
		exact(accepted, method, sizeof method);
		fill_queue(&addr, fillers);
		usleep((useconds_t)((accepted_at + 1.75 - seconds()) * 1e6));
		pieces(accepted, refuse, sizeof refuse);
		stall(accepted);
		sleep(5);
		_exit(0);
	}
	client = socket(AF_INET, SOCK_STREAM, 0);
	assert(client >= 0);
	memset(&target, 0, sizeof target);
	target.sf_family = AF_INET;
	target.sf_addr.s_addr = htonl(INADDR_LOOPBACK);
	target.sf_port = htons(6667);
	said[0] = 0;
	started = seconds();
	assert(handle_socks(client, target, "127.0.0.1", ntohs(addr.sin_port)) == -1);
	assert(seconds() - started > 1.8 && seconds() - started < 2.5);
	assert(strstr(said, "server wants type ff"));
	assert(strstr(said, "Unable to connect to SOCKS4 proxy"));
	close(listener);
	kill(child, SIGTERM);
	assert(waitpid(child, &status, 0) == child);
}

/* Signals arrive all the time while the proxy does not take the connection:
 * each one is waited out against the same deadline. */
static void run_interrupted_connect(void)
{
	int listener, client, fillers[8], i, status;
	struct sockaddr_in addr;
	struct sockaddr_foobar target;
	pid_t parent = getpid(), child;
	double started;
	listener = loopback_listener(&addr, 1);
	fill_queue(&addr, fillers);
	catch_signal(SIGUSR1);
	child = fork();
	assert(child >= 0);
	if (!child)
	{
		for (;;)
		{
			usleep(50000);
			if (kill(parent, SIGUSR1) < 0)
				_exit(0);
		}
	}
	client = socket(AF_INET, SOCK_STREAM, 0);
	assert(client >= 0);
	memset(&target, 0, sizeof target);
	target.sf_family = AF_INET;
	target.sf_addr.s_addr = htonl(INADDR_LOOPBACK);
	target.sf_port = htons(6667);
	started = seconds();
	assert(handle_socks(client, target, "127.0.0.1", ntohs(addr.sin_port)) == -1);
	assert(seconds() - started > 1.8 && seconds() - started < 2.5);
	kill(child, SIGTERM);
	assert(waitpid(child, &status, 0) == child);
	for (i = 0; i < 8; i++)
		close(fillers[i]);
	close(listener);
}

/* With a local address chosen, the SOCKS4 attempt leaves from the address
 * the first connection was bound to, not from the default one. */
static void run_bound_retry(void)
{
	int listener, client, accepted, result, status;
	struct sockaddr_in addr, local, peer;
	struct sockaddr_foobar target;
	socklen_t len;
	pid_t child;
	unsigned char method[3], bad_choice[2] = {5, 0xff};
	memset(&local, 0, sizeof local);
	local.sin_family = AF_INET;
	local.sin_addr.s_addr = htonl(0x7f000002);
	client = socket(AF_INET, SOCK_STREAM, 0);
	assert(client >= 0);
	if (bind(client, (struct sockaddr *)&local, sizeof local) < 0)
	{
		const char *report = getenv("BX_TEST_REPORT");
		FILE *fp = report ? fopen(report, "a") : NULL;
		puts("SKIP: socks_io: bound SOCKS4 retry: 127.0.0.2 cannot be bound here");
		if (fp)
		{
			fputs("SKIP: socks_io: bound SOCKS4 retry: 127.0.0.2 cannot be bound here\n", fp);
			fclose(fp);
		}
		close(client);
		return;
	}
	listener = loopback_listener(&addr, 2);
	child = fork();
	assert(child >= 0);
	if (!child)
	{
		int i;
		child_watchdog();
		for (i = 0; i < 2; i++)
		{
			len = sizeof peer;
			accepted = accept(listener, (struct sockaddr *)&peer, &len);
			assert(accepted >= 0);
			if (peer.sin_addr.s_addr != htonl(0x7f000002))
				_exit(2);
			if (i)
				serve(accepted, S4_OK);
			else
			{
				exact(accepted, method, sizeof method);
				pieces(accepted, bad_choice, sizeof bad_choice);
			}
			close(accepted);
		}
		_exit(0);
	}
	memset(&target, 0, sizeof target);
	target.sf_family = AF_INET;
	target.sf_addr.s_addr = htonl(INADDR_LOOPBACK);
	target.sf_port = htons(6667);
	LocalHostName = "127.0.0.2";
	result = handle_socks(client, target, "127.0.0.1", ntohs(addr.sin_port));
	LocalHostName = NULL;
	if (result >= 0)
		close(result);
	close(listener);
	assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	assert(result >= 0);
}

/* A proxy that refuses the connection is a failure, reported as such. */
static void run_refused_connect(void)
{
	struct sockaddr_in addr;
	struct timespec end;
	socklen_t len = sizeof addr;
	int unused, client;
	/* Bound but not listening: refused, and no one else gets the port. */
	unused = socket(AF_INET, SOCK_STREAM, 0);
	assert(unused >= 0);
	memset(&addr, 0, sizeof addr);
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	assert(bind(unused, (struct sockaddr *)&addr, sizeof addr) == 0);
	assert(getsockname(unused, (struct sockaddr *)&addr, &len) == 0);
	client = socket(AF_INET, SOCK_STREAM, 0);
	assert(client >= 0);
	assert(socks_deadline(&end) == 0);
	errno = 0;
	assert(socks_connect_proxy(client, (struct sockaddr *)&addr, sizeof addr, &end) == 0);
	assert(errno == ECONNREFUSED);
	close(client);
	close(unused);
}

/* CONNECT_TIMEOUT at its largest still gives a deadline the clock holds. */
static void run_long_timeout(void)
{
	struct timespec start, end;
	connect_timeout = INT_MAX;
	assert(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
	assert(socks_deadline(&end) == 0);
	assert(end.tv_sec > start.tv_sec && end.tv_sec - start.tv_sec <= 86400 + 1);
	connect_timeout = 2;
}

int main(void)
{
	int which;
	functions[BITCHSAY] = (Function_ptr)capture;
	functions[GET_INT_VAR] = (Function_ptr)timeout_var;
	signal(SIGPIPE, SIG_IGN);
	for (which = S4_OK; which <= S5_DRIP; which++)
		run_case((enum case_id)which,
			which == S4_OK || which == S5_OK || which == S5_DOMAIN_255 || which == S5_IPV6 ||
			which == S5_DOMAIN_HOSTILE);
	run_fallback();
	run_deadline();
	run_unresolved();
#ifdef IPV6
	run_ipv6(0);
	run_ipv6(1);
#endif
	run_large_write();
	catch_signal(SIGALRM);
	run_retry_deadline();
	run_interrupted_connect();
	run_refused_connect();
	run_bound_retry();
	run_long_timeout();
	puts("SOCKS4/5 exact frames, short writes, timeout, fallback and malformed replies: PASS");
	return 0;
}
