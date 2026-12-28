/* The names the resolver of misc.c asks for when a query is repeated.
 * Queries are caught before they are sent and connect() is refused, so no
 * name server is used, whatever resolv.conf says. */
#include <sys/types.h>
#include <sys/socket.h>

static ssize_t test_sendto(int, const void *, size_t, int,
			   const struct sockaddr *, socklen_t);
static int test_connect(int, const struct sockaddr *, socklen_t);
#define sendto test_sendto
#define connect(fd, to, len) test_connect(fd, to, len)
#include "../source/misc.c"
#undef sendto
#undef connect
#undef NDEBUG
#include <assert.h>

time_t now = 1000;
char empty_string[] = "";
char *_modname_ = "test";
static Function_ptr functions[1000];
Function_ptr *global = functions;

/* Reached only when memory runs out. */
void term_reset(void) { abort(); }
FILE *bx_fopen_private(const char *path, int append)
{
	(void)path; (void)append;
	abort();
}

#ifdef WANT_NSLOOKUP
static int stay_blocking(int fd)
{
	(void)fd;
	return 0;
}

static int plain_open(int fd)
{
	return fd;
}

static char asked[256];
static int sent, failed;

static ssize_t test_sendto(int fd, const void *msg, size_t len, int flags,
			   const struct sockaddr *to, socklen_t tolen)
{
	const unsigned char *packet = msg;
	int expanded;

	(void)fd; (void)flags; (void)to; (void)tolen;
	expanded = dn_expand(packet, packet + len, packet + HFIXEDSZ, asked,
			     sizeof asked);
	assert(expanded > 0);
	sent++;
	return len;
}

/* Only a resolver set to use TCP connects, and main() switches that off. */
static int test_connect(int fd, const struct sockaddr *to, socklen_t tolen)
{
	(void)fd; (void)to; (void)tolen;
	fputs("the resolver tried to connect to a name server\n", stderr);
	abort();
}

static void on_failure(struct reslist *rptr)
{
	(void)rptr;
	failed++;
}

/* Look host up and let the query time out until it is given up.  The
 * first query is for host as it is, each later one for again. */
static void check(char *host, const char *again)
{
	int i;

	sent = failed = 0;
	do_nslookup(host, "nick", "user", "#channel", 0, on_failure, NULL);
	assert(sent == 1 && !strcmp(asked, host));
	for (i = 1; i < MAX_RETRIES; i++)
	{
		*asked = 0;
		now += _res.retrans;
		ar_timeout(now, NULL, 0, NULL);
		if (sent != i + 1 || strcmp(asked, again))
		{
			fprintf(stderr, "[%s] resend %d: %d sent, asked for [%s], not [%s]\n",
				host, i, sent, asked, again);
			exit(1);
		}
	}
	assert(!failed);
	now += _res.retrans;
	ar_timeout(now, NULL, 0, NULL);
	assert(failed == 1 && sent == MAX_RETRIES && !ar_first);
}

int main(void)
{
	static char domain[] = "example.test";
	char label[61], name[80], again[100], filler[100];
	char *no_host;
	int i, ret;

	functions[NEW_MALLOC] = (Function_ptr)n_malloc;
	functions[NEW_FREE] = (Function_ptr)n_free;
	functions[MALLOC_STRCPY] = (Function_ptr)n_malloc_strcpy;
	functions[SET_NON_BLOCKING] = (Function_ptr)stay_blocking;
	functions[NEW_OPEN] = (Function_ptr)plain_open;
	functions[M_STRDUP] = (Function_ptr)n_m_strdup;

	/* Settings of our own in place of resolv.conf, before ar_init() opens
	 * the socket: with RES_USEVC it would connect to the name server. */
	ret = res_init();
	assert(ret == 0);
	_res.options = RES_INIT | RES_RECURSE | RES_DEFNAMES | RES_DNSRCH;
	_res.retrans = 5;
	_res.nscount = 1;
	_res.dnsrch[0] = domain;
	_res.dnsrch[1] = NULL;
	ret = ar_init(ARES_INITLIST | ARES_INITSOCK);
	assert(ret >= 0);

	check("host", "host.example.test");
	/* A WHO reply can have an empty host.  On the heap, so that a read of
	 * the byte before it is reported. */
	no_host = strdup("");
	assert(no_host);
	check(no_host, "");
	free(no_host);

	/* The longest name kept, with a domain that does not fit after it. */
	memset(label, 'a', 60);
	label[60] = 0;
	snprintf(name, sizeof name, "%s.bcd", label);
	for (i = 0; i < 99; i++)
		filler[i] = i % 10 == 9 ? '.' : 'c';
	filler[99] = 0;
	strlcpy(again, name, sizeof again);
	strlcat(again, ".", sizeof again);
	strlcat(again, filler, sizeof again);
	_res.dnsrch[0] = filler;
	check(name, again);

	/* The same with the default domain, used without a search list. */
	_res.options &= ~RES_DNSRCH;
	strlcpy(ar_domainname, filler, sizeof ar_domainname);
	check(name, again);

	puts("repeated resolver queries: PASS");
	return 0;
}
#else
int main(void)
{
	puts("no resolver in this build: PASS");
	return 0;
}
#endif
