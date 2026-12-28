/* The resolver helpers of network.c under the sanitizers.  Only numeric
 * addresses are looked up, so nothing is sent to a name server. */
#undef NDEBUG
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>

/* network.c is compiled against these, so that a result no real resolver
 * gives (an address too large for the caller) can be handed to it and the
 * release of every result can be counted. */
static int test_getaddrinfo(const char *, const char *, const struct addrinfo *,
			    struct addrinfo **);
static void test_freeaddrinfo(struct addrinfo *);
#define getaddrinfo test_getaddrinfo
#define freeaddrinfo test_freeaddrinfo
#include "../source/network.c"
#undef getaddrinfo
#undef freeaddrinfo
#include <assert.h>

char hostname[NAME_LEN + 1];
char username[NAME_LEN + 1];
char empty_string[] = "";
int use_socks;
static Function_ptr functions[1000];
Function_ptr *global = functions;

static struct addrinfo oversized;
static char oversized_address[sizeof(struct sockaddr_foobar) + 8];
static int given, released;

static int test_getaddrinfo(const char *node, const char *service,
			    const struct addrinfo *hints, struct addrinfo **res)
{
	int rc;

	if (node && !strcmp(node, "oversized.test"))
	{
		memset(&oversized, 0, sizeof oversized);
		oversized.ai_family = AF_UNSPEC;
		oversized.ai_addrlen = sizeof oversized_address;
		oversized.ai_addr = (struct sockaddr *)oversized_address;
		*res = &oversized;
		given++;
		return 0;
	}
	if (!(rc = getaddrinfo(node, service, hints, res)))
		given++;
	return rc;
}

static void test_freeaddrinfo(struct addrinfo *res)
{
	released++;
	if (res != &oversized)
		freeaddrinfo(res);
}

int main(void)
{
	struct sockaddr_foobar *sf, buffer;
	char *nothing = malloc(1), *result;
	int rc;

	functions[IP_TO_HOST] = (Function_ptr)BX_ip_to_host;
	functions[HOST_TO_IP] = (Function_ptr)BX_host_to_ip;

	/* An IPv4 result is smaller than struct sockaddr_foobar in an IPv6
	 * build; the copy must not read past it. */
	sf = BX_lookup_host("127.0.0.1");
	assert(sf && sf->sf_family == AF_INET);
	assert(sf->sf_addr.s_addr == htonl(INADDR_LOOPBACK));
#ifdef IPV6
	sf = BX_lookup_host("::1");
	assert(sf && sf->sf_family == AF_INET6);
	assert(IN6_IS_ADDR_LOOPBACK(&sf->sf_addr6));
	/* A shorter result does not keep the tail of the one before it. */
	sf = BX_lookup_host("127.0.0.1");
	assert(sf && sf->sf_family == AF_INET && sf->sins.sin6.sin6_scope_id == 0);
	assert(sf->sf_addr6.s6_addr[15] == 0);
#endif
	memset(&buffer, 0, sizeof buffer);
	rc = lame_resolv("127.0.0.1", &buffer);
	assert(rc == 0 && buffer.sf_family == AF_INET);
	assert(buffer.sf_addr.s_addr == htonl(INADDR_LOOPBACK));

	/* The last character of an empty string is not there to look at. */
	assert(nothing);
	*nothing = 0;
	result = BX_one_to_another(nothing);
	assert(result && !*result);
	free(nothing);

#ifdef IPV6
	/* A result that does not fit is refused and still released; so far
	 * every result handed out has been. */
	assert(given == released);
	rc = lame_resolv("oversized.test", &buffer);
	assert(rc == -1);
	sf = BX_lookup_host("oversized.test");
	assert(sf == NULL);
	assert(given == released);
#endif

	puts("resolver helpers stay inside their buffers: PASS");
	return 0;
}
