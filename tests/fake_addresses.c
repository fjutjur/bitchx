/* Make the name "fallback.test" resolve to ::1 and then 127.0.0.1, whatever
 * the host's resolver is set up to do.  Linked into a fixture or preloaded
 * into a loopback client test; every other name is resolved as usual. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <netdb.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>

int getaddrinfo(const char *node, const char *service,
		const struct addrinfo *hints, struct addrinfo **res)
{
	int (*real)(const char *, const char *, const struct addrinfo *,
		    struct addrinfo **) = dlsym(RTLD_NEXT, "getaddrinfo");
	struct addrinfo numeric, *first, *second, *last;
	int family = hints ? hints->ai_family : AF_UNSPEC;

	if (!node || strcmp(node, "fallback.test"))
		return real(node, service, hints, res);
	memset(&numeric, 0, sizeof numeric);
	numeric.ai_flags = AI_NUMERICHOST;
	numeric.ai_socktype = hints && hints->ai_socktype ? hints->ai_socktype : SOCK_STREAM;
	if (family == AF_INET6)
		return real("::1", service, &numeric, res);
	if (family == AF_INET)
		return real("127.0.0.1", service, &numeric, res);
	if (real("::1", service, &numeric, &first))
		return EAI_FAIL;
	if (real("127.0.0.1", service, &numeric, &second))
	{
		freeaddrinfo(first);
		return EAI_FAIL;
	}
	for (last = first; last->ai_next; last = last->ai_next)
		;
	last->ai_next = second;
	*res = first;
	return 0;
}
