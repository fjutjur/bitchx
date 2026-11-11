/* The resolver helpers of network.c under the sanitizers.  Only numeric
 * addresses are looked up, so nothing is sent to a name server. */
#include "../source/network.c"
#include <assert.h>

char hostname[NAME_LEN + 1];
char username[NAME_LEN + 1];
char empty_string[] = "";
int use_socks;
static Function_ptr functions[1000];
Function_ptr *global = functions;

int main(void)
{
	struct sockaddr_foobar *sf, buffer;
	char *nothing = malloc(1);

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
	assert(lame_resolv("127.0.0.1", &buffer) == 0 && buffer.sf_family == AF_INET);
	assert(buffer.sf_addr.s_addr == htonl(INADDR_LOOPBACK));

	/* The last character of an empty string is not there to look at. */
	assert(nothing);
	*nothing = 0;
	assert(*BX_one_to_another(nothing) == 0);
	free(nothing);

	puts("resolver helpers stay inside their buffers: PASS");
	return 0;
}
