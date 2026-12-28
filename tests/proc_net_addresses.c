/* add_addrs_proc_net() of commands.c against a made-up /proc/net/if_inet6.
 * Built with --wrap=fopen: the one path it opens is replaced by the file
 * named in BX_TEST_IF_INET6. */
#undef NDEBUG
#include "irc.h"
#include "struct.h"
#include "module.h"
#include <assert.h>

extern void add_addrs_proc_net(Virtuals **, int);
extern FILE *__real_fopen(const char *, const char *);

static Function_ptr functions[1000];
Function_ptr *global = functions;
char *_modname_;

FILE *__wrap_fopen(const char *path, const char *mode)
{
	if (!strcmp(path, "/proc/net/if_inet6"))
		path = getenv("BX_TEST_IF_INET6");
	return __real_fopen(path, mode);
}

static void *test_malloc(size_t size, const char *module, const char *file, int line)
{
	(void)module; (void)file; (void)line;
	return calloc(1, size);
}

static char *test_strdup(const char *text, const char *module, const char *file, const int line)
{
	(void)module; (void)file; (void)line;
	return strdup(text);
}

static void test_add_to_list(List **list, List *item)
{
	item->next = *list;
	*list = item;
}

int main(void)
{
	Virtuals *list = NULL;

	functions[NEW_MALLOC] = (Function_ptr)test_malloc;
	functions[M_STRDUP] = (Function_ptr)test_strdup;
	functions[ADD_TO_LIST] = (Function_ptr)test_add_to_list;

	/* The file holds a global address, a link-local one (not listed) and
	 * a line that is no address.  No name lookup: norev is set. */
	add_addrs_proc_net(&list, 1);
	assert(list && !list->next);
	assert(!strcmp(list->address, "2001:db8::1"));
	assert(!strcmp(list->hostname, "2001:db8::1"));
	puts("addresses from /proc/net/if_inet6 are parsed: PASS");
	return 0;
}
