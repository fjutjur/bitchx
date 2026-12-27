/*
 * ltoa() over the whole range of long.  Links the production ircaux.o; run
 * with UBSan, the negation of LONG_MIN is reported.
 */
#undef NDEBUG
#include "irc.h"
#include "module.h"
#include <assert.h>
#include <limits.h>

char *BX_my_ltoa(long);

/* ircaux.c reaches the rest of the client through this table. */
static Function_ptr test_functions[NUMBER_OF_GLOBAL_FUNCTIONS];
Function_ptr *global = test_functions;

int main(void)
{
	static const long values[] = { 0, 1, -1, 9, -10, INT_MIN, INT_MAX,
		LONG_MAX, LONG_MIN + 1, LONG_MIN };
	char want[32], *got;
	int i;

	for (i = 0; i < (int)(sizeof values / sizeof values[0]); i++)
	{
		snprintf(want, sizeof want, "%ld", values[i]);
		got = BX_my_ltoa(values[i]);
		assert(!strcmp(got, want));
	}
	puts("ltoa from LONG_MIN to LONG_MAX: PASS");
	return 0;
}
