/*
 * show_help() on help lines that start with a NUL byte.  fgets() returns
 * such a line with length 0; nothing before the line buffer may be read
 * or written.  The production function is static, so help.c is included
 * here; the rest of the client is reached through the function table.
 */
#undef NDEBUG
#include "../source/help.c"
#include <assert.h>

char *_modname_ = "test";
static Function_ptr test_functions[NUMBER_OF_GLOBAL_FUNCTIONS];
Function_ptr *global = test_functions;
unsigned long who_level;
Window *target_window, *current_window;
static Window test_window;
static int pager;
static char shown[16][BIG_BUFFER_SIZE * 3 + 1];
static int count;

static int test_get_int_var(enum VAR_TYPES var)
{
	assert(var == HELP_PAGER_VAR);
	return pager;
}

static int test_do_hook(int which, char *format, ...)
{
	return 1;
}

static void test_add_to_screen(char *text)
{
	assert(count < 16);
	snprintf(shown[count++], sizeof shown[0], "%s", text);
}

static void show(const char *path, int rows)
{
	pager = rows > 0;
	test_window.display_size = rows;
	count = 0;
	help_fp = fopen(path, "r");
	assert(help_fp);
	while (show_help(&test_window, "nultest"))
		assert(pager);
	assert(!help_fp);
}

int main(int argc, char **argv)
{
	static const char contents[] = "nultest first\n\0hidden\n\0\n\0"
		"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
		"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
		"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
		"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
		"\nnultest last\n\0";
	FILE *fp;
	int i, rows;

	assert(argc == 2);
	global[GET_INT_VAR] = (Function_ptr)test_get_int_var;
	global[HOOK] = (Function_ptr)test_do_hook;
	global[ADD_TO_SCREEN] = (Function_ptr)test_add_to_screen;
	fp = fopen(argv[1], "w");
	assert(fp);
	i = fwrite(contents, 1, sizeof contents - 1, fp);
	assert(i == sizeof contents - 1);
	i = fclose(fp);
	assert(!i);

	/* Without the pager, and with pages of one, two and three lines. */
	for (rows = 0; rows <= 3; rows++)
	{
		show(argv[1], rows);
		/*
		 * fgets() reads at most 254 bytes: the long line comes in two
		 * pieces, of which the first starts with the NUL.
		 */
		assert(count == 7);
		assert(!strcmp(shown[0], "nultest first"));
		for (i = 1; i <= 3; i++)
			assert(!*shown[i]);
		assert(!strcmp(shown[4], "xxx"));
		assert(!strcmp(shown[5], "nultest last"));
		assert(!*shown[6]);
	}
	puts("show_help with NUL-leading lines: PASS");
	return 0;
}
