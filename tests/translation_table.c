/*
 * set_translation() on the shipped tables and on malformed ones: a row
 * too many, a short row, a value that is not a byte, too few rows.  Each
 * malformed table must be refused, nothing written past the loader's
 * buffer, and the table loaded before it left in place.  The rest of the
 * client is reached through the function table.
 */
#define TRANSLATION_PATH "."
#include "../source/translat.c"
#include <assert.h>

char *_modname_ = "test";
static Function_ptr test_functions[NUMBER_OF_GLOBAL_FUNCTIONS];
Function_ptr *global = test_functions;
static char said[BIG_BUFFER_SIZE];
static int cleared;

void say(const char *format, ...)
{
	va_list ap;

	va_start(ap, format);
	vsnprintf(said, sizeof said, format, ap);
	va_end(ap);
}

static char *test_upper(char *s)
{
	char *p;

	for (p = s; *p; p++)
		*p = toupper((unsigned char)*p);
	return s;
}

static char *test_malloc_strcpy(char **p, const char *s, const char *m,
				const char *f, int l)
{
	free(*p);
	*p = strdup(s);
	assert(*p);
	return *p;
}

static char *test_malloc_strcat(char **p, const char *s, const char *m,
				const char *f, int l)
{
	*p = realloc(*p, strlen(*p) + strlen(s) + 1);
	assert(*p);
	strcat(*p, s);
	return *p;
}

static void *test_new_free(void *p, const char *m, const char *f, int l)
{
	free(p);
	return NULL;
}

static FILE *test_uzfopen(char **name, char *path, int hook)
{
	FILE *fp = fopen(*name, "r");

	if (!fp)
	{
		free(*name);
		*name = NULL;
	}
	return fp;
}

static void test_set_string_var(enum VAR_TYPES var, char *value)
{
	assert(var == TRANSLATION_VAR && !value);
	cleared++;
}

/* The 512 values of a table file, read without the loader. */
static void parse(const char *name, unsigned char *expect)
{
	char buf[128], *p, *end;
	FILE *fp = fopen(name, "r");
	int n = 0;

	assert(fp);
	while (fgets(buf, sizeof buf, fp))
		for (p = buf; (p = strstr(p, "0x")); p = end)
		{
			unsigned long v = strtoul(p + 2, &end, 16);

			assert(end > p + 2 && v <= 255 && n < 512);
			expect[n++] = v;
		}
	fclose(fp);
	assert(n == 512);
}

static int matches(const unsigned char *expect)
{
	return translation == 1 &&
		!memcmp(transToClient, expect, 256) &&
		!memcmp(transFromClient, expect + 256, 256);
}

static void load_table(const char *name)
{
	char tablename[64];

	snprintf(tablename, sizeof tablename, "%s", name);
	*said = 0;
	cleared = 0;
	set_translation(NULL, tablename, 0);
}

/*
 * A table in the shipped layout, from good[]: rows rows of eight values,
 * row "shortrow" with seven, row "widerow" with 0x100 as its last value.
 */
static unsigned char good[512];

static void write_table(const char *name, int rows, int shortrow, int widerow)
{
	FILE *fp = fopen(name, "w");
	int r, j;

	assert(fp);
	for (r = 0; r < rows; r++)
	{
		for (j = 0; j < (r == shortrow ? 7 : 8); j++)
		{
			if (r == widerow && j == 7)
				fputs("0x100", fp);
			else
				fprintf(fp, "0x%02x", good[(r * 8 + j) % 512]);
			fputs(j < 7 ? "," : ",\n", fp);
		}
	}
	assert(!fclose(fp));
}

static void refused(const char *name)
{
	load_table(name);
	assert(strstr(said, "Error loading translation table"));
	assert(cleared == 1);
	assert(matches(good));
}

int main(int argc, char **argv)
{
	unsigned char expect[512];
	int i;

	assert(argc > 2);
	global[UPPER] = (Function_ptr)test_upper;
	global[MALLOC_STRCPY] = (Function_ptr)test_malloc_strcpy;
	global[MALLOC_STRCAT] = (Function_ptr)test_malloc_strcat;
	global[NEW_FREE] = (Function_ptr)test_new_free;
	global[UZFOPEN] = (Function_ptr)test_uzfopen;
	global[SET_STRING_VAR] = (Function_ptr)test_set_string_var;
	assert(!chdir(argv[1]));

	/* Every table in the tree loads, value for value. */
	for (i = 2; i < argc; i++)
	{
		parse(argv[i], expect);
		load_table(argv[i]);
		assert(!*said && !cleared);
		assert(matches(expect));
	}
	printf("%d shipped translation tables load: PASS\n", argc - 2);

	for (i = 0; i < 256; i++)
	{
		good[i] = 255 - i;
		good[256 + i] = (i * 7 + 3) & 255;
	}
	write_table("GOOD", 64, -1, -1);
	load_table("good");
	assert(!*said && !cleared);
	assert(matches(good));

	write_table("SHORT", 64, 20, -1);
	refused("short");
	write_table("WIDE", 64, -1, 40);
	refused("wide");
	write_table("FEW", 63, -1, -1);
	refused("few");
	write_table("LONG", 80, -1, -1);
	refused("long");

	puts("malformed translation tables refused, old table kept: PASS");
	return 0;
}
