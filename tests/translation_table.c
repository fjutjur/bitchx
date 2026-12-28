/*
 * set_translation() on the shipped tables, on good ones in other layouts
 * (no final newline, CR LF, text after the eighth value, a final row of
 * 79 bytes) and on malformed ones: no rows, too few, one too many, a
 * short row, a value that is not a byte, signed, or too large for
 * unsigned long, and an overlong line.  Each malformed table must be
 * refused, nothing written past the loader's buffer, and the table loaded
 * before it left in place, with its name put back in the setting; with no
 * table loaded the setting is emptied.  A name with a "/" or "\", and "",
 * "." and "..", must be refused before anything is opened, so that a table
 * outside the directory is not loaded.  The rest of the client is reached
 * through the function table.
 */
/* The checks are the test and must not be compiled out. */
#undef NDEBUG
#define TRANSLATION_PATH "."
#include "../source/translat.c"
#include <assert.h>
#include <sys/stat.h>

char *_modname_ = "test";
static Function_ptr test_functions[NUMBER_OF_GLOBAL_FUNCTIONS];
Function_ptr *global = test_functions;
static char said[BIG_BUFFER_SIZE];
static char setting[64];	/* $TRANSLATION, empty when it has no value. */
static int restored, opened;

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

	opened++;
	if (!fp)
	{
		free(*name);
		*name = NULL;
	}
	return fp;
}

static void test_set_string_var(enum VAR_TYPES var, char *value)
{
	assert(var == TRANSLATION_VAR);
	snprintf(setting, sizeof setting, "%s", value ? value : "");
	restored++;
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

/* As /SET does: the variable's own string is passed, and folded in place. */
static void load_table(const char *name)
{
	snprintf(setting, sizeof setting, "%s", name ? name : "");
	*said = 0;
	restored = opened = 0;
	set_translation(NULL, name ? setting : NULL, 0);
}

static unsigned char good[512];
static char active[64];		/* The name good[] was last loaded by. */
static char row[BIG_BUFFER_SIZE + 64];

/* The first n values of row r of good[], in the shipped layout. */
static char *good_row(int r, int n)
{
	int j;

	*row = 0;
	for (j = 0; j < n; j++)
		sprintf(row + strlen(row), "0x%02x,", good[(r * 8 + j) % 512]);
	return row;
}

/*
 * rows rows of good[], one per line, the last followed by "end".  The
 * last row is replaced by "line" when that is given, so that a malformed
 * table differs from a good one in that row only.
 */
static void write_table(const char *name, int rows, const char *line,
			const char *end)
{
	FILE *fp = fopen(name, "w");
	static char bad[sizeof row];
	int r, closed;

	assert(fp);
	if (line)
		snprintf(bad, sizeof bad, "%s", line);
	for (r = 0; r < rows; r++)
	{
		fputs(r == rows - 1 && line ? bad : good_row(r, 8), fp);
		fputs(r < rows - 1 ? "\n" : end, fp);
	}
	closed = fclose(fp);
	assert(closed == 0);
}

static void loaded(const char *name)
{
	load_table(name);
	assert(!*said && !restored);
	assert(matches(good));
	snprintf(active, sizeof active, "%s", setting);
}

static void refused(const char *name)
{
	load_table(name);
	assert(strstr(said, "Error loading translation table"));
	assert(restored == 1 && !strcmp(setting, active));
	assert(matches(good));
}

/* A name that is not a file in the table directory. */
static void invalid(const char *name)
{
	load_table(name);
	assert(matches(good));
	assert(!opened);
	assert(strstr(said, "Invalid translation table name"));
	assert(restored == 1 && !strcmp(setting, active));
}

/* A plain name with no file. */
static void missing(const char *name)
{
	load_table(name);
	assert(matches(good));
	assert(opened == 1);
	assert(strstr(said, "Cannot open character table definition"));
	assert(restored == 1 && !strcmp(setting, active));
}

/* With no table in use, every kind of failure empties the setting. */
static void failures_when_off(void)
{
	static const struct { const char *name, *message; } failures[] = {
		{ "../decoy", "Invalid translation table name" },
		{ "nosuch", "Cannot open character table definition" },
		{ "few", "Error loading translation table" },
	};
	size_t i;

	for (i = 0; i < sizeof failures / sizeof *failures; i++)
	{
		load_table(failures[i].name);
		assert(strstr(said, failures[i].message) && !translation);
		assert(restored == 1 && !*setting);
	}
}

/* The last row with its last value replaced by "value". */
static char *last_value(const char *value)
{
	good_row(63, 7);
	strcat(row, value);
	return row;
}

int main(int argc, char **argv)
{
	unsigned char expect[512];
	int i, status;

	assert(argc > 2);
	global[UPPER] = (Function_ptr)test_upper;
	global[MALLOC_STRCPY] = (Function_ptr)test_malloc_strcpy;
	global[MALLOC_STRCAT] = (Function_ptr)test_malloc_strcat;
	global[NEW_FREE] = (Function_ptr)test_new_free;
	global[UZFOPEN] = (Function_ptr)test_uzfopen;
	global[SET_STRING_VAR] = (Function_ptr)test_set_string_var;
	status = chdir(argv[1]);
	assert(status == 0);

	/* Every table in the tree loads, value for value. */
	for (i = 2; i < argc; i++)
	{
		parse(argv[i], expect);
		load_table(argv[i]);
		assert(!*said && !restored);
		assert(matches(expect));
	}
	printf("%d shipped translation tables load: PASS\n", argc - 2);

	for (i = 0; i < 256; i++)
	{
		good[i] = 255 - i;
		good[256 + i] = (i * 7 + 3) & 255;
	}
	write_table("GOOD", 64, NULL, "\n");
	loaded("good");
	/* No newline at the end, CR LF, text after the eighth value. */
	write_table("NOEOL", 64, NULL, "");
	loaded("noeol");
	write_table("CRLF", 64, strcat(good_row(63, 8), "\r"), "\n");
	loaded("crlf");
	write_table("COMMENT", 64, strcat(good_row(63, 8), " comment"), "\n");
	loaded("comment");
	/* A final row of 79 bytes and no newline, as master loaded it. */
	*row = 0;
	for (i = 0; i < 8; i++)
		sprintf(row + strlen(row), "0x%07x%s", good[63 * 8 + i],
		    i < 7 ? "," : "");
	assert(strlen(row) == 79);
	write_table("ROW79", 64, row, "");
	loaded("row79");

	write_table("EMPTY", 0, NULL, "");
	refused("empty");
	write_table("FEW", 63, NULL, "\n");
	refused("few");
	write_table("LONG", 65, NULL, "\n");
	refused("long");
	write_table("SHORT", 64, good_row(63, 7), "\n");
	refused("short");
	write_table("WIDE", 64, last_value("0x100"), "\n");
	refused("wide");
	/* scanf() made 0 and 1 of these, and accepted a signed byte. */
	write_table("HUGE", 64, last_value("0x100000000"), "\n");
	refused("huge");
	write_table("NEGATIVE", 64, last_value("0x-ffffffff"), "\n");
	refused("negative");
	write_table("MINUS", 64, last_value("0x-0"), "\n");
	refused("minus");
	write_table("PLUS", 64, last_value("0x+01"), "\n");
	refused("plus");
	/* Too large for unsigned long. */
	write_table("OVERFLOW", 64, last_value("0x100000000000000000"), "\n");
	refused("overflow");
	/* A valid row padded past what the loader reads at a time. */
	good_row(63, 8);
	memset(row + strlen(row), ' ', BIG_BUFFER_SIZE);
	row[BIG_BUFFER_SIZE + 40] = 0;
	write_table("LONGLINE", 64, row, "\n");
	refused("longline");

	puts("malformed translation tables refused, old table kept: PASS");

	/*
	 * Readable, well-formed tables other than the loaded one, outside
	 * the table directory ("." here), in a directory below it and in
	 * it, reached by names that contain a "/".  The current directory
	 * is a temporary one made for the run.  Here "\" is not a
	 * separator, so the names with one are files of that name in the
	 * directory; on Cygwin they would reach the same decoys as "/".
	 */
	for (i = 0; i < 512; i++)
		good[i] ^= 0x5a;
	write_table("../DECOY", 64, NULL, "\n");
	status = mkdir("SUB", 0700);
	assert(status == 0);
	write_table("SUB/DECOY", 64, NULL, "\n");
	write_table("DECOY", 64, NULL, "\n");
	write_table("..\\DECOY", 64, NULL, "\n");
	write_table("SUB\\DECOY", 64, NULL, "\n");
	write_table("./\\DECOY", 64, NULL, "\n");
	for (i = 0; i < 512; i++)
		good[i] ^= 0x5a;
	loaded("good");
	invalid("../decoy");
	invalid("sub/../../decoy");
	invalid("sub/decoy");
	invalid("/decoy");
	invalid("decoy/");
	invalid("..\\decoy");
	invalid("sub\\decoy");
	invalid("\\decoy");
	invalid("..");
	invalid(".");
	invalid("");
	/* Names with dots that are not "." or ".." are still file names. */
	write_table("..DOTS.", 64, NULL, "\n");
	loaded("..dots.");
	missing("nosuch");
	puts("table names with a \"/\" or \"\\\", \"\", \".\" or \"..\" refused: PASS");

	/* A table that was in use before must not be named again. */
	load_table(NULL);
	assert(!*said && !restored && !translation);
	failures_when_off();
	loaded("good");
	load_table("latin_1");
	assert(!*said && !restored && !translation);
	assert(!strcmp(setting, "LATIN_1"));
	failures_when_off();
	loaded("good");
	invalid("../decoy");
	missing("nosuch");
	refused("few");
	puts("setting names the table in use after a failure: PASS");
	return 0;
}
