/*
 * read_file(), which loads the /BHELP and $help() files, on files with
 * no topic: empty, comments or blank lines only, text before any topic.
 * The index then has no entries and no array, and qsort() must not be
 * passed that null array; run with UBSan, such a call is reported.  A
 * file with topics must still load sorted by title, also after an
 * empty one, and an empty file after a full one must empty the index.
 * The production functions are reached by including chelp.c, linked
 * with the production ircaux.o; the rest of the client is reached
 * through the function table.  Results are checked with CHECK(), not
 * assert(), so that a build with NDEBUG still checks them.
 */
#include "../source/chelp.c"

#define CHECK(x) do { \
	if (!(x)) \
	{ \
		fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #x); \
		exit(1); \
	} \
} while (0)

void *n_malloc(size_t, const char *, const char *, const int);
void *n_free(void *, const char *, const char *, const int);
void *n_realloc(void *, size_t, const char *, const char *, const int);

char *_modname_ = "test";
static Function_ptr test_functions[NUMBER_OF_GLOBAL_FUNCTIONS];
Function_ptr *global = test_functions;
char empty_string[] = "", space[] = " ";
void putlog(int type, const char *chname, const char *format, ...) { abort(); }
void term_reset(void) { abort(); }

static const char *path;

/* Write contents to the help file and load it into index helpfunc. */
static void load_help(const char *contents, int helpfunc)
{
	FILE *fp;
	size_t len = strlen(contents), written;
	int status;

	fp = fopen(path, "w");
	CHECK(fp);
	written = fwrite(contents, 1, len, fp);
	CHECK(written == len);
	status = fclose(fp);
	CHECK(!status);
	fp = fopen(path, "r");
	CHECK(fp);
	status = read_file(fp, helpfunc);
	CHECK(!status);
	fclose(fp);
}

static void check_empty(struct chelp_index *index)
{
	CHECK(index->size == 0);
	CHECK(!index->entries);
}

static void check_full(struct chelp_index *index)
{
	CHECK(index->size == 3);
	CHECK(!strcmp(index->entries[0].title, "alpha"));
	CHECK(!strcmp(index->entries[0].contents[0], " alpha one"));
	CHECK(!strcmp(index->entries[0].contents[1], " alpha two"));
	CHECK(!index->entries[0].contents[2]);
	CHECK(!index->entries[0].relates);
	CHECK(!strcmp(index->entries[1].title, "Middle"));
	CHECK(!index->entries[1].contents[0]);
	CHECK(!strcmp(index->entries[2].title, "zeta"));
	CHECK(!strcmp(index->entries[2].contents[0], " zeta text"));
	CHECK(!index->entries[2].contents[1]);
	CHECK(!strcmp(index->entries[2].relates, " see alpha"));
}

int main(int argc, char **argv)
{
	static const char *no_topic[] = {
		"", "\n\n\n", "# comment\n#another\n", " text before a topic\n",
		"# comment\n\n text\n-RELATED nothing\n", NULL
	};
	static const char full[] = "# topics out of order\n"
		"zeta\n zeta text\n-RELATED see alpha\n"
		"alpha\n alpha one\n alpha two\n"
		"\n"
		"Middle\n";
	int i, helpfunc;

	CHECK(argc == 2);
	path = argv[1];
	global[NEW_MALLOC] = (Function_ptr)n_malloc;
	global[NEW_FREE] = (Function_ptr)n_free;
	global[NEW_REALLOC] = (Function_ptr)n_realloc;
	global[M_STRDUP] = (Function_ptr)n_m_strdup;
	global[MY_STRICMP] = (Function_ptr)BX_my_stricmp;
	global[MY_STRNICMP] = (Function_ptr)BX_my_strnicmp;

	/* /BHELP's index (0) and $help()'s (1). */
	for (helpfunc = 0; helpfunc <= 1; helpfunc++)
	{
		struct chelp_index *index = helpfunc ? &script_help : &bitchx_help;

		/* Never loaded before. */
		load_help(no_topic[0], helpfunc);
		check_empty(index);
		for (i = 0; no_topic[i]; i++)
		{
			load_help(no_topic[i], helpfunc);
			check_empty(index);
		}
		load_help(full, helpfunc);
		check_full(index);
		/* A file without topics after one with them. */
		load_help(no_topic[2], helpfunc);
		check_empty(index);
		load_help(full, helpfunc);
		check_full(index);
	}

	puts("chelp_index: help files with and without topics: PASS");
	return 0;
}
