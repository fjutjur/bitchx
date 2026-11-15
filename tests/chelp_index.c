/*
 * read_file(), which loads the /BHELP and $help() files, on files with
 * no topic: empty, comments or blank lines only, text before any topic.
 * The index then has no entries and no array, and qsort() must not be
 * passed that null array; run with UBSan, such a call is reported.  A
 * file with topics must still load sorted by title, also after an
 * empty one, and an empty file after a full one must empty the index.
 *
 * A script can point the reader at any file, so the lines themselves are
 * hostile too: a line that starts with a NUL byte must not make the
 * reader look before its buffer; CRLF line ends must not leave a CR in
 * titles or make topics of blank lines; a line is a -RELATED directive
 * only if all eight characters match, a shorter prefix such as -RELATE
 * is a topic, and nothing is copied from past the end of the line; a
 * second -RELATED for a topic replaces the first without leaking it; a
 * line longer than the buffer is cut at the buffer's size and its rest
 * skipped, so that the rest of a comment or body line does not become a
 * topic; a read error keeps the index from the last complete read and
 * frees the partial one.
 * Every allocation the reader makes is counted, and freeing the indexes
 * must bring the count back to zero.  The shipped data/BitchX.help must
 * give the numbers of topics, body lines and bytes that the script
 * counts with awk, sorted by title.
 *
 * The production functions are reached by including chelp.c, linked
 * with the production ircaux.o; the rest of the client is reached
 * through the function table.  Results are checked with CHECK(), not
 * assert(), so that a build with NDEBUG still checks them.
 */
#include "../source/chelp.c"

#include <fcntl.h>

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

/* Blocks allocated through the function table and not yet freed. */
static long live;

/*
 * When fail_fp is set, the m_strdup() of the title fail_title replaces
 * the descriptor under fail_fp with the write-only fail_fd, so that the
 * reader's next read() of the file fails.
 */
static FILE *fail_fp;
static const char *fail_title;
static int fail_fd = -1;

static void *count_malloc(size_t size, const char *module, const char *file, const int line)
{
	live++;
	return n_malloc(size, module, file, line);
}

static void *count_free(void *ptr, const char *module, const char *file, const int line)
{
	if (ptr)
		live--;
	return n_free(ptr, module, file, line);
}

static void *count_realloc(void *ptr, size_t size, const char *module, const char *file, const int line)
{
	if (!ptr && size)
		live++;
	else if (ptr && !size)
		live--;
	return n_realloc(ptr, size, module, file, line);
}

static char *count_m_strdup(const char *str, const char *module, const char *file, const int line)
{
	int status;

	if (fail_fp && !strcmp(str, fail_title))
	{
		status = dup2(fail_fd, fileno(fail_fp));
		CHECK(status != -1);
	}
	live++;
	return n_m_strdup(str, module, file, line);
}

static char *count_malloc_strcpy(char **ptr, const char *src, const char *module, const char *file, const int line)
{
	int had = *ptr != NULL;
	char *ret;

	ret = n_malloc_strcpy(ptr, src, module, file, line);
	live += (*ptr != NULL) - had;
	return ret;
}

/* Write len bytes of contents to the help file. */
static void write_help(const char *contents, size_t len)
{
	FILE *fp;
	size_t written;
	int status;

	fp = fopen(path, "w");
	CHECK(fp);
	written = fwrite(contents, 1, len, fp);
	CHECK(written == len);
	status = fclose(fp);
	CHECK(!status);
}

/* Write len bytes of contents to the help file and load it. */
static void load_bytes(const char *contents, size_t len, int helpfunc)
{
	FILE *fp;
	int status;

	write_help(contents, len);
	fp = fopen(path, "r");
	CHECK(fp);
	status = read_file(fp, helpfunc);
	CHECK(!status);
	fclose(fp);
}

/* Write contents to the help file and load it into index helpfunc. */
static void load_help(const char *contents, int helpfunc)
{
	load_bytes(contents, strlen(contents), helpfunc);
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

/* Entry i has this title, these body lines (NULL-ended) and relates. */
static void check_topic(struct chelp_index *index, int i, const char *title,
			const char *const *contents, const char *relates)
{
	struct chelp_entry *entry;
	int j;

	CHECK(i < index->size);
	entry = &index->entries[i];
	CHECK(!strcmp(entry->title, title));
	for (j = 0; contents[j]; j++)
	{
		CHECK(entry->contents[j]);
		CHECK(!strcmp(entry->contents[j], contents[j]));
	}
	CHECK(!entry->contents[j]);
	if (relates)
	{
		CHECK(entry->relates);
		CHECK(!strcmp(entry->relates, relates));
	}
	else
		CHECK(!entry->relates);
}

/* Free both indexes: nothing the reader allocated may be left. */
static void check_released(void)
{
	free_index(&bitchx_help);
	free_index(&script_help);
	CHECK(live == 0);
}

/* NUL bytes at the start of lines and CRLF line ends. */
static void check_line_ends(struct chelp_index *index, int helpfunc)
{
	static const char nul_lines[] = "\0leading NUL\nalpha\n one\n\0\n two\n\0";
	static const char crlf[] = "alpha\r\n one\r\n\r\n#comment\r\n"
		"beta\r\n two\r\n-RELATED see\r\n\r\ngamma\r";
	static const char *const one_two[] = { " one", " two", NULL };
	static const char *const one[] = { " one", NULL };
	static const char *const two[] = { " two", NULL };
	static const char *const none[] = { NULL };

	load_bytes(nul_lines, sizeof nul_lines - 1, helpfunc);
	CHECK(index->size == 1);
	check_topic(index, 0, "alpha", one_two, NULL);

	load_help(crlf, helpfunc);
	CHECK(index->size == 3);
	check_topic(index, 0, "alpha", one, NULL);
	check_topic(index, 1, "beta", two, " see");
	check_topic(index, 2, "gamma", none, NULL);
}

/* -RELATED: all eight characters, nothing from past the line, no leak. */
static void check_related(struct chelp_index *index, int helpfunc)
{
	static const char *const stale[] = { " stale bytes for the next line", NULL };
	static const char *const none[] = { NULL };

	/* The buffer still holds the longer line before it. */
	load_help("alpha\n stale bytes for the next line\n-RELATE", helpfunc);
	CHECK(index->size == 2);
	check_topic(index, 0, "-RELATE", none, NULL);
	check_topic(index, 1, "alpha", stale, NULL);

	load_help("alpha\n-related see\n-RELATEs x\n", helpfunc);
	CHECK(index->size == 2);
	check_topic(index, 0, "-RELATEs x", none, NULL);
	check_topic(index, 1, "alpha", none, " see");

	load_help("alpha\n-RELATED one\n-RELATED the second, longer\n-RELATED\n"
		"beta\n-RELATED short\n-RELATED and then a longer one\n", helpfunc);
	CHECK(index->size == 2);
	check_topic(index, 0, "alpha", none, "");
	check_topic(index, 1, "beta", none, " and then a longer one");
	check_released();
}

/* A string of lead, n times c and tail, from malloc(). */
static char *repeat(const char *lead, int c, size_t n, const char *tail)
{
	size_t llen = strlen(lead), tlen = strlen(tail);
	char *s;

	s = malloc(llen + n + tlen + 1);
	CHECK(s);
	memcpy(s, lead, llen);
	memset(s + llen, c, n);
	memcpy(s + llen + n, tail, tlen + 1);
	return s;
}

/* Lines longer than the buffer of BIG_BUFFER_SIZE bytes and a NUL. */
static void check_long_lines(struct chelp_index *index, int helpfunc)
{
	char *file, *long_body, *comment, *fits, *just_over, *long_title, *last;
	char *body_cut, *just_over_cut, *title_cut, *last_cut;
	const char *alpha[5], *title[3];
	size_t len;

	long_body = repeat(" ", 'a', BIG_BUFFER_SIZE - 1, "bogus\n");
	comment = repeat("#", 'x', BIG_BUFFER_SIZE - 1, "fake\n");
	fits = repeat(" ", 'b', BIG_BUFFER_SIZE - 2, "\n");
	just_over = repeat(" ", 'c', BIG_BUFFER_SIZE - 1, "\n");
	long_title = repeat("t", 'e', BIG_BUFFER_SIZE, " tail\n");
	last = repeat(" ", 'f', BIG_BUFFER_SIZE + 100, "");

	body_cut = repeat(" ", 'a', BIG_BUFFER_SIZE - 1, "");
	just_over_cut = repeat(" ", 'c', BIG_BUFFER_SIZE - 1, "");
	title_cut = repeat("t", 'e', BIG_BUFFER_SIZE - 1, "");
	last_cut = repeat(" ", 'f', BIG_BUFFER_SIZE - 1, "");

	len = strlen(long_body) + strlen(comment) + strlen(fits) +
		strlen(just_over) + strlen(long_title) + strlen(last) + 100;
	file = malloc(len);
	CHECK(file);
	snprintf(file, len, "alpha\n%s%s%s%s next\n%s after\n%s",
		long_body, comment, fits, just_over, long_title, last);

	/* The line that fits is the body line without its LF. */
	fits[strlen(fits) - 1] = '\0';
	alpha[0] = body_cut;
	alpha[1] = fits;
	alpha[2] = just_over_cut;
	alpha[3] = " next";
	alpha[4] = NULL;
	title[0] = " after";
	title[1] = last_cut;
	title[2] = NULL;

	load_help(file, helpfunc);
	CHECK(index->size == 2);
	check_topic(index, 0, "alpha", alpha, NULL);
	CHECK(strlen(title_cut) == BIG_BUFFER_SIZE);
	check_topic(index, 1, title_cut, title, NULL);

	free(file);
	free(long_body);
	free(comment);
	free(fits);
	free(just_over);
	free(long_title);
	free(last);
	free(body_cut);
	free(just_over_cut);
	free(title_cut);
	free(last_cut);
}

/* A read error, at once or after part of the file, keeps the index. */
static void check_read_error(struct chelp_index *index, int helpfunc, const char *full)
{
	static const char partial[] = "omega\n one\n two\nzz\n";
	FILE *fp;
	int status;

	load_help(full, helpfunc);
	/* A stream not open for reading fails its first read. */
	fp = fopen(path, "w");
	CHECK(fp);
	status = read_file(fp, helpfunc);
	CHECK(ferror(fp));
	CHECK(status == -1);
	fclose(fp);
	check_full(index);

	write_help(partial, sizeof partial - 1);
	fp = fopen(path, "r");
	CHECK(fp);
	/* Unbuffered, so that the lines after the failure are not read. */
	status = setvbuf(fp, NULL, _IONBF, 0);
	CHECK(!status);
	fail_fd = open(path, O_WRONLY);
	CHECK(fail_fd != -1);
	fail_fp = fp;
	fail_title = "omega";
	status = read_file(fp, helpfunc);
	CHECK(ferror(fp));
	CHECK(status == -1);
	fail_fp = NULL;
	close(fail_fd);
	fail_fd = -1;
	fclose(fp);
	check_full(index);

	load_help(partial, helpfunc);
	CHECK(index->size == 2);
	check_released();
}

/* The shipped help file: counts from the script, and sorted by title. */
static void check_shipped(const char *shipped, long topics, long lines, long bytes)
{
	struct chelp_index *index = &bitchx_help;
	FILE *fp;
	long n = 0, b = 0;
	int status, i, j;

	fp = fopen(shipped, "r");
	CHECK(fp);
	status = read_file(fp, 0);
	CHECK(!status);
	fclose(fp);

	CHECK(index->size == topics);
	for (i = 0; i < index->size; i++)
	{
		if (i)
			CHECK(my_stricmp(index->entries[i - 1].title, index->entries[i].title) <= 0);
		b += strlen(index->entries[i].title);
		for (j = 0; index->entries[i].contents[j]; j++, n++)
			b += strlen(index->entries[i].contents[j]);
		if (index->entries[i].relates)
			b += strlen(index->entries[i].relates);
	}
	CHECK(n == lines);
	CHECK(b == bytes);
	check_released();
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

	CHECK(argc == 6);
	path = argv[1];
	global[NEW_MALLOC] = (Function_ptr)count_malloc;
	global[NEW_FREE] = (Function_ptr)count_free;
	global[NEW_REALLOC] = (Function_ptr)count_realloc;
	global[M_STRDUP] = (Function_ptr)count_m_strdup;
	global[MALLOC_STRCPY] = (Function_ptr)count_malloc_strcpy;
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

		check_line_ends(index, helpfunc);
		check_related(index, helpfunc);
		check_long_lines(index, helpfunc);
		check_read_error(index, helpfunc, full);
		check_released();
	}
	check_shipped(argv[2], atol(argv[3]), atol(argv[4]), atol(argv[5]));

	puts("chelp_index: help files with and without topics, hostile lines, read errors, shipped file: PASS");
	return 0;
}
