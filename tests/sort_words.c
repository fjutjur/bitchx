/*
 * $sort() and $numsort() on lists of no words, one word and more.
 * splitw() gives no array for an empty or all-space list, and qsort()
 * must not be passed that null array; run with UBSan, such a call is
 * reported.  The production functions are static, so functions.c is
 * included here and linked with the production ircaux.o; the rest of
 * the client is reached through the function table.  Each input is an
 * exact-size heap copy, so that in a build with ASan a read past its
 * end is reported; with UBSan alone it is not.
 * Results are checked with CHECK(), not assert(), so that a build with
 * NDEBUG still checks them.
 */
#include "../source/functions.c"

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
char *n_malloc_strcpy(char **, const char *, const char *, const char *, const int);

char *_modname_ = "test";
static Function_ptr test_functions[NUMBER_OF_GLOBAL_FUNCTIONS];
Function_ptr *global = test_functions;
char empty_string[] = "", space[] = " ";
void putlog(int type, const char *chname, const char *format, ...) { abort(); }
void term_reset(void) { abort(); }

/*
 * What func makes of words; want NULL for no words.  The expression
 * parser shows a NULL result as an empty string.
 */
static void check(char *(*func)(char *, char *), const char *words, const char *want)
{
	char *copy = strdup(words), *got;

	CHECK(copy);
	got = func("TEST", copy);
	if (want)
		CHECK(got && !strcmp(got, want));
	else
		CHECK(!got);
	n_free(got, "", "", 0);
	free(copy);
}

int main(void)
{
	global[NEW_MALLOC] = (Function_ptr)n_malloc;
	global[NEW_FREE] = (Function_ptr)n_free;
	global[NEW_REALLOC] = (Function_ptr)n_realloc;
	global[MALLOC_STRCPY] = (Function_ptr)n_malloc_strcpy;
	global[M_S3CAT] = (Function_ptr)BX_m_s3cat;
	global[M_3CAT] = (Function_ptr)BX_m_3cat;
	global[MY_STRICMP] = (Function_ptr)BX_my_stricmp;
	global[WORD_COUNT] = (Function_ptr)BX_word_count;
	global[NEW_NEXT_ARG] = (Function_ptr)BX_new_next_arg;
	global[SPLITW] = (Function_ptr)BX_splitw;
	global[UNSPLITW] = (Function_ptr)BX_unsplitw;

	/* No words: nothing to sort. */
	check(function_sort, "", NULL);
	check(function_sort, "   ", NULL);
	check(function_numsort, "", NULL);
	check(function_numsort, "   ", NULL);

	/* Words: case-insensitive order, duplicates kept. */
	check(function_sort, "one", "one");
	check(function_sort, "c b a", "a b c");
	check(function_sort, "  Charlie  alpha Bravo  ", "alpha Bravo Charlie");
	check(function_sort, "two one two one", "one one two two");
	check(function_sort, "c \"a b\" \"d e\"", "a b c d e");

	/* Numbers by value, also inside words. */
	check(function_numsort, "42", "42");
	check(function_numsort, "10 9 100 2 1", "1 2 9 10 100");
	check(function_numsort, "3 1 3 2 1", "1 1 2 3 3");
	check(function_numsort, "a10 a9 b1 a100", "a9 a10 a100 b1");

	puts("sort_words: $sort() and $numsort(): PASS");
	return 0;
}
