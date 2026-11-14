/*
 * The order behind $numsort().  qsort() needs a comparator that never
 * contradicts itself; the result is unspecified otherwise, and some
 * qsort() implementations then read outside the array.  The words come
 * from scripts and so from IRC text.  The production comparator is
 * static, so functions.c is included here; the rest of the client is
 * reached through the function table, and the linker discards what this
 * does not call.  Built with UBSan, a signed overflow is reported.
 */
#include "../source/functions.c"

void *n_malloc(size_t, const char *, const char *, const int);
void *n_free(void *, const char *, const char *, const int);
void *n_realloc(void *, size_t, const char *, const char *, const int);
char *n_malloc_strcpy(char **, const char *, const char *, const char *, const int);
int BX_splitw(char *, char ***);
char *BX_unsplitw(char ***, int);
int BX_word_count(char *);
char *BX_new_next_arg(char *, char **);
char *BX_m_s3cat(char **, const char *, const char *);
char *BX_m_3cat(char **, const char *, const char *);

/* functions.c and ircaux.c reach the rest of the client through this. */
static Function_ptr test_functions[NUMBER_OF_GLOBAL_FUNCTIONS];
Function_ptr *global = test_functions;
char *_modname_ = "test";
char empty_string[] = "", space[] = " ";
void putlog(int type, const char *chname, const char *format, ...) { abort(); }
void term_reset(void) { abort(); }

static int failed;

/* Always compiled; the operations stay outside it. */
#define CHECK(cond, ...) do { \
	if (!(cond)) \
	{ \
		if (failed++ < 20) \
		{ \
			fprintf(stderr, "FAIL: "); \
			fprintf(stderr, __VA_ARGS__); \
			fputc('\n', stderr); \
		} \
	} \
} while (0)

/* A word for the failure messages: bytes outside ASCII as \xNN. */
static const char *shown(const char *word)
{
	static char buf[4][128];
	static int which;
	char *out = buf[which = (which + 1) % 4];
	size_t n = 0;

	for (; *word && n < sizeof buf[0] - 5; word++)
	{
		unsigned char c = *word;

		if (c < 0x20 || c > 0x7e)
			n += sprintf(out + n, "\\x%02x", c);
		else
			out[n++] = c;
	}
	out[n] = 0;
	return out;
}

static int sign(int x)
{
	return (x > 0) - (x < 0);
}

/* As qsort() calls it: with pointers to char pointers. */
static int compare(const char *one, const char *two)
{
	char *first = (char *)one, *second = (char *)two;

	return sign(num_sort_it(&first, &second));
}

/*
 * $numsort() calls as scripts make them, with the results the client has
 * always given.  None of these lists holds two words the order makes
 * equal, so the result does not depend on how qsort() treats ties.
 */
static const char *const calls[][2] = {
	{ "10 9 100 2 1", "1 2 9 10 100" },
	{ "4 -6 34 -96 0", "-6 -96 0 4 34" },
	{ "4 -6 34 -96 0Erf blah", "-6 -96 0Erf blah 4 34" },
	{ "-1 -5 -3 0 5 3", "-1 -3 -5 0 3 5" },
	{ "1 0 a 10 -1 b", "-1 0 a b 1 10" },
	{ "asdf abdr c d 1 2 3 e", "abdr asdf c d e 1 2 3" },
	{ "b a d c", "a b c d" },
	{ "Bar foo blah Erf", "Bar Erf blah foo" },
	{ "a2 a10 a1", "a1 a2 a10" },
	{ "x10y2 x10y10 x9 x10", "x9 x10 x10y2 x10y10" },
	{ "foo-10 foo-2 foo-1", "foo-1 foo-2 foo-10" },
	{ "1.10 1.9 1.2 1.10.1", "1.2 1.9 1.10 1.10.1" },
	{ "2026-11-14 2026-9-1 2026-11-2", "2026-9-1 2026-11-2 2026-11-14" },
	{ "007 8 06", "06 007 8" },
	{ "a0 ab a", "a a0 ab" },
	{ "#chan nick 5 0", "0 #chan nick 5" },
	{ "nick|away Nick nick_ [nick] nick", "Nick [nick] nick nick_ nick|away" },
	{ "#bx10 #bx9 &local #bx", "#bx #bx9 #bx10 &local" },
	{ "300 2000 -40 0 15", "-40 0 15 300 2000" },
	{ "65536 2147483647 255", "255 65536 2147483647" },
};

static void check_calls(void)
{
	char *copy, *result;
	int i;

	for (i = 0; i < (int)(sizeof calls / sizeof calls[0]); i++)
	{
		copy = strdup(calls[i][0]);
		result = function_numsort("NUMSORT", copy);
		CHECK(result && !strcmp(result, calls[i][1]),
			"$numsort(%s) gave \"%s\", not \"%s\"",
			calls[i][0], result ? result : "(null)", calls[i][1]);
		n_free(result, "", "", 0);
		free(copy);
	}
}

/*
 * Pairs the old comparator got wrong, each in both directions: a long
 * difference that overflows, one that changes sign when cut to an int,
 * numbers past the range of long, a '-' read as a sign against one word
 * and as a byte against another, and bytes above 0x7f.
 */
static const struct { const char *one, *two; int want; } pairs[] = {
	{ "9223372036854775807", "-1", 1 },
	{ "-9223372036854775808", "1", -1 },
	{ "2147483648", "0", 1 },
	{ "4294967296", "1", 1 },
	{ "99999999999999999999", "99999999999999999998", 1 },
	{ "100000000000000000000", "99999999999999999999", 1 },
	{ "-99999999999999999999", "-99999999999999999998", 1 },
	{ "a99999999999999999999", "a2", 1 },
	{ "-1", "0", -1 },
	{ "0", "-", -1 },
	{ "-1", "-", -1 },
	{ "-0", "0", -1 },
	{ "a", "\xe9", -1 },
	{ "a", "a\xe9", -1 },
	{ "", "\xe9", -1 },
	{ "0", "\xe9", -1 },
	{ "7", "7", 0 },
	{ "007", "7", 0 },
	{ "0a", "a", 0 },
};

static void check_pairs(void)
{
	int i, there, back;

	for (i = 0; i < (int)(sizeof pairs / sizeof pairs[0]); i++)
	{
		there = compare(pairs[i].one, pairs[i].two);
		back = compare(pairs[i].two, pairs[i].one);
		CHECK(there == pairs[i].want && back == -pairs[i].want,
			"\"%s\" against \"%s\" gave %d and %d back, not %d",
			shown(pairs[i].one), shown(pairs[i].two), there, back,
			pairs[i].want);
	}
}

/*
 * Every word of up to three bytes from a small alphabet (digits, a sign,
 * letters, a space, punctuation, bytes above 0x7f), the empty word and
 * numbers around and past the limits of int and long.  The comparator
 * must be a strict weak order on them: never a word before itself, the
 * same answer both ways round, and transitive for every triple, both for
 * "before" and for "equal".  qsort() must then leave them in order.
 */
static const char alphabet[] = "019-+a !\xe9";
static const char *const extra[] = {
	"", "2147483647", "2147483648", "-2147483648", "-2147483649",
	"4294967296", "9223372036854775807", "9223372036854775808",
	"-9223372036854775808", "-9223372036854775809",
	"99999999999999999999", "-99999999999999999999",
	"0000000000000000000000001", "a9223372036854775808b",
};

#define MAXWORDS 1024

static char *words[MAXWORDS];
static signed char order[MAXWORDS][MAXWORDS];

static int make_words(void)
{
	char buf[4];
	int idx[3], len, i, n = 0, letters = sizeof alphabet - 1;

	for (i = 0; i < (int)(sizeof extra / sizeof extra[0]); i++)
		words[n++] = strdup(extra[i]);
	for (len = 1; len <= 3; len++)
	{
		memset(idx, 0, sizeof idx);
		for (;;)
		{
			for (i = 0; i < len; i++)
				buf[i] = alphabet[idx[i]];
			buf[len] = 0;
			words[n++] = strdup(buf);
			for (i = 0; i < len && ++idx[i] == letters; i++)
				idx[i] = 0;
			if (i == len)
				break;
		}
	}
	return n;
}

static void check_order(void)
{
	int n = make_words(), a, b, c, ab, bc, ac;
	char **sorted;

	for (a = 0; a < n; a++)
		for (b = 0; b < n; b++)
			order[a][b] = compare(words[a], words[b]);

	for (a = 0; a < n; a++)
	{
		CHECK(order[a][a] == 0, "\"%s\" is not equal to itself",
			shown(words[a]));
		for (b = 0; b < n; b++)
		{
			ab = order[a][b];
			CHECK(ab == -order[b][a],
				"\"%s\" against \"%s\" gave %d, and %d back",
				shown(words[a]), shown(words[b]), ab, order[b][a]);
			if (ab > 0)
				continue;
			for (c = 0; c < n; c++)
			{
				bc = order[b][c];
				if (bc > 0)
					continue;
				ac = order[a][c];
				CHECK(ac == (ab || bc ? -1 : 0),
					"\"%s\" %s \"%s\" %s \"%s\", but %d between the first and last",
					shown(words[a]), ab ? "<" : "=", shown(words[b]),
					bc ? "<" : "=", shown(words[c]), ac);
			}
		}
	}

	sorted = malloc(n * sizeof *sorted);
	memcpy(sorted, words, n * sizeof *sorted);
	qsort(sorted, n, sizeof *sorted, num_sort_it);
	for (a = 1; a < n; a++)
	{
		ab = compare(sorted[a - 1], sorted[a]);
		CHECK(ab <= 0, "qsort() left \"%s\" before \"%s\"",
			shown(sorted[a - 1]), shown(sorted[a]));
	}
	free(sorted);
	for (a = 0; a < n; a++)
		free(words[a]);
	printf("numsort: %d words, every pair and triple checked\n", n);
}

int main(void)
{
	global[NEW_MALLOC] = (Function_ptr)n_malloc;
	global[NEW_FREE] = (Function_ptr)n_free;
	global[NEW_REALLOC] = (Function_ptr)n_realloc;
	global[MALLOC_STRCPY] = (Function_ptr)n_malloc_strcpy;
	global[SPLITW] = (Function_ptr)BX_splitw;
	global[UNSPLITW] = (Function_ptr)BX_unsplitw;
	global[WORD_COUNT] = (Function_ptr)BX_word_count;
	global[NEW_NEXT_ARG] = (Function_ptr)BX_new_next_arg;
	global[M_S3CAT] = (Function_ptr)BX_m_s3cat;
	global[M_3CAT] = (Function_ptr)BX_m_3cat;

	check_calls();
	check_pairs();
	check_order();
	if (failed)
	{
		fprintf(stderr, "numsort: %d check(s) failed\n", failed);
		return 1;
	}
	puts("numsort: a consistent order, ordinary lists as before: PASS");
	return 0;
}
