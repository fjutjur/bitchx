/*
 * splitw(), the word splitter behind $sort(), $numsort(), $uniq(),
 * $prefix(), $common(), $diff() and $remws().  Links the production
 * ircaux.o: splitw(), word_count(), new_next_arg() and the allocator.
 * Its callers read every entry up to the count it returns, so that
 * count must be the number of words actually taken off, whatever
 * word_count() makes of the string.  Each input is an exact-size heap
 * copy, so that a read past its end is reported.
 */
#undef NDEBUG
#include "irc.h"
#include "module.h"
#include <assert.h>

void *n_malloc(size_t, const char *, const char *, const int);
void *n_free(void *, const char *, const char *, const int);
void *n_realloc(void *, size_t, const char *, const char *, const int);
int BX_splitw(char *, char ***);
int BX_word_count(char *);
char *BX_new_next_arg(char *, char **);
int BX_empty(const char *);

/* ircaux.c reaches the rest of the client through this table. */
static Function_ptr test_functions[NUMBER_OF_GLOBAL_FUNCTIONS];
Function_ptr *global = test_functions;
char *_modname_ = "test";
char empty_string[] = "", space[] = " ";
void putlog(int type, const char *chname, const char *format, ...) { abort(); }
void term_reset(void) { abort(); }

/*
 * Split a copy of str and check the result: every entry a string inside
 * that copy, and at least one word for anything empty() accepts.
 */
static int split(const char *str, char ***words, char **copy)
{
	int n, i;

	*copy = strdup(str);
	n = BX_splitw(*copy, words);
	assert(n >= 0);
	assert(BX_empty(str) ? n == 0 : n > 0);
	assert(n ? *words != NULL : *words == NULL);
	for (i = 0; i < n; i++)
	{
		assert((*words)[i]);
		assert((*words)[i] >= *copy && (*words)[i] <= *copy + strlen(str));
	}
	return n;
}

static void done(char **words, char *copy)
{
	n_free(words, "", "", 0);
	free(copy);
}

/* Exactly these words; the count also agrees with word_count(). */
static void expect(const char *str, const char **want)
{
	char **words, *copy, *wc_copy = strdup(str);
	int n, i, count;

	n = split(str, &words, &copy);
	for (i = 0; want[i]; i++)
	{
		assert(i < n);
		assert(!strcmp(words[i], want[i]));
	}
	assert(i == n);
	count = BX_word_count(wc_copy);
	assert(count == n);
	done(words, copy);
	free(wc_copy);
}

/*
 * The words new_next_arg() takes off, as for a command's arguments,
 * up to trailing spaces.  word_count() disagrees with these inputs.
 */
static void same_as_commands(const char *str)
{
	char **words, *copy, *rest = strdup(str), *start = rest, *word;
	int n, i = 0;

	n = split(str, &words, &copy);
	while (*(rest += strspn(rest, " ")))
	{
		word = BX_new_next_arg(rest, &rest);
		assert(word && i < n);
		assert(!strcmp(words[i], word));
		i++;
	}
	assert(i == n);
	done(words, copy);
	free(start);
}

#define W(...) ((const char *[]){ __VA_ARGS__, NULL })

int main(void)
{
	static const char *disagree[] = {
		/* An empty quoted word at the start, in the middle, at the end. */
		"\"\" a", "\"\" b a", "b \"\" a", "b a \"\"", "\"\"", "\"\" \"\"",
		"\"\"a b", "a \"\"b c", "\"\" a / b",
		/* Whitespace other than a space: one word to the commands. */
		"a\tb", "a\tb c", "\t", "\t\t", "\t a", "a\t", "a\vb", "a\fb",
		"a\rb", "a\nb", " \t ",
		/* Escapes inside quotes; a quote closed inside a word. */
		"\"a\\\" b\" c", "\"a\\\"", "\"a\"b c", "c \"a\"b", "a\"b c\" d",
		/* An unterminated quote, a lone quote, a trailing backslash. */
		"\"", "a \"", "\"a b", "a\\", "\\", "\"\\",
		NULL
	};
	static const char alphabet[] = " \t\"\\a\v";
	char buf[8], **words, *copy;
	int len, i, idx[8];

	global[NEW_MALLOC] = (Function_ptr)n_malloc;
	global[NEW_FREE] = (Function_ptr)n_free;
	global[NEW_REALLOC] = (Function_ptr)n_realloc;
	global[WORD_COUNT] = (Function_ptr)BX_word_count;
	global[NEW_NEXT_ARG] = (Function_ptr)BX_new_next_arg;

	/* Well-formed lists: words split at spaces, quoted words kept whole. */
	expect("", W(NULL));
	expect("   ", W(NULL));
	expect("a", W("a"));
	expect("b a", W("b", "a"));
	expect("  x   y    z  ", W("x", "y", "z"));
	expect("one two three two one", W("one", "two", "three", "two", "one"));
	expect("\"a b\" c", W("a b", "c"));
	expect("c \"a b\" \"d e\"", W("c", "a b", "d e"));
	expect("\"a b\"   ", W("a b"));
	expect("nick!user@host #chan 10", W("nick!user@host", "#chan", "10"));

	for (i = 0; disagree[i]; i++)
		same_as_commands(disagree[i]);

	/* A long list grows the array past word_count()'s guess. */
	{
		char *many = malloc(5 * 2000 + 1), *p = many;
		int count;

		for (i = 0; i < 2000; i++)
			p += sprintf(p, "\"x\"y ");
		count = BX_word_count(many);
		assert(count < 4000);
		count = split(many, &words, &copy);
		assert(count == 4000);
		for (i = 0; i < 4000; i++)
			assert(!strcmp(words[i], i % 2 ? "y" : "x"));
		done(words, copy);
		free(many);
	}

	/* Every string of up to six characters from a small alphabet. */
	for (len = 0; len <= 6; len++)
	{
		memset(idx, 0, sizeof(idx));
		for (;;)
		{
			for (i = 0; i < len; i++)
				buf[i] = alphabet[idx[i]];
			buf[len] = 0;
			same_as_commands(buf);
			for (i = 0; i < len && ++idx[i] == (int)sizeof(alphabet) - 1; i++)
				idx[i] = 0;
			if (i == len)
				break;
		}
	}

	puts("splitw: words match the command tokenizer: PASS");
	return 0;
}
