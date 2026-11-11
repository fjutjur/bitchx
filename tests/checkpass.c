/*
 * Userlist password helpers when crypt() cannot hash.  Links the
 * production ircaux.o, built with crypt renamed to test_crypt so that the
 * C library's crypt() can also be made to fail the way it does where DES
 * is not available.
 */
#include "irc.h"
#include "module.h"
#include <assert.h>

/* Declared as ircaux.c does: configure does not look for <crypt.h>. */
char *crypt(const char *, const char *);
int checkpass(const char *, const char *);
char *BX_cryptit(const char *);
unsigned long BX_random_number(unsigned long);

/* ircaux.c reaches the rest of the client through this table. */
static Function_ptr test_functions[NUMBER_OF_GLOBAL_FUNCTIONS];
Function_ptr *global = test_functions;
static int crypt_fails, crypt_calls;

char *test_crypt(const char *key, const char *salt)
{
	crypt_calls++;
	return crypt_fails ? NULL : crypt(key, salt);
}

/* An exact-size heap copy, so that a read past the end is reported. */
static int mismatch(const char *password, const char *stored)
{
	char *copy = malloc(strlen(stored) + 1);
	int result;

	strcpy(copy, stored);
	result = checkpass(password, copy);
	free(copy);
	return result != 0;
}

int main(void)
{
	/*
	 * Stored fields that are not a hash this function can check: too
	 * short for a salt, salts crypt() rejects, a failure token, and a
	 * hash type that needs more than a two-byte salt.
	 */
	static const char *bad[] = { "", "a", "*", "!!", "::", "*0", "*1",
		"a:", "\001\002xyz", "$6$salt$hash", "$y$j9T$salt$hash", NULL };
	char *hash;
	int i;

	global[RANDOM_NUMBER] = (Function_ptr)BX_random_number;
	for (i = 0; bad[i]; i++)
	{
		assert(mismatch("secret", bad[i]));
		assert(mismatch(bad[i], bad[i]));
		assert(mismatch("", bad[i]));
	}

	hash = strdup(BX_cryptit("secret"));
	if (strcmp(hash, "*"))
	{
		assert(!checkpass("secret", hash));
		assert(mismatch("Secret", hash));
		assert(mismatch(hash, hash));
		puts("checkpass: stored hash matches only its password");
	}
	else
		puts("checkpass: crypt() cannot hash here; failure paths only");
	free(hash);

	/* No hash available: the result is stored, and must match nothing. */
	crypt_fails = 1;
	hash = BX_cryptit("secret");
	assert(hash);
	hash = strdup(hash);
	assert(mismatch("secret", hash));
	/* That value is refused before crypt() is asked at all. */
	crypt_calls = 0;
	assert(mismatch("secret", hash));
	assert(crypt_calls == 0);
	crypt_fails = 0;
	assert(mismatch("secret", hash));
	assert(mismatch(hash, hash));
	assert(mismatch("", hash));
	free(hash);

	/*
	 * A stored field with a usable salt, and crypt() returning NULL for
	 * it: the comparison is reached and must report a mismatch.
	 */
	crypt_fails = 1;
	crypt_calls = 0;
	assert(mismatch("secret", "abNANd1rDfiNc"));
	assert(crypt_calls == 1);
	assert(mismatch("secret", "ab"));
	assert(crypt_calls == 2);
	crypt_fails = 0;

	puts("checkpass and cryptit crypt() failure: PASS");
	return 0;
}
