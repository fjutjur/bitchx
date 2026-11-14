/*
 * uzfopen() must not leave descriptors behind on any path that returns
 * NULL: a plain file, a directory, an executable, a missing file, and a
 * compressed file whose decompressor cannot be started because pipe(),
 * fork() or fdopen() fails.  Links the production ircaux.o; pipe(), fork()
 * and fdopen() are reached through the linker's --wrap so that failures
 * can be injected.  The decompressor is a script in a temporary directory
 * that copies the file, so no real gunzip is run.
 */
#include "irc.h"
#include "module.h"
#include <assert.h>
#include <sys/stat.h>
#include <sys/wait.h>

FILE *BX_uzfopen(char **, char *, int);
char *n_m_strdup(const char *, const char *, const char *, const int);
char *n_malloc_strcpy(char **, const char *, const char *, const char *, const int);
void *n_free(void *, const char *, const char *, const int);
char *BX_path_search(char *, char *);
char *BX_expand_twiddle(char *);
int BX_end_strcmp(const char *, const char *, int);

/* ircaux.c reaches the rest of the client through this table. */
static Function_ptr test_functions[NUMBER_OF_GLOBAL_FUNCTIONS];
Function_ptr *global = test_functions;
char *_modname_ = "test";
char empty_string[] = "", *my_path = "/";
void putlog(int type, const char *chname, const char *format, ...) { abort(); }
void term_reset(void) { abort(); }

enum { WORKS, FAIL_PIPE, FAIL_FORK, FAIL_FDOPEN };
static int mode;
static pid_t child;

int __real_pipe(int *);
pid_t __real_fork(void);
FILE *__real_fdopen(int, const char *);

int __wrap_pipe(int *fds)
{
	if (mode == FAIL_PIPE)
	{
		errno = EMFILE;
		return -1;
	}
	return __real_pipe(fds);
}

pid_t __wrap_fork(void)
{
	if (mode == FAIL_FORK)
	{
		errno = EAGAIN;
		return -1;
	}
	return child = __real_fork();
}

FILE *__wrap_fdopen(int fd, const char *how)
{
	if (mode == FAIL_FDOPEN)
	{
		errno = ENOMEM;
		return NULL;
	}
	return __real_fdopen(fd, how);
}

static int open_fds(void)
{
	int fd, n = 0;

	for (fd = 0; fd < 1024; fd++)
		if (fcntl(fd, F_GETFD) != -1)
			n++;
	return n;
}

static void reap(void)
{
	int status;

	if (child > 0)
		assert(waitpid(child, &status, 0) == child);
	child = 0;
}

static FILE *try_open(const char *name, const char *path)
{
	char *filename = n_m_strdup(name, "test", __FILE__, __LINE__);
	FILE *fp = BX_uzfopen(&filename, (char *)path, 0);

	n_free(filename, "test", __FILE__, __LINE__);
	return fp;
}

/* Open NAME many times in MODE; nothing may be returned or left open. */
static void refused(const char *name, const char *path, int how)
{
	int before = open_fds(), i;

	mode = how;
	for (i = 0; i < 50; i++)
	{
		assert(!try_open(name, path));
		reap();
	}
	mode = WORKS;
	if (open_fds() != before)
	{
		fprintf(stderr, "%s (mode %d): %d descriptors open before, %d after\n",
			name, how, before, open_fds());
		exit(1);
	}
}

static void readable(const char *name, const char *path, const char *want)
{
	char buf[64] = "";
	int before = open_fds(), i;
	FILE *fp;

	for (i = 0; i < 20; i++)
	{
		fp = try_open(name, path);
		assert(fp);
		assert(fgets(buf, sizeof buf, fp) && !strcmp(buf, want));
		assert(!fclose(fp));
		reap();
	}
	assert(open_fds() == before);
}

static void make(const char *name, const char *text, mode_t perm)
{
	FILE *fp = fopen(name, "w");

	assert(fp && fputs(text, fp) >= 0 && !fclose(fp));
	assert(!chmod(name, perm));
}

int main(void)
{
	char dir[] = "/tmp/bitchx-uzfopen-XXXXXX";

	global[M_STRDUP] = (Function_ptr)n_m_strdup;
	global[MALLOC_STRCPY] = (Function_ptr)n_malloc_strcpy;
	global[NEW_FREE] = (Function_ptr)n_free;
	global[PATH_SEARCH] = (Function_ptr)BX_path_search;
	global[EXPAND_TWIDDLE] = (Function_ptr)BX_expand_twiddle;
	global[END_STRCMP] = (Function_ptr)BX_end_strcmp;
	assert(mkdtemp(dir));
	assert(!chdir(dir));
	/* The decompressor gets "-c" and the file name; it copies the file. */
	make("gunzip", "#!/bin/sh\nfor f; do :; done\nexec /bin/cat \"$f\"\n", 0755);
	assert(!setenv("PATH", dir, 1));
	signal(SIGPIPE, SIG_IGN);

	make("plain", "plain text\n", 0644);
	make("packed.gz", "packed text\n", 0644);
	make("prog", "#!/bin/sh\n", 0755);
	assert(!mkdir("subdir", 0755));

	readable("plain", ".", "plain text\n");
	readable("packed.gz", ".", "packed text\n");
	readable("packed", ".", "packed text\n");

	refused("subdir", ".", WORKS);
	refused("prog", ".", WORKS);
	refused("absent", ".", WORKS);
	refused("packed.gz", ".", FAIL_PIPE);
	refused("packed.gz", ".", FAIL_FORK);
	refused("packed", ".", FAIL_FORK);
	refused("packed.gz", ".", FAIL_FDOPEN);
	refused("packed", ".", FAIL_FDOPEN);

	assert(!unlink("gunzip") && !unlink("plain") && !unlink("packed.gz"));
	assert(!unlink("prog") && !rmdir("subdir"));
	assert(!chdir("/") && !rmdir(dir));
	puts("uzfopen descriptors: PASS (plain, compressed, directory, executable, missing, pipe/fork/fdopen failure)");
	return 0;
}
