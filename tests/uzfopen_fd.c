/*
 * Descriptors left by uzfopen().  Checked: a plain and a compressed file
 * that open, read and close; a directory, an executable, and a base name
 * found under none of its plain, .gz, .Z, .z and .bz2 names, which are
 * refused before any decompressor is started; and a compressed file,
 * named with or without its suffix, whose decompressor cannot be started
 * because pipe(), fork() or fdopen() fails.  None of these may leave a
 * descriptor open or a failed filename available to the module loader.
 * Also check missing compressed names, sockets and child descriptor setup.
 *
 * Links the production ircaux.o.  pipe(), fork() and fdopen() are reached
 * through the linker's --wrap so that failures can be injected, and every
 * injected failure is counted to show that the path was taken.  The
 * decompressor is this fixture invoked via a symlink in the data directory, so
 * no real gunzip is run.  The data directory is given by the caller and
 * nothing is written before the fixture has changed into it.
 */
#include "irc.h"
#include "module.h"
#include <dirent.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/un.h>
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

/* Always compiled, whatever NDEBUG says; the operations stay outside. */
#define check(x) do { if (!(x)) { \
	fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #x); \
	exit(1); } } while (0)

enum { WORKS, FAIL_PIPE, FAIL_FORK, FAIL_FDOPEN, FAIL_DUP };
static int mode;
static pid_t child;
static char diagnostic[512];
/* The ends of the last pipe made, and how often each wrapper ran. */
static int ends[2] = { -1, -1 };
static int pipes_made, pipes_failed, forks_made, forks_failed;
static int fdopens_made, fdopens_failed;

static void capture(const char *format, ...)
{
	va_list ap;

	va_start(ap, format);
	vsnprintf(diagnostic, sizeof diagnostic, format, ap);
	va_end(ap);
}

/* --wrap applies to this file too; it calls none of these itself. */
int __real_pipe(int *);
pid_t __real_fork(void);
FILE *__real_fdopen(int, const char *);

int __wrap_pipe(int *fds)
{
	int ret;

	if (mode == FAIL_PIPE)
	{
		pipes_failed++;
		errno = EMFILE;
		return -1;
	}
	if ((ret = __real_pipe(fds)) == 0)
	{
		pipes_made++;
		ends[0] = fds[0];
		ends[1] = fds[1];
	}
	return ret;
}

pid_t __wrap_fork(void)
{
	if (mode == FAIL_FORK)
	{
		forks_failed++;
		errno = EAGAIN;
		return -1;
	}
	forks_made++;
	child = __real_fork();
	if (!child && mode == FAIL_DUP)
		close(ends[1]);
	return child;
}

FILE *__wrap_fdopen(int fd, const char *how)
{
	if (mode == FAIL_FDOPEN)
	{
		fdopens_failed++;
		errno = ENOMEM;
		return NULL;
	}
	fdopens_made++;
	return __real_fdopen(fd, how);
}

/* Open descriptors: all of /proc/self/fd where there is one, else each
 * number below the soft descriptor limit or 1 << 20, whichever is lower
 * (1 << 20 also where the limit is unlimited or cannot be read).  The
 * checks on the pipe ends in refused() do not depend on this count. */
static long open_fds(void)
{
	struct rlimit rl;
	struct dirent *d;
	DIR *dir;
	long fd, limit, n = 0;

	if ((dir = opendir("/proc/self/fd")))
	{
		while ((d = readdir(dir)))
			if (d->d_name[0] != '.')
				n++;
		closedir(dir);
		return n - 1;	/* the directory's own descriptor */
	}
	limit = 1L << 20;
	if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY &&
	    rl.rlim_cur < (rlim_t)limit)
		limit = (long)rl.rlim_cur;
	for (fd = 0; fd < limit; fd++)
		if (fcntl((int)fd, F_GETFD) != -1)
			n++;
	return n;
}

static int is_open(int fd)
{
	return fd >= 0 && fcntl(fd, F_GETFD) != -1;
}

static void reap(void)
{
	int status;
	pid_t got;

	if (child > 0)
	{
		got = waitpid(child, &status, 0);
		check(got == child);
		if (mode == FAIL_DUP)
			check(WIFEXITED(status) && WEXITSTATUS(status) == 127);
	}
	child = 0;
}

static FILE *try_open(const char *name, int hook)
{
	char *filename = n_m_strdup(name, "test", __FILE__, __LINE__);
	FILE *fp;

	diagnostic[0] = 0;
	fp = BX_uzfopen(&filename, ".", hook);
	/* Only a shared library may return NULL with a filename. */
	check(fp || !filename);
	n_free(filename, "test", __FILE__, __LINE__);
	return fp;
}

/*
 * Open NAME 50 times with HOW injected: nothing may be returned or left
 * open, and the injected failure must have been reached every time.
 */
static void refused(const char *name, int how)
{
	long before = open_fds(), after;
	int pipes = pipes_made + pipes_failed, i;
	int counts[4];
	FILE *fp;

	counts[FAIL_PIPE] = pipes_failed;
	counts[FAIL_FORK] = forks_failed;
	counts[FAIL_FDOPEN] = fdopens_failed;
	for (i = 0; i < 50; i++)
	{
		ends[0] = ends[1] = -1;
		mode = how;
		fp = try_open(name, 0);
		mode = WORKS;
		check(fp == NULL);
		reap();
		if (is_open(ends[0]) || is_open(ends[1]))
		{
			fprintf(stderr, "%s (mode %d): pipe %d/%d left open\n",
				name, how, ends[0], ends[1]);
			exit(1);
		}
	}
	switch (how)
	{
		case WORKS:
			/* refused before any decompressor was started */
			check(pipes_made + pipes_failed == pipes);
			break;
		case FAIL_PIPE:
			check(pipes_failed == counts[FAIL_PIPE] + 50);
			break;
		case FAIL_FORK:
			check(forks_failed == counts[FAIL_FORK] + 50);
			break;
		case FAIL_FDOPEN:
			check(fdopens_failed == counts[FAIL_FDOPEN] + 50);
			break;
	}
	after = open_fds();
	if (after != before)
	{
		fprintf(stderr, "%s (mode %d): %ld descriptors open before, %ld after\n",
			name, how, before, after);
		exit(1);
	}
}

/* Open NAME 20 times, read WANT from it and close it. */
static void readable(const char *name, const char *want, int compressed)
{
	char buf[64];
	long before = open_fds(), after;
	int pipes = pipes_made, forks = forks_made, i, closed;
	char *got;
	FILE *fp;

	for (i = 0; i < 20; i++)
	{
		fp = try_open(name, 0);
		check(fp != NULL);
		got = fgets(buf, sizeof buf, fp);
		if (!got || strcmp(buf, want))
		{
			fprintf(stderr, "%s: unexpected output: %s\n", name, got ? got : "EOF");
			exit(1);
		}
		closed = fclose(fp);
		check(closed == 0);
		reap();
	}
	check(pipes_made == pipes + (compressed ? 20 : 0));
	check(forks_made == forks + (compressed ? 20 : 0));
	after = open_fds();
	check(after == before);
}

/* Create NAME in the data directory; it must not exist yet. */
static void make(const char *name, const char *text, mode_t perm)
{
	size_t len = strlen(text);
	int fd, ok;

	fd = open(name, O_WRONLY | O_CREAT | O_EXCL, 0600);
	check(fd >= 0);
	ok = write(fd, text, len) == (ssize_t)len;
	check(ok);
	ok = fchmod(fd, perm) == 0;
	check(ok);
	ok = close(fd) == 0;
	check(ok);
}

static void rejected(const char *name, const char *reason)
{
	int before = pipes_made;
	FILE *fp = try_open(name, 1);

	check(fp == NULL);
	check(pipes_made == before);
	if (!strstr(diagnostic, reason))
	{
		fprintf(stderr, "%s: expected '%s', got '%s'\n", name, reason, diagnostic);
		exit(1);
	}
}

/* Simulate a file disappearing between path_search() and stat(). */
static char *vanished(char *name, char *path)
{
	return name;
}

static void check_socket(void)
{
	struct sockaddr_un addr = { 0 };
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);

	check(fd != -1);
	addr.sun_family = AF_UNIX;
	strcpy(addr.sun_path, "socket");
	check(bind(fd, (struct sockaddr *)&addr, sizeof addr) == 0);
	rejected("socket", "socket file");
	check(close(fd) == 0);
}

static void check_module(void)
{
	char *name = n_m_strdup("module.so", "test", __FILE__, __LINE__);
	FILE *fp;

	make("module.so", "", 0755);
	fp = BX_uzfopen(&name, ".", 0);
	check(!fp && name && !strcmp(name, "./module.so"));
	n_free(name, "test", __FILE__, __LINE__);
}

static void check_child_fds(void)
{
	int saved = dup(STDOUT_FILENO);
	FILE *fp;

	check(saved >= 0);
	if (dup2(saved, 300) != -1)
	{
		readable("packed.gz", "packed text\n", 1);
		check(close(300) == 0);
	}
	else
		check(errno == EBADF); /* soft limit below 301 */

	check(close(STDOUT_FILENO) == 0);
	readable("packed.gz", "packed text\n", 1);
	check(ends[0] == STDOUT_FILENO);
	check(dup2(saved, STDOUT_FILENO) == STDOUT_FILENO);
	check(close(saved) == 0);

	mode = FAIL_DUP;
	fp = try_open("packed.gz", 0);
	check(fp != NULL);
	check(fclose(fp) == 0);
	reap();
	mode = WORKS;
}

/* Tool paths are cached on the first call. Probe an empty PATH directory
 * in a separate process before setting up the fake gunzip. */
static void check_missing_tools(void)
{
	int status;
	pid_t pid = __real_fork();

	check(pid >= 0);
	if (!pid)
	{
		rejected("packed.gz", "gunzip was not found");
		rejected("packed.Z", "uncompress was not found");
		_exit(0);
	}
	check(waitpid(pid, &status, 0) == pid);
	check(WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

int main(int argc, char **argv)
{
	int ok;

	if (argc >= 2 && !strcmp(argv[1], "-c"))
	{
		if (is_open(300))
		{
			puts("inherited fd 300");
			return 1;
		}
		if (argc >= 3)
			execl("/bin/cat", "cat", argv[argc - 1], (char *)NULL);
		return 1;
	}

	if (argc != 2 || argv[1][0] != '/')
	{
		fprintf(stderr, "usage: %s /absolute/empty/directory\n", argv[0]);
		return 2;
	}
	/* nothing is created before this succeeds */
	ok = chdir(argv[1]) == 0;
	check(ok);

	global[M_STRDUP] = (Function_ptr)n_m_strdup;
	global[MALLOC_STRCPY] = (Function_ptr)n_malloc_strcpy;
	global[NEW_FREE] = (Function_ptr)n_free;
	global[PATH_SEARCH] = (Function_ptr)BX_path_search;
	global[EXPAND_TWIDDLE] = (Function_ptr)BX_expand_twiddle;
	global[END_STRCMP] = (Function_ptr)BX_end_strcmp;
	global[YELL] = (Function_ptr)capture;

	ok = setenv("PATH", argv[1], 1) == 0;
	check(ok);
	signal(SIGPIPE, SIG_IGN);

	make("plain", "plain text\n", 0644);
	make("packed.gz", "packed text\n", 0644);
	make("packed.Z", "explicit Z\n", 0755);
	make("other.bz2", "no bunzip2\n", 0644);
	make("prog", "#!/bin/sh\n", 0755);
	ok = mkdir("subdir", 0755) == 0;
	check(ok);

	check_missing_tools();
	check(symlink(argv[0], "gunzip") == 0);
	readable("plain", "plain text\n", 0);
	readable("packed.gz", "packed text\n", 1);
	readable("packed.Z", "explicit Z\n", 1);
	readable("packed", "packed text\n", 1);
	check_child_fds();
	check_socket();
	check_module();
	rejected("absent.gz", "File not found");
	rejected("absent.z", "File not found");
	rejected("absent.Z", "File not found");
	rejected("absent.bz2", "File not found");
	rejected("other.bz2", "bunzip2 was not found");
	global[PATH_SEARCH] = (Function_ptr)vanished;
	rejected("vanished", "Cannot stat");
	global[PATH_SEARCH] = (Function_ptr)BX_path_search;

	refused("subdir", WORKS);
	refused("prog", WORKS);
	refused("absent", WORKS);
	refused("packed.gz", FAIL_PIPE);
	refused("packed", FAIL_PIPE);
	refused("packed.gz", FAIL_FORK);
	refused("packed", FAIL_FORK);
	refused("packed.gz", FAIL_FDOPEN);
	refused("packed", FAIL_FDOPEN);

	puts("uzfopen descriptors: PASS (reads, child descriptors, rejected paths and startup failures)");
	return 0;
}
