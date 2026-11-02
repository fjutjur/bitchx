/* Regression checks for the native local reattach protocol. */
#define _POSIX_C_SOURCE 200809L
#include "reattach.h"
#include <assert.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <signal.h>

static struct param request(void)
{
	struct param p;
	memset(&p, 0, sizeof p);
	p.pid = getpid(); p.pgrp = getpgrp(); p.uid = getuid();
	p.cols = 80; p.rows = 25;
	strcpy(p.tty, "/dev/pts/1");
	strcpy(p.cookie, "abcdefghijklmnopqrstuvwxyzAB");
	strcpy(p.termid, "xterm");
	return p;
}

static void invalid_fields(void)
{
	struct param p = request();
	assert(bx_attach_valid(&p));
#define BAD_FIELD(field) do { \
	p = request(); memset(p.field, 'A', sizeof p.field); \
	assert(!bx_attach_valid(&p)); } while (0)
	BAD_FIELD(tty); BAD_FIELD(cookie); BAD_FIELD(password); BAD_FIELD(termid);
	p = request(); p.pid = -1; assert(!bx_attach_valid(&p));
	p = request(); p.pid = 0; assert(!bx_attach_valid(&p));
	p = request(); p.rows = -1; assert(!bx_attach_valid(&p));
	p = request(); p.cols = 1001; assert(!bx_attach_valid(&p));
}

static void frames(void)
{
	int fd[2], status, flags;
	pid_t pid;
	struct param p = request(), received;
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
	flags = fcntl(fd[0], F_GETFL);
	pid = fork(); assert(pid >= 0);
	if (!pid)
	{
		size_t i;
		struct timespec pause = {0, 1000000};
		close(fd[0]);
		for (i = 0; i < sizeof p; i++)
		{
			assert(write(fd[1], (char *)&p + i, 1) == 1);
			nanosleep(&pause, NULL);
		}
		close(fd[1]); _exit(0);
	}
	close(fd[1]);
	assert(bx_attach_transfer(fd[0], &received, sizeof received, 0, 2) == 0);
	assert(!memcmp(&p, &received, sizeof p));
	assert(fcntl(fd[0], F_GETFL) == flags);
	close(fd[0]); waitpid(pid, &status, 0); assert(status == 0);

	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
	assert(write(fd[1], &p, 12) == 12); close(fd[1]);
	assert(bx_attach_transfer(fd[0], &received, sizeof received, 0, 1) == -1);
	close(fd[0]);

	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
	assert(bx_attach_transfer(fd[0], &p, sizeof p, 1, 1) == 0);
	assert(bx_attach_transfer(fd[1], &received, sizeof received, 0, 1) == 0);
	assert(!memcmp(&p, &received, sizeof p));
	close(fd[0]); close(fd[1]);

	assert(bx_attach_transfer(FD_SETSIZE, &p, sizeof p, 0, 1) == -1);
}

static void timeout(void)
{
	int fd[2], status;
	pid_t pid;
	struct timespec start, end;
	struct param p;
	double elapsed;
	assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fd) == 0);
	pid = fork(); assert(pid >= 0);
	if (!pid)
	{
		struct timespec pause = {0, 100000000};
		close(fd[0]); signal(SIGPIPE, SIG_IGN);
		while (write(fd[1], "x", 1) == 1) nanosleep(&pause, NULL);
		close(fd[1]); _exit(0);
	}
	close(fd[1]); clock_gettime(CLOCK_MONOTONIC, &start);
	assert(bx_attach_transfer(fd[0], &p, sizeof p, 0, 1) == -1);
	assert(errno == ETIMEDOUT);
	clock_gettime(CLOCK_MONOTONIC, &end);
	elapsed = end.tv_sec - start.tv_sec + (end.tv_nsec - start.tv_nsec)/1e9;
	assert(elapsed >= 0.9 && elapsed < 3.0);
	close(fd[0]); waitpid(pid, &status, 0); assert(status == 0);
}

static void directories(void)
{
	char home[] = "/tmp/bx-attach-test-XXXXXX", path[4096], small[8], parent[4096];
	assert(mkdtemp(home));
	assert(bx_attach_socketpath(home, path, sizeof path));
	assert(!bx_attach_socketpath(home, small, sizeof small));
	assert(!bx_attach_socketpath(NULL, path, sizeof path));
	assert(bx_attach_socketpath(home, path, sizeof path));
	assert(chmod(path, 0755) == 0);
	assert(!bx_attach_socketpath(home, path, sizeof path));
	assert(chmod(path, 0700) == 0); assert(rmdir(path) == 0);
	assert(symlink("/tmp", path) == 0);
	assert(!bx_attach_socketpath(home, path, sizeof path));
	assert(unlink(path) == 0);
	snprintf(parent, sizeof parent, "%s/.BitchX", home);
	assert(chmod(parent, 0777) == 0);
	assert(!bx_attach_socketpath(home, path, sizeof path));
	assert(chmod(parent, 0700) == 0); assert(rmdir(parent) == 0);
	assert(symlink("/tmp", parent) == 0);
	assert(!bx_attach_socketpath(home, path, sizeof path));
	assert(unlink(parent) == 0); assert(rmdir(home) == 0);
}

int main(void)
{
	invalid_fields(); frames(); timeout(); directories();
	puts("reattach frame, deadline and directory checks passed");
	return 0;
}
