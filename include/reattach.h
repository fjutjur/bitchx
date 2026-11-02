/* Local detach protocol. See COPYRIGHT for the project license. */
#ifndef BX_REATTACH_H
#define BX_REATTACH_H
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>
#include <stdio.h>
#include <time.h>

/* Keep the historical native layout: old scr-bx helpers use this frame. */
struct param {
	pid_t pgrp, pid;
	uid_t uid;
	int cols, rows;
	char tty[80], cookie[30], password[80], termid[81];
};

int bx_attach_valid(const struct param *p);
int bx_attach_transfer(int fd, void *data, size_t length, int writing, int seconds);
const char *bx_attach_socketpath(const char *home, char *path, size_t size);
#endif
