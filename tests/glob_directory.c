/* Exercise both directory reader signatures with the same files. */
#include <dirent.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include "bsdglob.h"

static int reads, closes;

static void *open_dir(const char *path)
{
	return opendir(path);
}

static struct dirent *read_dir(void *dir)
{
	reads++;
	return readdir(dir);
}

static void close_dir(void *dir)
{
	closes++;
	closedir(dir);
}

int main(void)
{
	int alt;

	for (alt = 0; alt <= 1; alt++)
	{
		glob_t g = {0};

		g.gl_opendir = open_dir;
		g.gl_readdir = read_dir;
		g.gl_closedir = close_dir;
		g.gl_stat = stat;
		g.gl_lstat = lstat;
		if (BX_bsd_glob("*.bx", alt ? GLOB_ALTDIRFUNC : 0, NULL, &g) ||
		    g.gl_pathc != 2 || strcmp(g.gl_pathv[0], "a.bx") ||
		    strcmp(g.gl_pathv[1], "b.bx") || g.gl_pathv[2] ||
		    !!reads != alt || closes != alt)
		{
			fprintf(stderr, "glob directory check failed (alternate=%d)\n", alt);
			return 1;
		}
		BX_bsd_globfree(&g);
	}
	puts("glob default and alternate directory readers: PASS");
	return 0;
}
