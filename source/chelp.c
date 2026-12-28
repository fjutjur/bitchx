/*
 * Copyright Colten Edwards (c) 1996
 * BitchX help file system. 
 * When Chelp is called the help file is loaded from 
 * BitchX.help and saved. This file is never loaded from disk after this.
 * Information from the help file is loaded into an array as 0-Topic.
 * $help() also calls the same routines except this information is loaded
 * differently as 1-Topic. This allows us to distinguish between them
 * internally. 
 */
 
#include "irc.h"
#include <limits.h>
static char cvsrevision[] = "$Id$";
CVS_REVISION(chelp_c)
#include "struct.h"
#include "ircaux.h"
#include "chelp.h"
#include "output.h"
#include "hook.h"
#include "misc.h"
#include "vars.h"
#include "window.h"
#define MAIN_SOURCE
#include "modval.h"

#ifdef WANT_CHELP
int read_file (FILE *help_file, int helpfunc);
int in_chelp = 0;

struct chelp_entry {
	char *title;
	char **contents;
	char *relates;
};

struct chelp_index {
	int size;
	struct chelp_entry *entries;
};

struct chelp_index bitchx_help;
struct chelp_index script_help;

void get_help_topic(const char *args, int helpfunc)
{
	int found = 0, i;
	char *others = NULL;
	struct chelp_index *index = helpfunc ? &script_help : &bitchx_help;
	size_t arglen = strlen(args);

	for (i = 0; i < index->size; i++)
	{
		if (!my_strnicmp(index->entries[i].title, args, arglen))
		{
			int j;
			char *text = NULL;
			if (found++)
			{
				m_s3cat(&others, " , ", index->entries[i].title);
				continue;
			}
			if (do_hook(HELPTOPIC_LIST, "%s", index->entries[i].title))
				put_it("%s", convert_output_format("$G \002$0\002: Help on Topic: \002$1-\002",
					"%s %s", version, index->entries[i].title));
			for (j = 0; (text = index->entries[i].contents[j]) != NULL; j++)
			{
				if (do_hook(HELPSUBJECT_LIST, "%s , %s", index->entries[i].title, text))
				{
					in_chelp++;
					put_it("%s", convert_output_format(text, NULL));
					in_chelp--;
				}
			}		
			text = index->entries[i].relates;
			if (text && do_hook(HELPTOPIC_LIST, "%s", text))
				put_it("%s", convert_output_format(text, NULL));
		}
		else if (found)
			break;
	}
	if (!found)
	{
		if (do_hook(HELPTOPIC_LIST, "%s", args))
			bitchsay("No help on %s", args);
	}

	if (others && found)
	{
		if (do_hook(HELPTOPIC_LIST, "%d %s", found, others))
			put_it("Other %d subjects: %s", found - 1, others);
	}
	new_free(&others);
}

#ifndef PUBLIC_ACCESS
void get_script_help(const char *subject)
{
	if (!script_help.size)
	{
		FILE *help_file;
		char *path = NULL;

		malloc_strcpy(&path, get_string_var(SCRIPT_HELP_VAR));
		help_file = uzfopen(&path, get_string_var(LOAD_PATH_VAR), 0);
		new_free(&path);
		if (!help_file)
			return;

		read_file(help_file, 1);
		fclose(help_file);
	}
	get_help_topic(subject, 1);
}
#endif

BUILT_IN_COMMAND(chelp)
{
	int reload = 0;

	reset_display_target();

	if (args && !my_strnicmp(args, "-dump", 4))
	{
		next_arg(args, &args);
		reload = 1;
	}

	if (reload || !bitchx_help.size)
	{
		char *help_dir = NULL;
		FILE *help_file;
#ifdef PUBLIC_ACCESS
		malloc_strcpy(&help_dir, DEFAULT_BITCHX_HELP_FILE);
#else
		malloc_strcpy(&help_dir, get_string_var(BITCHX_HELP_VAR));
#endif
		help_file = uzfopen(&help_dir, get_string_var(LOAD_PATH_VAR), 1);
		new_free(&help_dir);
		if (!help_file)
			return;

		read_file(help_file, 0);
		fclose(help_file);
	}	

	if (!args || !*args)
		userage(command, helparg);
	else
		get_help_topic(args, 0);
}

static void free_index(struct chelp_index *index)
{
	int i, j;

	for (i = 0; i < index->size; i++)
	{
		for (j = 0; index->entries[i].contents[j]; j++)
			new_free(&index->entries[i].contents[j]);
		new_free(&index->entries[i].contents);
		new_free(&index->entries[i].title);
		new_free(&index->entries[i].relates);
	}
	new_free(&index->entries);
	index->size = 0;
}

static int compare_chelp(const void *va, const void *vb)
{
    const struct chelp_entry *a = va, *b = vb;
    return my_stricmp(a->title, b->title);
}

/* Both the int count and the byte size passed to RESIZE must fit. */
static int next_capacity(int capacity, size_t width)
{
	if (capacity > INT_MAX / 2 || (size_t)capacity > (size_t)-1 / width / 2)
		return 0;
	return capacity ? capacity * 2 : 16;
}

int read_file(FILE *help_file, int helpfunc)
{
	char line[BIG_BUFFER_SIZE + 1];
	int topic_capacity = 0, line_capacity = 0, lines = 0;
	struct chelp_entry *topic = NULL;
	struct chelp_index *current = helpfunc ? &script_help : &bitchx_help;
	struct chelp_index loaded = { 0, NULL };

	for (;;)
	{
		size_t len;
		int c;

		/*
		 * fgets() writes the last byte of the buffer only when it
		 * fills it.  The rest of a line that does not fit is skipped,
		 * so that it is not read as a line of its own: the rest of a
		 * comment or body line would become a topic.
		 */
		line[sizeof line - 1] = '\n';
		if (!fgets(line, sizeof line, help_file))
			break;
		if (!line[sizeof line - 1] && line[sizeof line - 2] != '\n')
			while ((c = getc(help_file)) != EOF && c != '\n')
				;

		/*
		 * A line that starts with a NUL byte has length 0.  One CR
		 * at the end of the text read is dropped with the LF, so that
		 * a CRLF file gives the same topics as an LF one.
		 */
		len = strlen(line);
		if (len && line[len - 1] == '\n')
			line[--len] = '\0';
		if (len && line[len - 1] == '\r')
			line[--len] = '\0';

		if (!*line || *line == '#')
			continue;

		if (*line == ' ')
		{
			if (!topic)
				continue;
			if (lines == line_capacity - 1)
			{
				line_capacity = next_capacity(line_capacity, sizeof(char *));
				if (!line_capacity)
					goto failed;
				RESIZE(topic->contents, char *, line_capacity);
			}
			topic->contents[lines++] = m_strdup(line);
			topic->contents[lines] = NULL;
			continue;
		}

		/*
		 * All eight characters of -RELATED must match, so that
		 * the text after them is within the line.  A second
		 * -RELATED for the same topic replaces the first.
		 */
		if (!my_strnicmp(line, "-RELATED", 8))
		{
			if (topic)
				malloc_strcpy(&topic->relates, line + 8);
			continue;
		}

		if (loaded.size == topic_capacity)
		{
			topic_capacity = next_capacity(topic_capacity, sizeof *topic);
			if (!topic_capacity)
				goto failed;
			RESIZE(loaded.entries, *topic, topic_capacity);
		}
		topic = &loaded.entries[loaded.size++];
		topic->title = m_strdup(line);
		topic->relates = NULL;
		lines = 0;
		line_capacity = 2; /* One line and the terminating NULL. */
		topic->contents = new_malloc(line_capacity * sizeof(char *));
		topic->contents[0] = NULL;
	}

	if (ferror(help_file))
		goto failed;

	/* No topic gives no array, and qsort() must not be passed NULL. */
	if (loaded.size)
		qsort(loaded.entries, loaded.size, sizeof *loaded.entries, compare_chelp);

	free_index(current);
	*current = loaded;
	return 0;

failed:
	/* Keep the last complete index on a read error or capacity overflow. */
	free_index(&loaded);
	return -1;
}
#endif
