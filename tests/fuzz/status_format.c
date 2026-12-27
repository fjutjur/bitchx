/*
 * Text that goes through a format on its way to the screen.  The first byte
 * picks the part, the next two its settings, and the rest is one field to a
 * line:
 *  0  convert_output_format(): a format and its arguments
 *  1  the status bar: two formats, channel, topic, nick, query, user mode
 *     and server name
 *  2  the terminal's title: a format, channel, nick and server name
 */
#include "irc.h"
#include "struct.h"
#include "cset.h"
#include "ircaux.h"
#include "misc.h"
#include "screen.h"
#include "server.h"
#include "status.h"
#include "translat.h"
#include "vars.h"
#include "window.h"
#include "client.h"

#undef malloc
#undef free

#define FIELDS 8

char *stat_convert_format(Window *, char *);
extern char translation;
extern unsigned char transToClient[256];

static char *status_format[2];

#define WIDTH_DIGITS 4

/*
 * A format may run any script function, $exec() too, and only the user can
 * set one.  Here it keeps the "$" of $0, $1-, $-2, $~ and $*, and of the
 * same with a width, as in $[-10]0.  A width is cut to four digits: the
 * client allocates what is asked for, 4096 bytes hold several hundred of
 * these, and the sum must stay far below the memory limit in run.sh.
 */
static void drop_scripts(char *format)
{
	char *in = format, *out = format;

	while (*in)
	{
		const char *next = in + 1;
		size_t width = 0, digits = 0;

		if (*in != '$')
		{
			*out++ = *in++;
			continue;
		}
		if (*next == '[')
		{
			width = next[1] == '-' ? 2 : 1;
			digits = strspn(next + width, "0123456789");
			next += width + digits;
			if (*next++ != ']')
			{
				in++;
				continue;
			}
		}
		if (!*next || !strchr("0123456789-~*", *next))
		{
			in++;
			continue;
		}
		if (width)
		{
			/* "$[", the sign, the digits and "]" */
			const size_t kept = 1 + width +
				(digits < WIDTH_DIGITS ? digits : WIDTH_DIGITS);

			memmove(out, in, kept);
			out += kept;
			*out++ = ']';
			in += 1 + width + digits + 1;
		}
		else
			*out++ = *in++;
	}
	*out = 0;
}

static void convert_format(const uint8_t *option, char **field)
{
	const int fset = (option[0] | (option[1] & 0x3f) << 8) % NUMBER_OF_FSET;
	const char *format;

	BX_set_int_var(TIMESTAMP_VAR, option[1] >> 6 & 1);
	if (option[1] & 0x80)
	{
		drop_scripts(field[0]);
		format = field[0];
	}
	else
	{
		format = BX_fget_string_var(fset);
		/* These two give a time to $strftime(), which would undo the
		 * escaping of any text.  The client passes them a number there,
		 * so they get only its own arguments. */
		if (fset == FORMAT_LASTLOG_FSET)
		{
			BX_convert_output_format(format, "%l %s",
				(unsigned long)option[0] * 3600UL, field[1]);
			return;
		}
		if (fset == FORMAT_SEND_AWAY_FSET)
		{
			BX_convert_output_format(format, "%l %l %s",
				(unsigned long)option[0] * 3600UL,
				(unsigned long)option[1] * 60UL, field[1]);
			return;
		}
	}

	/* A built-in format gets the arguments as they come from the network:
	 * any "$" in them must stay text.  __wrap_fork() and
	 * fuzz_check_aliases() are the witnesses. */
	BX_convert_output_format(format, "%s %s %s %s %d %c", field[1], field[2],
		field[3], field[4], (int)strlen(field[1]), *field[2]);
	BX_convert_output_format(format, "%s", field[1]);
	BX_convert_output_format(format, NULL, NULL);
}

static void server_line(const char *start, const char *text)
{
	char line[4096];
	int length = snprintf(line, sizeof line, "%s%s", start, text);

	fuzz_server_line(line, length < (int)sizeof line ? length : (int)sizeof line - 1);
}

static void draw_status(const uint8_t *option, char **field)
{
	static const enum VAR_TYPES settings[] = {
		REVERSE_STATUS_VAR, STATUS_NO_REPEAT_VAR, FULL_STATUS_LINE_VAR,
		SHOW_STATUS_ALL_VAR, HIDE_PRIVATE_CHANNELS_VAR, DISPLAY_ANSI_VAR };
	Window *win = current_window;
	const int columns = win->screen->co, lines = win->double_status;
	char *text;
	size_t i;

	for (i = 0; i < sizeof settings / sizeof *settings; i++)
		BX_set_int_var(settings[i], option[0] >> i & 1);
	BX_set_int_var(CHANNEL_NAME_WIDTH_VAR, option[0] >> 6 ? 10 * (option[0] >> 6) : 0);

	fuzz_connect();
	if (*field[2])
	{
		server_line(":fuzz!me@home.test JOIN :#", field[2]);
		server_line(":irc.test 324 fuzz #chan +", field[6]);
	}
	if (win->current_channel)
	{
		char start[BIG_BUFFER_SIZE];

		snprintf(start, sizeof start, ":irc.test 332 fuzz %s :", win->current_channel);
		server_line(start, field[3]);
	}
	server_line(":fuzz MODE fuzz :+", field[6]);
	if (win->server >= 0)
	{
		Server *server = BX_get_server_list() + win->server;

		if (*field[4])
			malloc_strcpy(&server->nickname, field[4]);
		if (*field[7])
		{
			malloc_strcpy(&server->itsname, field[7]);
			malloc_strcpy(&server->away, field[7]);
		}
	}
	if (*field[5])
		malloc_strcpy(&win->query_nick, field[5]);

	win->screen->co = 20 + option[1];
	win->double_status = 1;
	BX_set_wset_string_var(win->wset, STATUS_FORMAT1_WSET, field[0]);
	BX_set_wset_string_var(win->wset, STATUS_FORMAT2_WSET, field[1]);
	BX_build_status(win, NULL, 0);
	make_status(win);
	/* The same line, but returned and not drawn. */
	text = stat_convert_format(win, field[0]);
	if (strchr(text, '\033'))
		fuzz_fail("the status bar let an escape through");
	new_free(&text);

	win->screen->co = columns;
	win->double_status = lines;
	new_free(&win->query_nick);
	BX_set_wset_string_var(win->wset, STATUS_FORMAT1_WSET, status_format[0]);
	BX_set_wset_string_var(win->wset, STATUS_FORMAT2_WSET, status_format[1]);
	fuzz_disconnect();
	BX_build_status(win, NULL, 0);
}

static void set_title(const uint8_t *option, char **field)
{
	static const char start[] = "\033]2;";
	Window *win = current_window;
	Screen *old_screen = output_screen;
	FILE *terminal, *old_terminal = win->screen->fpout;
	char *title = NULL, *channel;
	size_t size = 0, i;

	if (option[0] & 1)
	{
		drop_scripts(field[0]);
		BX_fset_string_var(FORMAT_XTERM_TITLE_FSET, field[0]);
	}
	/* A table that turns printable characters into controls, and back. */
	if ((translation = option[0] >> 1 & 1))
		for (i = 0; i < 256; i++)
			transToClient[i] = i ^ option[1];
	fuzz_connect();
	if (*field[3] && win->server >= 0)
		malloc_strcpy(&BX_get_server_list()[win->server].itsname, field[3]);
	strlcpy(nickname, field[2], NICKNAME_LEN + 1);
	channel = win->current_channel;
	win->current_channel = *field[1] ? field[1] : NULL;

	if (!(terminal = open_memstream(&title, &size)))
		fuzz_fail("no memory stream");
	win->screen->fpout = terminal;
	output_screen = win->screen;
	dumb_mode = 0;
	BX_xterm_settitle();
	dumb_mode = 1;
	output_screen = old_screen;
	win->screen->fpout = old_terminal;
	fclose(terminal);

	if (size < sizeof start || memcmp(title, start, sizeof start - 1) ||
	    title[size - 1] != '\007')
		fuzz_fail("no complete title was written");
	for (i = sizeof start - 1; i < size - 1; i++)
	{
		const unsigned char c = title[i];

		if (c < 0x20 || c == 0x7f)
			fuzz_fail("the title holds a control character");
		if (c == 0xc2 && (unsigned char)title[i + 1] >= 0x80 &&
		    (unsigned char)title[i + 1] < 0xa0)
			fuzz_fail("the title holds a C1 control character");
	}
	free(title);

	win->current_channel = channel;
	strlcpy(nickname, "fuzz", NICKNAME_LEN + 1);
	translation = 0;
	BX_fset_string_var(FORMAT_XTERM_TITLE_FSET, NULL);
	fuzz_disconnect();
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	static const enum WSET_TYPES formats[] = {
		STATUS_FORMAT1_WSET, STATUS_FORMAT2_WSET };
	size_t i;

	fuzz_start_client();
	fuzz_command("/set STATUS_DOES_EXPANDOS OFF");
	fuzz_command("/set XTERM_TITLE ON");
	/* xterm_settitle() asks for it; nothing connects to a display. */
	setenv("DISPLAY", ":0", 1);
	for (i = 0; i < 2; i++)
	{
		const char *text = BX_get_wset_string_var(current_window->wset, formats[i]);

		status_format[i] = strdup(text ? text : "");
	}
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static char none[] = "";
	char *text, *next, *field[FIELDS];
	int i;

	if (size < 3)
		return 0;
	text = malloc(size - 3 + 1);
	memcpy(text, data + 3, size - 3);
	text[size - 3] = 0;
	/* Each field ends at its own allocation, so ASan sees any read past it. */
	for (i = 0, next = text; i < FIELDS; i++)
	{
		char *line = next ? strsep(&next, "\n") : none;

		field[i] = strdup(line);
	}
	free(text);

	switch (data[0] % 3)
	{
		case 0: convert_format(data + 1, field); break;
		case 1: draw_status(data + 1, field); break;
		case 2: set_title(data + 1, field); break;
	}
	fuzz_check_aliases();
	for (i = 0; i < FIELDS; i++)
		free(field[i]);
	return 0;
}
