/*
 * The code that makes remote text safe to show, log and send on.  The first
 * three bytes pick the settings, the rest is the text.
 */
#include "irc.h"
#include "struct.h"
#include "ctcp.h"
#include "ircaux.h"
#include "misc.h"
#include "screen.h"
#include "vars.h"
#include "client.h"

#undef malloc
#undef free

/* The text ends exactly at its allocation, so ASan sees any read past it. */
static char *copy_of(const char *text, size_t room)
{
	size_t length = strlen(text);
	char *copy = malloc(length + 1 > room ? length + 1 : room);

	memcpy(copy, text, length + 1);
	return copy;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	fuzz_start_client();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char *text, *work, *out, **lines;
	size_t length, room, i;
	int flags, max_lines, lhs, rhs;

	if (size < 3)
		return 0;
	flags = data[0] | (data[1] & 7) << 8;
	BX_set_int_var(DISPLAY_ANSI_VAR, data[1] >> 3 & 1);
	BX_set_int_var(DISPLAY_PC_CHARACTERS_VAR, (data[1] >> 4) % 6);
	max_lines = data[2] >> 4;

	text = malloc(size - 3 + 1);
	memcpy(text, data + 3, size - 3);
	text[size - 3] = 0;
	/* No caller has a longer line than this. */
	if (strlen(text) > BIG_BUFFER_SIZE)
		text[BIG_BUFFER_SIZE] = 0;
	length = strlen(text);

	/* What reaches the terminal holds no raw escape. */
	out = BX_strip_ansi(text);
	if (strchr(out, '\033'))
		fuzz_fail("strip_ansi() let an escape through");
	new_free(&out);

	/* As parse_server() calls it, and with the tight buffer of a sender. */
	room = length * 3 + 1;
	work = copy_of(text, room);
	BX_mangle_line(work, flags, room);
	if ((flags & MANGLE_ESCAPES) && strchr(work, '\033'))
		fuzz_fail("mangle_line() let an escape through");
	free(work);
	work = copy_of(text, length + 1);
	BX_mangle_line(work, flags, length + 1);
	free(work);

	/* The lines of a window, for a width between 20 and 275 columns. */
	lines = BX_prepare_display(text, 20 + data[2], &max_lines,
		data[1] >> 7 ? PREPARE_NOWRAP : 0);
	for (i = 0; lines[i]; i++)
		if (strchr(lines[i], '\033'))
			fuzz_fail("prepare_display() let an escape through");

	for (i = 0; i < length; i++)
		if (text[i] == '\003')
			BX_skip_ctl_c_seq(text + i, &lhs, &rhs, 0);

	work = malloc(length + 1);
	BX_strip_control(text, work);
	free(work);
	stripansicodes(text);

	/* Unquoting is the inverse of quoting. */
	work = ctcp_quote_it(text, length);
	out = ctcp_unquote_it(work, &i);
	if (i != length || memcmp(out, text, length))
		fuzz_fail("CTCP quoting does not round-trip");
	new_free(&out);
	new_free(&work);
	out = ctcp_unquote_it(text, &i);
	new_free(&out);

	free(text);
	return 0;
}
