/*
 * What a server says about channels and the users on them.  The first byte
 * picks the settings.  Each following line is one record: a letter for the
 * message (see messages[]), 2 for #alt or anything else for #chan, and the
 * text that goes into it.  The text is also used as a user's address and
 * as a mask.
 */
#include "irc.h"
#include "struct.h"
#include "ircaux.h"
#include "misc.h"
#include "vars.h"
#include "client.h"

#undef malloc
#undef free

extern int cluster_cut;

/* % is the channel, * the text of the record.  Only names that end in two or
 * three letters count as the servers of a netsplit; see check_split(). */
static const struct {
	char key;
	const char *line;
} messages[] = {
	{ 'S', ":irc.test 005 fuzz * :are supported by this server" },
	{ 'J', ":* JOIN :%" },
	{ 'N', ":irc.test 353 fuzz = % :*" },
	{ 'n', ":irc.test 366 fuzz % :*" },
	{ 'W', ":irc.test 352 fuzz % *" },
	{ 'w', ":irc.test 315 fuzz % :*" },
	{ 'M', ":irc.test 324 fuzz % *" },
	{ 'C', ":irc.test 329 fuzz % *" },
	{ 'B', ":irc.test 367 fuzz % *" },
	{ 'b', ":irc.test 368 fuzz % :*" },
	{ 'E', ":irc.test 348 fuzz % *" },
	{ 'e', ":irc.test 349 fuzz % :*" },
	{ 'U', ":irc.test 302 fuzz :*" },
	{ '1', ":irc.test 311 fuzz *" },
	{ '2', ":irc.test 312 fuzz *" },
	{ '3', ":irc.test 313 fuzz *" },
	{ '4', ":irc.test 314 fuzz *" },
	{ '6', ":irc.test 316 fuzz *" },
	{ '7', ":irc.test 317 fuzz *" },
	{ '8', ":irc.test 318 fuzz *" },
	{ '9', ":irc.test 319 fuzz *" },
	{ 'm', ":peer!user@host.test MODE % *" },
	{ 's', ":irc.test MODE % *" },
	{ 'c', ":peer!user@host.test NICK :*" },
	{ 'f', ":fuzz!me@home.test NICK :*" },
	{ 'T', ":peer!user@host.test TOPIC % :*" },
	{ 't', ":irc.test 332 fuzz % :*" },
	{ 'h', ":irc.test 333 fuzz % *" },
	{ 'K', ":peer!user@host.test KICK % *" },
	{ 'P', ":* PART % :bye" },
	{ 'Q', ":* QUIT :a.tst b.tst" },
	{ 'q', ":other!user@host.test QUIT :*" },
	{ 'j', ":fuzz!me@home.test JOIN %" },
	{ 'p', ":fuzz!me@home.test PART %" },
};

static void send_record(const char *record, size_t length)
{
	char line[4096];
	const char *format = NULL, *channel;
	size_t i, used = 0;

	if (length < 2)
		return;
	for (i = 0; i < sizeof messages / sizeof *messages; i++)
		if (messages[i].key == record[0])
			format = messages[i].line;
	if (!format)
		format = messages[(uint8_t)record[0] %
			(sizeof messages / sizeof *messages)].line;
	channel = record[1] == '2' ? "#alt" : "#chan";
	record += 2;
	length = length - 2 < 2000 ? length - 2 : 2000;

	for (; *format; format++)
	{
		if (*format == '%')
			used += sprintf(line + used, "%s", channel);
		else if (*format == '*')
		{
			memcpy(line + used, record, length);
			used += length;
		}
		else
			line[used++] = *format;
	}
	fuzz_server_line(line, used);
}

/* Host masks and wildcards, for the text as an address and as a mask. */
static void match_masks(const char *text, size_t length)
{
	static const char plain[] = "abcdefghijklmnopqrstuvwxyz"
		"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.:-_";
	char *copy, *at, *space, *mask, *cut;

	if (length > 2000)
		length = 2000;
	copy = malloc(length + 1);
	memcpy(copy, text, length);
	copy[length] = 0;

	at = strchr(copy, '!');
	at = at ? at + 1 : copy;
	if ((cut = cluster(at)))
	{
		mask = malloc(strlen(cut) + 5);
		sprintf(mask, "*!%s", cut);
		BX_wild_match(mask, copy);
		/* A ban made from an address must match that address. */
		if (at > copy && !cluster_cut && strchr(at, '@') &&
		    strspn(copy, plain) == (size_t)(at - copy) - 1 &&
		    strspn(at, plain) + 1 + strspn(strchr(at, '@') + 1, plain) == strlen(at) &&
		    !BX_wild_match(mask, copy))
			fuzz_fail("the mask from cluster() does not match its address");
		free(mask);
	}

	BX_wild_match(copy, "peer!user@host.test");
	BX_wild_match("*!*user@*.test", copy);
	/* The first word against the rest. */
	if ((space = strchr(copy, ' ')))
	{
		*space = 0;
		BX_wild_match(copy, space + 1);
		BX_wild_match(space + 1, copy);
	}
	free(copy);
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	fuzz_start_client();
	fuzz_command("/set AUTO_REJOIN 0");
	fuzz_command("/set AUTO_UNBAN 0");
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const enum VAR_TYPES settings[] = {
		COMPRESS_MODES_VAR, BITCH_VAR, HACKING_VAR, JOINFLOOD_VAR,
		KICK_IF_BANNED_VAR, LLOOK_VAR, HIDE_PRIVATE_CHANNELS_VAR,
		AUTO_NSLOOKUP_VAR };
	static const char join[] = ":fuzz!me@home.test JOIN :#alt";
	const char *line = (const char *)data + 1, *end = (const char *)data + size;
	size_t i;

	if (!size)
		return 0;
	for (i = 0; i < sizeof settings / sizeof *settings; i++)
		BX_set_int_var(settings[i], data[0] >> i & 1);

	fuzz_connect();
	fuzz_server_line(join, sizeof join - 1);
	while (line < end)
	{
		const char *newline = memchr(line, '\n', end - line);
		size_t length = (newline ? newline : end) - line;

		send_record(line, length);
		if (length > 2)
			match_masks(line + 2, length - 2);
		line += length + 1;
	}
	fuzz_disconnect();
	return 0;
}
