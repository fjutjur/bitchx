/*
 * DCC offers from another user.  The first byte picks the settings, each
 * following line is one CTCP DCC request, so that a later RESUME, ACCEPT or
 * repeated offer meets the state the earlier ones left.
 */
#include "client.h"
#include <stdio.h>
#include <string.h>

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	fuzz_start_client();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const char *const settings[] = {
		"DCC_AUTOGET", "DCC_AUTORESUME", "DCC_AUTORENAME" };
	const char *line = (const char *)data + 1, *end = (const char *)data + size;
	char text[4096];
	size_t i;

	if (!size)
		return 0;
	for (i = 0; i < sizeof settings / sizeof *settings; i++)
	{
		snprintf(text, sizeof text, "/set %s %s", settings[i],
			data[0] >> i & 1 ? "ON" : "OFF");
		fuzz_command(text);
	}

	fuzz_connect();
	while (line < end)
	{
		const char *newline = memchr(line, '\n', end - line);
		size_t length = (newline ? newline : end) - line;
		int wrote;

		wrote = snprintf(text, sizeof text,
			":peer!user@host.test PRIVMSG fuzz :\001DCC %.*s\001",
			(int)(length < 2000 ? length : 2000), line);
		fuzz_server_line(text, wrote);
		line += length + 1;
	}
	fuzz_disconnect();
	return 0;
}
