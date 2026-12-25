/* Lines from a hostile server, or relayed by it from hostile users. */
#include "client.h"
#include <string.h>

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	fuzz_start_client();
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	const char *line = (const char *)data, *end = line + size;

	fuzz_connect();
	while (line < end)
	{
		const char *newline = memchr(line, '\n', end - line);
		size_t length = (newline ? newline : end) - line;

		fuzz_server_line(line, length);
		line += length + 1;
	}
	fuzz_disconnect();
	return 0;
}
