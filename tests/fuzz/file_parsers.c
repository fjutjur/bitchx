/*
 * Files the client reads from its own directory, and the answers of a name
 * server.  The first byte picks the parser, the second its settings, and
 * the rest is the file or packet:
 *  0  a translation table
 *  1  the help file; its first line is the topic asked for
 *  2  the TLS pins
 *  3  the SASL accounts
 *  4  a server list
 *  5  a DNS packet
 */
#include "irc.h"
#include "struct.h"
#include "chelp.h"
#include "ircaux.h"
#include "misc.h"
#include "screen.h"
#include "server.h"
#include "tls.h"
#include "translat.h"
#include "vars.h"
#include "window.h"
#include "client.h"

#include <fcntl.h>
#include <netdb.h>
#include <sys/stat.h>

#undef malloc
#undef free

/* Each server of a list costs time, and 4096 bytes can name 2000. */
#define SERVER_LIST_MAX 512

extern char translation;
extern unsigned char transToClient[256], transFromClient[256];
void remove_from_server_list(int);

/* Not a name uzfopen() would start a decompressor for: it must exist when
 * the client looks for it, and have no .gz, .bz2, .Z or .z. */
static char *write_file(const char *name, const void *data, size_t size, int mode)
{
	static char path[256];
	int fd;

	snprintf(path, sizeof path, "%s/%s", fuzz_directory(), name);
	unlink(path);
	fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
	if (fd < 0 || write(fd, data, size) != (ssize_t)size || fchmod(fd, mode) || close(fd))
		fuzz_fail("cannot write a file");
	return path;
}

static void remove_servers(void)
{
	int last;

	/* The first is the one that stays; see fuzz_start_client(). */
	while ((last = BX_server_list_size() - 1) > 0)
		remove_from_server_list(last);
	from_server = primary_server = -1;
}

static void read_translation(const uint8_t *data, size_t size)
{
	char name[] = "fuzz", text[256];
	char *path = write_file("FUZZ", data, size, 0600);
	int i, lines = 1;

	memset(transToClient, 0, sizeof transToClient);
	memset(transFromClient, 0, sizeof transFromClient);
	set_translation(current_window, name, 0);
	if (translation)
	{
		for (i = 0; i < 255; i++)
			text[i] = i + 1;
		text[255] = 0;
		BX_prepare_display(text, 80, &lines, 0);
	}
	translation = 0;
	BX_set_string_var(TRANSLATION_VAR, NULL);
	unlink(path);
}

static void read_help(const uint8_t *data, size_t size)
{
	static char command[] = "BHELP", usage[] = "- help";
	const uint8_t *newline = memchr(data, '\n', size);
	size_t length = newline ? (size_t)(newline - data) : size, i;
	char *file, *topic;
	char *path;

	topic = malloc(length + sizeof "-dump ");
	memcpy(topic, "-dump ", 6);
	memcpy(topic + 6, data, length);
	topic[6 + length] = 0;
	if (newline)
		length++;
	/* A -RELATED line is shown as a format, and the user's own help file
	 * may run scripts from there.  No "$", no script. */
	file = malloc(size - length + 1);
	for (i = length; i < size; i++)
		file[i - length] = data[i] == '$' ? '-' : data[i];

	path = write_file("help", file, size - length, 0600);
	BX_set_string_var(BITCHX_HELP_VAR, path);
	/* -dump reads the file again, and frees what the last one gave. */
	chelp(command, topic, NULL, usage);
	unlink(path);
	free(file);
	free(topic);
}

static void see_pin(void *arg, int line, const char *host, int port, const unsigned char *fp)
{
	char text[96];
	unsigned char back[32];

	if (!host)
		return;
	tls_format_fingerprint(fp, text);
	if (tls_parse_fingerprint(text, back) || memcmp(fp, back, sizeof back))
		fuzz_fail("a fingerprint does not survive being written");
}

static void read_pins(uint8_t option, const uint8_t *data, size_t size)
{
	static const char host[] = "irc.test";
	unsigned char fp[32];
	char err[512];
	int others;
	const char *path = write_file("tls_pins", data, size, 0600);

	memset(fp, 0xab, sizeof fp);
	tls_pin_check(path, host, 6697, fp);
	tls_pins_list(path, see_pin, NULL, err, sizeof err);
	if ((option & 1) && tls_pins_edit(path, host, 6697, fp,
			option & 2 ? TLS_PIN_FIRST : 1, see_pin, NULL, &others, err, sizeof err) >= 0 &&
	    tls_pin_check(path, host, 6697, fp) != 1)
		fuzz_fail("an added pin is not found");
	if ((option & 4) && tls_pins_edit(path, host, 6697, NULL, 0, see_pin,
			NULL, NULL, err, sizeof err) >= 0 &&
	    tls_pin_check(path, host, 6697, fp) != 0)
		fuzz_fail("a removed pin is still there");
	unlink(path);
}

static void read_accounts(uint8_t option, const uint8_t *data, size_t size)
{
	char host[] = "irc.test:6697";
	/* An accounts file that others can read is parsed but not used. */
	const char *path = write_file("sasl", data, size, option & 1 ? 0644 : 0600);

	BX_add_to_server_list("irc.test", 6697, NULL, "fuzz", NULL, 1, 1);
	sasl_prepare(from_server);
	sasl_prepare(from_server);
	if (option & 2)
		sasl_remove(host);
	remove_servers();
	unlink(path);
}

static void read_servers(const uint8_t *data, size_t size)
{
	char none[] = "[none]";
	char path[256];

	/* The network a list ends with is kept for the next one. */
	BX_build_server_list(none);
	strlcpy(path, write_file("servers", data,
		size < SERVER_LIST_MAX ? size : SERVER_LIST_MAX, 0600), sizeof path);
	BX_read_server_file(path);
	write_server_file(path);
	remove_servers();
	unlink(path);
}

static void read_dns(uint8_t option, const uint8_t *data, size_t size)
{
	static char name[] = "host.test", nick[] = "peer", user[] = "user", info[] = "seq";
	char address[4] = { 127, 0, 0, 1 };
	fd_set ready;
	int fd;

	if ((fd = ar_init(0)) == -1 &&
	    (fd = ar_init(ARES_INITLIST | ARES_INITSOCK | ARES_CALLINIT)) == -1)
		fuzz_fail("no resolver");
	h_errno = 0;
	if (option & 1)
		ar_gethostbyaddr(address, info, sizeof info, nick, user, name, NULL, -1, NULL, NULL);
	else
		ar_gethostbyname(name, info, sizeof info, nick, user, name, NULL, -1, NULL, NULL);
	fuzz_dns_answer(data, size);
	FD_ZERO(&ready);
	FD_SET(fd, &ready);
	print_nslookup(&ready);
	/* Still waiting, if the answer was of no use. */
	ar_delete(info, sizeof info);
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	char table[512 * 5 + 1], name[] = "fuzz";
	int i, used = 0;

	fuzz_start_client();
	/* Is the table read from the temporary HOME, as build.sh arranges? */
	for (i = 0; i < 512; i++)
		used += sprintf(table + used, "0x%02x%c", i & 255, i % 8 == 7 ? '\n' : ',');
	write_file("FUZZ", table, used, 0600);
	set_translation(current_window, name, 0);
	if (!translation)
		fuzz_fail("translation tables are not read from HOME; build in a new directory");
	translation = 0;
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	uint8_t option;

	if (size < 2)
		return 0;
	option = data[1];
	switch (*data % 6)
	{
		case 0: read_translation(data + 2, size - 2); break;
		case 1: read_help(data + 2, size - 2); break;
		case 2: read_pins(option, data + 2, size - 2); break;
		case 3: read_accounts(option, data + 2, size - 2); break;
		case 4: read_servers(data + 2, size - 2); break;
		case 5: read_dns(option, data + 2, size - 2); break;
	}
	return 0;
}
