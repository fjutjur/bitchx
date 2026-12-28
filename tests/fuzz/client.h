/* The real client inside a libFuzzer process.  See tests/fuzz/README. */
#ifndef FUZZ_CLIENT_H
#define FUZZ_CLIENT_H

#include <stddef.h>
#include <stdint.h>

/* Run the client's own start-up in a temporary HOME, up to its main loop. */
void fuzz_start_client(void);

/* Run one command line as if the user had typed it. */
void fuzz_command(const char *command);

/* Start from a fresh, logged-in server connection with one joined channel. */
void fuzz_connect(void);

/* One line as read from the server, without its line ending. */
void fuzz_server_line(const char *line, size_t length);

/* Close the connection and every DCC the input left behind, and drop its
 * timers, DNS queries, unfinished joins, and channels and users that left. */
void fuzz_disconnect(void);

/* Fail if the input left an alias or a variable, which would mean that its
 * text ran as a script.  fuzz_disconnect() does this too. */
void fuzz_check_aliases(void);

/* The client's own directory in the temporary HOME, ~/.BitchX. */
const char *fuzz_directory(void);

/* What the next recv() returns: a name server's packet, with its first two
 * bytes replaced by the id of the last query the client sent. */
void fuzz_dns_answer(const uint8_t *packet, size_t length);

/* Report a broken promise of the code under test. */
void fuzz_fail(const char *what);

#endif
