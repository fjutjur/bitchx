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

/* Close the connection and every DCC the input left behind. */
void fuzz_disconnect(void);

/* Report a broken promise of the code under test. */
void fuzz_fail(const char *what);

#endif
