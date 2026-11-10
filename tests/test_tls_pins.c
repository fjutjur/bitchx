/* Regression tests for fail-closed pin reads. See COPYRIGHT. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include "tls.h"

static const unsigned char fp[32] = {0};
static const char pin[] = "irc.example 6697 "
    "0000000000000000000000000000000000000000000000000000000000000000\n";

static void put(const char *path, const void *data, size_t len)
{
    FILE *f = fopen(path, "w");
    assert(f);
    assert(fwrite(data, 1, len, f) == len);
    assert(fclose(f) == 0);
}

int main(void)
{
    char dir[] = "/tmp/bitchx-pins-XXXXXX", path[128], target[128];
    unsigned char other[32] = {1};
    char *large, err[512];
    int others;
    assert(mkdtemp(dir));
    snprintf(path, sizeof path, "%s/tls_pins", dir);
    snprintf(target, sizeof target, "%s/target", dir);
    assert(tls_pin_check(path, "irc.example", 6697, fp) == 0);
    assert(symlink(target, path) == 0);
    assert(tls_pin_check(path, "irc.example", 6697, fp) == -2);
    put(target, pin, sizeof pin - 1);
    assert(tls_pin_check(path, "irc.example", 6697, fp) == 1);
    assert(tls_pin_check(path, "IRC.EXAMPLE", 6697, other) == -1);
    assert(tls_pin_check(path, "irc.example", 7000, fp) == 0);
    assert(unlink(path) == 0);
    assert(unlink(target) == 0);
    assert(mkfifo(path, 0600) == 0);
    alarm(3);
    assert(tls_pin_check(path, "irc.example", 6697, fp) == -2);
    alarm(0);
    assert(unlink(path) == 0);
    assert(mkdir(path, 0700) == 0);
    assert(tls_pin_check(path, "irc.example", 6697, fp) == -2);
    assert(rmdir(path) == 0);

    large = malloc(256 * 1024 + 1);
    assert(large);
    memset(large, '\n', 256 * 1024 + 1);
    memcpy(large, pin, sizeof pin - 1);
    put(path, large, 256 * 1024);
    assert(tls_pin_check(path, "irc.example", 6697, fp) == 1);
    put(path, large, 256 * 1024 + 1);
    assert(tls_pin_check(path, "irc.example", 6697, fp) == -2);
    /* A malformed suffix must override an otherwise matching pin. */
    memcpy(large + sizeof pin - 1, "irc.example 6697 bad\n", 21);
    put(path, large, sizeof pin - 1 + 21);
    assert(tls_pin_check(path, "irc.example", 6697, fp) == -2);
    put(path, "#\0\n", 3);
    assert(tls_pin_check(path, "irc.example", 6697, fp) == -2);
    free(large);
    assert(unlink(path) == 0);
    /* First-use and additive acceptance share the locked editor. */
    assert(tls_pins_edit(path, "irc.example", 6697, fp, TLS_PIN_FIRST,
                         NULL, NULL, &others, err, sizeof err) == 1);
    assert(tls_pins_edit(path, "irc.example", 6697, other, TLS_PIN_FIRST,
                         NULL, NULL, &others, err, sizeof err) == -1);
    assert(others == 1 && strstr(err, "-ADD"));
    assert(tls_pin_check(path, "irc.example", 6697, fp) == 1);
    assert(tls_pin_check(path, "irc.example", 6697, other) == -1);
    assert(tls_pins_edit(path, "irc.example", 6697, other, 1,
                         NULL, NULL, &others, err, sizeof err) == 1);
    assert(tls_pin_check(path, "irc.example", 6697, fp) == 1);
    assert(tls_pin_check(path, "irc.example", 6697, other) == 1);
    assert(unlink(path) == 0);
    assert(rmdir(dir) == 0);
    puts("TLS pins: PASS");
    return 0;
}
