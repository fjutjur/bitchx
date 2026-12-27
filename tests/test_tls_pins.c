/* Regression tests for fail-closed pin reads. See COPYRIGHT. */
#undef NDEBUG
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
    size_t written;
    int rc;
    assert(f);
    written = fwrite(data, 1, len, f);
    assert(written == len);
    rc = fclose(f);
    assert(rc == 0);
}

int main(void)
{
    char dir[] = "/tmp/bitchx-pins-XXXXXX", path[128], target[128];
    unsigned char other[32] = {1};
    char *large, err[512];
    int others, rc;
    char *tmp = mkdtemp(dir);
    assert(tmp);
    snprintf(path, sizeof path, "%s/tls_pins", dir);
    snprintf(target, sizeof target, "%s/target", dir);
    rc = tls_pin_check(path, "irc.example", 6697, fp);
    assert(rc == 0);
    rc = symlink(target, path);
    assert(rc == 0);
    rc = tls_pin_check(path, "irc.example", 6697, fp);
    assert(rc == -2);
    put(target, pin, sizeof pin - 1);
    rc = tls_pin_check(path, "irc.example", 6697, fp);
    assert(rc == 1);
    rc = tls_pin_check(path, "IRC.EXAMPLE", 6697, other);
    assert(rc == -1);
    rc = tls_pin_check(path, "irc.example", 7000, fp);
    assert(rc == 0);
    rc = unlink(path);
    assert(rc == 0);
    rc = unlink(target);
    assert(rc == 0);
    rc = mkfifo(path, 0600);
    assert(rc == 0);
    alarm(3);
    rc = tls_pin_check(path, "irc.example", 6697, fp);
    assert(rc == -2);
    alarm(0);
    rc = unlink(path);
    assert(rc == 0);
    rc = mkdir(path, 0700);
    assert(rc == 0);
    rc = tls_pin_check(path, "irc.example", 6697, fp);
    assert(rc == -2);
    rc = rmdir(path);
    assert(rc == 0);

    large = malloc(256 * 1024 + 1);
    assert(large);
    memset(large, '\n', 256 * 1024 + 1);
    memcpy(large, pin, sizeof pin - 1);
    put(path, large, 256 * 1024);
    rc = tls_pin_check(path, "irc.example", 6697, fp);
    assert(rc == 1);
    put(path, large, 256 * 1024 + 1);
    rc = tls_pin_check(path, "irc.example", 6697, fp);
    assert(rc == -2);
    /* A malformed suffix must override an otherwise matching pin. */
    memcpy(large + sizeof pin - 1, "irc.example 6697 bad\n", 21);
    put(path, large, sizeof pin - 1 + 21);
    rc = tls_pin_check(path, "irc.example", 6697, fp);
    assert(rc == -2);
    put(path, "#\0\n", 3);
    rc = tls_pin_check(path, "irc.example", 6697, fp);
    assert(rc == -2);
    free(large);
    rc = unlink(path);
    assert(rc == 0);
    /* First-use and additive acceptance share the locked editor. */
    rc = tls_pins_edit(path, "irc.example", 6697, fp, TLS_PIN_FIRST,
                       NULL, NULL, &others, err, sizeof err);
    assert(rc == 1);
    rc = tls_pins_edit(path, "irc.example", 6697, other, TLS_PIN_FIRST,
                       NULL, NULL, &others, err, sizeof err);
    assert(rc == -1);
    assert(others == 1 && strstr(err, "-ADD"));
    rc = tls_pin_check(path, "irc.example", 6697, fp);
    assert(rc == 1);
    rc = tls_pin_check(path, "irc.example", 6697, other);
    assert(rc == -1);
    rc = tls_pins_edit(path, "irc.example", 6697, other, 1,
                       NULL, NULL, &others, err, sizeof err);
    assert(rc == 1);
    rc = tls_pin_check(path, "irc.example", 6697, fp);
    assert(rc == 1);
    rc = tls_pin_check(path, "irc.example", 6697, other);
    assert(rc == 1);
    rc = unlink(path);
    assert(rc == 0);
    rc = rmdir(dir);
    assert(rc == 0);
    puts("TLS pins: PASS");
    return 0;
}
