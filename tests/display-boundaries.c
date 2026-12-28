/* Exercise the real display normalizer at allocation boundaries. */
#undef NDEBUG
#include "irc.h"
#include "struct.h"
#include "vars.h"
#include "screen.h"
#include "ircaux.h"
#include "module.h"

char *_modname_;
static Function_ptr functions[1000];
Function_ptr *global = functions;
#include <assert.h>
#include <stdarg.h>

int termfeatures;
static int ansi = 1;
static int eightbit = 1;
int term_eight_bit(void) { return eightbit; }
int BX_get_int_var(enum VAR_TYPES var)
{
    return var == DISPLAY_ANSI_VAR ? ansi : 4;
}
void *n_malloc(size_t n, const char *m, const char *f, const int l)
{
    void *p = malloc(n); assert(p); return p;
}
void *n_realloc(void *p, size_t n, const char *m, const char *f, const int l)
{
    p = realloc(p, n); assert(p); return p;
}
void ircpanic(const char *fmt, ...) { abort(); }

static void check(const char *text, const char *expected)
{
    /* Exact allocation makes reads beyond the terminator visible to ASan. */
    char *input = strdup(text);
    char *out = BX_strip_ansi(input);
    assert(!strcmp(out, expected));
    free(input);
    free(out);
}

int main(void)
{
    global[NEW_MALLOC] = (Function_ptr)n_malloc;
    global[NEW_REALLOC] = (Function_ptr)n_realloc;
    global[GET_INT_VAR] = (Function_ptr)BX_get_int_var;
    global[SKIP_CTL_C_SEQ] = (Function_ptr)BX_skip_ctl_c_seq;
    global[IRCPANIC] = (Function_ptr)ircpanic;
    const char *tails[] = {"\033", "\033(", "\033)", "\033#", "\033*",
        "\033+", "\033$", "\033@", "\033[", "\033[1;2;3;4;5;6;7;8;9;10;",
        "\033]unfinished", "\033Punfinished", "\033Gunfinished", NULL};
    int i;
    for (ansi = 0; ansi <= 1; ansi++)
        for (i = 0; tails[i]; i++)
            check(tails[i], "");
    eightbit = 0;
    check("\233]52;c;secret\007", "\026[\026]52;c;secret\007");
    eightbit = 1;
    check("plain text", "plain text");
    check("\305\233 \304\233", "\305\233 \304\233"); /* ś ě: 0x9b as UTF-8 continuation */
    check("\233", "\026[\026"); /* standalone C1 CSI remains visible */
    /* Every other C1 control the same way: OSC, ST, DCS, raw or as UTF-8 */
    check("\235\234\220\205", "\026]\026\026\\\026\026P\026\026E\026");
    check("\302\235x\302\233", "\026]\026x\026[\026");
    check("\302\240\305\235", "\302\240\305\235"); /* U+00A0, U+015D stay */
    check("\305\233\233", "\305\233\026[\026");
    check("\300\233", "\300\026[\026"); /* malformed overlong lead */
    check("\305", "\305"); /* truncated sequence at the NUL */
    check("\022123", "\022123");
    check("\022", "");
    check("\0221", "1");
    check("\02212", "12");
    check("\022\033]52;c;secret\007", "");
    check("\022\033[31mred", "\00331red");
    /* Deterministic malformed escape/colour/ROM corpus, including exact tails. */
    {
        unsigned state = 0x1789abc;
        const char bytes[] = "\033[]();0123456789mCPG#@\007\022\003\026\200\233\377abc";
        unsigned iteration;
        for (iteration = 0; iteration < 30000; iteration++)
        {
            size_t j, length = iteration % 257;
            char *input = malloc(length + 1), *out;
            ansi = iteration & 1;
            eightbit = (iteration >> 1) & 1;
            for (j = 0; j < length; j++)
            {
                state = state * 1664525u + 1013904223u;
                input[j] = bytes[state % (sizeof bytes - 1)];
            }
            input[length] = 0;
            out = BX_strip_ansi(input);
            assert(!strchr(out, '\033'));
            free(out);
            free(input);
        }
    }
    puts("display boundaries, UTF-8 C1 handling, and 30000 malformed strings: PASS");
    return 0;
}
