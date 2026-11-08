/* Include the production handlers to test their static entry points. */
#include "../source/parse.c"
#include <assert.h>

int from_server = 0;
char *_modname_ = "test";
static Function_ptr test_functions[NUMBER_OF_GLOBAL_FUNCTIONS];
Function_ptr *global = test_functions;
static void *test_malloc(size_t size, const char *m, const char *f, int l) { return calloc(1, size); }
static void *test_free(void *p, const char *m, const char *f, int l) { free(p); return NULL; }
char empty_string[] = "";
static int secure = 1, registered = 0, count, disconnect_after_send;
static int have_nick = 1, have_pass = 1;
static char nick_value[600] = "review", pass_value[600];
static char sent[8][600];
int BX_is_server_connected(int s) { return registered; }
int is_server_tls_verified(int s) { return secure; }
char *get_server_sasl_nick(int s) { return have_nick ? nick_value : NULL; }
char *get_server_sasl_pass(int s) { return have_pass ? pass_value : NULL; }
void BX_my_send_to_server(int s, const char *fmt, ...) {
 va_list ap; assert(count < 8); va_start(ap,fmt);
 vsnprintf(sent[count++],600,fmt,ap); va_end(ap);
 if (disconnect_after_send) secure = 0;
}
void BX_yell(const char *fmt, ...) { abort(); }
void BX_putlog(int level, const char *src, const char *fmt, ...) { abort(); }
void term_reset(void) { abort(); }
int main(void) {
 char *v[]={"+",NULL};
 char *cap[]={"review", "ACK", "sasl", NULL};
 global[NEXT_ARG] = (Function_ptr)BX_next_arg;
 global[NEW_MALLOC] = (Function_ptr)test_malloc;
 global[NEW_FREE] = (Function_ptr)test_free;
 global[MY_SEND_TO_SERVER] = (Function_ptr)BX_my_send_to_server;
 global[IS_SERVER_CONNECTED] = (Function_ptr)BX_is_server_connected;
 secure=0;p_cap(NULL,cap);assert(count==1 && !strcmp(sent[0],"CAP END"));
 secure=1;count=0;p_cap(NULL,cap);assert(count==1 && !strcmp(sent[0],"AUTHENTICATE PLAIN"));
 count=0;have_nick=0;p_cap(NULL,cap);assert(count==1 && !strcmp(sent[0],"CAP END"));
 count=0;have_nick=1;have_pass=0;p_cap(NULL,cap);assert(count==1 && !strcmp(sent[0],"CAP END"));
 have_pass=1;
 count=0;
 memset(pass_value,'p',sizeof pass_value-1);
 pass_value[10]=0;
 secure=0;p_authenticate(NULL,v);assert(count==1 && !strcmp(sent[0],"AUTHENTICATE *"));
 secure=1;count=0;p_authenticate(NULL,v);assert(count==1 && strncmp(sent[0],"AUTHENTICATE *",14));
 count=0;memset(pass_value,'p',300);pass_value[286]=0;
 p_authenticate(NULL,v);assert(count==2 && strlen(sent[0])==413 && !strcmp(sent[1],"AUTHENTICATE +"));
 count=0;memset(pass_value,'p',450);pass_value[450]=0;
 p_authenticate(NULL,v);assert(count==2 && strlen(sent[0])==413 && strlen(sent[1])>13 && strlen(sent[1])<413);
 count=0;disconnect_after_send=1;
 p_authenticate(NULL,v);assert(count==1);
 disconnect_after_send=0;secure=1;
 count=0;memset(pass_value,'p',599);pass_value[599]=0;
 p_authenticate(NULL,v);assert(count==1 && !strcmp(sent[0],"AUTHENTICATE *"));
 count=0;registered=1;p_authenticate(NULL,v);assert(count==0);
 registered=0;v[0]=NULL;p_authenticate(NULL,v);assert(count==0);
 puts("SASL handler: PASS");return 0;
}
