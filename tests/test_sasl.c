/* Include the production handlers to test their static entry points. */
#undef NDEBUG
#include "../source/parse.c"
#include <assert.h>

int from_server = 0;
char *_modname_ = "test";
static Function_ptr test_functions[NUMBER_OF_GLOBAL_FUNCTIONS];
Function_ptr *global = test_functions;
static void *test_malloc(size_t size, const char *m, const char *f, int l) { return calloc(1, size); }
static void *test_free(void *p, const char *m, const char *f, int l) { free(p); return NULL; }
char empty_string[] = "";
static int secure = 1, registered = 0, count, disconnect_after_send, gone_after_send;
static int have_nick = 1, have_pass = 1;
static char nick_value[600] = "review", pass_value[600];
static char sent[8][600];
int BX_is_server_connected(int s) { return registered; }
int is_server_tls_verified(int s) { return secure && s >= 0; }
unsigned long server_connection_stamp(int s) { return 1; }
/* -1: a hook on the line sent has closed the connection */
int find_server_connection(unsigned long stamp) { return gone_after_send ? -1 : 0; }
char *get_server_sasl_nick(int s) { return have_nick ? nick_value : NULL; }
char *get_server_sasl_pass(int s) { return have_pass ? pass_value : NULL; }
/* sasl.c decides when; its answers are tested in test_sasl_login.py. */
static int may_send = 1, cap_ok = -1;
void sasl_cap(int s, int ok) { cap_ok = ok; }
int sasl_may_send(int s) { return may_send; }
void sasl_clear(void *mem, size_t len) { memset(mem, 0, len); }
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
 p_cap(NULL,cap);assert(cap_ok==1);
 cap[1]="NAK";p_cap(NULL,cap);assert(cap_ok==0);
 cap_ok=-1;cap[2]="other";p_cap(NULL,cap);assert(cap_ok==-1);
 cap[2]="sasl";registered=1;p_cap(NULL,cap);assert(cap_ok==-1);registered=0;
 cap[1]="LS";p_cap(NULL,cap);assert(cap_ok==-1 && count==0);
 may_send=0;p_authenticate(NULL,v);assert(count==0);may_send=1;
 have_nick=0;p_authenticate(NULL,v);assert(count==1 && !strcmp(sent[0],"AUTHENTICATE *"));
 count=0;have_nick=1;have_pass=0;p_authenticate(NULL,v);assert(count==1 && !strcmp(sent[0],"AUTHENTICATE *"));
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
 count=0;gone_after_send=1;p_authenticate(NULL,v);assert(count==1);gone_after_send=0;
 count=0;memset(pass_value,'p',599);pass_value[599]=0;
 p_authenticate(NULL,v);assert(count==1 && !strcmp(sent[0],"AUTHENTICATE *"));
 count=0;registered=1;p_authenticate(NULL,v);assert(count==0);
 registered=0;v[0]=NULL;p_authenticate(NULL,v);assert(count==0);
 puts("SASL handler: PASS");return 0;
}
