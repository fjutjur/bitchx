#include "irc.h"
#include "tls.h"
#include <assert.h>
int main(int argc, char **argv) {
 SSL_CTX *ctx=tls_client_ctx();
 assert(ctx);
 assert(SSL_CTX_get_min_proto_version(ctx) >= TLS1_2_VERSION);
 if(argc>1) assert(SSL_CTX_get_min_proto_version(ctx) == TLS1_3_VERSION);
 SSL_CTX_free(ctx);
 return 0;
}
