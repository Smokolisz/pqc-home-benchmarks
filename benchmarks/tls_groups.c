/*
 * Local OpenSSL 3.5 TLS 1.3 group selection demonstration.
 * No network sockets, system changes, files with keys or persistent trust.
 * cc -std=c11 -Wall -Wextra -O2 tls_groups.c -o tls_groups -lssl -lcrypto
 */
#define _POSIX_C_SOURCE 200809L
#include <time.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

static void require(int ok, const char *where) {
    if (!ok) {
        fprintf(stderr, "Failure at %s\n", where);
        ERR_print_errors_fp(stderr);
        exit(1);
    }
}

static X509 *make_cert(EVP_PKEY *pkey) {
    X509 *x = X509_new();
    require(x != NULL, "X509");
    X509_NAME *n = X509_get_subject_name(x);
    require(X509_set_version(x,2) && ASN1_INTEGER_set(X509_get_serialNumber(x),1)
        && X509_gmtime_adj(X509_getm_notBefore(x),-60)
        && X509_gmtime_adj(X509_getm_notAfter(x),3600)
        && X509_set_pubkey(x,pkey)
        && X509_NAME_add_entry_by_txt(n,"CN",MBSTRING_ASC,
           (const unsigned char *)"group.test",-1,-1,0)
        && X509_set_issuer_name(x,n), "identity");
    X509_EXTENSION *e=X509V3_EXT_conf_nid(NULL,NULL,NID_subject_alt_name,"DNS:group.test");
    require(e && X509_add_ext(x,e,-1) && X509_sign(x,pkey,EVP_sha256())>0, "sign");
    X509_EXTENSION_free(e);
    return x;
}

static int step(SSL *s) {
    if (SSL_is_init_finished(s)) return 1;
    int rc=SSL_do_handshake(s);
    if (rc==1) return 1;
    int e=SSL_get_error(s,rc);
    return e==SSL_ERROR_WANT_READ || e==SSL_ERROR_WANT_WRITE;
}

static double now_ms(void) {
    struct timespec t;
    require(clock_gettime(CLOCK_MONOTONIC, &t) == 0, "clock");
    return (double)t.tv_sec * 1000.0 + t.tv_nsec / 1000000.0;
}

static int test(SSL_CTX *client, SSL_CTX *server, const char *cg, const char *sg, double *elapsed) {
    SSL *c=SSL_new(client), *s=SSL_new(server);
    BIO *a=NULL,*b=NULL;
    require(c && s && SSL_set1_host(c,"group.test") && SSL_set1_groups_list(c,cg)
         && SSL_set1_groups_list(s,sg) && BIO_new_bio_pair(&a,0,&b,0), "group or BIO");
    SSL_set_bio(c,a,a);
    SSL_set_bio(s,b,b);
    SSL_set_connect_state(c);
    SSL_set_accept_state(s);
    int rejected=0, complete=0;
    double start = now_ms();
    for (int i=0; i<24; i++) {
        ERR_clear_error();
        if (!step(c) || !step(s)) {
            if (ERR_GET_REASON(ERR_peek_last_error())==SSL_R_NO_SUITABLE_KEY_SHARE) {
                rejected=1;
                ERR_clear_error();
                break;
            }
            require(0,"handshake");
        }
        if (SSL_is_init_finished(c) && SSL_is_init_finished(s)) {
            complete=1;
            break;
        }
    }
    if (elapsed) *elapsed = now_ms() - start;
    require(rejected || (complete && SSL_get_verify_result(c)==X509_V_OK), "verification");
    const char *g=rejected ? "no shared group" : SSL_get0_group_name(c);
    require(g!=NULL,"group name");
    if (!elapsed) printf("%-26s %-26s %s\n",cg,sg,g);
    int hybrid=strcmp(g,"X25519MLKEM768")==0;
    SSL_free(c);
    SSL_free(s);
    return rejected ? -1 : hybrid;
}

/* Local timing covers both peers. Alternate order within pairs for this demonstration. */
static void timing(SSL_CTX *c, SSL_CTX *s) {
    const char *names[] = {"X25519", "X25519MLKEM768"};
    puts("round,position,group,both_peers_ms");
    for (int r=-4; r<=100; ++r) {
        for (int pos=0; pos<2; ++pos) {
            int k=(r+4+pos)%2;
            double elapsed;
            require(test(c,s,names[k],names[k],&elapsed)==k, "group check");
            if (r>0) printf("%d,%d,%s,%.6f\n",r,pos+1,names[k],elapsed);
        }
    }
}

static void policies(SSL_CTX *c, SSL_CTX *s);

int main(int argc, char **argv) {
    require(argc==1 || (argc==2 && !strcmp(argv[1],"--time")), "usage: tls_groups [--time]");
    SSL_CTX *c=SSL_CTX_new(TLS_client_method()), *s=SSL_CTX_new(TLS_server_method());
    EVP_PKEY *key=EVP_PKEY_Q_keygen(NULL,NULL,"EC","prime256v1");
    require(c && s && key,"init");
    X509 *x=make_cert(key);
    require(SSL_CTX_set_min_proto_version(c,TLS1_3_VERSION)
        && SSL_CTX_set_max_proto_version(c,TLS1_3_VERSION)
        && SSL_CTX_set_min_proto_version(s,TLS1_3_VERSION)
        && SSL_CTX_set_max_proto_version(s,TLS1_3_VERSION)
        && SSL_CTX_use_certificate(s,x) && SSL_CTX_use_PrivateKey(s,key)
        && X509_STORE_add_cert(SSL_CTX_get_cert_store(c),x),"context");
    SSL_CTX_set_verify(c,SSL_VERIFY_PEER,NULL);
    require(SSL_CTX_set_num_tickets(s,0)==1, "disable tickets");
    SSL_CTX_set_session_cache_mode(s,SSL_SESS_CACHE_OFF);
    if (argc==2) timing(c,s);
    else policies(c,s);
    X509_free(x);
    EVP_PKEY_free(key);
    SSL_CTX_free(c);
    SSL_CTX_free(s);
    return 0;
}

static void policies(SSL_CTX *c, SSL_CTX *s) {
    printf("%-26s %-26s %s\n","client","server","outcome");
    const char *groups[]={"X25519MLKEM768:X25519","X25519MLKEM768/X25519","X25519MLKEM768"};
    for (int i=0;i<3;i++) {
        require(test(c,s,"*X25519:*X25519MLKEM768",groups[i],NULL)==(i!=0), "classical first");
        require(test(c,s,"*X25519MLKEM768:*X25519",groups[i],NULL)==1, "hybrid first");
        int result=test(c,s,"X25519",groups[i],NULL);
        require(result==(i==2?-1:0),"classical control");
    }
}
