/* Local OpenSSL EVP signature benchmark; no production keys or network I/O. */
#define _POSIX_C_SOURCE 200809L
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/crypto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <math.h>

#define MSG_BYTES 1024
#define PROP "provider=default"

typedef struct { const char *name, *type, *group, *digest; } Alg;
static const Alg algorithms[] = {
    {"Ed25519", "ED25519", NULL, NULL},
    {"ECDSA-P256", "EC", "prime256v1", "SHA256"},
    {"ECDSA-P384", "EC", "secp384r1", "SHA384"},
    {"ML-DSA-44", "ML-DSA-44", NULL, NULL},
    {"ML-DSA-65", "ML-DSA-65", NULL, NULL},
    {"ML-DSA-87", "ML-DSA-87", NULL, NULL},
    {"SLH-DSA-SHA2-128s", "SLH-DSA-SHA2-128s", NULL, NULL},
    {"SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128f", NULL, NULL}
};
#define N (sizeof(algorithms)/sizeof(algorithms[0]))
static unsigned char msg[MSG_BYTES];
static void fail(const char *s) {
    fprintf(stderr, "ERROR: %s\n", s); ERR_print_errors_fp(stderr); exit(1);
}
static double now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) fail("clock_gettime");
    return (double)t.tv_sec + (double)t.tv_nsec * 1e-9;
}
static EVP_PKEY *keygen(const Alg *a) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, a->type, PROP);
    EVP_PKEY *key = NULL;
    if (!c || EVP_PKEY_keygen_init(c) <= 0 ||
        (a->group && EVP_PKEY_CTX_set_group_name(c, a->group) <= 0) ||
        EVP_PKEY_keygen(c, &key) <= 0) fail(a->name);
    EVP_PKEY_CTX_free(c); return key;
}
static size_t sign_msg(const Alg *a, EVP_PKEY *key, unsigned char *sig, size_t cap) {
    EVP_MD_CTX *c = EVP_MD_CTX_new(); size_t n = cap;
    if (!c || EVP_DigestSignInit_ex(c, NULL, a->digest, NULL, PROP, key, NULL) <= 0 ||
        EVP_DigestSign(c, sig, &n, msg, sizeof msg) <= 0) fail("sign");
    EVP_MD_CTX_free(c); return n;
}
static int verify_msg(const Alg *a, EVP_PKEY *pub, const unsigned char *sig, size_t n) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    if (!c || EVP_DigestVerifyInit_ex(c, NULL, a->digest, NULL, PROP, pub, NULL) <= 0)
        fail("verify init");
    int rc = EVP_DigestVerify(c, sig, n, msg, sizeof msg);
    EVP_MD_CTX_free(c); return rc;
}
static uint32_t rng = 43;
static uint32_t next_rand(void) { rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5; return rng; }
static void batch(const Alg *a, int round, int position, double seconds, const char *op,
                  EVP_PKEY *key, EVP_PKEY *pub, unsigned char *sig, size_t cap,
                  size_t *siglen, int spki) {
    unsigned long count = 0; size_t lo = 0, hi = 0;
    double start = now(), end;
    do {
        if (!strcmp(op, "keygen")) EVP_PKEY_free(keygen(a));
        else if (!strcmp(op, "sign")) {
            *siglen = sign_msg(a, key, sig, cap);
            if (!count || *siglen < lo) lo = *siglen;
            if (*siglen > hi) hi = *siglen;
        } else if (verify_msg(a, pub, sig, *siglen) != 1) fail("positive verification");
        ++count; end = now();
    } while (end - start < seconds);
    if (!strcmp(op, "verify")) lo = hi = *siglen;
    printf("%d,%d,%s,%s,%lu,%.9f,%.6f,%.6f,%d,%zu,%zu,%d\n",
           round, position, a->name, op, count, end-start,
           (end-start)*1e6/count, count/(end-start), spki, lo, hi, MSG_BYTES);
    fflush(stdout);
}
int main(int argc, char **argv) {
    double seconds = argc > 1 ? atof(argv[1]) : 1.0;
    int rounds = argc > 2 ? atoi(argv[2]) : 5;
    if (!isfinite(seconds) || seconds <= 0 || seconds > 60 || rounds < 1 || rounds > 100)
        fail("usage: signatures [seconds: >0..60] [rounds: 1..100]");
    fprintf(stderr, "%d rounds, %.3f seconds per batch, seed 43\n",
            rounds, seconds);
    for (size_t i = 0; i < sizeof msg; ++i) msg[i] = (unsigned char)(i % 251);
    puts("round,position,algorithm,operation,count,elapsed_s,mean_us,ops_per_s,public_spki_der_bytes,signature_min_bytes,signature_max_bytes,message_bytes");
    for (int r = 1; r <= rounds; ++r) {
        size_t order[N]; for (size_t i=0;i<N;++i) order[i]=i;
        for (size_t i=N-1;i>0;--i) { size_t j=next_rand()%(i+1), t=order[i]; order[i]=order[j]; order[j]=t; }
        for (size_t pos=0;pos<N;++pos) {
            const Alg *a = &algorithms[order[pos]];
            fprintf(stderr, "Round %d/%d: %s\n", r, rounds, a->name);
            EVP_PKEY *key=keygen(a);
            unsigned char *der=NULL;
            int spki=i2d_PUBKEY(key,&der);
            if (spki<=0) fail("public key DER");
            const unsigned char *p=der;
            EVP_PKEY *pub=d2i_PUBKEY(NULL,&p,spki);
            if (!pub || p != der+spki) fail("public key decode");
            OPENSSL_free(der);
            int max=EVP_PKEY_get_size(key);
            if (max<=0) fail("signature capacity");
            unsigned char *sig=OPENSSL_malloc((size_t)max);
            if (!sig) fail("signature buffer");
            /* Untimed functional checks and warm-up, including negative test. */
            size_t n=sign_msg(a,key,sig,(size_t)max);
            if (verify_msg(a,pub,sig,n)!=1) fail("warmup verification");
            msg[0]^=1;
            if (verify_msg(a,pub,sig,n)!=0) fail("modified message not rejected normally");
            msg[0]^=1; ERR_clear_error();
            batch(a,r,(int)pos+1,seconds,"keygen",key,pub,sig,(size_t)max,&n,spki);
            batch(a,r,(int)pos+1,seconds,"sign",key,pub,sig,(size_t)max,&n,spki);
            batch(a,r,(int)pos+1,seconds,"verify",key,pub,sig,(size_t)max,&n,spki);
            OPENSSL_free(sig); EVP_PKEY_free(pub); EVP_PKEY_free(key);
        }
    }
    return 0;
}
