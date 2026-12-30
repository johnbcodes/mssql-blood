/* Runs the C halves of `mssql_tls.awslc` and `mssql_crypto.awslc` out of memory at every allocation in turn,
 * AWS-LC's own included. Built with sanitizers by memory-checks.sh, it shows that nothing then crashes,
 * leaks, or spoils the next connection.
 *
 *   awslc-memory FOLDER pem|pfx|der|rsa STEP FROM    fails allocation FROM, FROM + STEP, and so on
 *   awslc-memory FOLDER hello                        asks a client to start over, which it has to refuse */
#include <openssl/aead.h>
#include <openssl/crypto.h>
#include <openssl/mem.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* How many allocations succeed before one fails, or -1 for all. */
static long left = -1;
static int failed;

static int fails(void) {
    if (left < 0) return 0;
    if (left-- > 0) return 0;
    failed = 1; /* `left` is -1 again, so only this one fails */
    return 1;
}

static void *scarce_calloc(size_t n, size_t size) { return fails() ? NULL : calloc(n, size); }
/* AWS-LC also says where it asks. */
static void *scarce_malloc(size_t n, const char *file, int line) { (void)file; (void)line; return fails() ? NULL : malloc(n); }
static void *scarce_realloc(void *p, size_t n, const char *file, int line) { (void)file; (void)line; return fails() ? NULL : realloc(p, n); }
static void plain_free(void *p, const char *file, int line) { (void)file; (void)line; free(p); }

#define calloc scarce_calloc
#include "../pkg/mssql_tls/awslc/tls_shim.c"
#undef calloc

/* From crypto_shim.c, which allocates nothing by itself. */
int mssql_crypto_rsa_size(const unsigned char *, size_t, char *, size_t);
int mssql_crypto_rsa_crypt(int, const unsigned char *, size_t, const unsigned char *, size_t, unsigned char *, size_t, char *, size_t);
int mssql_crypto_rsa_sign(const unsigned char *, size_t, const unsigned char *, size_t, unsigned char *, size_t, char *, size_t);
int mssql_crypto_rsa_verify(const unsigned char *, size_t, const unsigned char *, size_t, const unsigned char *, size_t, char *, size_t);
int mssql_crypto_aes_cbc(int, const unsigned char *, size_t, const unsigned char *, size_t, const unsigned char *, size_t, unsigned char *, size_t);
int mssql_crypto_random(unsigned char *, size_t);

typedef struct { unsigned char data[8192]; size_t len; } File;
static File chain, key, pfx, root, other, rsa;

static void load(File *f, const char *folder, const char *name) {
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", folder, name);
    FILE *in = fopen(path, "rb");
    if (!in) { perror(path); exit(2); }
    f->len = fread(f->data, 1, sizeof f->data, in);
    fclose(in);
}

static void pass(void *from, void *to) {
    unsigned char buf[16384];
    int n;
    while ((n = mssql_tls_drain(from, buf, sizeof buf)) > 0) mssql_tls_feed(to, buf, (size_t)n);
}

static int shake(void *c, void *s) {
    int ok = 0;
    for (int i = 0; s && c && !ok && i < 4; i++) {
        int c_ready = mssql_tls_handshake(c);
        pass(c, s);
        int s_ready = mssql_tls_handshake(s);
        pass(s, c);
        ok = c_ready > 0 && s_ready > 0;
    }
    return ok;
}

/* Connects, asks for new keys, sends something and says goodbye. True if all of it arrived. */
static int converse(void *client) {
    static const unsigned char alpn[] = "\3tds";
    char why[256] = "";
    unsigned char buf[256];
    void *server = mssql_tls_server(chain.data, chain.len, key.data, key.len, NULL, 0, "", 0, alpn, 4, why, sizeof why);
    void *s = server ? mssql_tls_open(server, "") : NULL, *c = client ? mssql_tls_open(client, "localhost") : NULL;
    int ok = shake(c, s);
    if (ok) {
        mssql_tls_rekey(s);
        mssql_tls_write(s, (const unsigned char *)"hi", 2);
        pass(s, c);
        ok = mssql_tls_read(c, buf, sizeof buf) == 2 && mssql_tls_alpn(c, buf, sizeof buf) == 3;
        mssql_tls_shutdown(c);
        pass(c, s);
        mssql_tls_read(s, buf, sizeof buf);
    } else if (c) {
        mssql_tls_error(c, buf, sizeof buf);
    }
    mssql_tls_free(s);
    mssql_tls_free(c);
    mssql_tls_config_free(server);
    mssql_tls_config_free(client);
    return ok;
}

static int trust_file(void) {
    char why[256];
    return converse(mssql_tls_client(1, root.data, root.len, NULL, 0, (const unsigned char *)"\3tds", 4, why, sizeof why));
}

/* What Windows and macOS say they trust, and a certificate that they do not. */
static int trust_roots(void) {
    char why[256];
    void *roots = mssql_tls_roots(0, root.data, root.len, 1, other.data, other.len, why, sizeof why);
    void *client = roots ? mssql_tls_client(2, NULL, 0, roots, 0, (const unsigned char *)"\3tds", 4, why, sizeof why) : NULL;
    mssql_tls_roots_free(roots);
    return converse(client);
}

static int unpack(void) {
    char why[256];
    void *server = mssql_tls_server(NULL, 0, NULL, 0, pfx.data, pfx.len, "sesame", 0, NULL, 0, why, sizeof why);
    mssql_tls_config_free(server);
    return server != NULL;
}

/* Wraps, signs, encrypts, and undoes all of it. */
static int seal(void) {
    unsigned char secret[32], iv[16], hidden[512], signature[512], body[64], out[512], plain[80];
    char why[256];
    int ok = mssql_crypto_random(secret, sizeof secret) == 1 && mssql_crypto_random(iv, sizeof iv) == 1;
    int n = mssql_crypto_rsa_crypt(1, rsa.data, rsa.len, secret, sizeof secret, hidden, sizeof hidden, why, sizeof why);
    int signed_len = mssql_crypto_rsa_sign(rsa.data, rsa.len, secret, sizeof secret, signature, sizeof signature, why, sizeof why);
    int body_len = mssql_crypto_aes_cbc(1, secret, sizeof secret, iv, sizeof iv, secret, sizeof secret, body, sizeof body);
    ok = ok && n > 0 && signed_len > 0 && body_len == 48 && mssql_crypto_rsa_size(rsa.data, rsa.len, why, sizeof why) == n;
    ok = mssql_crypto_rsa_crypt(0, rsa.data, rsa.len, hidden, n > 0 ? (size_t)n : 0, out, sizeof out, why, sizeof why) == 32 && ok && !memcmp(out, secret, 32);
    ok = mssql_crypto_rsa_verify(rsa.data, rsa.len, secret, sizeof secret, signature, signed_len > 0 ? (size_t)signed_len : 0, why, sizeof why) == 1 && ok;
    ok = mssql_crypto_aes_cbc(0, secret, sizeof secret, iv, sizeof iv, body, body_len > 0 ? (size_t)body_len : 0, plain, sizeof plain) == 32 && ok && !memcmp(plain, secret, 32);
    return ok;
}

/* AWS-LC cannot ask for a new handshake in TLS 1.2, but other servers can. So this seals the record itself. */
static int hello(void) {
    char why[256] = "";
    unsigned char keys[40], record[5 + 8 + 4 + 16] = {22, 3, 3, 0, 28}, aad[13] = {0}, nonce[12], buf[256];
    static const unsigned char request[4] = {0};
    size_t len = 0;
    void *server = mssql_tls_server(chain.data, chain.len, key.data, key.len, NULL, 0, "", 1, NULL, 0, why, sizeof why);
    void *client = mssql_tls_client(1, root.data, root.len, NULL, 1, NULL, 0, why, sizeof why);
    if (!server || !client || SSL_CTX_set_cipher_list(((Config *)server)->ctx, "ECDHE-ECDSA-AES128-GCM-SHA256") != 1) return 0;
    void *s = mssql_tls_open(server, ""), *c = mssql_tls_open(client, "localhost");
    SSL *ssl = ((Conn *)s)->ssl;
    /* Two keys of 16 bytes and two salts of 4. The server's come second. */
    int ok = shake(c, s) && SSL_get_key_block_len(ssl) == sizeof keys && SSL_generate_key_block(ssl, keys, sizeof keys) == 1;
    uint64_t number = SSL_get_write_sequence(ssl);
    for (int i = 0; i < 8; i++) aad[i] = record[5 + i] = (unsigned char)(number >> (56 - 8 * i));
    memcpy(aad + 8, record, 3);
    aad[12] = sizeof request;
    memcpy(nonce, keys + 36, 4);
    memcpy(nonce + 4, record + 5, 8);
    EVP_AEAD_CTX *x = EVP_AEAD_CTX_new(EVP_aead_aes_128_gcm(), keys + 16, 16, 16);
    ok = ok && x && EVP_AEAD_CTX_seal(x, record + 13, &len, 20, nonce, 12, request, sizeof request, aad, sizeof aad) == 1 && len == 20;
    EVP_AEAD_CTX_free(x);
    ok = ok && mssql_tls_feed(c, record, sizeof record) == 1 && mssql_tls_read(c, buf, sizeof buf) == FAILED;
    int n = mssql_tls_error(c, buf, sizeof buf);
    if (ok && (n != 16 || memcmp(buf, "no renegotiation", 16))) { fprintf(stderr, "the client says: %.*s\n", n, buf); ok = 0; }
    /* The server hears why. */
    pass(c, s);
    ok = ok && mssql_tls_read(s, buf, sizeof buf) == FAILED;
    mssql_tls_free(s);
    mssql_tls_free(c);
    mssql_tls_config_free(server);
    mssql_tls_config_free(client);
    return ok;
}

int main(int argc, char **argv) {
    int once = argc == 3 && !strcmp(argv[2], "hello");
    if (argc != 5 && !once) { fputs("usage: awslc-memory FOLDER pem|pfx|der|rsa STEP FROM, or awslc-memory FOLDER hello\n", stderr); return 2; }
    if (CRYPTO_set_mem_functions(scarce_malloc, scarce_realloc, plain_free) != 1) { fputs("AWS-LC keeps its own allocator\n", stderr); return 2; }
    const char *kind = argv[2];
    load(&chain, argv[1], "chain.pem");
    load(&key, argv[1], "key.pem");
    load(&pfx, argv[1], "leaf.pfx");
    load(&root, argv[1], !strcmp(kind, "der") ? "root.der" : "root.pem");
    load(&other, argv[1], "other.der");
    load(&rsa, argv[1], "rsa.pem");
    if (once) {
        if (hello()) return 0;
        fputs("the client did not refuse to start over\n", stderr);
        return 1;
    }
    int (*work)(void) = !strcmp(kind, "pfx") ? unpack : !strcmp(kind, "der") ? trust_roots : !strcmp(kind, "rsa") ? seal : trust_file;
    long step = atol(argv[3]), tried = 0;
    if (step < 1 || !work()) { fputs("this does not work even with enough memory\n", stderr); return 1; }
    for (long at = atol(argv[4]);; at += step, tried++) {
        failed = 0;
        left = at;
        work();
        left = -1;
        if (!failed) break;
        if (!work()) { fprintf(stderr, "allocation %ld failed, and nothing works any more\n", at); return 1; }
    }
    printf("%ld\n", tried);
    return 0;
}
