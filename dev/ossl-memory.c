/* Runs the C half of `ossl` out of memory at every allocation in turn, OpenSSL's own included. Built with
 * sanitizers by memory-checks.sh, it shows that nothing then crashes, leaks, or spoils the next connection.
 *
 *   ossl-memory FOLDER pem|pfx|rsa STEP FROM    fails allocation FROM, FROM + STEP, and so on */
#include <openssl/crypto.h>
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
static void *scarce_malloc(size_t n, const char *file, int line) { (void)file; (void)line; return fails() ? NULL : malloc(n); }
static void *scarce_realloc(void *p, size_t n, const char *file, int line) { (void)file; (void)line; return fails() ? NULL : realloc(p, n); }
static void plain_free(void *p, const char *file, int line) { (void)file; (void)line; free(p); }

#define calloc scarce_calloc
#include "../pkg/ossl/ossl_shim.c"
#undef calloc

typedef struct { unsigned char data[8192]; size_t len; } File;
static File chain, key, pfx, root, rsa;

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
    while ((n = bossl_drain(from, buf, sizeof buf)) > 0) bossl_feed(to, buf, (size_t)n);
}

/* Connects, asks for new keys, sends something and says goodbye. True if all of it arrived. */
static int converse(void) {
    static const unsigned char alpn[] = "\3tds";
    char why[256] = "";
    unsigned char buf[256];
    int ok = 0;
    void *server = bossl_server(chain.data, chain.len, key.data, key.len, NULL, 0, "", 0, alpn, 4, why, sizeof why);
    void *client = bossl_client(1, root.data, root.len, 0, alpn, 4, why, sizeof why);
    void *s = server ? bossl_open(server, "") : NULL, *c = client ? bossl_open(client, "localhost") : NULL;
    for (int i = 0; s && c && !ok && i < 4; i++) {
        int c_ready = bossl_handshake(c);
        pass(c, s);
        int s_ready = bossl_handshake(s);
        pass(s, c);
        ok = c_ready > 0 && s_ready > 0;
    }
    if (ok) {
        bossl_rekey(s);
        bossl_write(s, (const unsigned char *)"hi", 2);
        pass(s, c);
        ok = bossl_read(c, buf, sizeof buf) == 2 && bossl_alpn(c, buf, sizeof buf) == 3;
        bossl_shutdown(c);
        pass(c, s);
        bossl_read(s, buf, sizeof buf);
    } else if (c) {
        bossl_error(c, buf, sizeof buf);
    }
    bossl_free(s);
    bossl_free(c);
    bossl_config_free(server);
    bossl_config_free(client);
    return ok;
}

static int unpack(void) {
    char why[256];
    void *server = bossl_server(NULL, 0, NULL, 0, pfx.data, pfx.len, "sesame", 0, NULL, 0, why, sizeof why);
    bossl_config_free(server);
    return server != NULL;
}

/* Wraps, signs, encrypts, and undoes all of it. */
static int seal(void) {
    unsigned char secret[32], iv[16], hidden[512], signature[512], body[64], out[512], plain[80];
    char why[256];
    int ok = bossl_random(secret, sizeof secret) == 1 && bossl_random(iv, sizeof iv) == 1;
    int n = bossl_rsa_crypt(1, rsa.data, rsa.len, secret, sizeof secret, hidden, sizeof hidden, why, sizeof why);
    int signed_len = bossl_rsa_sign(rsa.data, rsa.len, secret, sizeof secret, signature, sizeof signature, why, sizeof why);
    int body_len = bossl_aes_cbc(1, secret, sizeof secret, iv, sizeof iv, secret, sizeof secret, body, sizeof body);
    ok = ok && n > 0 && signed_len > 0 && body_len == 48 && bossl_rsa_size(rsa.data, rsa.len, why, sizeof why) == n;
    ok = bossl_rsa_crypt(0, rsa.data, rsa.len, hidden, n > 0 ? (size_t)n : 0, out, sizeof out, why, sizeof why) == 32 && ok && !memcmp(out, secret, 32);
    ok = bossl_rsa_verify(rsa.data, rsa.len, secret, sizeof secret, signature, signed_len > 0 ? (size_t)signed_len : 0, why, sizeof why) == 1 && ok;
    ok = bossl_aes_cbc(0, secret, sizeof secret, iv, sizeof iv, body, body_len > 0 ? (size_t)body_len : 0, plain, sizeof plain) == 32 && ok && !memcmp(plain, secret, 32);
    return ok;
}

int main(int argc, char **argv) {
    if (argc != 5) { fputs("usage: ossl-memory FOLDER pem|pfx|rsa STEP FROM\n", stderr); return 2; }
    if (CRYPTO_set_mem_functions(scarce_malloc, scarce_realloc, plain_free) != 1) { fputs("OpenSSL keeps its own allocator\n", stderr); return 2; }
    load(&chain, argv[1], "chain.pem");
    load(&key, argv[1], "key.pem");
    load(&pfx, argv[1], "leaf.pfx");
    load(&root, argv[1], "root.pem");
    load(&rsa, argv[1], "rsa.pem");
    int (*work)(void) = !strcmp(argv[2], "pfx") ? unpack : !strcmp(argv[2], "rsa") ? seal : converse;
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
