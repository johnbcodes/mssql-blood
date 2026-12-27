/* TLS over memory buffers: the caller moves the bytes, OpenSSL never sees a socket. Below that, the
   cryptography of Always Encrypted. */
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    SSL_CTX *ctx;
    int server;
    unsigned char alpn[256]; /* length-prefixed names, as they go on the wire */
    size_t alpn_len;
} Config;

typedef struct {
    SSL *ssl;
    BIO *in, *out; /* owned by ssl */
    unsigned char alpn[256];
    size_t alpn_len;
    char error[256];
} Conn;

enum { WAIT = 0, FAILED = -1, CLOSED = -2 };

/* Copies the oldest queued error, which names the cause, and empties the queue. */
static void take_error(char *out, size_t cap, const char *fallback) {
    unsigned long e = ERR_get_error();
    const char *why = e ? ERR_reason_error_string(e) : NULL;
    ERR_clear_error();
    if (!cap) return;
    strncpy(out, why ? why : fallback, cap - 1);
    out[cap - 1] = 0;
}

static int no_password(char *buf, int size, int rw, void *arg) {
    (void)buf; (void)size; (void)rw; (void)arg;
    return -1; /* never ask on the terminal */
}

/* The server's choice: its first name that the client offered. */
static int choose_alpn(SSL *ssl, const unsigned char **out, unsigned char *out_len,
                       const unsigned char *in, unsigned int in_len, void *arg) {
    (void)arg;
    Conn *c = SSL_get_app_data(ssl);
    unsigned char *pick;
    if (SSL_select_next_proto(&pick, out_len, c->alpn, (unsigned)c->alpn_len, in, in_len) != OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    *out = pick;
    return SSL_TLSEXT_ERR_OK;
}

/* Whether a file of certificates ended, rather than going on with a damaged one. */
static int at_end(void) {
    unsigned long e = ERR_peek_last_error();
    if (ERR_GET_LIB(e) != ERR_LIB_PEM || ERR_GET_REASON(e) != PEM_R_NO_START_LINE) return 0;
    ERR_clear_error(); /* reaching the end queues an error */
    return 1;
}

static int use_pem(SSL_CTX *ctx, const unsigned char *cert, size_t cert_len, const unsigned char *key, size_t key_len) {
    BIO *b = BIO_new_mem_buf(cert, (int)cert_len);
    X509 *x = b ? PEM_read_bio_X509(b, NULL, no_password, NULL) : NULL;
    int ok = x && SSL_CTX_use_certificate(ctx, x) == 1;
    X509_free(x);
    while (ok && (x = PEM_read_bio_X509(b, NULL, no_password, NULL))) {
        ok = SSL_CTX_add1_chain_cert(ctx, x) == 1;
        X509_free(x);
    }
    BIO_free(b);
    if (!ok || !at_end()) return 0;
    b = BIO_new_mem_buf(key, (int)key_len);
    EVP_PKEY *pk = b ? PEM_read_bio_PrivateKey(b, NULL, no_password, NULL) : NULL;
    BIO_free(b);
    ok = pk && SSL_CTX_use_PrivateKey(ctx, pk) == 1 && SSL_CTX_check_private_key(ctx) == 1;
    EVP_PKEY_free(pk);
    return ok;
}

static int use_pfx(SSL_CTX *ctx, const unsigned char *pfx, size_t len, const char *password) {
    const unsigned char *p = pfx;
    PKCS12 *p12 = d2i_PKCS12(NULL, &p, (long)len);
    EVP_PKEY *pk = NULL;
    X509 *x = NULL;
    STACK_OF(X509) *chain = NULL;
    int ok = p12 && PKCS12_parse(p12, password, &pk, &x, &chain) == 1 && pk && x &&
             SSL_CTX_use_cert_and_key(ctx, x, pk, chain, 1) == 1;
    PKCS12_free(p12);
    EVP_PKEY_free(pk);
    X509_free(x);
    sk_X509_pop_free(chain, X509_free);
    return ok;
}

static int trust_pem(SSL_CTX *ctx, const unsigned char *pem, size_t len) {
    BIO *b = BIO_new_mem_buf(pem, (int)len);
    X509_STORE *store = SSL_CTX_get_cert_store(ctx);
    X509 *x;
    int n = 0, ok = b != NULL;
    while (ok && (x = PEM_read_bio_X509(b, NULL, no_password, NULL))) {
        ok = X509_STORE_add_cert(store, x) == 1;
        X509_free(x);
        n++;
    }
    BIO_free(b);
    return ok && n > 0 && at_end();
}

static int trust_system(SSL_CTX *ctx) {
#ifdef _WIN32
    /* The default paths are folders from when OpenSSL was built, not what Windows trusts. */
    return SSL_CTX_load_verify_store(ctx, "org.openssl.winstore://") == 1;
#else
    return SSL_CTX_set_default_verify_paths(ctx) == 1;
#endif
}

void bossl_config_free(void *p) {
    Config *c = p;
    if (!c) return;
    SSL_CTX_free(c->ctx);
    free(c);
}

static Config *new_config(int server, int tls12_only, const unsigned char *alpn, size_t alpn_len) {
    Config *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    c->server = server;
    c->ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    if (!c->ctx || alpn_len > sizeof c->alpn ||
        SSL_CTX_set_min_proto_version(c->ctx, TLS1_2_VERSION) != 1 ||
        (tls12_only && SSL_CTX_set_max_proto_version(c->ctx, TLS1_2_VERSION) != 1)) {
        bossl_config_free(c);
        return NULL;
    }
    SSL_CTX_set_options(c->ctx, SSL_OP_NO_RENEGOTIATION);
    if (alpn_len) memcpy(c->alpn, alpn, alpn_len);
    c->alpn_len = alpn_len;
    return c;
}

static int fits(size_t n) { return n <= INT_MAX; }

/* `pfx_len` over 0 means the identity is a PKCS#12 file and the PEM buffers are unused. */
void *bossl_server(const unsigned char *cert, size_t cert_len, const unsigned char *key, size_t key_len,
                   const unsigned char *pfx, size_t pfx_len, const char *password, int tls12_only,
                   const unsigned char *alpn, size_t alpn_len, char *err, size_t err_len) {
    ERR_clear_error();
    Config *c = new_config(1, tls12_only, alpn, alpn_len);
    int ok = c && fits(cert_len) && fits(key_len) && fits(pfx_len) &&
             (pfx_len ? use_pfx(c->ctx, pfx, pfx_len, password) : use_pem(c->ctx, cert, cert_len, key, key_len));
    if (!ok) {
        take_error(err, err_len, "the certificate or key could not be used");
        bossl_config_free(c);
        return NULL;
    }
    if (alpn_len) SSL_CTX_set_alpn_select_cb(c->ctx, choose_alpn, NULL);
    return c;
}

/* `verify`: 0 accepts any certificate, 1 trusts only `ca`, 2 trusts the system's store. */
void *bossl_client(int verify, const unsigned char *ca, size_t ca_len, int tls12_only,
                   const unsigned char *alpn, size_t alpn_len, char *err, size_t err_len) {
    ERR_clear_error();
    Config *c = new_config(0, tls12_only, alpn, alpn_len);
    int ok = c != NULL && verify >= 0 && verify <= 2;
    if (ok && verify == 1) ok = fits(ca_len) && trust_pem(c->ctx, ca, ca_len);
    if (ok && verify == 2) ok = trust_system(c->ctx);
    if (ok && alpn_len) ok = SSL_CTX_set_alpn_protos(c->ctx, alpn, (unsigned)alpn_len) == 0;
    if (!ok) {
        take_error(err, err_len, "the trusted certificates could not be used");
        bossl_config_free(c);
        return NULL;
    }
    SSL_CTX_set_verify(c->ctx, verify ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, NULL);
    return c;
}

void bossl_free(void *p) {
    Conn *c = p;
    if (!c) return;
    SSL_free(c->ssl);
    free(c);
}

/* `host` is the name a client expects and announces; empty for a server. */
void *bossl_open(void *config, const char *host) {
    Config *cfg = config;
    ERR_clear_error();
    Conn *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    c->ssl = SSL_new(cfg->ctx);
    BIO *in = BIO_new(BIO_s_mem()), *out = BIO_new(BIO_s_mem());
    if (!c->ssl || !in || !out) {
        BIO_free(in);
        BIO_free(out);
        bossl_free(c);
        return NULL;
    }
    SSL_set_bio(c->ssl, in, out);
    c->in = in;
    c->out = out;
    memcpy(c->alpn, cfg->alpn, sizeof c->alpn);
    c->alpn_len = cfg->alpn_len;
    if (SSL_set_app_data(c->ssl, c) != 1) { bossl_free(c); return NULL; }
    if (cfg->server) {
        SSL_set_accept_state(c->ssl);
        return c;
    }
    SSL_set_connect_state(c->ssl);
    if (*host) {
        ASN1_OCTET_STRING *ip = a2i_IPADDRESS(host);
        int ok;
        if (ip) {
            /* Addresses are checked against the certificate but may not be announced. */
            ok = X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(c->ssl), host) == 1;
        } else {
            ERR_clear_error();
            /* What SSL_set1_host does, which OpenSSL 4 deprecates. */
            ok = X509_VERIFY_PARAM_set1_host(SSL_get0_param(c->ssl), host, 0) == 1 && SSL_set_tlsext_host_name(c->ssl, host) == 1;
        }
        ASN1_OCTET_STRING_free(ip);
        if (!ok) { bossl_free(c); return NULL; }
    }
    return c;
}

/* Records received from the peer. A memory BIO takes them all or fails. */
int bossl_feed(void *p, const unsigned char *d, size_t n) {
    Conn *c = p;
    if (!n) return 1;
    return fits(n) && BIO_write(c->in, d, (int)n) == (int)n ? 1 : FAILED;
}

static int at_most_int(size_t n) { return fits(n) ? (int)n : INT_MAX; }

/* How many bytes `bossl_drain` has. */
int bossl_to_drain(void *p) { return at_most_int(BIO_ctrl_pending(((Conn *)p)->out)); }

/* About how many bytes `bossl_read` has. It is too much by what TLS adds to the data, and too little if
   OpenSSL already holds the first part of a record. */
int bossl_to_read(void *p) {
    Conn *c = p;
    return at_most_int((size_t)SSL_pending(c->ssl) + BIO_ctrl_pending(c->in));
}

/* Records to send to the peer. */
int bossl_drain(void *p, unsigned char *d, size_t n) {
    int r = BIO_read(((Conn *)p)->out, d, fits(n) ? (int)n : INT_MAX);
    return r > 0 ? r : 0;
}

static int outcome(Conn *c, int r) {
    if (r > 0) return r;
    switch (SSL_get_error(c->ssl, r)) {
    case SSL_ERROR_WANT_READ:
    case SSL_ERROR_WANT_WRITE: return WAIT;
    case SSL_ERROR_ZERO_RETURN: return CLOSED;
    }
    /* OpenSSL looks at the certificate even if any will do, so its verdict may not be the cause. */
    long v = SSL_get_verify_mode(c->ssl) == SSL_VERIFY_NONE ? X509_V_OK : SSL_get_verify_result(c->ssl);
    if (v != X509_V_OK) {
        ERR_clear_error();
        take_error(c->error, sizeof c->error, X509_verify_cert_error_string(v));
    } else {
        take_error(c->error, sizeof c->error, "the TLS connection broke");
    }
    return FAILED;
}

int bossl_handshake(void *p) { Conn *c = p; ERR_clear_error(); return outcome(c, SSL_do_handshake(c->ssl)); }

int bossl_read(void *p, unsigned char *d, size_t n) {
    Conn *c = p;
    ERR_clear_error();
    return outcome(c, SSL_read(c->ssl, d, fits(n) ? (int)n : INT_MAX));
}

int bossl_write(void *p, const unsigned char *d, size_t n) {
    Conn *c = p;
    ERR_clear_error();
    return outcome(c, SSL_write(c->ssl, d, fits(n) ? (int)n : INT_MAX));
}

/* Queues the wish for new keys. TLS 1.2 has only renegotiation for that, which starts over. */
int bossl_rekey(void *p) {
    Conn *c = p;
    int ok;
    ERR_clear_error();
    if (SSL_version(c->ssl) == TLS1_3_VERSION) {
        ok = SSL_key_update(c->ssl, SSL_KEY_UPDATE_REQUESTED) == 1;
    } else {
        SSL_clear_options(c->ssl, SSL_OP_NO_RENEGOTIATION);
        ok = SSL_renegotiate(c->ssl) == 1;
    }
    if (!ok) {
        take_error(c->error, sizeof c->error, "the keys cannot be changed");
        return FAILED;
    }
    return outcome(c, SSL_do_handshake(c->ssl));
}

/* Queues close_notify, once the handshake is done. */
void bossl_shutdown(void *p) {
    Conn *c = p;
    if (SSL_is_init_finished(c->ssl)) SSL_shutdown(c->ssl);
    ERR_clear_error();
}

int bossl_version(void *p) { return SSL_version(((Conn *)p)->ssl); }

int bossl_alpn(void *p, unsigned char *d, size_t n) {
    const unsigned char *s;
    unsigned len;
    SSL_get0_alpn_selected(((Conn *)p)->ssl, &s, &len);
    if (len > n) return 0;
    if (len) memcpy(d, s, len);
    return (int)len;
}

int bossl_error(void *p, unsigned char *d, size_t n) {
    Conn *c = p;
    size_t len = strlen(c->error);
    if (len > n) len = n;
    memcpy(d, c->error, len);
    return (int)len;
}

/* The functions below keep nothing between calls. Those that return a length write that many bytes to
   `out`, which must have room for them. */

/* The RSA private key in a PEM file. If there is none, OpenSSL's own words for that help nobody. */
static EVP_PKEY *rsa_key(const unsigned char *pem, size_t len) {
    BIO *b = fits(len) ? BIO_new_mem_buf(pem, (int)len) : NULL;
    EVP_PKEY *k = b ? PEM_read_bio_PrivateKey(b, NULL, no_password, NULL) : NULL;
    BIO_free(b);
    if (k && EVP_PKEY_is_a(k, "RSA")) return k;
    EVP_PKEY_free(k);
    ERR_clear_error();
    return NULL;
}

static const char *const bad_key = "this is not an RSA private key in PEM form without a password";

/* How many bytes the key encrypts to and signs with. */
int bossl_rsa_size(const unsigned char *pem, size_t pem_len, char *err, size_t err_len) {
    ERR_clear_error();
    EVP_PKEY *k = rsa_key(pem, pem_len);
    int n = k ? EVP_PKEY_get_size(k) : FAILED;
    if (!k) take_error(err, err_len, bad_key);
    EVP_PKEY_free(k);
    return n;
}

/* OAEP with SHA-1, for keys and other short secrets. */
int bossl_rsa_crypt(int wrap, const unsigned char *pem, size_t pem_len, const unsigned char *d, size_t n,
                    unsigned char *out, size_t out_len, char *err, size_t err_len) {
    ERR_clear_error();
    EVP_PKEY *k = rsa_key(pem, pem_len);
    EVP_PKEY_CTX *x = k ? EVP_PKEY_CTX_new(k, NULL) : NULL;
    int ok = x && (wrap ? EVP_PKEY_encrypt_init(x) : EVP_PKEY_decrypt_init(x)) == 1 &&
             EVP_PKEY_CTX_set_rsa_padding(x, RSA_PKCS1_OAEP_PADDING) == 1 &&
             EVP_PKEY_CTX_set_rsa_oaep_md(x, EVP_sha1()) == 1 &&
             (wrap ? EVP_PKEY_encrypt(x, out, &out_len, d, n) : EVP_PKEY_decrypt(x, out, &out_len, d, n)) == 1;
    if (!ok) take_error(err, err_len, k ? "RSA failed" : bad_key);
    EVP_PKEY_CTX_free(x);
    EVP_PKEY_free(k);
    return ok ? (int)out_len : FAILED;
}

/* PKCS #1 v1.5 with SHA-256. */
int bossl_rsa_sign(const unsigned char *pem, size_t pem_len, const unsigned char *d, size_t n,
                   unsigned char *out, size_t out_len, char *err, size_t err_len) {
    ERR_clear_error();
    EVP_PKEY *k = rsa_key(pem, pem_len);
    EVP_MD_CTX *x = k ? EVP_MD_CTX_new() : NULL;
    int ok = x && EVP_DigestSignInit(x, NULL, EVP_sha256(), NULL, k) == 1 && EVP_DigestSign(x, out, &out_len, d, n) == 1;
    if (!ok) take_error(err, err_len, k ? "RSA failed" : bad_key);
    EVP_MD_CTX_free(x);
    EVP_PKEY_free(k);
    return ok ? (int)out_len : FAILED;
}

/* 1 if the key made this signature, 0 if not. */
int bossl_rsa_verify(const unsigned char *pem, size_t pem_len, const unsigned char *d, size_t n,
                     const unsigned char *signature, size_t signature_len, char *err, size_t err_len) {
    ERR_clear_error();
    EVP_PKEY *k = rsa_key(pem, pem_len);
    EVP_MD_CTX *x = k ? EVP_MD_CTX_new() : NULL;
    int r = FAILED;
    if (x && EVP_DigestVerifyInit(x, NULL, EVP_sha256(), NULL, k) == 1)
        r = EVP_DigestVerify(x, signature, signature_len, d, n) == 1;
    else
        take_error(err, err_len, k ? "RSA failed" : bad_key);
    ERR_clear_error();
    EVP_MD_CTX_free(x);
    EVP_PKEY_free(k);
    return r;
}

/* Looked up once, since that takes OpenSSL longer than encrypting a short value. It lasts as long as the
   program. */
static CRYPTO_ONCE aes_once = CRYPTO_ONCE_STATIC_INIT;
static EVP_CIPHER *aes_found;
static void find_aes(void) { aes_found = EVP_CIPHER_fetch(NULL, "AES-256-CBC", NULL); }

/* Without the memory for that, OpenSSL looks it up each time. */
static const EVP_CIPHER *aes_256_cbc(void) {
    return CRYPTO_THREAD_run_once(&aes_once, find_aes) == 1 && aes_found ? aes_found : EVP_aes_256_cbc();
}

/* AES-256 in CBC mode with PKCS #7 padding. `out` needs room for 16 bytes more than there are in `d`. */
int bossl_aes_cbc(int encrypt, const unsigned char *key, size_t key_len, const unsigned char *iv, size_t iv_len,
                  const unsigned char *d, size_t n, unsigned char *out, size_t out_len) {
    int first = 0, last = 0;
    if (key_len != 32 || iv_len != 16 || n > INT_MAX - 16 || out_len < n + 16) return FAILED;
    ERR_clear_error();
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    int ok = x && EVP_CipherInit_ex(x, aes_256_cbc(), NULL, key, iv, encrypt) == 1 &&
             EVP_CipherUpdate(x, out, &first, d, (int)n) == 1 && EVP_CipherFinal_ex(x, out + first, &last) == 1;
    EVP_CIPHER_CTX_free(x);
    ERR_clear_error();
    return ok ? first + last : FAILED;
}

/* Fills `out` with bytes that nobody can guess. */
int bossl_random(unsigned char *out, size_t n) {
    int ok = fits(n) && RAND_bytes(out, (int)n) == 1;
    ERR_clear_error();
    return ok ? 1 : FAILED;
}
