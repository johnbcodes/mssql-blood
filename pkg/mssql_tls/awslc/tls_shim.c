/* TLS over memory buffers, on AWS-LC: the caller moves the bytes, and AWS-LC never sees a socket. */
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/pkcs8.h>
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
    STACK_OF(X509) *denied; /* or NULL */
} Config;

/* What the operating system trusts, for any number of configurations. */
typedef struct {
    X509_STORE *store;
    STACK_OF(X509) *denied;
} Roots;

typedef struct {
    SSL *ssl;
    BIO *in, *out; /* owned by ssl */
    unsigned char alpn[256];
    size_t alpn_len;
    STACK_OF(X509) *denied; /* or NULL */
    char error[256];
} Conn;

enum { WAIT = 0, FAILED = -1, CLOSED = -2 };

static int fits(size_t n) { return n <= INT_MAX; }

/* Copies the oldest queued error, which names the cause, and empties the queue. */
static void take_error(char *out, size_t cap, const char *fallback) {
    unsigned long e = ERR_get_error();
    const char *why = e ? ERR_reason_error_string(e) : NULL;
    ERR_clear_error();
    if (!cap) return;
    strncpy(out, why ? why : fallback, cap - 1);
    out[cap - 1] = 0;
    /* AWS-LC's reasons look like NO_START_LINE. */
    for (char *c = out; why && *c; c++) *c = *c == '_' ? ' ' : *c >= 'A' && *c <= 'Z' ? (char)(*c + 32) : *c;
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

static int use_pfx(SSL_CTX *ctx, const unsigned char *pfx, size_t len, const char *password, int *wrong_password) {
    const unsigned char *p = pfx;
    PKCS12 *p12 = d2i_PKCS12(NULL, &p, (long)len);
    EVP_PKEY *pk = NULL;
    X509 *x = NULL;
    STACK_OF(X509) *chain = NULL;
    int ok = p12 && PKCS12_parse(p12, password, &pk, &x, &chain) == 1;
    unsigned long e = ERR_peek_error();
    *wrong_password = !ok && (ERR_GET_LIB(e) == ERR_LIB_PKCS8 || ERR_GET_LIB(e) == ERR_LIB_PKCS12) && ERR_GET_REASON(e) == PKCS8_R_INCORRECT_PASSWORD;
    ok = ok && pk && x &&
             SSL_CTX_use_certificate(ctx, x) == 1 && SSL_CTX_use_PrivateKey(ctx, pk) == 1 && SSL_CTX_check_private_key(ctx) == 1;
    /* One by one, since SSL_CTX_use_cert_and_key crashes when memory runs out. */
    for (size_t i = 0; ok && chain && i < sk_X509_num(chain); i++) ok = SSL_CTX_add1_chain_cert(ctx, sk_X509_value(chain, i)) == 1;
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

/* Reads the next of several certificates in DER form. One that AWS-LC cannot read is left out (`*x` is NULL):
   it vouches for nobody, and nobody can show it either. Returns 0 at the end, or if something else is wrong. */
static int next_der(const unsigned char **d, const unsigned char *end, X509 **x, int *ok) {
    const unsigned char *body = *d;
    long len;
    int tag, class;
    *x = NULL;
    if (!*ok || *d >= end) return 0;
    if (ASN1_get_object(&body, &len, &tag, &class, (long)(end - *d)) & 0x81) { *ok = 0; return 0; }
    const unsigned char *next = body + len;
    *x = d2i_X509(NULL, d, (long)(next - *d));
    *d = next;
    if (!*x && ERR_GET_REASON(ERR_peek_last_error()) == ERR_R_MALLOC_FAILURE) { *ok = 0; return 0; }
    if (!*x) ERR_clear_error();
    return 1;
}

static STACK_OF(X509) *read_ders(const unsigned char *d, size_t len) {
    STACK_OF(X509) *all = sk_X509_new_null();
    const unsigned char *end = d + len;
    int ok = all != NULL;
    X509 *x;
    while (next_der(&d, end, &x, &ok)) {
        if (x && !sk_X509_push(all, x)) { X509_free(x); ok = 0; }
    }
    if (ok) return all;
    sk_X509_pop_free(all, X509_free);
    return NULL;
}

static int signs_itself(X509 *x) { return X509_check_ca(x) == 1 && X509_NAME_cmp(X509_get_issuer_name(x), X509_get_subject_name(x)) == 0; }

/* Refuses what the operating system distrusts, wherever in the chain it is. */
static int check_denied(int ok, X509_STORE_CTX *x) {
    Conn *c = SSL_get_app_data(X509_STORE_CTX_get_ex_data(x, SSL_get_ex_data_X509_STORE_CTX_idx()));
    X509 *cert = X509_STORE_CTX_get_current_cert(x);
    for (size_t i = 0; ok && cert && i < sk_X509_num(c->denied); i++) {
        if (X509_cmp(cert, sk_X509_value(c->denied, i)) != 0) continue;
        X509_STORE_CTX_set_error(x, X509_V_ERR_CERT_REJECTED);
        ok = 0;
    }
    return ok;
}

void mssql_tls_roots_free(void *p) {
    Roots *r = p;
    if (!r) return;
    X509_STORE_free(r->store);
    sk_X509_pop_free(r->denied, X509_free);
    free(r);
}

/* The system's certificates, as PEM or DER. `ca_only` leaves out what is not an authority that signed itself. */
void *mssql_tls_roots(int pem, const unsigned char *d, size_t len, int ca_only, const unsigned char *denied, size_t denied_len,
                  char *err, size_t err_len) {
    ERR_clear_error();
    Roots *r = calloc(1, sizeof *r);
    BIO *b = pem && fits(len) ? BIO_new_mem_buf(d, (int)len) : NULL;
    const unsigned char *end = d + len;
    X509 *x;
    int n = 0, ok = r && fits(len) && fits(denied_len) && (!pem || b) && (r->store = X509_STORE_new()) != NULL;
    while (ok && pem) {
        x = PEM_read_bio_X509(b, NULL, no_password, NULL);
        if (!x && at_end()) break;
        if (!x) { ok = ERR_GET_REASON(ERR_peek_last_error()) != ERR_R_MALLOC_FAILURE; ERR_clear_error(); continue; }
        ok = X509_STORE_add_cert(r->store, x) == 1;
        X509_free(x);
        n++;
    }
    while (!pem && next_der(&d, end, &x, &ok)) {
        if (x && (!ca_only || signs_itself(x))) { ok = X509_STORE_add_cert(r->store, x) == 1; n++; }
        X509_free(x);
    }
    BIO_free(b);
    if (ok && denied_len) ok = (r->denied = read_ders(denied, denied_len)) != NULL;
    if (!ok || !n) {
        take_error(err, err_len, "the system trusts no certificates");
        mssql_tls_roots_free(r);
        return NULL;
    }
    return r;
}

void mssql_tls_config_free(void *p) {
    Config *c = p;
    if (!c) return;
    SSL_CTX_free(c->ctx);
    sk_X509_pop_free(c->denied, X509_free);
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
        mssql_tls_config_free(c);
        return NULL;
    }
    if (alpn_len) memcpy(c->alpn, alpn, alpn_len);
    c->alpn_len = alpn_len;
    return c;
}

/* `pfx_len` over 0 means the identity is a PKCS#12 file and the PEM buffers are unused. */
void *mssql_tls_server(const unsigned char *cert, size_t cert_len, const unsigned char *key, size_t key_len,
                   const unsigned char *pfx, size_t pfx_len, const char *password, int tls12_only,
                   const unsigned char *alpn, size_t alpn_len, char *err, size_t err_len) {
    ERR_clear_error();
    Config *c = new_config(1, tls12_only, alpn, alpn_len);
    int wrong_password = 0;
    int ok = c && fits(cert_len) && fits(key_len) && fits(pfx_len) &&
             (pfx_len ? use_pfx(c->ctx, pfx, pfx_len, password, &wrong_password) : use_pem(c->ctx, cert, cert_len, key, key_len));
    if (!ok) {
        /* AWS-LC has a number for this, but no words. */
        if (wrong_password) ERR_clear_error();
        take_error(err, err_len, wrong_password ? "wrong password" : "the certificate or key could not be used");
        mssql_tls_config_free(c);
        return NULL;
    }
    if (alpn_len) SSL_CTX_set_alpn_select_cb(c->ctx, choose_alpn, NULL);
    return c;
}

/* `verify`: 0 accepts any certificate, 1 trusts only `ca`, 2 trusts only `roots`, which may be freed after this. */
void *mssql_tls_client(int verify, const unsigned char *ca, size_t ca_len, void *roots, int tls12_only,
                   const unsigned char *alpn, size_t alpn_len, char *err, size_t err_len) {
    ERR_clear_error();
    Config *c = new_config(0, tls12_only, alpn, alpn_len);
    int ok = c != NULL && verify >= 0 && verify <= 2;
    if (ok && verify == 1) ok = fits(ca_len) && trust_pem(c->ctx, ca, ca_len);
    if (ok && verify == 2) {
        Roots *r = roots;
        ok = r != NULL && X509_STORE_up_ref(r->store) == 1;
        if (ok) SSL_CTX_set_cert_store(c->ctx, r->store);
        if (ok && r->denied) ok = (c->denied = X509_chain_up_ref(r->denied)) != NULL;
    }
    if (ok && alpn_len) ok = SSL_CTX_set_alpn_protos(c->ctx, alpn, (unsigned)alpn_len) == 0;
    if (!ok) {
        take_error(err, err_len, "the trusted certificates could not be used");
        mssql_tls_config_free(c);
        return NULL;
    }
    SSL_CTX_set_verify(c->ctx, verify ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, NULL);
    return c;
}

void mssql_tls_free(void *p) {
    Conn *c = p;
    if (!c) return;
    SSL_free(c->ssl);
    sk_X509_pop_free(c->denied, X509_free);
    free(c);
}

/* `host` is the name a client expects and announces; empty for a server. */
void *mssql_tls_open(void *config, const char *host) {
    Config *cfg = config;
    ERR_clear_error();
    Conn *c = calloc(1, sizeof *c);
    if (!c) return NULL;
    c->ssl = SSL_new(cfg->ctx);
    BIO *in = BIO_new(BIO_s_mem()), *out = BIO_new(BIO_s_mem());
    if (!c->ssl || !in || !out) {
        BIO_free(in);
        BIO_free(out);
        mssql_tls_free(c);
        return NULL;
    }
    SSL_set_bio(c->ssl, in, out);
    c->in = in;
    c->out = out;
    memcpy(c->alpn, cfg->alpn, sizeof c->alpn);
    c->alpn_len = cfg->alpn_len;
    if (SSL_set_app_data(c->ssl, c) != 1) { mssql_tls_free(c); return NULL; }
    if (cfg->server) {
        SSL_set_accept_state(c->ssl);
        return c;
    }
    SSL_set_connect_state(c->ssl);
    if (cfg->denied) {
        c->denied = X509_chain_up_ref(cfg->denied);
        if (!c->denied) { mssql_tls_free(c); return NULL; }
        SSL_set_verify(c->ssl, SSL_VERIFY_PEER, check_denied);
    }
    if (*host) {
        ASN1_OCTET_STRING *ip = a2i_IPADDRESS(host);
        int ok;
        if (ip) {
            /* Addresses are checked against the certificate but may not be announced. */
            ok = X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(c->ssl), host) == 1;
        } else {
            ERR_clear_error();
            ok = SSL_set1_host(c->ssl, host) == 1 && SSL_set_tlsext_host_name(c->ssl, host) == 1;
        }
        ASN1_OCTET_STRING_free(ip);
        if (!ok) { mssql_tls_free(c); return NULL; }
    }
    return c;
}

/* Records received from the peer. A memory BIO takes them all or fails. */
int mssql_tls_feed(void *p, const unsigned char *d, size_t n) {
    Conn *c = p;
    if (!n) return 1;
    return fits(n) && BIO_write(c->in, d, (int)n) == (int)n ? 1 : FAILED;
}

static int at_most_int(size_t n) { return fits(n) ? (int)n : INT_MAX; }

/* How many bytes `mssql_tls_drain` has. */
int mssql_tls_to_drain(void *p) { return at_most_int(BIO_ctrl_pending(((Conn *)p)->out)); }

/* About how many bytes `mssql_tls_read` has. It is too much by what TLS adds to the data, and too little if
   AWS-LC already holds the first part of a record. */
int mssql_tls_to_read(void *p) {
    Conn *c = p;
    return at_most_int((size_t)SSL_pending(c->ssl) + BIO_ctrl_pending(c->in));
}

/* Records to send to the peer. */
int mssql_tls_drain(void *p, unsigned char *d, size_t n) {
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
    /* AWS-LC looks at the certificate even if any will do, so its verdict may not be the cause. */
    long v = SSL_get_verify_mode(c->ssl) == SSL_VERIFY_NONE ? X509_V_OK : SSL_get_verify_result(c->ssl);
    if (v != X509_V_OK) {
        ERR_clear_error();
        take_error(c->error, sizeof c->error, X509_verify_cert_error_string(v));
    } else {
        take_error(c->error, sizeof c->error, "the TLS connection broke");
    }
    return FAILED;
}

int mssql_tls_handshake(void *p) { Conn *c = p; ERR_clear_error(); return outcome(c, SSL_do_handshake(c->ssl)); }

int mssql_tls_read(void *p, unsigned char *d, size_t n) {
    Conn *c = p;
    ERR_clear_error();
    return outcome(c, SSL_read(c->ssl, d, fits(n) ? (int)n : INT_MAX));
}

int mssql_tls_write(void *p, const unsigned char *d, size_t n) {
    Conn *c = p;
    ERR_clear_error();
    return outcome(c, SSL_write(c->ssl, d, fits(n) ? (int)n : INT_MAX));
}

/* Queues the wish for new keys, which TLS 1.2 has no good way to ask for. */
int mssql_tls_rekey(void *p) {
    Conn *c = p;
    ERR_clear_error();
    if (!SSL_is_init_finished(c->ssl) || SSL_version(c->ssl) != TLS1_3_VERSION || SSL_key_update(c->ssl, SSL_KEY_UPDATE_REQUESTED) != 1) {
        take_error(c->error, sizeof c->error, "the keys cannot be changed");
        return FAILED;
    }
    return outcome(c, SSL_write(c->ssl, "", 0) == 0 ? 1 : -1);
}

/* Queues close_notify, once the handshake is done. */
void mssql_tls_shutdown(void *p) {
    Conn *c = p;
    if (SSL_is_init_finished(c->ssl)) SSL_shutdown(c->ssl);
    ERR_clear_error();
}

int mssql_tls_version(void *p) { return SSL_version(((Conn *)p)->ssl); }

int mssql_tls_alpn(void *p, unsigned char *d, size_t n) {
    const unsigned char *s;
    unsigned len;
    SSL_get0_alpn_selected(((Conn *)p)->ssl, &s, &len);
    if (len > n) return 0;
    if (len) memcpy(d, s, len);
    return (int)len;
}

int mssql_tls_error(void *p, unsigned char *d, size_t n) {
    Conn *c = p;
    size_t len = strlen(c->error);
    if (len > n) len = n;
    memcpy(d, c->error, len);
    return (int)len;
}
