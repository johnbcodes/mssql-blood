/* The cryptography of Always Encrypted, on AWS-LC. */
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <limits.h>
#include <string.h>

enum { FAILED = -1 };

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

/* The functions below keep nothing between calls. Those that return a length write that many bytes to
   `out`, which must have room for them. */

/* The RSA private key in a PEM file. If there is none, AWS-LC's own words for that help nobody. */
static EVP_PKEY *rsa_key(const unsigned char *pem, size_t len) {
    BIO *b = fits(len) ? BIO_new_mem_buf(pem, (int)len) : NULL;
    EVP_PKEY *k = b ? PEM_read_bio_PrivateKey(b, NULL, no_password, NULL) : NULL;
    BIO_free(b);
    if (k && EVP_PKEY_id(k) == EVP_PKEY_RSA) return k;
    EVP_PKEY_free(k);
    ERR_clear_error();
    return NULL;
}

static const char *const bad_key = "this is not an RSA private key in PEM form without a password";

/* How many bytes the key encrypts to and signs with. */
int mssql_crypto_rsa_size(const unsigned char *pem, size_t pem_len, char *err, size_t err_len) {
    ERR_clear_error();
    EVP_PKEY *k = rsa_key(pem, pem_len);
    int n = k ? EVP_PKEY_size(k) : FAILED;
    if (!k) take_error(err, err_len, bad_key);
    EVP_PKEY_free(k);
    return n;
}

/* OAEP with SHA-1, for keys and other short secrets. */
int mssql_crypto_rsa_crypt(int wrap, const unsigned char *pem, size_t pem_len, const unsigned char *d, size_t n,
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
int mssql_crypto_rsa_sign(const unsigned char *pem, size_t pem_len, const unsigned char *d, size_t n,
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
int mssql_crypto_rsa_verify(const unsigned char *pem, size_t pem_len, const unsigned char *d, size_t n,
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

/* AES-256 in CBC mode with PKCS #7 padding. `out` needs room for 16 bytes more than there are in `d`. */
int mssql_crypto_aes_cbc(int encrypt, const unsigned char *key, size_t key_len, const unsigned char *iv, size_t iv_len,
                  const unsigned char *d, size_t n, unsigned char *out, size_t out_len) {
    int first = 0, last = 0;
    if (key_len != 32 || iv_len != 16 || n > INT_MAX - 16 || out_len < n + 16) return FAILED;
    ERR_clear_error();
    EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
    int ok = x && EVP_CipherInit_ex(x, EVP_aes_256_cbc(), NULL, key, iv, encrypt) == 1 &&
             EVP_CipherUpdate(x, out, &first, d, (int)n) == 1 && EVP_CipherFinal_ex(x, out + first, &last) == 1;
    EVP_CIPHER_CTX_free(x);
    ERR_clear_error();
    return ok ? first + last : FAILED;
}

/* Fills `out` with bytes that nobody can guess. */
int mssql_crypto_random(unsigned char *out, size_t n) {
    int ok = fits(n) && RAND_bytes(out, (int)n) == 1;
    ERR_clear_error();
    return ok ? 1 : FAILED;
}
