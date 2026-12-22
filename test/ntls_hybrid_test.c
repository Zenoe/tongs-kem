/* Private NTLS hybrid profile interoperability/lifecycle regression. */
#include <stdio.h>
#include <string.h>
#include <openssl/ssl.h>
#include <openssl/ntls.h>
#include <openssl/err.h>
#include "internal/ssl_unwrap.h"
#include "../ssl/ssl_local.h"

static const char *certdir;
static unsigned char last_ske[32];
static int seen_ske;
static int retries;
static BIO_METHOD *mutation_method;
static int mutation_mode;
struct mutation_state { int mode, seen; };

static int filter_create(BIO *b) { BIO_set_init(b, 1); return 1; }
static int filter_destroy(BIO *b) { return 1; }
static long filter_ctrl(BIO *b, int cmd, long num, void *ptr)
{ return BIO_ctrl(BIO_next(b), cmd, num, ptr); }
static int filter_read(BIO *b, char *data, size_t n, size_t *readbytes)
{
    int ret = BIO_read_ex(BIO_next(b), data, n, readbytes);
    BIO_copy_next_retry(b);
    return ret;
}

/* Negative interoperability fixtures only; use large buffers to keep records whole. */
static int filter_write(BIO *b, const char *data, size_t n, size_t *written)
{
    struct mutation_state *m = BIO_get_data(b);
    unsigned char *copy = OPENSSL_memdup(data, n);
    size_t pos = 0, record, target = n, sm2len;
    int ret;
    if (copy == NULL)
        return 0;
    while (!m->seen && pos + 9 <= n) {
        record = ((size_t)copy[pos + 3] << 8) | copy[pos + 4];
        if (record > n - pos - 5)
            break;
        if (copy[pos] == SSL3_RT_HANDSHAKE && record > 4) {
            if (m->mode == 1 && copy[pos + 5] == SSL3_MT_SERVER_KEY_EXCHANGE
                    && record > 1196) {
                target = pos + 5 + record - 1; /* SM2 signature, not the key */
            } else if (m->mode >= 2 && copy[pos + 5] == SSL3_MT_CLIENT_KEY_EXCHANGE
                    && record > 8) {
                sm2len = ((size_t)copy[pos + 9] << 8) | copy[pos + 10];
                if (sm2len + 8 + 1088 == record)
                    target = pos + 12 + sm2len + (m->mode == 3 ? 1 : 0);
            }
        }
        if (target < n) {
            copy[target] ^= 1;
            break;
        }
        pos += 5 + record;
    }
    ret = BIO_write_ex(BIO_next(b), copy, n, written);
    if (target < n && *written > target)
        m->seen = 1;
    BIO_copy_next_retry(b);
    OPENSSL_free(copy);
    return ret;
}

static BIO *filtered(BIO *underlying, struct mutation_state *m)
{
    BIO *filter = BIO_new(mutation_method);
    if (filter == NULL)
        return NULL;
    BIO_set_data(filter, m);
    BIO_up_ref(underlying); /* separate read ownership and filter-chain ownership */
    return BIO_push(filter, underlying);
}

static int malformed_extension(SSL *s, unsigned int type, unsigned int context,
                               const unsigned char **out, size_t *outlen,
                               X509 *x, size_t chainidx, int *al, void *arg)
{
    static const unsigned char invalid[] = {0, 2, 0, 1};
    *out = invalid;
    *outlen = arg == NULL ? 3 : sizeof(invalid);
    return 1;
}

static void observe(int write_p, int version, int content, const void *buf,
                    size_t n, SSL *ssl, void *arg)
{
    const unsigned char *p = buf;
    unsigned int len;
    if (!write_p && content == SSL3_RT_HANDSHAKE && n > 1194
            && p[0] == SSL3_MT_SERVER_KEY_EXCHANGE && arg != NULL
            && memcmp(p + 4, "\0\1\0\1\4\240", 6) == 0) {
        EVP_Digest(p + 10, 1184, last_ske, &len, EVP_sha256(), NULL);
        seen_ske++;
    }
}

static SSL_CTX *context(int server, int policy)
{
    SSL_CTX *ctx = SSL_CTX_new(server ? NTLS_server_method() : NTLS_client_method());
    char path[1024];
    const char *role = server ? "server" : "client";
    if (ctx == NULL)
        return NULL;
    SSL_CTX_enable_ntls(ctx);
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | (server ? SSL_VERIFY_FAIL_IF_NO_PEER_CERT : 0), NULL);
    SSL_CTX_set_msg_callback(ctx, observe);
    SSL_CTX_set_msg_callback_arg(ctx, server ? NULL : ctx);
    if (!SSL_CTX_set_cipher_list(ctx, "ECC-SM2-SM4-CBC-SM3")
            || !SSL_CTX_set_ntls_hybrid_policy(ctx, policy > 1 ? 0 : policy))
        goto err;
    if (policy > 1 && !SSL_CTX_add_custom_ext(ctx, 0xffa5, SSL_EXT_CLIENT_HELLO,
            malformed_extension, NULL, policy == 2 ? NULL : ctx, NULL, NULL))
        goto err;
    snprintf(path, sizeof(path), "%s/chain-ca.crt", certdir);
    if (!SSL_CTX_load_verify_locations(ctx, path, NULL))
        goto err;
    snprintf(path, sizeof(path), "%s/%s_sign.crt", certdir, role);
    if (!SSL_CTX_use_sign_certificate_file(ctx, path, SSL_FILETYPE_PEM))
        goto err;
    snprintf(path, sizeof(path), "%s/%s_sign.key", certdir, role);
    if (!SSL_CTX_use_sign_PrivateKey_file(ctx, path, SSL_FILETYPE_PEM))
        goto err;
    snprintf(path, sizeof(path), "%s/%s_enc.crt", certdir, role);
    if (!SSL_CTX_use_enc_certificate_file(ctx, path, SSL_FILETYPE_PEM))
        goto err;
    snprintf(path, sizeof(path), "%s/%s_enc.key", certdir, role);
    if (!SSL_CTX_use_enc_PrivateKey_file(ctx, path, SSL_FILETYPE_PEM))
        goto err;
    return ctx;
 err:
    SSL_CTX_free(ctx);
    return NULL;
}

static int step(SSL *s)
{
    int ret, error;
    if (SSL_is_init_finished(s))
        return 1;
    ERR_clear_error();
    ret = SSL_do_handshake(s);
    if (ret == 1)
        return 1;
    error = SSL_get_error(s, ret);
    if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) {
        retries++;
        return 0;
    }
    return -1;
}

static int run_pair(int client_policy, int server_policy, size_t capacity)
{
    SSL_CTX *cc = context(0, client_policy), *sc = context(1, server_policy);
    SSL *c = NULL, *s = NULL;
    BIO *cb = NULL, *sb = NULL;
    BIO *filter;
    struct mutation_state mutation = {0, 0};
    int i, a = 0, b = 0, ok = 0;
    int wrote = 0, got = 0, ret, error;
    char input[] = "hybrid fixture", output[32];
    int expected = client_policy == server_policy && client_policy <= 1 && !mutation_mode;
    if (cc == NULL || sc == NULL || (c = SSL_new(cc)) == NULL
            || (s = SSL_new(sc)) == NULL || !BIO_new_bio_pair(&cb, capacity, &sb, capacity))
        goto end;
    mutation.mode = mutation_mode;
    if (mutation_mode >= 2) {
        if ((filter = filtered(cb, &mutation)) == NULL)
            goto end;
        SSL_set_bio(c, cb, filter);
    } else {
        SSL_set_bio(c, cb, cb);
    }
    cb = NULL;
    if (mutation_mode == 1) {
        if ((filter = filtered(sb, &mutation)) == NULL)
            goto end;
        SSL_set_bio(s, sb, filter);
    } else {
        SSL_set_bio(s, sb, sb);
    }
    sb = NULL;
    SSL_set_connect_state(c);
    SSL_set_accept_state(s);
    if (SSL_get_ntls_hybrid_profile(c) || SSL_get_ntls_hybrid_profile(s))
        goto end;
    for (i = 0; i < 10000; i++) {
        a = step(c);
        if (a < 0)
            break;
        b = step(s);
        if (a < 0 || b < 0 || (a == 1 && b == 1))
            break;
    }
    if (!expected) {
        if (mutation_mode && !mutation.seen)
            goto end;
        if (a >= 0 && b >= 0)
            goto end;
        if (SSL_get_ntls_hybrid_profile(c) || SSL_get_ntls_hybrid_profile(s))
            goto end;
        if (a < 0 && SSL_CONNECTION_FROM_SSL_ONLY(c)->ntls_hybrid != NULL)
            goto end;
        if (b < 0 && SSL_CONNECTION_FROM_SSL_ONLY(s)->ntls_hybrid != NULL)
            goto end;
        ok = 1;
        ERR_clear_error();
        goto end;
    }
    if (a != 1 || b != 1 || SSL_get_ntls_hybrid_profile(c) != client_policy
            || SSL_get_ntls_hybrid_profile(s) != server_policy
            || SSL_get_verify_result(c) != X509_V_OK || SSL_get_verify_result(s) != X509_V_OK) {
        fprintf(stderr, "handshake incomplete a=%d b=%d rounds=%d\n", a, b, i);
        goto end;
    }
    for (i = 0; i < 10000 && (!wrote || got < sizeof(input)); i++) {
        if (!wrote) {
            ERR_clear_error();
            ret = SSL_write(c, input, sizeof(input));
            if (ret > 0) {
                if (ret != sizeof(input))
                    goto end;
                wrote = 1;
            } else {
                error = SSL_get_error(c, ret);
                if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE)
                    goto end;
            }
        }
        if (got < sizeof(input)) {
            ERR_clear_error();
            ret = SSL_read(s, output + got, sizeof(input) - got);
            if (ret > 0)
                got += ret;
            else {
                error = SSL_get_error(s, ret);
                if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE)
                    goto end;
            }
        }
    }
    if (!wrote || got != sizeof(input) || memcmp(input, output, sizeof(input)) != 0) {
        fprintf(stderr, "application data incomplete capacity=%zu\n", capacity);
        goto end;
    }
    if (!SSL_clear(c) || !SSL_clear(s)
            || SSL_get_ntls_hybrid_profile(c) || SSL_get_ntls_hybrid_profile(s)
            || SSL_CONNECTION_FROM_SSL_ONLY(c)->ntls_hybrid != NULL
            || SSL_CONNECTION_FROM_SSL_ONLY(s)->ntls_hybrid != NULL)
        goto end;
    ok = 1;
 end:
    if (!ok)
        ERR_print_errors_fp(stderr);
    BIO_free(cb); BIO_free(sb);
    SSL_free(c); SSL_free(s);
    SSL_CTX_free(cc); SSL_CTX_free(sc);
    return ok;
}

int main(int argc, char **argv)
{
    unsigned char previous[32];
    int i;
    if (argc != 2)
        return 2;
    certdir = argv[1];
    mutation_method = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_FILTER, "hybrid test mutation");
    if (mutation_method == NULL
            || !BIO_meth_set_create(mutation_method, filter_create)
            || !BIO_meth_set_destroy(mutation_method, filter_destroy)
            || !BIO_meth_set_ctrl(mutation_method, filter_ctrl)
            || !BIO_meth_set_read_ex(mutation_method, filter_read)
            || !BIO_meth_set_write_ex(mutation_method, filter_write))
        return 1;
    for (i = 0; i < 4; i++) {
        if (!run_pair(i & 1, (i >> 1) & 1, 257)) {
            fprintf(stderr, "policy matrix failed: %d\n", i);
            return 1;
        }
    }
    memcpy(previous, last_ske, sizeof(previous));
    if (!run_pair(1, 1, 113) || seen_ske < 2 || retries == 0
            || memcmp(previous, last_ske, sizeof(previous)) == 0) {
        fprintf(stderr, "fragmentation or ephemeral key regression: seen=%d retries=%d same=%d\n",
                seen_ske, retries, memcmp(previous, last_ske, sizeof(previous)) == 0);
        return 1;
    }
    if (!run_pair(2, 1, 257) || !run_pair(3, 1, 257)) {
        fprintf(stderr, "malformed profile must be rejected\n");
        return 1;
    }
    for (mutation_mode = 1; mutation_mode <= 3; mutation_mode++) {
        if (!run_pair(1, 1, 32768)) {
            fprintf(stderr, "malformed SKE/CKE fixture failed: %d\n", mutation_mode);
            return 1;
        }
    }
    BIO_meth_free(mutation_method);
    puts("10 handshake scenarios: classic/hybrid matrix, mutual certificates, application data, fragmented retries, clear, fresh keys, invalid profiles, SKE signature, CKE length and key confirmation: PASS");
    return 0;
}
