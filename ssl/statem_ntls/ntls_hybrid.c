/* Private HVPN NTLS hybrid profile v1. Apache-2.0. */
#include "internal/ssl_unwrap.h"
#include "ntls_ssl_local.h"
#include "ntls_statem_local.h"
#include "ntls_hybrid.h"
#include <openssl/kdf.h>
#include <openssl/core_names.h>

#define HYBRID_EXT 0xffa5
#define PKLEN 1184
#define CTLEN 1088
#define PARAMLEN (6 + PKLEN)
struct ntls_hybrid_st {
    int selected, mixed, hello_count, have_binding;
    EVP_PKEY *kem;
    EVP_MD_CTX *hellos;
    unsigned char hello_hash[32], cert_hash[32], binding[32];
    unsigned char params[PARAMLEN], secret[32];
    int have_secret;
};

static struct ntls_hybrid_st *state(SSL_CONNECTION *s)
{
    if (s->ntls_hybrid == NULL)
        s->ntls_hybrid = OPENSSL_zalloc(sizeof(*s->ntls_hybrid));
    return s->ntls_hybrid;
}

void ntls_hybrid_clear(SSL_CONNECTION *s)
{
    struct ntls_hybrid_st *h = s->ntls_hybrid;
    if (h == NULL)
        return;
    EVP_PKEY_free(h->kem);
    EVP_MD_CTX_free(h->hellos);
    OPENSSL_clear_free(h, sizeof(*h));
    s->ntls_hybrid = NULL;
}

static int hybrid_fail(SSL_CONNECTION *s, int line)
{
    SSLfatal_data_ntls(s, SSL_AD_HANDSHAKE_FAILURE, SSL_R_BAD_KEY_SHARE,
                      "private NTLS hybrid profile, line %d", line);
    return 0;
}
#define fail(s) hybrid_fail(s, __LINE__)

static int add_ext(SSL *ssl, unsigned int type, unsigned int context,
                   const unsigned char **out, size_t *outlen, X509 *x,
                   size_t chainidx, int *al, void *arg)
{
    static const unsigned char profile[] = {0, 1, 0, 1};
    SSL_CONNECTION *s = SSL_CONNECTION_FROM_SSL_ONLY(ssl);
    struct ntls_hybrid_st *h;
    if (s == NULL || !s->ntls_hybrid_required)
        return 0;
    h = state(s);
    if (h == NULL || (s->server && !h->selected)) {
        *al = SSL_AD_HANDSHAKE_FAILURE;
        return -1;
    }
    *out = profile;
    *outlen = sizeof(profile);
    return 1;
}

static int parse_ext(SSL *ssl, unsigned int type, unsigned int context,
                     const unsigned char *in, size_t n, X509 *x,
                     size_t chainidx, int *al, void *arg)
{
    static const unsigned char profile[] = {0, 1, 0, 1};
    SSL_CONNECTION *s = SSL_CONNECTION_FROM_SSL_ONLY(ssl);
    struct ntls_hybrid_st *h;
    if (s == NULL || !s->ntls_hybrid_required || n != sizeof(profile)
            || CRYPTO_memcmp(in, profile, sizeof(profile)) != 0
            || (h = state(s)) == NULL || h->selected) {
        *al = SSL_AD_ILLEGAL_PARAMETER;
        return 0;
    }
    h->selected = 1;
    return 1;
}

int SSL_CTX_set_ntls_hybrid_policy(SSL_CTX *ctx, int policy)
{
    if (ctx == NULL || (policy != 0 && policy != 1)
            || (policy == 1 && ctx->method->version != NTLS_VERSION))
        return 0;
    if (policy == 1 && !ctx->ntls_hybrid_registered) {
        if (!SSL_CTX_add_custom_ext(ctx, HYBRID_EXT,
                SSL_EXT_CLIENT_HELLO | SSL_EXT_TLS1_2_SERVER_HELLO,
                add_ext, NULL, NULL, parse_ext, NULL))
            return 0;
        ctx->ntls_hybrid_registered = 1;
    }
    ctx->ntls_hybrid_required = policy;
    return 1;
}

int SSL_get_ntls_hybrid_profile(const SSL *ssl)
{
    const SSL_CONNECTION *s;
    if (ssl == NULL)
        return 0;
    s = SSL_CONNECTION_FROM_CONST_SSL(ssl);
    return s != NULL && SSL_is_init_finished(ssl)
        && s->ntls_hybrid_required && s->ntls_hybrid != NULL
        && s->ntls_hybrid->selected && s->ntls_hybrid->mixed ? 1 : 0;
}

int ntls_hybrid_final(SSL_CONNECTION *s, unsigned int context)
{
    if (SSL_CONNECTION_GET_CTX(s)->ntls_hybrid_required != s->ntls_hybrid_required)
        return fail(s);
    if (!s->ntls_hybrid_required
            || !(context & (SSL_EXT_CLIENT_HELLO | SSL_EXT_TLS1_2_SERVER_HELLO)))
        return 1;
    if (s->hit || s->renegotiate || state(s) == NULL
            || !s->ntls_hybrid->selected)
        return fail(s);
    return 1;
}

/* Called once on a complete encoded message, never on a write retry. */
int ntls_hybrid_capture(SSL_CONNECTION *s, const unsigned char *p, size_t n)
{
    struct ntls_hybrid_st *h;
    EVP_MD_CTX *md = NULL;
    unsigned int len;
    int ok = 0;
    static const char label[] = "HVPN-TLCP-HYBRID-CONTEXT-v1";
    if (!s->ntls_hybrid_required)
        return 1;
    if (n < 4 || state(s) == NULL)
        return fail(s);
    h = s->ntls_hybrid;
    if (p[0] == SSL3_MT_CLIENT_HELLO || p[0] == SSL3_MT_SERVER_HELLO) {
        if (h->hello_count == 0) {
            h->hellos = EVP_MD_CTX_new();
            if (p[0] != SSL3_MT_CLIENT_HELLO || h->hellos == NULL
                    || EVP_DigestInit_ex(h->hellos, EVP_sm3(), NULL) <= 0)
                return fail(s);
        } else if (h->hello_count != 1 || p[0] != SSL3_MT_SERVER_HELLO) {
            return fail(s);
        }
        if (EVP_DigestUpdate(h->hellos, p, n) <= 0)
            return fail(s);
        if (++h->hello_count == 2) {
            if (EVP_DigestFinal_ex(h->hellos, h->hello_hash, &len) <= 0 || len != 32)
                return fail(s);
            EVP_MD_CTX_free(h->hellos);
            h->hellos = NULL;
        }
    } else if (p[0] == SSL3_MT_CLIENT_KEY_EXCHANGE) {
        if (h->hello_count != 2 || !h->selected || h->have_binding
                || (md = EVP_MD_CTX_new()) == NULL)
            return fail(s);
        ok = EVP_DigestInit_ex(md, EVP_sm3(), NULL) > 0
            && EVP_DigestUpdate(md, label, sizeof(label) - 1) > 0
            && EVP_DigestUpdate(md, h->hello_hash, 32) > 0
            && EVP_DigestUpdate(md, h->cert_hash, 32) > 0
            && EVP_DigestUpdate(md, h->params, PARAMLEN) > 0
            && EVP_DigestUpdate(md, p, n) > 0
            && EVP_DigestFinal_ex(md, h->binding, &len) > 0 && len == 32;
        EVP_MD_CTX_free(md);
        if (!ok)
            return fail(s);
        h->have_binding = 1;
    }
    return 1;
}

/* Both roles sign/verify exactly label || H(CH||SH) || H(DER enc cert) || params. */
int ntls_hybrid_ske(SSL_CONNECTION *s, WPACKET *out, PACKET *in)
{
    struct ntls_hybrid_st *h = state(s);
    SSL_CTX *ctx = SSL_CONNECTION_GET_CTX(s);
    EVP_PKEY_CTX *kc = NULL, *sc = NULL;
    EVP_MD_CTX *md = NULL;
    EVP_PKEY *signkey;
    X509 *cert;
    unsigned char *der = NULL, sig[128], tbs[64 + PARAMLEN + 32];
    const unsigned char *params;
    size_t derlen, publen = PKLEN, siglen = sizeof(sig), off = 0;
    unsigned int hashlen;
    PACKET signature;
    int ok = 0;
    static const char label[] = "HVPN-TLCP-HYBRID-SKE-v1";
    if (h == NULL || !h->selected || h->hello_count != 2
            || s->s3.tmp.new_cipher->id != NTLS_CK_ECC_SM2_SM4_CBC_SM3) {
        SSLfatal_data_ntls(s, SSL_AD_HANDSHAKE_FAILURE, SSL_R_BAD_KEY_SHARE,
                          "hybrid SKE state: role=%d selected=%d hellos=%d cipher=%lx",
                          s->server, h == NULL ? -1 : h->selected,
                          h == NULL ? -1 : h->hello_count, s->s3.tmp.new_cipher->id);
        return 0;
    }
    if (s->server) {
        cert = s->cert->pkeys[SSL_PKEY_SM2_ENC].x509;
        signkey = s->cert->pkeys[SSL_PKEY_SM2_SIGN].privatekey;
        kc = EVP_PKEY_CTX_new_from_name(ctx->libctx, "ML-KEM-768", ctx->propq);
        if (h->kem != NULL || kc == NULL || EVP_PKEY_keygen_init(kc) <= 0
                || EVP_PKEY_generate(kc, &h->kem) <= 0)
            goto end;
        memcpy(h->params, "\0\1\0\1\4\240", 6);
        if (EVP_PKEY_get_raw_public_key(h->kem, h->params + 6, &publen) <= 0
                || publen != PKLEN)
            goto end;
    } else {
        if (s->session->peer_chain == NULL
                || sk_X509_num(s->session->peer_chain) < 2
                || !PACKET_get_bytes(in, &params, PARAMLEN)
                || CRYPTO_memcmp(params, "\0\1\0\1\4\240", 6) != 0
                || !PACKET_get_length_prefixed_2(in, &signature)
                || PACKET_remaining(in) != 0)
            goto end;
        memcpy(h->params, params, PARAMLEN);
        cert = sk_X509_value(s->session->peer_chain, 1);
        signkey = X509_get0_pubkey(s->session->peer);
        h->kem = EVP_PKEY_new_raw_public_key_ex(ctx->libctx, "ML-KEM-768",
                                               ctx->propq, params + 6, PKLEN);
        if (h->kem == NULL)
            goto end;
    }
    if (cert == NULL || signkey == NULL || !EVP_PKEY_is_a(signkey, "SM2"))
        goto end;
    derlen = i2d_X509(cert, &der);
    if (der == NULL || derlen == 0 || derlen > INT_MAX
            || EVP_Digest(der, derlen, h->cert_hash, &hashlen, EVP_sm3(), NULL) <= 0
            || hashlen != 32 || (md = EVP_MD_CTX_new()) == NULL)
        goto end;
    memcpy(tbs + off, label, sizeof(label) - 1); off += sizeof(label) - 1;
    memcpy(tbs + off, h->hello_hash, 32); off += 32;
    memcpy(tbs + off, h->cert_hash, 32); off += 32;
    memcpy(tbs + off, h->params, PARAMLEN); off += PARAMLEN;
    if (s->server) {
        if (EVP_DigestSignInit_ex(md, &sc, "SM3", ctx->libctx, ctx->propq, signkey, NULL) <= 0
                || EVP_PKEY_CTX_set1_id(sc, SM2_DEFAULT_ID, SM2_DEFAULT_ID_LEN) <= 0
                || EVP_DigestSign(md, sig, &siglen, tbs, off) <= 0
                || !WPACKET_memcpy(out, h->params, PARAMLEN)
                || !WPACKET_sub_memcpy_u16(out, sig, siglen))
            goto end;
    } else if (EVP_DigestVerifyInit_ex(md, &sc, "SM3", ctx->libctx, ctx->propq, signkey, NULL) <= 0
            || EVP_PKEY_CTX_set1_id(sc, SM2_DEFAULT_ID, SM2_DEFAULT_ID_LEN) <= 0
            || EVP_DigestVerify(md, PACKET_data(&signature), PACKET_remaining(&signature), tbs, off) <= 0) {
        goto end;
    }
    ok = 1;
 end:
    EVP_PKEY_CTX_free(kc);
    EVP_MD_CTX_free(md);
    OPENSSL_free(der);
    return ok ? 1 : fail(s);
}

int ntls_hybrid_cke(SSL_CONNECTION *s, WPACKET *out, PACKET *in)
{
    struct ntls_hybrid_st *h = s->ntls_hybrid;
    SSL_CTX *ctx = SSL_CONNECTION_GET_CTX(s);
    EVP_PKEY_CTX *kc = NULL;
    unsigned char ct[CTLEN];
    size_t ctlen = CTLEN, sslen = 32;
    PACKET ciphertext;
    int ok = 0;
    if (h == NULL || !h->selected || h->kem == NULL || h->have_secret
            || (kc = EVP_PKEY_CTX_new_from_pkey(ctx->libctx, h->kem, ctx->propq)) == NULL)
        return fail(s);
    if (s->server) {
        if (!PACKET_get_length_prefixed_2(in, &ciphertext)
                || PACKET_remaining(&ciphertext) != CTLEN || PACKET_remaining(in) != 0
                || EVP_PKEY_decapsulate_init(kc, NULL) <= 0
                || EVP_PKEY_decapsulate(kc, h->secret, &sslen,
                                       PACKET_data(&ciphertext), CTLEN) <= 0 || sslen != 32)
            goto end;
    } else if (EVP_PKEY_encapsulate_init(kc, NULL) <= 0
            || EVP_PKEY_encapsulate(kc, ct, &ctlen, h->secret, &sslen) <= 0
            || ctlen != CTLEN || sslen != 32
            || !WPACKET_sub_memcpy_u16(out, ct, ctlen)) {
        goto end;
    }
    h->have_secret = 1;
    EVP_PKEY_free(h->kem);
    h->kem = NULL;
    ok = 1;
 end:
    EVP_PKEY_CTX_free(kc);
    return ok ? 1 : fail(s);
}

int ntls_hybrid_mix(SSL_CONNECTION *s, unsigned char *pms, size_t len)
{
    struct ntls_hybrid_st *h = s->ntls_hybrid;
    SSL_CTX *ctx = SSL_CONNECTION_GET_CTX(s);
    EVP_KDF *kdf = NULL;
    EVP_KDF_CTX *kc = NULL;
    unsigned char ikm[80], result[48], info[80];
    static const char label[] = "HVPN-TLCP-HYBRID-PMS-v1";
    char digest[] = "SM3";
    OSSL_PARAM params[6];
    int ok = 0;
    if (!s->ntls_hybrid_required)
        return 1;
    if (h == NULL || !h->selected || !h->have_secret || !h->have_binding
            || h->mixed || len != 48)
        return fail(s);
    memcpy(ikm, pms, 48);
    memcpy(ikm + 48, h->secret, 32);
    memcpy(info, label, sizeof(label) - 1);
    memcpy(info + sizeof(label) - 1, h->binding, 32);
    kdf = EVP_KDF_fetch(ctx->libctx, "HKDF", ctx->propq);
    kc = EVP_KDF_CTX_new(kdf);
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, h->binding, 32);
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, ikm, sizeof(ikm));
    params[3] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, info, sizeof(label) - 1 + 32);
    params[4] = OSSL_PARAM_construct_end();
    if (kc != NULL && EVP_KDF_derive(kc, result, sizeof(result), params) > 0) {
        memcpy(pms, result, sizeof(result));
        h->mixed = 1;
        ok = 1;
    }
    OPENSSL_cleanse(ikm, sizeof(ikm));
    OPENSSL_cleanse(result, sizeof(result));
    OPENSSL_cleanse(h->secret, sizeof(h->secret));
    h->have_secret = 0;
    EVP_KDF_CTX_free(kc);
    EVP_KDF_free(kdf);
    return ok ? 1 : fail(s);
}
