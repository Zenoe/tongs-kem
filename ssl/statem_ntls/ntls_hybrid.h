/* Private HVPN NTLS hybrid profile v1. Not a standard TLCP profile. */
#ifndef OSSL_NTLS_HYBRID_H
# define OSSL_NTLS_HYBRID_H
int ntls_hybrid_capture(SSL_CONNECTION *s, const unsigned char *p, size_t n);
int ntls_hybrid_final(SSL_CONNECTION *s, unsigned int context);
int ntls_hybrid_ske(SSL_CONNECTION *s, WPACKET *out, PACKET *in);
int ntls_hybrid_cke(SSL_CONNECTION *s, WPACKET *out, PACKET *in);
int ntls_hybrid_mix(SSL_CONNECTION *s, unsigned char *pms, size_t len);
void ntls_hybrid_clear(SSL_CONNECTION *s);
#endif
