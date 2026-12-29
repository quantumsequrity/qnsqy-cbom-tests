/* One TLS handshake inside one process. Both sides use the OpenSSL library of
 * the image that this program runs in, with the defaults that a program in the
 * image gets: nothing about groups or versions is set. The key lives for this
 * one handshake and is never shown.
 *
 * probe <path of libcrypto> <path of libssl>
 * Prints: version of the library, protocol and group with the defaults, and the
 * group when the client offers X25519MLKEM768 only ("-" when it cannot). */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

static void *crypto, *ssl;
static void *need(const char *name) {
  void *f = dlsym(ssl, name);
  if (!f) f = dlsym(crypto, name);
  if (!f) { fprintf(stderr, "no %s\n", name); }
  return f;
}
#define F(ret, name, ...) ret (*name)(__VA_ARGS__) = (ret (*)(__VA_ARGS__))need(#name); if (!name) return 3

static int shake(const char *offer, char *protocol, char *group) {
  F(const void *, TLS_method, void);
  F(void *, SSL_CTX_new, const void *);
  F(int, SSL_CTX_use_certificate, void *, void *);
  F(int, SSL_CTX_use_PrivateKey, void *, void *);
  F(void *, SSL_new, void *);
  F(void, SSL_set_bio, void *, void *, void *);
  F(void, SSL_set_connect_state, void *);
  F(void, SSL_set_accept_state, void *);
  F(int, SSL_do_handshake, void *);
  F(long, SSL_ctrl, void *, int, long, void *);
  F(const char *, SSL_group_to_name, void *, int);
  F(const char *, SSL_get_version, const void *);
  F(void *, BIO_new, const void *);
  F(const void *, BIO_s_mem, void);
  F(void *, EVP_PKEY_Q_keygen, void *, const char *, const char *, ...);
  F(const void *, EVP_sha256, void);
  F(void *, X509_new, void);
  F(int, X509_set_version, void *, long);
  F(int, X509_set_pubkey, void *, void *);
  F(void *, X509_getm_notBefore, const void *);
  F(void *, X509_getm_notAfter, const void *);
  F(void *, X509_gmtime_adj, void *, long);
  F(void *, X509_get_serialNumber, void *);
  F(int, ASN1_INTEGER_set, void *, long);
  F(int, X509_sign, void *, void *, const void *);
  void *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
  void *cert = X509_new();
  if (!key || !cert) return 4;
  X509_set_version(cert, 2);
  ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
  X509_gmtime_adj(X509_getm_notBefore(cert), -3600);
  X509_gmtime_adj(X509_getm_notAfter(cert), 86400);
  X509_set_pubkey(cert, key);
  if (!X509_sign(cert, key, EVP_sha256())) return 4;
  void *sc = SSL_CTX_new(TLS_method()), *cc = SSL_CTX_new(TLS_method());
  if (!sc || !cc || SSL_CTX_use_certificate(sc, cert) != 1 || SSL_CTX_use_PrivateKey(sc, key) != 1) return 5;
  void *s = SSL_new(sc), *c = SSL_new(cc);
  /* 92 is SSL_CTRL_SET_GROUPS_LIST */
  if (offer && SSL_ctrl(c, 92, 0, (void *)offer) != 1) return 6;
  void *up = BIO_new(BIO_s_mem()), *down = BIO_new(BIO_s_mem());
  F(long, BIO_ctrl, void *, int, long, void *);
  BIO_ctrl(up, 130, -1, NULL); /* BIO_C_SET_BUF_MEM_EOF_RETURN: empty means "later" */
  BIO_ctrl(down, 130, -1, NULL);
  F(int, BIO_up_ref, void *);
  BIO_up_ref(up); BIO_up_ref(down);
  SSL_set_bio(c, down, up);
  SSL_set_bio(s, up, down);
  SSL_set_connect_state(c);
  SSL_set_accept_state(s);
  int cd = 0, sd = 0;
  for (int i = 0; i < 20 && !(cd && sd); i++) {
    if (!cd) cd = SSL_do_handshake(c) == 1;
    if (!sd) sd = SSL_do_handshake(s) == 1;
  }
  if (!cd || !sd) return 7;
  /* 134 is SSL_CTRL_GET_NEGOTIATED_GROUP */
  long id = SSL_ctrl(c, 134, 0, NULL);
  const char *name = SSL_group_to_name(c, (int)id);
  snprintf(protocol, 40, "%s", SSL_get_version(c));
  if (name) snprintf(group, 60, "%s", name); else snprintf(group, 60, "id %ld", id);
  return 0;
}

int main(int n, char **a) {
  if (n != 3) return 2;
  crypto = dlopen(a[1], RTLD_NOW | RTLD_GLOBAL);
  if (!crypto) { fprintf(stderr, "%s\n", dlerror()); return 10; }
  ssl = dlopen(a[2], RTLD_NOW | RTLD_GLOBAL);
  if (!ssl) { fprintf(stderr, "%s\n", dlerror()); return 11; }
  F(const char *, OpenSSL_version, int);
  char protocol[40] = "-", group[60] = "-", p2[40] = "-", g2[60] = "-";
  int one = shake(NULL, protocol, group);
  int two = shake("X25519MLKEM768", p2, g2);
  printf("{\"library\": \"%s\", \"protocol\": \"%s\", \"group\": \"%s\", \"asked\": \"%s\", \"codes\": [%d, %d]}\n",
         OpenSSL_version(0), protocol, group, g2, one, two);
  return one;
}
