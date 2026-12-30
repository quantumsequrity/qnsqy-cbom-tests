/* SPAKE2 of RFC 9382 with P-384 and P-521 a third time, with OpenSSL's EC_POINT, EVP_KDF and EVP_MAC.
 * Reads the plain lines that compare.py writes and prints VECTOR SIDE FIELD HEX, as the program in Go does.
 * OpenSSL has no public functions for points of edwards25519 and edwards448. */
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/obj_mac.h>
#include <openssl/params.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { unsigned char b[1024]; size_t n; } bytes;

/* RFC 9382, section 6 */
static const char *const constants[2][2] = {
    { "030ff0895ae5ebf6187080a82d82b42e2765e3b2f8749c7e05eba366434b363d3dc36f15314739074d2eb8613fceec2853",
      "02c72cf2e390853a1c1c4ad816a62fd15824f56078918f43f922ca21518f9c543bb252c5490214cf9aa3f0baab4b665c10" },
    { "02003f06f38131b2ba2600791e82488e8d20ab889af753a41806c5db18d37d85608"
      "cfae06b82e4a72cd744c719193562a653ea1f119eef9356907edc9b56979962d7aa",
      "0200c7924b9ec017f3094562894336a53c50167ba8c5963876880542bc669e494b25"
      "32d76c5b53dfb349fdf69154b9e0048c58a42e8ed04cef052a3bc349d95575cd25" },
};

enum { A, B_, W, X, Y, PA, PB, CONF_A, CONF_B, FIELDS };
static const char *const names[FIELDS] = { "A", "B", "w", "x", "y", "pA", "pB", "A_conf", "B_conf" };
static bytes in[FIELDS];
static int vector;
static char hash[16];
static EC_GROUP *group;
static EC_POINT *M, *N;
static BN_CTX *ctx;

static void need(int ok, const char *what)
{
    if (ok)
        return;
    fprintf(stderr, "vector %d: %s\n", vector, what);
    ERR_print_errors_fp(stderr);
    fflush(stdout);
    exit(1);
}

static bytes hex(const char *s)
{
    bytes r = { { 0 }, 0 };

    if (strcmp(s, "-") != 0)
        need(OPENSSL_hexstr2buf_ex(r.b, sizeof(r.b), &r.n, s, '\0'), "hex");
    return r;
}

static void put(const char *side, const char *field, const unsigned char *b, size_t n)
{
    printf("%d %s %s ", vector, side, field);
    for (size_t i = 0; i < n; i++)
        printf("%02x", b[i]);
    puts("");
}

static EC_POINT *point(const bytes *s)
{
    EC_POINT *p = EC_POINT_new(group);

    if (EC_POINT_oct2point(group, p, s->b, s->n, ctx))
        return p;
    ERR_clear_error();
    EC_POINT_free(p);
    return NULL;
}

static bytes encode(const EC_POINT *p)
{
    bytes r;

    r.n = EC_POINT_point2oct(group, p, POINT_CONVERSION_UNCOMPRESSED, r.b, sizeof(r.b), ctx);
    need(r.n > 1, "point");
    return r;
}

static BIGNUM *number(int field) { return BN_bin2bn(in[field].b, (int)in[field].n, NULL); }

/* k*P + w*Q, P the base point */
static bytes message(int k_field, const EC_POINT *Q)
{
    EC_POINT *r = EC_POINT_new(group);
    BIGNUM *k = number(k_field), *w = number(W);
    bytes out;

    need(EC_POINT_mul(group, r, k, Q, w, ctx), "k*P + w*Q");
    out = encode(r);
    EC_POINT_free(r);
    BN_free(k);
    BN_free(w);
    return out;
}

static void append(bytes *t, const bytes *s)
{
    for (int i = 0; i < 8; i++)
        t->b[t->n++] = (unsigned char)((unsigned long long)s->n >> (8 * i));
    memcpy(t->b + t->n, s->b, s->n);
    t->n += s->n;
}

/* What A (k = x, Q = N) or B (k = y, Q = M) computes from the message T of the other one. Returns 0 when T is no
 * point. With side == NULL nothing is printed, and the answer is whether the confirmation in the file is right. */
static int finish(const char *side, int k_field, const bytes *T, const EC_POINT *Q, const bytes *pA, const bytes *pB)
{
    EC_POINT *t = point(T), *r = EC_POINT_new(group);
    BIGNUM *k = number(k_field), *w = number(W);
    unsigned char sum[64], keys[64], conf[2][64];
    size_t n = 0, half, conf_n[2];
    bytes K, TT = { { 0 }, 0 }, w_bytes = { { 0 }, 0 };
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *kdf_ctx = EVP_KDF_CTX_new(kdf);
    OSSL_PARAM params[4];

    if (t == NULL)
        return 0;
    /* K = k * (T - w*Q), the cofactor is 1 */
    need(EC_POINT_mul(group, r, NULL, Q, w, ctx) && EC_POINT_invert(group, r, ctx)
        && EC_POINT_add(group, r, t, r, ctx) && EC_POINT_mul(group, r, NULL, r, k, ctx), "K");
    K = encode(r);
    w_bytes.n = (size_t)(EC_GROUP_order_bits(group) + 7) / 8;
    need(BN_bn2binpad(w, w_bytes.b, (int)w_bytes.n) == (int)w_bytes.n, "w");
    append(&TT, &in[A]);
    append(&TT, &in[B_]);
    append(&TT, pA);
    append(&TT, pB);
    append(&TT, &K);
    append(&TT, &w_bytes);

    need(EVP_Q_digest(NULL, hash, NULL, TT.b, TT.n, sum, &n), "hash");
    half = n / 2;
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, hash, 0);
    params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, sum + half, half);
    params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)"ConfirmationKeys", 16);
    params[3] = OSSL_PARAM_construct_end();
    need(EVP_KDF_derive(kdf_ctx, keys, n, params) == 1, "HKDF");
    for (int i = 0; i < 2; i++)
        need(EVP_Q_mac(NULL, "HMAC", NULL, hash, NULL, keys + i * half, half, TT.b, TT.n, conf[i], 64, &conf_n[i]) != NULL,
            "HMAC");
    EVP_KDF_CTX_free(kdf_ctx);
    EVP_KDF_free(kdf);
    EC_POINT_free(t);
    EC_POINT_free(r);
    BN_free(k);
    BN_free(w);
    if (side == NULL) { /* A checks the confirmation of B, and B that of A */
        int other = k_field == X;

        return in[CONF_A + other].n == conf_n[other] && memcmp(in[CONF_A + other].b, conf[other], conf_n[other]) == 0;
    }
    put(side, "K", K.b, K.n);
    put(side, "TT", TT.b, TT.n);
    put(side, "Hash(TT)", sum, n);
    put(side, "Ke", sum, half);
    put(side, "Ka", sum + half, half);
    put(side, "KcA", keys, half);
    put(side, "KcB", keys + half, half);
    put(side, "A_conf", conf[0], conf_n[0]);
    put(side, "B_conf", conf[1], conf_n[1]);
    return 1;
}

static void check(void)
{
    bytes own, changed;

    own = message(X, M);
    put("A", "pA", own.b, own.n);
    if (!finish("A", X, &in[PB], N, &in[PA], &in[PB]))
        printf("%d A error pB\n", vector);
    own = message(Y, N);
    put("B", "pB", own.b, own.n);
    if (!finish("B", Y, &in[PA], M, &in[PA], &in[PB]))
        printf("%d B error pA\n", vector);
    changed = in[PA];
    changed.b[changed.n / 2] ^= 1;
    printf("%d refuse pA %s\n", vector, finish(NULL, Y, &changed, M, &changed, &in[PB]) ? "accepted" : "refused");
    changed = in[PB];
    changed.b[changed.n / 2] ^= 1;
    printf("%d refuse pB %s\n", vector, finish(NULL, X, &changed, N, &in[PA], &changed) ? "accepted" : "refused");
}

int main(void)
{
    static char line[8192], word[64], rest[8000], curve[16];

    ctx = BN_CTX_new();
    while (fgets(line, sizeof(line), stdin) != NULL) {
        if (sscanf(line, "vector %d %15s %15s", &vector, curve, hash) == 3) {
            int big = strcmp(curve, "P-521") == 0;
            bytes m = hex(constants[big][0]), n = hex(constants[big][1]);

            need(big || strcmp(curve, "P-384") == 0, curve);
            EC_GROUP_free(group);
            EC_POINT_free(M);
            EC_POINT_free(N);
            need((group = EC_GROUP_new_by_curve_name(big ? NID_secp521r1 : NID_secp384r1)) != NULL, "group");
            need((M = point(&m)) != NULL && (N = point(&n)) != NULL, "M and N");
            continue;
        }
        if (strcmp(line, "end\n") == 0) {
            check();
            continue;
        }
        need(sscanf(line, "%63s %7999s", word, rest) == 2, "line");
        for (int i = 0; i < FIELDS; i++)
            if (strcmp(word, names[i]) == 0)
                in[i] = hex(rest);
    }
    puts("done");
    return 0;
}
