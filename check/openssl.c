/* Computes the vectors with OpenSSL 3.5: OSSL_HPKE for HPKE, EVP_PKEY_encapsulate("DHKEM") for the shared secret.
 * Reads the plain lines that compare.py writes, prints VECTOR SIDE FIELD HEX. It stops at the first call that fails. */
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hpke.h>
#include <openssl/param_build.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { unsigned char b[256]; size_t n; } bytes;

static struct {
    int n, mode, encryptions, exports;
    OSSL_HPKE_SUITE suite;
    bytes info, ikmR, ikmE, psk, psk_id, skRm, pkRm, enc;
    struct { bytes aad, pt, ct; } encryption[300];
    struct { bytes context; size_t length; } export[8];
} v;

static void need(int ok, const char *what)
{
    if (ok)
        return;
    fprintf(stderr, "vector %d: %s\n", v.n, what);
    ERR_print_errors_fp(stderr);
    fflush(stdout);
    exit(1);
}

static bytes hex(const char *s)
{
    bytes r = { { 0 }, 0 };

    if (strcmp(s, "-") != 0)
        need(OPENSSL_hexstr2buf_ex(r.b, sizeof(r.b) - 1, &r.n, s, '\0'), "hex");
    return r;
}

static void put(const char *side, const char *field, const unsigned char *b, size_t n)
{
    printf("%d %s %s ", v.n, side, field);
    for (size_t i = 0; i < n; i++)
        printf("%02x", b[i]);
    puts(n ? "" : "-");
}

static void put_i(const char *side, const char *list, int i, const char *field, const bytes *b)
{
    char name[64];

    snprintf(name, sizeof(name), "%s[%d].%s", list, i, field);
    put(side, name, b->b, b->n);
}

static const char *group(void)
{
    return v.suite.kem_id == OSSL_HPKE_KEM_ID_P256 ? "P-256" : v.suite.kem_id == OSSL_HPKE_KEM_ID_P384 ? "P-384" : "P-521";
}

/* DeriveKeyPair(ikm) */
static EVP_PKEY *derive(const bytes *ikm, const char *sk_name, const char *pk_name, bytes *pk)
{
    EVP_PKEY *key = NULL;
    BIGNUM *d = NULL;
    bytes sk = { { 0 }, (size_t)(v.suite.kem_id == OSSL_HPKE_KEM_ID_P256 ? 32 : v.suite.kem_id == OSSL_HPKE_KEM_ID_P384 ? 48 : 66) };

    pk->n = sizeof(pk->b);
    need(OSSL_HPKE_keygen(v.suite, pk->b, &pk->n, &key, ikm->b, ikm->n, NULL, NULL), "OSSL_HPKE_keygen");
    need(EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_PRIV_KEY, &d), "private key");
    need(BN_bn2binpad(d, sk.b, (int)sk.n) == (int)sk.n, "private key size");
    BN_clear_free(d);
    put("make", sk_name, sk.b, sk.n);
    put("make", pk_name, pk->b, pk->n);
    return key;
}

/* The recipient's key as it stands in the file. */
static EVP_PKEY *import_key(void)
{
    EVP_PKEY *key = NULL;
    BIGNUM *d = BN_bin2bn(v.skRm.b, (int)v.skRm.n, NULL);
    OSSL_PARAM_BLD *build = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);

    need(OSSL_PARAM_BLD_push_utf8_string(build, OSSL_PKEY_PARAM_GROUP_NAME, group(), 0)
        && OSSL_PARAM_BLD_push_BN(build, OSSL_PKEY_PARAM_PRIV_KEY, d)
        && OSSL_PARAM_BLD_push_octet_string(build, OSSL_PKEY_PARAM_PUB_KEY, v.pkRm.b, v.pkRm.n)
        && (params = OSSL_PARAM_BLD_to_param(build)) != NULL, "parameters of skRm");
    need(EVP_PKEY_fromdata_init(ctx) == 1 && EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_KEYPAIR, params) == 1, "skRm");
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(build);
    BN_clear_free(d);
    return key;
}

/* The KEM alone, to see the shared secret: with ikmE the sender's side, without it the receiver's. */
static void kem(EVP_PKEY *key, bytes *ikmE, bytes *enc, const char *side)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    OSSL_PARAM params[3];
    bytes secret = { { 0 }, sizeof(secret.b) };

    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KEM_PARAM_OPERATION, OSSL_KEM_PARAM_OPERATION_DHKEM, 0);
    params[1] = params[2] = OSSL_PARAM_construct_end();
    if (ikmE != NULL) {
        bytes made = { { 0 }, sizeof(made.b) };

        params[1] = OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, ikmE->b, ikmE->n);
        need(EVP_PKEY_encapsulate_init(ctx, params) == 1
            && EVP_PKEY_encapsulate(ctx, made.b, &made.n, secret.b, &secret.n) == 1, "EVP_PKEY_encapsulate");
        need(made.n == enc->n && memcmp(made.b, enc->b, made.n) == 0, "enc of EVP_PKEY_encapsulate and of OSSL_HPKE_encap");
    } else {
        need(EVP_PKEY_decapsulate_init(ctx, params) == 1
            && EVP_PKEY_decapsulate(ctx, secret.b, &secret.n, enc->b, enc->n) == 1, "EVP_PKEY_decapsulate");
    }
    put(side, "shared_secret", secret.b, secret.n);
    EVP_PKEY_CTX_free(ctx);
}

static OSSL_HPKE_CTX *context(int role)
{
    OSSL_HPKE_CTX *ctx = OSSL_HPKE_CTX_new(v.mode, v.suite, role, NULL, NULL);

    need(ctx != NULL, "OSSL_HPKE_CTX_new");
    if (v.mode == OSSL_HPKE_MODE_PSK)
        need(OSSL_HPKE_CTX_set1_psk(ctx, (const char *)v.psk_id.b, v.psk.b, v.psk.n), "OSSL_HPKE_CTX_set1_psk");
    if (role == OSSL_HPKE_ROLE_SENDER)
        need(OSSL_HPKE_CTX_set1_ikme(ctx, v.ikmE.b, v.ikmE.n), "OSSL_HPKE_CTX_set1_ikme");
    return ctx;
}

static void exports(OSSL_HPKE_CTX *ctx, const char *side)
{
    for (int i = 0; i < v.exports; i++) {
        bytes out = { { 0 }, v.export[i].length };

        need(OSSL_HPKE_export(ctx, out.b, out.n, v.export[i].context.b, v.export[i].context.n), "OSSL_HPKE_export");
        put_i(side, "exports", i, "exported_value", &out);
    }
}

static void refused(const char *field, int result)
{
    printf("%d refuse %s %s\n", v.n, field, result == 1 ? "accepted" : "refused");
    ERR_clear_error();
}

static void vector(void)
{
    bytes pkR, pkE, enc = { { 0 }, sizeof(enc.b) }, out, bad;
    EVP_PKEY *skR = derive(&v.ikmR, "skRm", "pkRm", &pkR), *skE = derive(&v.ikmE, "skEm", "pkEm", &pkE), *skRm;
    OSSL_HPKE_CTX *ctx = context(OSSL_HPKE_ROLE_SENDER);

    /* the sender, from the seeds */
    need(OSSL_HPKE_encap(ctx, enc.b, &enc.n, pkR.b, pkR.n, v.info.b, v.info.n), "OSSL_HPKE_encap");
    put("make", "enc", enc.b, enc.n);
    kem(skR, &v.ikmE, &enc, "make");
    for (int i = 0; i < v.encryptions; i++) {
        out.n = sizeof(out.b);
        need(OSSL_HPKE_seal(ctx, out.b, &out.n, v.encryption[i].aad.b, v.encryption[i].aad.n,
                 v.encryption[i].pt.b, v.encryption[i].pt.n), "OSSL_HPKE_seal");
        put_i("make", "encryptions", i, "ct", &out);
    }
    exports(ctx, "make");
    OSSL_HPKE_CTX_free(ctx);

    /* the receiver, from the file */
    skRm = import_key();
    kem(skRm, NULL, &v.enc, "open");
    ctx = context(OSSL_HPKE_ROLE_RECEIVER);
    need(OSSL_HPKE_decap(ctx, v.enc.b, v.enc.n, skRm, v.info.b, v.info.n), "OSSL_HPKE_decap");
    for (int i = 0; i < v.encryptions; i++) {
        out.n = sizeof(out.b);
        need(OSSL_HPKE_open(ctx, out.b, &out.n, v.encryption[i].aad.b, v.encryption[i].aad.n,
                 v.encryption[i].ct.b, v.encryption[i].ct.n), "OSSL_HPKE_open");
        put_i("open", "encryptions", i, "pt", &out);
    }
    exports(ctx, "open");
    OSSL_HPKE_CTX_free(ctx);

    /* one byte changed */
    ctx = context(OSSL_HPKE_ROLE_RECEIVER);
    bad = v.enc;
    bad.b[40] ^= 1;
    refused("enc", OSSL_HPKE_decap(ctx, bad.b, bad.n, skRm, v.info.b, v.info.n));
    OSSL_HPKE_CTX_free(ctx);

    ctx = context(OSSL_HPKE_ROLE_SENDER);
    bad = v.pkRm;
    bad.b[40] ^= 1;
    enc.n = sizeof(enc.b);
    refused("pkRm", OSSL_HPKE_encap(ctx, enc.b, &enc.n, bad.b, bad.n, v.info.b, v.info.n));
    OSSL_HPKE_CTX_free(ctx);

    if (v.encryptions > 0) {
        ctx = context(OSSL_HPKE_ROLE_RECEIVER);
        need(OSSL_HPKE_decap(ctx, v.enc.b, v.enc.n, skRm, v.info.b, v.info.n), "OSSL_HPKE_decap");
        bad = v.encryption[0].ct;
        bad.b[0] ^= 1;
        out.n = sizeof(out.b);
        refused("ct", OSSL_HPKE_open(ctx, out.b, &out.n, v.encryption[0].aad.b, v.encryption[0].aad.n, bad.b, bad.n));
        OSSL_HPKE_CTX_free(ctx);
    }
    EVP_PKEY_free(skR);
    EVP_PKEY_free(skE);
    EVP_PKEY_free(skRm);
}

int main(void)
{
    static char line[4096], word[4][1024];
    struct { const char *name; bytes *to; } field[] = {
        { "info", &v.info }, { "ikmR", &v.ikmR }, { "ikmE", &v.ikmE }, { "psk", &v.psk }, { "psk_id", &v.psk_id },
        { "skRm", &v.skRm }, { "pkRm", &v.pkRm }, { "enc", &v.enc },
    };

    while (fgets(line, sizeof(line), stdin) != NULL) {
        int words = sscanf(line, "%1023s %1023s %1023s %1023s", word[0], word[1], word[2], word[3]);

        if (strcmp(word[0], "vector") == 0) {
            unsigned int kem_id, kdf_id, aead_id;

            memset(&v, 0, sizeof(v));
            need(sscanf(line, "vector %d %d %u %u %u", &v.n, &v.mode, &kem_id, &kdf_id, &aead_id) == 5, "line");
            v.suite.kem_id = (uint16_t)kem_id;
            v.suite.kdf_id = (uint16_t)kdf_id;
            v.suite.aead_id = (uint16_t)aead_id;
        } else if (strcmp(word[0], "encryption") == 0) {
            need(words == 4 && v.encryptions < 300, "line");
            v.encryption[v.encryptions].aad = hex(word[1]);
            v.encryption[v.encryptions].pt = hex(word[2]);
            v.encryption[v.encryptions++].ct = hex(word[3]);
        } else if (strcmp(word[0], "export") == 0) {
            need(words == 3 && v.exports < 8, "line");
            v.export[v.exports].context = hex(word[1]);
            v.export[v.exports++].length = strtoul(word[2], NULL, 10);
        } else if (strcmp(word[0], "end") == 0) {
            vector();
        } else {
            size_t i = 0;

            while (i < 8 && strcmp(word[0], field[i].name) != 0)
                i++;
            need(words == 2 && i < 8, "line");
            *field[i].to = hex(word[1]);
        }
    }
    return 0;
}
