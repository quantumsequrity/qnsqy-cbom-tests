/*
 * Is each signature an ordinary Ed448 or Ed448ph signature under pkR? OpenSSL gives the answer.
 * Nothing in this program knows of key blinding.
 *
 * It reads one line for each vector: algorithm, pkR, message, signature.
 */
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <stdio.h>
#include <stdlib.h>

struct octets {
    unsigned char *data;
    long length;
};

struct count { /* knows how many comparisons there have to be */
    const char *title;
    int planned, done, different;
};

static int check(struct count *c, int ok)
{
    c->done++;
    c->different += !ok;
    return ok;
}

static int finish(const struct count *c)
{
    printf("%s: %d of %d comparisons, %d different\n", c->title, c->done, c->planned, c->different);
    return c->different == 0 && c->done == c->planned;
}

static int verify(char *instance, const struct octets *v)
{
    const struct octets *pk = &v[0], *message = &v[1], *signature = &v[2];
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_INSTANCE, instance, 0),
        OSSL_PARAM_END
    };
    EVP_PKEY *key = EVP_PKEY_new_raw_public_key_ex(NULL, "ED448", NULL, pk->data, pk->length);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = key != NULL && ctx != NULL
        && EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, key, params) == 1
        && EVP_DigestVerify(ctx, signature->data, signature->length, message->data, message->length) == 1;

    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(key);
    ERR_clear_error();
    return ok;
}

int main(void)
{
    static const char *names[] = { "pkR", "message", "signature" };
    struct count signatures = { "signatures under pkR", 8, 0, 0 };
    struct count changes = { "one octet changed", 8 * (57 + 11 + 114), 0, 0 };
    int line = 0, good;
    char instance[8], hex[3][256];

    while (scanf("%7s %255s %255s %255s", instance, hex[0], hex[1], hex[2]) == 4) {
        struct octets v[3];

        line++;
        for (int f = 0; f < 3; f++) {
            v[f].data = OPENSSL_hexstr2buf(hex[f], &v[f].length);
            if (v[f].data == NULL) {
                fprintf(stderr, "line %d: %s is not hexadecimal\n", line, names[f]);
                return 1;
            }
        }
        if (!check(&signatures, verify(instance, v)))
            printf("  different: line %d is refused\n", line);
        /* Every octet of the three changed, one at a time: OpenSSL has to refuse it. */
        for (int f = 0; f < 3; f++) {
            for (long i = 0; i < v[f].length; i++) {
                v[f].data[i] ^= 0x10;
                if (!check(&changes, !verify(instance, v)))
                    printf("  different: line %d is accepted with a changed %s\n", line, names[f]);
                v[f].data[i] ^= 0x10;
            }
        }
        for (int f = 0; f < 3; f++)
            OPENSSL_free(v[f].data);
    }
    puts(OpenSSL_version(OPENSSL_VERSION));
    good = finish(&signatures);
    good = finish(&changes) && good;
    return !good;
}
