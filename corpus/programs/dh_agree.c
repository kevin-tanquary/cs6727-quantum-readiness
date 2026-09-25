#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/core_names.h>
#include <openssl/params.h>


int main(void)
{
    int ret = 1;                    // 1 = fail until proven otherwise
    EVP_PKEY_CTX *kctx = NULL;      // keygen context (no key inside it, ever)
    EVP_PKEY *pkey_a = NULL;        // key pair a
    EVP_PKEY *pkey_b = NULL;        // key pair b
    EVP_PKEY_CTX *dctx_a = NULL;    // derive context a
    EVP_PKEY_CTX *dctx_b = NULL;    // derive context b
    OSSL_PARAM params[2];
    OSSL_PARAM dparams[2];
    unsigned char sec_ab[256];       // shared secret B^a = g^(ab) mod p
    size_t len_ab;
    unsigned char sec_ba[256];       // shared secret A^b = g^(ba) mod p
    size_t len_ba;
    unsigned char sec_aa[256];       // negative derive verification A^a = g^(aa) mod p
    size_t len_aa;
    char gname[32] = "";
    unsigned int pad = 1;
    int reported = 0;               // 1 once the program has printed its own failure message

    //1. SETUP      embed inputs;   (des_ecb only) load providers
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, "ffdhe2048", 0);
    params[1] = OSSL_PARAM_construct_end();

    dparams[0] = OSSL_PARAM_construct_uint(OSSL_EXCHANGE_PARAM_PAD, &pad);
    dparams[1] = OSSL_PARAM_construct_end();

    //2. MAKE       fetch the algorithm(s) / generate the key(s)
    if ((kctx = EVP_PKEY_CTX_new_from_name(NULL, "DH", NULL)) == NULL) goto fail;
    if (!EVP_PKEY_keygen_init(kctx)) goto fail;
    if (!EVP_PKEY_CTX_set_params(kctx, params)) goto fail;
    if (!EVP_PKEY_keygen(kctx, &pkey_a)) goto fail;
    if (!EVP_PKEY_keygen(kctx, &pkey_b)) goto fail;
    if (!EVP_PKEY_is_a(pkey_a, "DH") || EVP_PKEY_get_bits(pkey_a) != 2048 || !EVP_PKEY_get_group_name(pkey_a, gname, sizeof(gname), NULL) || strcmp(gname, "ffdhe2048") != 0) {
        fprintf(stderr, "dh_agree: generated key A is not DH / 2048 bits / ffdhe2048\n");
        reported = 1;
        goto fail;
    }
    if (!EVP_PKEY_is_a(pkey_b, "DH") || EVP_PKEY_get_bits(pkey_b) != 2048 || !EVP_PKEY_get_group_name(pkey_b, gname, sizeof(gname), NULL) || strcmp(gname, "ffdhe2048") != 0) {
        fprintf(stderr, "dh_agree: generated key B is not DH / 2048 bits / ffdhe2048\n");
        reported = 1;
        goto fail;
    }
    if (EVP_PKEY_eq(pkey_a, pkey_b) != 0) {
        fprintf(stderr, "dh_agree: generated key pairs are identical\n");
        reported = 1;
        goto fail;
    }
    
    //3. OPERATE    do the one operation the program exists for
    if ((dctx_a = EVP_PKEY_CTX_new_from_pkey(NULL, pkey_a, NULL)) == NULL) goto fail;
    if (!EVP_PKEY_derive_init_ex(dctx_a, dparams)) goto fail;
    if (EVP_PKEY_derive_set_peer(dctx_a, pkey_b) != 1) goto fail;
    if (!EVP_PKEY_derive(dctx_a, NULL, &len_ab)) goto fail;
    if (len_ab != sizeof(sec_ab)) {
        fprintf(stderr, "dh_agree: shared secret buffer A error\n");
        reported = 1;
        goto fail;
    }
    if (!EVP_PKEY_derive(dctx_a, sec_ab, &len_ab)) goto fail;
    if (len_ab != sizeof(sec_ab)) {
        fprintf(stderr, "dh_agree: shared secret length A error\n");
        reported = 1;
        goto fail;
    }

    if ((dctx_b = EVP_PKEY_CTX_new_from_pkey(NULL, pkey_b, NULL)) == NULL) goto fail;
    if (!EVP_PKEY_derive_init_ex(dctx_b, dparams)) goto fail;
    if (EVP_PKEY_derive_set_peer(dctx_b, pkey_a) != 1) goto fail;
    if (!EVP_PKEY_derive(dctx_b, NULL, &len_ba)) goto fail;
    if (len_ba != sizeof(sec_ba)) {
        fprintf(stderr, "dh_agree: shared secret buffer B error\n");
        reported = 1;
        goto fail;
    }
    if (!EVP_PKEY_derive(dctx_b, sec_ba, &len_ba)) goto fail;
    if (len_ba != sizeof(sec_ba)) {
        fprintf(stderr, "dh_agree: shared secret length B error\n");
        reported = 1;
        goto fail;
    }
    
    //4. VERIFY 
    if (memcmp(sec_ab, sec_ba, sizeof(sec_ab)) != 0) {
        fprintf(stderr, "dh_agree: different shared secrets error\n");
        reported = 1;
        goto fail;
    }
    if (EVP_PKEY_derive_set_peer(dctx_a, pkey_a) != 1) goto fail;
    if (!EVP_PKEY_derive(dctx_a, NULL, &len_aa)) goto fail;
    if (len_aa != sizeof(sec_aa)) {
        fprintf(stderr, "dh_agree: negative derive buffer error\n");
        reported = 1;
        goto fail;
    }
    if (!EVP_PKEY_derive(dctx_a, sec_aa, &len_aa)) goto fail;
    if (len_aa != sizeof(sec_aa)) {
        fprintf(stderr, "dh_agree: negative derive length error\n");
        reported = 1;
        goto fail;
    }
    if (memcmp(sec_aa, sec_ab, sizeof(sec_ab)) == 0) {
        fprintf(stderr, "dh_agree: derive ignores the peer\n");
        reported = 1;
        goto fail;
    }

    //5. REPORT     print "<name> PASS <params read back>"; exit 0
    printf("dh_agree PASS group=%s\n", gname);
    ret = 0;

// on any failure at any step
fail:
    if (ret != 0) 
    {
        if (!reported && ERR_peek_error() == 0) {
            fprintf(stderr, "dh_agree: failed with empty OpenSSL error stack\n");
        }
        ERR_print_errors_fp(stderr);
    }

    EVP_PKEY_CTX_free(dctx_a);
    EVP_PKEY_CTX_free(dctx_b);
    EVP_PKEY_free(pkey_a);
    EVP_PKEY_free(pkey_b);
    EVP_PKEY_CTX_free(kctx);
    
    return ret;
}