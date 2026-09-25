#include <stdio.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

int main(void)
{
    int ret = 1;                    // 1 = fail until proven otherwise
    EVP_PKEY_CTX *pctx = NULL;      // paramgen context
    EVP_PKEY *params = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *kctx = NULL;
    EVP_PKEY_CTX *cctx = NULL;
    OSSL_PARAM gparams[3];
    char gname[32] = "";
    size_t pbits = 2048;
    int reported = 0;               // 1 once the program has printed its own failure message

    //1. SETUP      embed inputs;   (des_ecb only) load providers
    gparams[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_FFC_TYPE, "fips186_4", 0);
    gparams[1] = OSSL_PARAM_construct_size_t(OSSL_PKEY_PARAM_FFC_PBITS, &pbits);
    gparams[2] = OSSL_PARAM_construct_end();

    //2. MAKE       fetch the algorithm(s) / generate the key(s)
    if ((pctx = EVP_PKEY_CTX_new_from_name(NULL, "DHX", NULL)) == NULL) goto fail;
    if (!EVP_PKEY_paramgen_init(pctx)) goto fail;
    if (!EVP_PKEY_CTX_set_params(pctx, gparams)) goto fail;
    
    //3. OPERATE
    if (!EVP_PKEY_paramgen(pctx, &params)) goto fail;
    
    if (!EVP_PKEY_is_a(params, "DHX") || EVP_PKEY_get_bits(params) != 2048 || EVP_PKEY_get_group_name(params, gname, sizeof(gname), NULL)) {
        fprintf(stderr, "dhparam_gen: generated parameters are not DHX / 2048 bits / unnamed\n");
        reported = 1;
        goto fail;
    }
    if ((kctx = EVP_PKEY_CTX_new_from_pkey(NULL, params, NULL)) == NULL) goto fail;
    if (!EVP_PKEY_keygen_init(kctx)) goto fail;
    if (!EVP_PKEY_keygen(kctx, &pkey)) goto fail;
    if (!EVP_PKEY_is_a(pkey, "DHX") || EVP_PKEY_get_bits(pkey) != 2048 || EVP_PKEY_parameters_eq(pkey, params) != 1) {
        fprintf(stderr, "dhparam_gen: generated key is not DHX / 2048 bits / from the generated parameters\n");
        reported = 1;
        goto fail;
    }
        
    //4. VERIFY 
    if ((cctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL)) == NULL) goto fail;
    if (EVP_PKEY_pairwise_check(cctx) != 1) {
        fprintf(stderr, "dhparam_gen: pairwise check failed\n");
        reported = 1;
        goto fail;
    }

    //5. REPORT     print "<name> PASS <params read back>"; exit 0
    printf("dhparam_gen PASS prime_bits=%d\n", EVP_PKEY_get_bits(params));
    ret = 0;

// on any failure at any step
fail:
    if (ret != 0) 
    {
        if (!reported && ERR_peek_error() == 0) {
            fprintf(stderr, "dhparam_gen: failed with empty OpenSSL error stack\n");
        }
        ERR_print_errors_fp(stderr);
    }

    EVP_PKEY_CTX_free(cctx);
    EVP_PKEY_CTX_free(kctx);
    EVP_PKEY_free(pkey);
    EVP_PKEY_free(params);
    EVP_PKEY_CTX_free(pctx);
    return ret;
}