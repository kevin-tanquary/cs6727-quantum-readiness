#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

//no embedded input: the keygen happens at runtime, no kat

int main(void)
{
    int ret = 1;                    // 1 = fail until proven otherwise
    EVP_PKEY_CTX *kctx = NULL;      // keygen context (no key inside it, ever)
    EVP_PKEY *pkey = NULL;          // generated key pair
    EVP_PKEY_CTX *cctx = NULL;      // check context, built from pkey
    OSSL_PARAM params[2];
    size_t bits = 2048;
    int reported = 0;               // 1 once the program has printed its own failure message

    //1. SETUP      embed inputs;   (des_ecb only) load providers
    params[0] = OSSL_PARAM_construct_size_t(OSSL_PKEY_PARAM_RSA_BITS, &bits);
    params[1] = OSSL_PARAM_construct_end();
            
    //2. MAKE       fetch the algorithm / generate the key(s)
    if ((kctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL)) == NULL) goto fail;
    if (!EVP_PKEY_keygen_init(kctx)) goto fail;
    if (!EVP_PKEY_CTX_set_params(kctx, params)) goto fail;
    
    //3. OPERATE    do the one operation the program exists for
    if (!EVP_PKEY_keygen(kctx, &pkey)) goto fail;
    
    //4. VERIFY 
    if (!EVP_PKEY_is_a(pkey, "RSA") || EVP_PKEY_get_bits(pkey) != 2048) {
        fprintf(stderr, "rsa_keygen: generated key is not RSA / 2048 bits\n");
        reported = 1;
        goto fail;
    }

    if ((cctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL)) == NULL) goto fail;
    if (EVP_PKEY_pairwise_check(cctx) != 1) {
        fprintf(stderr, "rsa_keygen: pairwise check failed\n");
        reported = 1;
        goto fail;
    }
   
    //5. REPORT     print "<name> PASS <params read back>"; exit 0
    printf("rsa_keygen PASS modulus_bits=%d\n", EVP_PKEY_get_bits(pkey));
    ret = 0;

// on any failure at any step
fail:
    if (ret != 0) 
    {
        if (!reported && ERR_peek_error() == 0) {
            fprintf(stderr, "rsa_keygen: failed with empty OpenSSL error stack\n");
        }
        ERR_print_errors_fp(stderr);
    }

    EVP_PKEY_CTX_free(cctx);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(kctx);
    
    return ret;
}