#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/core_names.h>
#include <openssl/params.h>


static const unsigned char msg[16] = {
    0x72, 0x73, 0x61, 0x5f, 0x73, 0x69, 0x67, 0x6e,
    0x5f, 0x70, 0x73, 0x73, 0x20, 0x6d, 0x73, 0x67
};

int main(void)
{
    int ret = 1;                    // 1 = fail until proven otherwise
    EVP_MD *md = NULL;
    EVP_MD_CTX *mctx = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    EVP_PKEY_CTX *kctx = NULL;      // keygen context (no key inside it, ever)
    EVP_PKEY *pkey = NULL;          // generated key pair
    OSSL_PARAM params[2];
    OSSL_PARAM gp[2];
    char dig[32] = "";
    char gname[32] = "";
    unsigned char sig[72];         // P-256 DER maximum = 2 + 2 x (2 + 33)
    unsigned char bad[sizeof(msg)];
    size_t siglen;    
    int reported = 0;               // 1 once the program has printed its own failure message

    //1. SETUP      embed inputs;   (des_ecb only) load providers
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, "P-256", 0);
    params[1] = OSSL_PARAM_construct_end();

    //get parameter array - query OpenSSL for how the signature was made so we can verify
    gp[0] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, dig, sizeof(dig));
    gp[1] = OSSL_PARAM_construct_end();
            
    //2. MAKE       fetch the algorithm(s) / generate the key(s)
    if ((kctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL)) == NULL) goto fail;
    if (!EVP_PKEY_keygen_init(kctx)) goto fail;
    if (!EVP_PKEY_CTX_set_params(kctx, params)) goto fail;
    if (!EVP_PKEY_keygen(kctx, &pkey)) goto fail;
    if (!EVP_PKEY_is_a(pkey, "EC") || EVP_PKEY_get_bits(pkey) != 256 || !EVP_PKEY_get_group_name(pkey, gname, sizeof(gname), NULL) || (strcmp(gname, "prime256v1") != 0 && strcmp(gname, "P-256") != 0)) {
        fprintf(stderr, "ecdsa_sign: generated key is not EC / 256 bits / P-256\n");
        reported = 1;
        goto fail;
    }
    
    if ((md = EVP_MD_fetch(NULL, "SHA2-256", NULL)) == NULL) goto fail;
    if (!EVP_MD_is_a(md, "SHA-256") || EVP_MD_get_size(md) != 32)
    {
        fprintf(stderr, "ecdsa_sign: fetched digest is not SHA-256 / 32 bytes\n");
        reported = 1;
        goto fail;
    }
    if ((mctx = EVP_MD_CTX_new()) == NULL) goto fail;

    //3. OPERATE    do the one operation the program exists for
    if (!EVP_DigestSignInit_ex(mctx, &pctx, EVP_MD_get0_name(md), NULL, NULL, pkey, NULL)) goto fail;
    if (!EVP_PKEY_CTX_get_params(pctx, gp)) goto fail;
    if (strcmp(dig, EVP_MD_get0_name(md)) != 0){
        fprintf(stderr, "ecdsa_sign: signing context digest is not SHA-256\n");
        reported = 1;
        goto fail;
    }

    if (!EVP_DigestSign(mctx, NULL, &siglen, msg, sizeof(msg))) goto fail;
    if (siglen != sizeof(sig)){
        fprintf(stderr, "ecdsa_sign: signature length buffer error\n");
        reported = 1;
        goto fail;
    }
    if (!EVP_DigestSign(mctx, sig, &siglen, msg, sizeof(msg))) goto fail;
    if (siglen > sizeof(sig) || sig[0] != 0x30 || (size_t)sig[1] + 2 != siglen){
        fprintf(stderr, "ecdsa_sign: signature length / DER shape error\n");
        reported = 1;
        goto fail;
    }
    
    //4. VERIFY 
    if (!EVP_DigestVerifyInit_ex(mctx, NULL, EVP_MD_get0_name(md), NULL, NULL, pkey, NULL)) goto fail;
    if (EVP_DigestVerify(mctx, sig, siglen, msg, sizeof(msg)) != 1) goto fail;

    memcpy(bad, msg, sizeof(msg));
    bad[0] ^= 0x01;
    if (!EVP_DigestVerifyInit_ex(mctx, NULL, EVP_MD_get0_name(md), NULL, NULL, pkey, NULL)) goto fail;
    if (EVP_DigestVerify(mctx, sig, siglen, bad, sizeof(bad))) {
        fprintf(stderr, "ecdsa_sign: negative verify unexpectedly succeeded\n");
        reported = 1;
        goto fail;
    }
    ERR_clear_error();

    //5. REPORT     print "<name> PASS <params read back>"; exit 0
    printf("ecdsa_sign PASS curve=P-256 variant=SHA-256\n");
    ret = 0;

// on any failure at any step
fail:
    if (ret != 0) 
    {
        if (!reported && ERR_peek_error() == 0) {
            fprintf(stderr, "ecdsa_sign: failed with empty OpenSSL error stack\n");
        }
        ERR_print_errors_fp(stderr);
    }

    EVP_MD_CTX_free(mctx);
    EVP_MD_free(md);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(kctx);
    
    return ret;
}