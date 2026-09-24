#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

// fixed message, typed as a hex array (spec 3.5); the key is generated at runtime; no KAT (randomised salt)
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
    OSSL_PARAM sp[3];               // 2 pss settings + end
    OSSL_PARAM gp[4];
    char pad[16] = "";
    char slen[16] = "";
    char dig[32] = "";
    unsigned char sig[256];         // 2048-bit key -> 256-byte signature
    unsigned char bad[sizeof(msg)];
    size_t siglen;    
    size_t bits = 2048;
    int reported = 0;               // 1 once the program has printed its own failure message

    //1. SETUP      embed inputs;   (des_ecb only) load providers
    params[0] = OSSL_PARAM_construct_size_t(OSSL_PKEY_PARAM_RSA_BITS, &bits);
    params[1] = OSSL_PARAM_construct_end();

    //set parameter array - tells OpenSSL how we want the signature made
    sp[0] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_PAD_MODE, OSSL_PKEY_RSA_PAD_MODE_PSS, 0);             // use PSS padding
    sp[1] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_PSS_SALTLEN, OSSL_PKEY_RSA_PSS_SALT_LEN_DIGEST, 0);   // make the salt as long as the digest
    sp[2] = OSSL_PARAM_construct_end();

    //get parameter array - query OpenSSL for how the signature was made so we can verify
    gp[0] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_PAD_MODE, pad, sizeof(pad));                          // get pad mode
    gp[1] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, dig, sizeof(dig));                            // get digest
    gp[2] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_PSS_SALTLEN, slen, sizeof(slen));                     // get salt len
    gp[3] = OSSL_PARAM_construct_end();
            
    //2. MAKE       fetch the algorithm(s) / generate the key(s)
    if ((kctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL)) == NULL) goto fail;
    if (!EVP_PKEY_keygen_init(kctx)) goto fail;
    if (!EVP_PKEY_CTX_set_params(kctx, params)) goto fail;
    if (!EVP_PKEY_keygen(kctx, &pkey)) goto fail;
    if (!EVP_PKEY_is_a(pkey, "RSA") || EVP_PKEY_get_bits(pkey) != 2048) {
        fprintf(stderr, "rsa_sign_pss: generated key is not RSA / 2048 bits\n");
        reported = 1;
        goto fail;
    }
    
    if ((md = EVP_MD_fetch(NULL, "SHA2-256", NULL)) == NULL) goto fail;
    if (!EVP_MD_is_a(md, "SHA-256") || EVP_MD_get_size(md) != 32)
    {
        fprintf(stderr, "rsa_sign_pss: fetched digest is not SHA-256 / 32 bytes\n");
        reported = 1;
        goto fail;
    }
    if ((mctx = EVP_MD_CTX_new()) == NULL) goto fail;

    //3. OPERATE    do the one operation the program exists for
    if (!EVP_DigestSignInit_ex(mctx, &pctx, EVP_MD_get0_name(md), NULL, NULL, pkey, sp)) goto fail;
    if (!EVP_PKEY_CTX_get_params(pctx, gp)) goto fail;
    if (strcmp(pad, "pss") != 0 || strcmp(slen, "digest") != 0 || strcmp(dig, EVP_MD_get0_name(md)) != 0){
        fprintf(stderr, "rsa_sign_pss: signing context is not PSS / digest-length salt / SHA-256\n");
        reported = 1;
        goto fail;
    }

    if (!EVP_DigestSign(mctx, NULL, &siglen, msg, sizeof(msg))) goto fail;
    if (siglen > sizeof(sig)){
        fprintf(stderr, "rsa_sign_pss: signature length buffer error\n");
        reported = 1;
        goto fail;
    }
    if (!EVP_DigestSign(mctx, sig, &siglen, msg, sizeof(msg))) goto fail;
    if (siglen != 256){
        fprintf(stderr, "rsa_sign_pss: signature length error\n");
        reported = 1;
        goto fail;
    }
    
    //4. VERIFY 
    if (!EVP_DigestVerifyInit_ex(mctx, NULL, EVP_MD_get0_name(md), NULL, NULL, pkey, sp)) goto fail;
    if (EVP_DigestVerify(mctx, sig, siglen, msg, sizeof(msg)) != 1) goto fail;

    memcpy(bad, msg, sizeof(msg));
    bad[0] ^= 0x01;
    if (!EVP_DigestVerifyInit_ex(mctx, NULL, EVP_MD_get0_name(md), NULL, NULL, pkey, sp)) goto fail;
    if (EVP_DigestVerify(mctx, sig, siglen, bad, sizeof(bad))) {
        fprintf(stderr, "rsa_sign_pss: negative verify unexpectedly succeeded\n");
        reported = 1;
        goto fail;
    }
    ERR_clear_error();

    //5. REPORT     print "<name> PASS <params read back>"; exit 0
    printf("rsa_sign_pss PASS modulus_bits=%d variant=SHA-256\n", EVP_PKEY_get_bits(pkey));
    ret = 0;

// on any failure at any step
fail:
    if (ret != 0) 
    {
        if (!reported && ERR_peek_error() == 0) {
            fprintf(stderr, "rsa_sign_pss: failed with empty OpenSSL error stack\n");
        }
        ERR_print_errors_fp(stderr);
    }

    EVP_MD_CTX_free(mctx);
    EVP_MD_free(md);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(kctx);
    
    return ret;
}