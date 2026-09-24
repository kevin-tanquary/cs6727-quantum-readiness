#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

// fixed message, typed as a hex array (spec 3.5); the key is generated at runtime; no KAT
static const unsigned char msg[32] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20
};

int main(void)
{
    int ret = 1;                    // 1 = fail until proven otherwise
    EVP_MD *md = NULL;
    EVP_PKEY_CTX *ectx = NULL;
    EVP_PKEY_CTX *dctx = NULL;
    EVP_PKEY_CTX *kctx = NULL;      // keygen context (no key inside it, ever)
    EVP_PKEY *pkey = NULL;          // generated key pair
    OSSL_PARAM params[2];
    OSSL_PARAM sp[4];               // 3 settings + end
    OSSL_PARAM gp[4];
    char pad[16] = "";
    char mgf[32] = "";
    char dig[32] = "";
    unsigned char ct[384];
    unsigned char pt[384];
    size_t ctlen;
    size_t ptlen;    
    size_t bits = 3072;
    int reported = 0;               // 1 once the program has printed its own failure message

    //1. SETUP      embed inputs;   (des_ecb only) load providers
    params[0] = OSSL_PARAM_construct_size_t(OSSL_PKEY_PARAM_RSA_BITS, &bits);
    params[1] = OSSL_PARAM_construct_end();

    //get parameter array
    gp[0] = OSSL_PARAM_construct_utf8_string(OSSL_ASYM_CIPHER_PARAM_PAD_MODE, pad, sizeof(pad));
    gp[1] = OSSL_PARAM_construct_utf8_string(OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST, dig, sizeof(dig));
    gp[2] = OSSL_PARAM_construct_utf8_string(OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST, mgf, sizeof(mgf));
    gp[3] = OSSL_PARAM_construct_end();
            
    //2. MAKE       fetch the algorithm(s) / generate the key(s)
    if ((kctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL)) == NULL) goto fail;
    if (!EVP_PKEY_keygen_init(kctx)) goto fail;
    if (!EVP_PKEY_CTX_set_params(kctx, params)) goto fail;
    if (!EVP_PKEY_keygen(kctx, &pkey)) goto fail;
    if (!EVP_PKEY_is_a(pkey, "RSA") || EVP_PKEY_get_bits(pkey) != 3072) {
        fprintf(stderr, "rsa_encrypt_oaep: generated key is not RSA / 3072 bits\n");
        reported = 1;
        goto fail;
    }
    
    if ((md = EVP_MD_fetch(NULL, "SHA2-256", NULL)) == NULL) goto fail;
    if (!EVP_MD_is_a(md, "SHA-256") || EVP_MD_get_size(md) != 32)
    {
        fprintf(stderr, "rsa_encrypt_oaep: fetched digest is not SHA-256 / 32 bytes\n");
        reported = 1;
        goto fail;
    }

    //set parameter array
    sp[0] = OSSL_PARAM_construct_utf8_string(OSSL_ASYM_CIPHER_PARAM_PAD_MODE, OSSL_PKEY_RSA_PAD_MODE_OAEP, 0);
    sp[1] = OSSL_PARAM_construct_utf8_string(OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST, (char *)EVP_MD_get0_name(md), 0);
    sp[2] = OSSL_PARAM_construct_utf8_string(OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST, (char *)EVP_MD_get0_name(md), 0);
    sp[3] = OSSL_PARAM_construct_end();

    if ((ectx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL)) == NULL) goto fail;
    if ((dctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL)) == NULL) goto fail;

    //3. OPERATE    do the one operation the program exists for
    if (!EVP_PKEY_encrypt_init_ex(ectx, sp)) goto fail;
    if (!EVP_PKEY_CTX_get_params(ectx, gp)) goto fail;
    if (strcmp(pad, "oaep") != 0 || strcmp(dig, EVP_MD_get0_name(md)) != 0 || strcmp(mgf, EVP_MD_get0_name(md)) != 0) {
        fprintf(stderr, "rsa_encrypt_oaep: padding scheme is not OAEP / OAEP hash is not SHA-256 / MGF1 hash is not SHA-256\n");
        reported = 1;
        goto fail;
    }
    if (!EVP_PKEY_encrypt(ectx, NULL, &ctlen, msg, sizeof(msg))) goto fail;
    if (ctlen > sizeof(ct)) {
        fprintf(stderr, "rsa_encrypt_oaep: ciphertext buffer length error\n");
        reported = 1;
        goto fail;
    }
    if (!EVP_PKEY_encrypt(ectx, ct, &ctlen, msg, sizeof(msg))) goto fail;
    if (ctlen != 384) {
        fprintf(stderr, "rsa_encrypt_oaep: ciphertext length error\n");
        reported = 1;
        goto fail;
    }
    
    //4. VERIFY 
    if (!EVP_PKEY_decrypt_init_ex(dctx, sp)) goto fail;
    if (!EVP_PKEY_decrypt(dctx, NULL, &ptlen, ct, ctlen)) goto fail;
    if (ptlen > sizeof(pt)) {
        fprintf(stderr, "rsa_encrypt_oaep: plaintext buffer length error\n");
        reported = 1;
        goto fail;
    }
    if (!EVP_PKEY_decrypt(dctx, pt, &ptlen, ct, ctlen)) goto fail;
    if (ptlen != sizeof(msg) || memcmp(pt, msg, sizeof(msg)) != 0) {
        fprintf(stderr, "rsa_encrypt_oaep: round trip error\n");
        reported = 1;
        goto fail;
    }

    //5. REPORT     print "<name> PASS <params read back>"; exit 0
    printf("rsa_encrypt_oaep PASS modulus_bits=%d variant=SHA-256\n", EVP_PKEY_get_bits(pkey));
    ret = 0;

// on any failure at any step
fail:
    if (ret != 0) 
    {
        if (!reported && ERR_peek_error() == 0) {
            fprintf(stderr, "rsa_encrypt_oaep: failed with empty OpenSSL error stack\n");
        }
        ERR_print_errors_fp(stderr);
    }

    
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_CTX_free(ectx);
    EVP_PKEY_CTX_free(kctx);
    EVP_MD_free(md);
    EVP_PKEY_free(pkey);

    return ret;
}