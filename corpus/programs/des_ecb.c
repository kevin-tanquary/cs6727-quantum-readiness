#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/provider.h>

// given plain text
static const unsigned char pt[8] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};

// given key
static const unsigned char key[8] = {0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1};

// known answer test <= DES_ECB(key, pt)
static const unsigned char kat[8] = {0x85, 0xE8, 0x13, 0x54, 0x0F, 0x0A, 0xB4, 0x05};

int main(void)
{
    int ret = 1;        // 1 = fail until proven otherwise
    OSSL_PROVIDER *deflt = NULL;
    OSSL_PROVIDER *legacy = NULL;
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char ct[8], pt2[8];
    int len = 0;

    //1. SETUP      embed inputs;   (des_ecb only) load providers
    if ((deflt = OSSL_PROVIDER_load(NULL, "default")) == NULL) goto fail;
    if ((legacy = OSSL_PROVIDER_load(NULL, "legacy")) == NULL) goto fail;
        
    //2. MAKE       fetch the algorithm / generate the key(s)
    if ((cipher = EVP_CIPHER_fetch(NULL, "DES-ECB", NULL)) == NULL) goto fail;
    if (EVP_CIPHER_get_mode(cipher) != EVP_CIPH_ECB_MODE || EVP_CIPHER_get_key_length(cipher) != 8) 
    {
        fprintf(stderr, "des_ecb: fetched cipher is not 8-byte-key ECB\n");
        goto fail;
    }
    if ((ctx = EVP_CIPHER_CTX_new()) == NULL) goto fail;

    //3. OPERATE    do the one operation the program exists for
    if (!EVP_EncryptInit_ex2(ctx, cipher, key, NULL, NULL)) goto fail;
    if (!EVP_CIPHER_CTX_set_padding(ctx, 0)) goto fail;
    if (!EVP_EncryptUpdate(ctx, ct, &len, pt, sizeof(pt))) goto fail;
    if (!EVP_EncryptFinal_ex(ctx, ct + len, &len)) goto fail;

    //4. VERIFY     round-trip / KAT / sign-verify / negative check
    if (memcmp(ct, kat, sizeof(kat)) != 0)
    {
        fprintf(stderr, "des_ecb: KAT mismatch\n");
        goto fail;
    }
    if (!EVP_DecryptInit_ex2(ctx, cipher, key, NULL, NULL)) goto fail;
    if (!EVP_CIPHER_CTX_set_padding(ctx, 0)) goto fail;
    if (!EVP_DecryptUpdate(ctx, pt2, &len, ct, sizeof(ct))) goto fail;
    if (!EVP_DecryptFinal_ex(ctx, pt2 + len, &len)) goto fail;
    if (memcmp(pt2, pt, sizeof(pt)) != 0)
    {
        fprintf(stderr, "des_ecb: round-trip mismatch\n");
        goto fail;
    }

    //5. REPORT     print "<name> PASS <params read back>"; exit 0
    printf("des_ecb PASS mode=ECB\n");
    ret = 0;

// on any failure at any step
fail:
    if (ret != 0) 
    {
        ERR_print_errors_fp(stderr);
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    OSSL_PROVIDER_unload(legacy);
    OSSL_PROVIDER_unload(deflt);

    return ret;
}