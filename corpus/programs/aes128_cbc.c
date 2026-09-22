#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/err.h>

// given plain text
static const unsigned char pt[16] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a};

// given key
static const unsigned char key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};

// given initial vector
static const unsigned char iv[16] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f};

// known answer test <= AES128_CBC(key, IV, pt)
static const unsigned char kat[16] = {0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46, 0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9, 0x19, 0x7d};

int main(void)
{
    int ret = 1;        // 1 = fail until proven otherwise
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char ct[16], pt2[16];
    int len = 0;

    //1. SETUP      embed inputs;   (des_ecb only) load providers
            
    //2. MAKE       fetch the algorithm / generate the key(s)
    if ((cipher = EVP_CIPHER_fetch(NULL, "AES-128-CBC", NULL)) == NULL) goto fail;
    if (EVP_CIPHER_get_mode(cipher) != EVP_CIPH_CBC_MODE || EVP_CIPHER_get_key_length(cipher) != 16 || EVP_CIPHER_get_iv_length(cipher) != 16) 
    {
        fprintf(stderr, "aes128_cbc: fetched cipher is not 16-byte-key CBC\n");
        goto fail;
    }
    if ((ctx = EVP_CIPHER_CTX_new()) == NULL) goto fail;

    //3. OPERATE    do the one operation the program exists for
    if (!EVP_EncryptInit_ex2(ctx, cipher, key, iv, NULL)) goto fail;
    if (!EVP_CIPHER_CTX_set_padding(ctx, 0)) goto fail;
    if (!EVP_EncryptUpdate(ctx, ct, &len, pt, sizeof(pt))) goto fail;
    if (!EVP_EncryptFinal_ex(ctx, ct + len, &len)) goto fail;

    //4. VERIFY     round-trip / KAT / sign-verify / negative check
    if (memcmp(ct, kat, sizeof(kat)) != 0)
    {
        fprintf(stderr, "aes128_cbc: KAT mismatch\n");
        goto fail;
    }
    if (!EVP_DecryptInit_ex2(ctx, cipher, key, iv, NULL)) goto fail;
    if (!EVP_CIPHER_CTX_set_padding(ctx, 0)) goto fail;
    if (!EVP_DecryptUpdate(ctx, pt2, &len, ct, sizeof(ct))) goto fail;
    if (!EVP_DecryptFinal_ex(ctx, pt2 + len, &len)) goto fail;
    if (memcmp(pt2, pt, sizeof(pt)) != 0)
    {
        fprintf(stderr, "aes128_cbc: round-trip mismatch\n");
        goto fail;
    }

    //5. REPORT     print "<name> PASS <params read back>"; exit 0
    printf("aes128_cbc PASS key_bits=%d mode=CBC\n", EVP_CIPHER_get_key_length(cipher) * 8);
    ret = 0;

// on any failure at any step
fail:
    if (ret != 0) 
    {
        ERR_print_errors_fp(stderr);
    }

    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    
    return ret;
}