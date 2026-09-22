#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/err.h>

// key: 24-byte 3-key TDEA key (SP 800-67 example, K1 | K2 | K3)
static const unsigned char key[24] = {
    0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF,
    0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01,
    0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23
};

// iv: CBC initialisation vector (one DES block)
static const unsigned char iv[8] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

// pt: 24-byte plaintext, three blocks — "The qufck brown fox jump" (SP 800-67's text, typo included)
static const unsigned char pt[24] = {
    0x54, 0x68, 0x65, 0x20, 0x71, 0x75, 0x66, 0x63,
    0x6B, 0x20, 0x62, 0x72, 0x6F, 0x77, 0x6E, 0x20,
    0x66, 0x6F, 0x78, 0x20, 0x6A, 0x75, 0x6D, 0x70
};

// kat: expected ciphertext <= DES-EDE3-CBC(key, iv, pt)
// (sbx) OpenSSL 3.0.13 enc -des-ede3-cbc -nopad; cross-checked Python cryptography (sbx) and
// paymentcardtools.com DES calculator (V), 22 Sept; block 1 == SP 800-67 ECB block 1 (zero IV)
static const unsigned char kat[24] = {
    0xA8, 0x26, 0xFD, 0x8C, 0xE5, 0x3B, 0x85, 0x5F,
    0x85, 0x4B, 0x64, 0x9A, 0x0A, 0x39, 0x03, 0xC9,
    0x70, 0xD5, 0x63, 0x82, 0x0A, 0xFE, 0x8B, 0x35
};

int main(void)
{
    int ret = 1;        // 1 = fail until proven otherwise
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char ct[24], pt2[24];
    int len = 0;

    //1. SETUP      embed inputs;   (des_ecb only) load providers
            
    //2. MAKE       fetch the algorithm / generate the key(s)
    if ((cipher = EVP_CIPHER_fetch(NULL, "DES-EDE3-CBC", NULL)) == NULL) goto fail;
    if (EVP_CIPHER_get_mode(cipher) != EVP_CIPH_CBC_MODE || EVP_CIPHER_get_key_length(cipher) != 24 || EVP_CIPHER_get_iv_length(cipher) != 8) 
    {
        fprintf(stderr, "tdes_cbc: fetched cipher is not 24-byte-key CBC\n");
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
        fprintf(stderr, "tdes_cbc: KAT mismatch\n");
        goto fail;
    }
    if (!EVP_DecryptInit_ex2(ctx, cipher, key, iv, NULL)) goto fail;
    if (!EVP_CIPHER_CTX_set_padding(ctx, 0)) goto fail;
    if (!EVP_DecryptUpdate(ctx, pt2, &len, ct, sizeof(ct))) goto fail;
    if (!EVP_DecryptFinal_ex(ctx, pt2 + len, &len)) goto fail;
    if (memcmp(pt2, pt, sizeof(pt)) != 0)
    {
        fprintf(stderr, "tdes_cbc: round-trip mismatch\n");
        goto fail;
    }

    //5. REPORT     print "<name> PASS <params read back>"; exit 0
    printf("tdes_cbc PASS keying_option=%d mode=CBC\n", EVP_CIPHER_get_key_length(cipher) / 8);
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