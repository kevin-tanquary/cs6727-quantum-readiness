#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/err.h>

// given plain text
static const unsigned char pt[16] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

// given key
static const unsigned char key[32] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
};

// given IV (GCM Nonce)
static const unsigned char iv[12] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00
};

// known answer test ciphertext
static const unsigned char kat_ct[16] = {
    0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e,
    0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d, 0x18
};

// known answer test tag
static const unsigned char kat_tag[16] = {
    0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0,
    0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9, 0x19
};

int main(void)
{
    int ret = 1;        // 1 = fail until proven otherwise
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    unsigned char ct[16], pt2[16], tag[16], bad_tag[16], scratch[16];
    int len = 0;

    //1. SETUP      embed inputs;   (des_ecb only) load providers
            
    //2. MAKE       fetch the algorithm / generate the key(s)
    if ((cipher = EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL)) == NULL) goto fail;
    if (EVP_CIPHER_get_mode(cipher) != EVP_CIPH_GCM_MODE || EVP_CIPHER_get_key_length(cipher) != 32 || EVP_CIPHER_get_iv_length(cipher) != 12) 
    {
        fprintf(stderr, "aes256_gcm: fetched cipher is not 32-byte-key / 12-byte-IV GCM\n");
        goto fail;
    }
    if ((ctx = EVP_CIPHER_CTX_new()) == NULL) goto fail;

    //3. OPERATE    do the one operation the program exists for
    if (!EVP_EncryptInit_ex2(ctx, cipher, key, iv, NULL)) goto fail;
    if (!EVP_EncryptUpdate(ctx, ct, &len, pt, sizeof(pt))) goto fail;
    if (!EVP_EncryptFinal_ex(ctx, ct + len, &len)) goto fail;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) <= 0) goto fail;

    //4. VERIFY     round-trip / KAT / sign-verify / negative check
    if (memcmp(ct, kat_ct, sizeof(kat_ct)) != 0)
    {
        fprintf(stderr, "aes256_gcm: KAT-CT mismatch\n");
        goto fail;
    }

    if (memcmp(tag, kat_tag, sizeof(kat_tag)) != 0)
    {
        fprintf(stderr, "aes256_gcm: KAT-TAG mismatch\n");
        goto fail;
    }

    if (!EVP_DecryptInit_ex2(ctx, cipher, key, iv, NULL)) goto fail;
    if (!EVP_DecryptUpdate(ctx, pt2, &len, ct, sizeof(ct))) goto fail;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) <= 0) goto fail;
    if (!EVP_DecryptFinal_ex(ctx, pt2 + len, &len)) goto fail;
    if (memcmp(pt2, pt, sizeof(pt)) != 0)
    {
        fprintf(stderr, "aes256_gcm: round-trip mismatch\n");
        goto fail;
    }

    // Tamper check
    memcpy(bad_tag, tag, sizeof(tag));
    bad_tag[0] ^= 0x01;
    if (!EVP_DecryptInit_ex2(ctx, cipher, key, iv, NULL)) goto fail;
    if (!EVP_DecryptUpdate(ctx, scratch, &len, ct, sizeof(ct))) goto fail;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, bad_tag) <= 0) goto fail;
    if (EVP_DecryptFinal_ex(ctx, scratch + len, &len)){
        fprintf(stderr, "aes256_gcm: negative tag check unexpectedly succeeded\n");
        goto fail;
    }
    ERR_clear_error();

    //5. REPORT     print "<name> PASS <params read back>"; exit 0
    printf("aes256_gcm PASS key_bits=%d mode=GCM\n", EVP_CIPHER_get_key_length(cipher) * 8);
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