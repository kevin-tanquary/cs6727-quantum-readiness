#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/core_names.h>
#include <openssl/params.h>

// RFC 4231 test case 1: key = 0x0b × 20
static const unsigned char key[20] = {
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b, 0x0b,
    0x0b, 0x0b, 0x0b, 0x0b
};

// RFC 4231 test case 1: data = "Hi There"
static const unsigned char data[8] = {0x48, 0x69, 0x20, 0x54, 0x68, 0x65, 0x72, 0x65};

// known answer test <= HMAC-SHA-512(key, data)
// RFC 4231 test case 1; (sbx) 22 Sept: OpenSSL 3.0.13 dgst -mac HMAC, Python hmac, EVP_MAC probe
static const unsigned char kat[64] = {
    0x87, 0xaa, 0x7c, 0xde, 0xa5, 0xef, 0x61, 0x9d,
    0x4f, 0xf0, 0xb4, 0x24, 0x1a, 0x1d, 0x6c, 0xb0,
    0x23, 0x79, 0xf4, 0xe2, 0xce, 0x4e, 0xc2, 0x78,
    0x7a, 0xd0, 0xb3, 0x05, 0x45, 0xe1, 0x7c, 0xde,
    0xda, 0xa8, 0x33, 0xb7, 0xd6, 0xb8, 0xa7, 0x02,
    0x03, 0x8b, 0x27, 0x4e, 0xae, 0xa3, 0xf4, 0xe4,
    0xbe, 0x9d, 0x91, 0x4e, 0xeb, 0x61, 0xf1, 0x70,
    0x2e, 0x69, 0x6c, 0x20, 0x3a, 0x12, 0x68, 0x54
};

int main(void)
{
    int ret = 1;        // 1 = fail until proven otherwise
    EVP_MD *md = NULL;
    EVP_MAC *mac = NULL;
    EVP_MAC_CTX *ctx = NULL;
    OSSL_PARAM params[2];
    unsigned char out[64];
    size_t outl = 0;

    //1. SETUP      embed inputs;   (des_ecb only) load providers
            
    //2. MAKE       fetch the algorithm / generate the key(s)
    if ((md = EVP_MD_fetch(NULL, "SHA2-512", NULL)) == NULL) goto fail;
    if (!EVP_MD_is_a(md, "SHA-512") || EVP_MD_get_size(md) != 64)
    {
        fprintf(stderr, "hmac_sha512: fetched digest is not SHA-512 / 64 bytes\n");
        goto fail;
    }
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, (char*)EVP_MD_get0_name(md), 0);
    params[1] = OSSL_PARAM_construct_end();
    if ((mac = EVP_MAC_fetch(NULL, "HMAC", NULL)) == NULL) goto fail;
    if ((ctx = EVP_MAC_CTX_new(mac)) == NULL) goto fail;
    
    //3. OPERATE    do the one operation the program exists for
    if (!EVP_MAC_init(ctx, key, sizeof(key), params)) goto fail;
    if (EVP_MAC_CTX_get_mac_size(ctx) != 64)
    {
        fprintf(stderr, "hmac_sha512: MAC size is not 64 bytes\n");
        goto fail;
    }
    if (!EVP_MAC_update(ctx, data, sizeof(data))) goto fail;
    if (!EVP_MAC_final(ctx, out, &outl, sizeof(out))) goto fail;

    //4. VERIFY 
    if (outl != sizeof(kat) || memcmp(out, kat, sizeof(kat)) != 0) {
        fprintf(stderr, "hmac_sha512: KAT mismatch\n");
        goto fail;
    }
   
    //5. REPORT     print "<name> PASS <params read back>"; exit 0
    printf("hmac_sha512 PASS variant=SHA-512\n");
    ret = 0;

// on any failure at any step
fail:
    if (ret != 0) 
    {
        ERR_print_errors_fp(stderr);
    }

    EVP_MAC_CTX_free(ctx);
    EVP_MAC_free(mac);
    EVP_MD_free(md);
    
    return ret;
}