#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/err.h>

// given plaintext message
static const unsigned char msg[3] = {0x61, 0x62, 0x63};

// known answer test <= SHA256(msg)
static const unsigned char kat[32] = {
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
    0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23, 
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
    0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
};

int main(void)
{
    int ret = 1;        // 1 = fail until proven otherwise
    EVP_MD *md = NULL;
    unsigned char out[32];
    unsigned int outlen = 0;

    //1. SETUP      embed inputs;   (des_ecb only) load providers
            
    //2. MAKE       fetch the algorithm / generate the key(s)
    if ((md = EVP_MD_fetch(NULL, "SHA2-256", NULL)) == NULL) goto fail;
    if (!EVP_MD_is_a(md, "SHA-256") || EVP_MD_get_size(md) != 32)
    {
        fprintf(stderr, "sha256_digest: fetched digest is not SHA-256 / 32 bytes\n");
        goto fail;
    }
    
    //3. OPERATE    do the one operation the program exists for
    if (!EVP_Digest(msg, sizeof(msg), out, &outlen, md, NULL)) goto fail;

    //4. VERIFY 
    if (outlen != sizeof(kat) || memcmp(out, kat, sizeof(kat)) != 0) {
        fprintf(stderr, "sha256_digest: KAT mismatch\n");
        goto fail;
    }
   
    //5. REPORT     print "<name> PASS <params read back>"; exit 0
    printf("sha256_digest PASS variant=SHA-256\n");
    ret = 0;

// on any failure at any step
fail:
    if (ret != 0) 
    {
        ERR_print_errors_fp(stderr);
    }

    EVP_MD_free(md);
    
    return ret;
}