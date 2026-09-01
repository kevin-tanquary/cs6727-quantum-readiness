#include <stdio.h>
#include <openssl/evp.h>

int main(void)
{
    unsigned char key[16] = {0};
    unsigned char iv[16] = {0};
    unsigned char in[32] = "attack at dawn";
    unsigned char out[64];
    int len = 0;
    int total = 0;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex2(ctx, EVP_CIPHER_fetch(NULL, "AES-128-CBC", NULL), key, iv, NULL);

    EVP_EncryptUpdate(ctx, out, &len, in, 32);
    total += len;
    EVP_EncryptFinal_ex(ctx, out + len, &len);
    total += len;

    printf("ct bytes: %d, first: %02x%02x\n", total, out[0], out[1]);
    return 0;
}