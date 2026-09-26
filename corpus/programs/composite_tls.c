#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/core_names.h>
#include <openssl/params.h>


int main(void)
{
    int ret = 1;                                    // 1 = fail until proven otherwise
    
    // keys - one keygen context with three keys
    EVP_PKEY_CTX *kctx = NULL;                      // keygen context
    EVP_PKEY *pkey_a = NULL;                        // ephemeral key pair a
    EVP_PKEY *pkey_b = NULL;                        // ephemeral key pair b
    EVP_PKEY *pkey_c = NULL;                        // certificate key
    OSSL_PARAM params[2];                           // keygen group = P-256    
    char gname[32] = "";                            // group name read back from each key
    
    // ECDH - two sides, plus negative derive
    EVP_PKEY_CTX *dctx_a = NULL;                    // derive context a
    EVP_PKEY_CTX *dctx_b = NULL;                    // derive context b
    unsigned char sec_ab[32];                       // shared secret x(a.B)
    size_t len_ab;
    unsigned char sec_ba[32];                       // shared secret x(b.A)
    size_t len_ba;
    unsigned char sec_aa[32];                       // negative derive verification x(a.A)    
    size_t len_aa;

    // key share a signs / c verifies
    unsigned char pub_a[65];                        // a's public key
    size_t pub_a_len;    
    unsigned char tampered[65];                     // a's public key with one bit flipped negative verify

    // Key Derivation Function - SHA-256 of each side's secret
    EVP_MD *md = NULL;                              // SHA2-256
    unsigned char key_a[32];                        // side a: SHA-256(sec_ab)
    unsigned char key_b[32];                        // side b: SHA-256(sec_ba)
    unsigned int klen;                              // EVP_Digest output length

    // record - AES-128-GCM, a encrypts, b decrypts, plus negative tag
    EVP_CIPHER *cipher = NULL;                      // AES-128-GCM, key length asserted 16
    EVP_CIPHER_CTX *cctx = NULL;                    // cipher context (encrypt, the re-initialized to decrypt)
    static const unsigned char iv[12] = {           // fixed 96-bit nonce
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05,
        0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b};      
    static const unsigned char record[64] = {       // fixed "record" plaintext
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
        0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27,
        0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
        0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
        0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f};
    unsigned char ct[64];                           // ciphertext
    unsigned char pt[64];                           // decrypted record
    unsigned char scratch[64];                      // decrypt target for negative tag
    unsigned char tag[16];                          // GCM tag for EncryptFinal
    unsigned char badtag[16];                       // tag with one bit flipped (negative tag)
    int len;                                        // Update / Final output lengths

    // signature -c over pub_a, SHA-256
    EVP_MD_CTX *mctx = NULL;                        // sign context; owns pctx
    EVP_MD_CTX *vctx = NULL;                        // verify context; holds pkey_c only
    EVP_PKEY_CTX *pctx = NULL;                      // handed out by DigestSignIniti_ex
    OSSL_PARAM rparams[2];                           // digest read-back from pctx
    char dname[32] = "";                            // digest read-back name
    unsigned char sig[72];                          // DER signature
    size_t siglen;
        
    int reported = 0;                               // 1 once the program has printed its own failure message

    //1. SETUP      embed inputs;   (des_ecb only) load providers
    params[0] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, "P-256", 0);
    params[1] = OSSL_PARAM_construct_end();

    //2. MAKE       fetch the algorithm(s) / generate the key(s)
    if ((kctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL)) == NULL) goto fail;
    if (!EVP_PKEY_keygen_init(kctx)) goto fail;
    if (!EVP_PKEY_CTX_set_params(kctx, params)) goto fail;
    if (!EVP_PKEY_keygen(kctx, &pkey_a)) goto fail;
    if (!EVP_PKEY_keygen(kctx, &pkey_b)) goto fail;
    if (!EVP_PKEY_keygen(kctx, &pkey_c)) goto fail;
    
    // assert key pair a
    if (!EVP_PKEY_is_a(pkey_a, "EC") || EVP_PKEY_get_bits(pkey_a) != 256 || !EVP_PKEY_get_group_name(pkey_a, gname, sizeof(gname), NULL) || (strcmp(gname, "prime256v1") != 0 && strcmp(gname, "P-256") != 0)) {
        fprintf(stderr, "composite_tls: generated key pair A is not EC / 256 bits / P-256\n");
        reported = 1;
        goto fail;
    }
    
    // assert key pair b
    if (!EVP_PKEY_is_a(pkey_b, "EC") || EVP_PKEY_get_bits(pkey_b) != 256 || !EVP_PKEY_get_group_name(pkey_b, gname, sizeof(gname), NULL) || (strcmp(gname, "prime256v1") != 0 && strcmp(gname, "P-256") != 0)) {
        fprintf(stderr, "composite_tls: generated key pair B is not EC / 256 bits / P-256\n");
        reported = 1;
        goto fail;
    }

    //assert key pair c
     if (!EVP_PKEY_is_a(pkey_c, "EC") || EVP_PKEY_get_bits(pkey_c) != 256 || !EVP_PKEY_get_group_name(pkey_c, gname, sizeof(gname), NULL) || (strcmp(gname, "prime256v1") != 0 && strcmp(gname, "P-256") != 0)) {
        fprintf(stderr, "composite_tls: generated key pair C is not EC / 256 bits / P-256\n");
        reported = 1;
        goto fail;
    }

    // assert key pair a != key pair b
    if (EVP_PKEY_eq(pkey_a, pkey_b) != 0) {
        fprintf(stderr, "composite_tls: generated key pairs A & B are identical\n");
        reported = 1;
        goto fail;
    }

    // assert key pair a != key pair c
    if (EVP_PKEY_eq(pkey_a, pkey_c) != 0) {
        fprintf(stderr, "composite_tls: generated key pairs A & C are identical\n");
        reported = 1;
        goto fail;
    }

    // assert key pair b != key pair c
    if (EVP_PKEY_eq(pkey_b, pkey_c) != 0) {
        fprintf(stderr, "composite_tls: generated key pairs B & C are identical\n");
        reported = 1;
        goto fail;
    }

    if ((md = EVP_MD_fetch(NULL, "SHA2-256", NULL)) == NULL) goto fail;
    if (!EVP_MD_is_a(md, "SHA-256") || EVP_MD_get_size(md) != 32) {
        fprintf(stderr, "composite_tls: fetched digest is not SHA-256 / 32 bytes\n");
        reported = 1;
        goto fail;
    }

    if ((cipher = EVP_CIPHER_fetch(NULL, "AES-128-GCM", NULL)) == NULL) goto fail;
    if (EVP_CIPHER_get_mode(cipher) != EVP_CIPH_GCM_MODE || EVP_CIPHER_get_key_length(cipher) != 16 || EVP_CIPHER_get_iv_length(cipher) != 12) {
        fprintf(stderr, "composite_tls: fetched cipher is not GCM / 128-bit key / 96-bit IV\n");
        reported = 1;
        goto fail;
    }
    if ((cctx = EVP_CIPHER_CTX_new()) == NULL) goto fail;
    
    //3. OPERATE    do the one operation the program exists for
    if ((dctx_a = EVP_PKEY_CTX_new_from_pkey(NULL, pkey_a, NULL)) == NULL) goto fail;
    if (!EVP_PKEY_derive_init_ex(dctx_a, NULL)) goto fail;
    if (EVP_PKEY_derive_set_peer(dctx_a, pkey_b) != 1) goto fail;
    if (!EVP_PKEY_derive(dctx_a, NULL, &len_ab)) goto fail;
    if (len_ab != sizeof(sec_ab)) {
        fprintf(stderr, "composite_tls: shared secret buffer A error\n");
        reported = 1;
        goto fail;
    }
    if (!EVP_PKEY_derive(dctx_a, sec_ab, &len_ab)) goto fail;
    if (len_ab != sizeof(sec_ab)) {
        fprintf(stderr, "composite_tls: shared secret length A error\n");
        reported = 1;
        goto fail;
    }

    if ((dctx_b = EVP_PKEY_CTX_new_from_pkey(NULL, pkey_b, NULL)) == NULL) goto fail;
    if (!EVP_PKEY_derive_init_ex(dctx_b, NULL)) goto fail;
    if (EVP_PKEY_derive_set_peer(dctx_b, pkey_a) != 1) goto fail;
    if (!EVP_PKEY_derive(dctx_b, NULL, &len_ba)) goto fail;
    if (len_ba != sizeof(sec_ba)) {
        fprintf(stderr, "composite_tls: shared secret buffer B error\n");
        reported = 1;
        goto fail;
    }
    if (!EVP_PKEY_derive(dctx_b, sec_ba, &len_ba)) goto fail;
    if (len_ba != sizeof(sec_ba)) {
        fprintf(stderr, "composite_tls: shared secret length B error\n");
        reported = 1;
        goto fail;
    }
    
    if (!EVP_PKEY_get_octet_string_param(pkey_a, OSSL_PKEY_PARAM_PUB_KEY, pub_a, sizeof(pub_a), &pub_a_len)) goto fail;
    if (pub_a_len != sizeof(pub_a) || pub_a[0] != 0x04) {
        fprintf(stderr, "composite_tls: key share is not a 65-byte uncompressed point\n");
        reported = 1;
        goto fail;
    }

    if (!EVP_Digest(sec_ab, sizeof(sec_ab), key_a, &klen, md, NULL)) goto fail;
    if (klen != sizeof(key_a)) {
        fprintf(stderr, "composite_tls: side A length error\n");
        reported = 1;
        goto fail;
    }

    if (!EVP_Digest(sec_ba, sizeof(sec_ba), key_b, &klen, md, NULL)) goto fail;
    if (klen != sizeof(key_b)) {
        fprintf(stderr, "composite_tls: side B length error\n");
        reported = 1;
        goto fail;
    }

    // encrypt block: record using key a
    if (!EVP_EncryptInit_ex2(cctx, cipher, key_a, iv, NULL)) goto fail;
    if (!EVP_EncryptUpdate(cctx, ct, &len, record, sizeof(record))) goto fail;
    if (len != sizeof(record)) {
        fprintf(stderr, "composite_tls: record encrypt length error\n");
        reported = 1;
        goto fail;
    }
    if (!EVP_EncryptFinal_ex(cctx, ct + len, &len)) goto fail;
    if (len != 0) {
        fprintf(stderr, "composite_tls: record encrypt final length error\n");
        reported = 1;
        goto fail;
    }
    if (EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) <= 0) goto fail;

    // sign block: pub_a signed with the certificates private key pkey_c
    if ((mctx = EVP_MD_CTX_new()) == NULL) goto fail;
    if ((vctx = EVP_MD_CTX_new()) == NULL) goto fail;
    if (!EVP_DigestSignInit_ex(mctx, &pctx, EVP_MD_get0_name(md), NULL, NULL, pkey_c, NULL)) goto fail;

    rparams[0] = OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_DIGEST, dname, sizeof(dname));
    rparams[1] = OSSL_PARAM_construct_end();

    if (!EVP_PKEY_CTX_get_params(pctx, rparams)) goto fail;
    if (strcmp(dname, EVP_MD_get0_name(md)) != 0) {
        fprintf(stderr, "composite_tls: signature context digest is not SHA-256\n");
        reported = 1;
        goto fail;
    }

    if (!EVP_DigestSign(mctx, NULL, &siglen, pub_a, pub_a_len)) goto fail;
    if (siglen != sizeof(sig)) {
        fprintf(stderr, "composite_tls: signature size query error\n");
        reported = 1;
        goto fail;
    }
    if (!EVP_DigestSign(mctx, sig, &siglen, pub_a, pub_a_len)) goto fail;
    if (siglen > sizeof(sig) || sig[0] != 0x30 || sig[1] + 2 != siglen) {
        fprintf(stderr, "composite_tls: signature is not a DER SEQUENCE of the expected size\n");
        reported = 1;
        goto fail;
    }

    //4. VERIFY 
    if (memcmp(sec_ab, sec_ba, sizeof(sec_ab)) != 0) {
        fprintf(stderr, "composite_tls: different shared secrets error\n");
        reported = 1;
        goto fail;
    }
    if (EVP_PKEY_derive_set_peer(dctx_a, pkey_a) != 1) goto fail;
    if (!EVP_PKEY_derive(dctx_a, NULL, &len_aa)) goto fail;
    if (len_aa != sizeof(sec_aa)) {
        fprintf(stderr, "composite_tls: negative derive buffer error\n");
        reported = 1;
        goto fail;
    }
    if (!EVP_PKEY_derive(dctx_a, sec_aa, &len_aa)) goto fail;
    if (len_aa != sizeof(sec_aa)) {
        fprintf(stderr, "composite_tls: negative derive length error\n");
        reported = 1;
        goto fail;
    }
    if (memcmp(sec_aa, sec_ab, sizeof(sec_ab)) == 0) {
        fprintf(stderr, "composite_tls: derive ignores the peer\n");
        reported = 1;
        goto fail;
    }

    // decrypt block
    if (!EVP_DecryptInit_ex2(cctx, cipher, key_b, iv, NULL)) goto fail;
    if (!EVP_DecryptUpdate(cctx, pt, &len, ct, sizeof(ct))) goto fail;
    if (EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) <= 0) goto fail;
    if (!EVP_DecryptFinal_ex(cctx, pt + len, &len)) goto fail;
    if (memcmp(pt, record, sizeof(record)) != 0) {
        fprintf(stderr, "composite_tls: round-trip mismatch\n");
        reported = 1;
        goto fail;
    }

    memcpy(badtag, tag, sizeof(tag));
    badtag[0] ^= 0x01;
    if (!EVP_DecryptInit_ex2(cctx, cipher, key_b, iv, NULL)) goto fail;
    if (!EVP_DecryptUpdate(cctx, scratch, &len, ct, sizeof(ct))) goto fail;
    if (!EVP_CIPHER_CTX_ctrl(cctx, EVP_CTRL_AEAD_SET_TAG, sizeof(badtag), badtag)) goto fail;
    if (EVP_DecryptFinal_ex(cctx, scratch + len, &len)){
        fprintf(stderr, "composite_tls: negative tag check unexpectedly succeeded\n");
        reported = 1;
        goto fail;
    }
    ERR_clear_error();

    if (!EVP_DigestVerifyInit_ex(vctx, NULL, EVP_MD_get0_name(md), NULL, NULL, pkey_c, NULL)) goto fail;
    if (EVP_DigestVerify(vctx, sig, siglen, pub_a, pub_a_len) != 1) {
        fprintf(stderr, "composite_tls: signature over key share A did not verify\n");
        reported = 1;
        goto fail;
    }

    memcpy(tampered, pub_a, sizeof(pub_a));
    tampered[0] ^= 0x01;
    if (!EVP_DigestVerifyInit_ex(vctx, NULL, EVP_MD_get0_name(md), NULL, NULL, pkey_c, NULL)) goto fail;
    if (EVP_DigestVerify(vctx, sig, siglen, tampered, pub_a_len) != 0) {
        fprintf(stderr, "composite_tls: negative verify unexpectedly succeeded\n");
        reported = 1;
        goto fail;
    }
    ERR_clear_error();

    //5. REPORT     print "<name> PASS <params read back>"; exit 0
    printf("composite_tls PASS curve=P-256 key_bits=%d mode=GCM variant=SHA-256\n", EVP_CIPHER_get_key_length(cipher) * 8);
    ret = 0;

// on any failure at any step
fail:
    if (ret != 0) 
    {
        if (!reported && ERR_peek_error() == 0) {
            fprintf(stderr, "composite_tls: failed with empty OpenSSL error stack\n");
        }
        ERR_print_errors_fp(stderr);
    }

    EVP_MD_CTX_free(mctx);
    EVP_MD_CTX_free(vctx);
    EVP_CIPHER_CTX_free(cctx);
    EVP_CIPHER_free(cipher);
    EVP_MD_free(md);
    EVP_PKEY_CTX_free(dctx_a);
    EVP_PKEY_CTX_free(dctx_b);
    EVP_PKEY_free(pkey_a);
    EVP_PKEY_free(pkey_b);
    EVP_PKEY_free(pkey_c);
    EVP_PKEY_CTX_free(kctx);
    
    return ret;
}