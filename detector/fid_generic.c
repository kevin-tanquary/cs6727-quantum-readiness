/* detector/fid_generic.c -- source program for the LTO Function ID database.
 *
 * The 3.5.8-LTO archive holds slim GIMPLE objects (no machine code), so the LTO
 * FIDB is built from a linked image instead: this program, unstripped, linked
 * static at -O2 -flto against corpus/lib/openssl-3.5.8-LTO. It is the fourteen
 * corpus programs themselves -- each corpus/programs/<name>.c compiled with
 * -Dmain=run_<name>, so its main() becomes an ordinary function -- called in
 * turn below. No corpus source is edited. des_ecb runs last: it loads providers
 * explicitly, and the default auto-load does not return afterwards.
 *
 * Build and link lines, the run output, and the characterization against the
 * composite_tls C11 twin: docs/CS6727_Progress_Log_2026-10-04.md section 3.
 * Objects, binary and map live under ignored test/fid_generic/. FIDB hashes in
 * versions.txt. Not a corpus program: no manifest row, no PASS-line contract.
 */

#include <stdio.h>

int run_aes128_cbc(void);
int run_aes256_gcm(void);
int run_composite_tls(void);
int run_des_ecb(void);
int run_dh_agree(void);
int run_dhparam_gen(void);
int run_ecdh_agree(void);
int run_ecdsa_sign(void);
int run_hmac_sha512(void);
int run_rsa_encrypt_oaep(void);
int run_rsa_keygen(void);
int run_rsa_sign_pss(void);
int run_sha256_digest(void);
int run_tdes_cbc(void);

int main(void)
{
    if (run_aes128_cbc()) return 1;
    if (run_aes256_gcm()) return 1;
    if (run_composite_tls()) return 1;
    if (run_dh_agree()) return 1;
    if (run_dhparam_gen()) return 1;
    if (run_ecdh_agree()) return 1;
    if (run_ecdsa_sign()) return 1;    
    if (run_hmac_sha512()) return 1;
    if (run_rsa_encrypt_oaep()) return 1;
    if (run_rsa_keygen()) return 1;
    if (run_rsa_sign_pss()) return 1;    
    if (run_sha256_digest()) return 1;
    if (run_tdes_cbc()) return 1;
    if (run_des_ecb()) return 1;
    
    puts("fid_generic PASS");
    return 0;
}
    
