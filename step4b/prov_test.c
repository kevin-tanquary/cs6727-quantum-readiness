#include <stdio.h>
#include <string.h>
#include <openssl/crypto.h>         /* OpenSSL_version()        -> library banner   */
#include <openssl/err.h>            /* ERR_print_errors_fp()    -> failure reasons  */
#include <openssl/evp.h>            /* EVP_CIPHER_fetch/free    -> the probe        */
#include <openssl/provider.h>       /* OSSL_PROVIDER_load()     -> legacy loading   */

/*
 * probe(): ask the library for an algorithm by name
 *
 * EVP_CIPHER_fetch(libctx, name, properties)
 *   libctx = NULL       -> use the process-wide default library context
 *   name                -> the algorithm name as the providers register it
 *   properties = NULL   -> no filter; any activated provider may answer
 * 
 * This function returns a non-NULL handle if the algorithm is offered; NULL otherwise
 */

static void probe(const char *name)
{
    EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, name, NULL);
    printf("%-14s : %s\n", name, c ? "FETCHED" : "not available");
    if (c)
        EVP_CIPHER_free(c);
}

/* load()" activate a provider by name and report the outcome"
 * OSSL_PROVIDER_load(NULL, "legacy") looks first for a built-in provider of
 * that name, then for a loadable module file (legacy.so) in MODULESDIR.
 * In a no-module static build there is no .so, so the call only succeeds if
 * the provider was compiled into libcrypto.a — that is the §1.2 trap.
 * If it fails, ERR_print_errors_fp() prints the library's own error queue,
 * which is the evidence to keep for the Table 6 warning flag.
 */

static OSSL_PROVIDER *load(const char *name)
{
    OSSL_PROVIDER *p = OSSL_PROVIDER_load(NULL, name);
    printf("%s provider load: %s\n", name, p ? "OK" : "FAILED");
    if (!p)
        ERR_print_errors_fp(stdout);
    return p;
}

int main(int argc, char **argv)
{
    // Print which libcrypto answered
    printf("library: %s\n", OpenSSL_version(OPENSSL_VERSION));

    // Load legacy before fetch
    if (argc > 1 && strcmp(argv[1], "legacy-first") == 0) {
        printf("-- legacy loaded before any fetch ==\n");
        load("legacy");
        probe("AES-128-CBC");   //expected: not available (default not auto-actiavted)
        probe("DES-ECB");       //expected: FETCHED (legacy is activated)
        printf("-- after explicit OSSL_PROVIDER_load(NULL, \"default\") --\n");
        load("default");
        probe("AES-128-CBC");
        return 0;
    }

    /* Phase 1: nothing loaded explicitly. The first fetch auto-activates the 
     * default provider, so what is fetched is what the default provide contains
     */
    
    printf("-- default provider only --\n");
    probe("AES-128-CBC");
    probe("AES-256-GCM");
    probe("DES-EDE3-CBC");
    probe("DES-EDE-CBC");
    probe("DES-ECB");
    probe("DES-CBC");

    /* Phase 2: load legacy, then ask for the single DES*/

    printf("-- after OSSL_PROVIDER_load(NULL, \"legacy\") --\n");
    load("legacy");
    probe("DES-ECB");
    probe("DES-CBC");
    return 0;
}