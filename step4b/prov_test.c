#include <stdio.h>
#include <string.h>
#include <openssl/crypto.h>         /* OpenSSL_version()        -> library banner   */
#include <openssl/err.h>            /* ERR_print_errors_fp()    -> failure reasons  */
#include <openssl/evp.h>            /* EVP_CIPHER_fetch/free    -> the probe        */
#include <openssl/provider.h>       /* OSSL_PROVIDER_load()     -> legacy loading   */
#include <openssl/core_names.h>

/* probe_symmetric(): ask the library for an symmetric algorithm by name
 *
 * EVP_CIPHER_fetch(libctx, name, properties)
 *   libctx = NULL       -> use the process-wide default library context
 *   name                -> the algorithm name as the providers register it
 *   properties = NULL   -> no filter; any activated provider may answer
 * 
 * This function returns a non-NULL handle if the algorithm is offered; NULL otherwise
 */

 static void probe_symmetric(const char *name)
{
    EVP_CIPHER *c = EVP_CIPHER_fetch(NULL, name, NULL);
    printf("%-14s : %s\n", name, c ? "FETCHED" : "not available");
    if (c)
        EVP_CIPHER_free(c);
}

/* probe_asymmetric(name, group): ask the library for an asymmetric algo by name
 *
 * EVP_PKEY_CTX_new_from_name(libctx, name, properties)
 *   libctx = NULL       -> use the process-wide default library context
 *   name                -> the algorithm name as the providers register it
 *   properties = NULL   -> no filter; any activated provider may answer
 *
 */

static void probe_asymmetric(const char *name, const char *group)
{
    EVP_PKEY_CTX *p = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);                     // load context of given asymmetric algo
    const char *g = "";
    if (p && group){                                                                    // if group provided
        if (EVP_PKEY_keygen_init(p) > 0 && EVP_PKEY_CTX_set_group_name(p, group) > 0)
            g = " (group OK)";
        else
            g = " (group REJECTED)";
    }
    printf("%-12s : %s%s\n", name, p ? "FETCHED" : "not available", g);
    EVP_PKEY_CTX_free(p);
}

/* probe_md(name): ask the library for an hash algo by name
 *
 * EVP_MD_fetch(libctx, name, properties)
 *   libctx = NULL       -> use the process-wide default library context
 *   name                -> the algorithm name as the providers register it
 *   properties = NULL   -> no filter; any activated provider may answer
 *
 */

static void probe_md(const char *name)
{
    EVP_MD *m = EVP_MD_fetch(NULL, name, NULL);
    printf("%-12s : %s\n", name, m ? "FETCHED" : "not available");
    if (m) EVP_MD_free(m);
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
        probe_symmetric("AES-128-CBC");   //expected: not available (default not auto-actiavted)
        probe_symmetric("DES-ECB");       //expected: FETCHED (legacy is activated)
        printf("-- after explicit OSSL_PROVIDER_load(NULL, \"default\") --\n");
        load("default");
        probe_symmetric("AES-128-CBC");
        return 0;
    }

    /* Phase 1: nothing loaded explicitly. The first fetch auto-activates the 
     * default provider, so what is fetched is what the default provide contains
     */
    
     // symmetric test
    printf("-- default provider only --\n");
    probe_symmetric("AES-128-CBC");
    probe_symmetric("AES-256-GCM");
    probe_symmetric("DES-EDE3-CBC");
    probe_symmetric("DES-EDE-CBC");
    probe_symmetric("DES-ECB");
    probe_symmetric("DES-CBC");

    //asymmetric and hash test
    printf("-- asymmetric test --\n");
    probe_asymmetric("RSA", NULL);
    probe_asymmetric("EC", "P-256");
    probe_asymmetric("DH", "ffdhe2048");
    printf("-- digests --\n");
    probe_md("SHA2-256");
    probe_md("SHA2-512");

    /* Phase 2: load legacy, then ask for the single DES*/

    printf("-- after OSSL_PROVIDER_load(NULL, \"legacy\") --\n");
    load("legacy");
    probe_symmetric("DES-ECB");
    probe_symmetric("DES-CBC");
    return 0;
}