// SPDX-License-Identifier: MIT
// tests/v1490_keyload.c — v1.49 step 1: varek_fips.c's device-key loaders,
// called directly (tests/test_v1490.sh runs it against SoftHSM2 and swtpm).
//
//   v1490_keyload pkcs11 URI MODULE [PINFILE]   load, sign, verify; print the token
//   v1490_keyload tss2 KEYFILE [AUTHFILE]       the same for a TPM key
//   v1490_keyload pem KEYFILE                   a PEM key (store "file")
//   v1490_keyload --no-init ...                 without vfips_init (the Defense build's own refusal)
//
// On success it prints "store=N pub=HEX", the token if known, "sign=ok
// verify=ok", and whether the private scalar or a PKCS#8 encoding of the
// private key can be read ("private=not readable" is the only good answer
// for a device key). Exit 0 only if the key loaded and signed. A refusal
// prints "refused: WHY" and exits 3.

#include "../varek_fips.h"

#include <openssl/evp.h>
#include <openssl/err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *slurp(const char *path, size_t *n) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(2); }
    static char buf[16384];
    *n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[*n] = '\0';
    char *c = malloc(*n + 1);
    memcpy(c, buf, *n + 1);
    while (*n && (c[*n - 1] == '\n' || c[*n - 1] == '\r')) c[--(*n)] = '\0';
    return c;
}

// What the opaque key lets a caller read: the same layout as varek_fips.c's
// struct (the first member is the EVP_PKEY).
struct vfips_key_view { EVP_PKEY *pkey; int store; };

int main(int argc, char **argv) {
    char why[512] = {0};
    // --no-init: skip vfips_init, so a build with the Defense switch reaches
    // the loaders off FIPS mode, and their own refusal is what is tested
    // (the Warden itself never gets that far: its init refuses first).
    bool init = true;
    if (argc > 1 && !strcmp(argv[1], "--no-init")) { init = false; argv++; argc--; }
    if (argc < 3) { fprintf(stderr, "usage: see the file's header\n"); return 2; }
    if (init && vfips_init(VFIPS_INIT_NO_CONFIG | VFIPS_INIT_SECURE_HEAP, why, sizeof why) != 0) {
        printf("refused: %s\n", why);
        return 3;
    }
    vfips_key_where w;
    vfips_key *k = NULL;
    size_t sn = 0;
    char *secret = NULL;
    if (!strcmp(argv[1], "pkcs11") && argc >= 4) {
        if (argc > 4) secret = slurp(argv[4], &sn);
        k = vfips_key_load_pkcs11(argv[2], argv[3], secret, sn, &w, why, sizeof why);
    } else if (!strcmp(argv[1], "tss2")) {
        size_t pl;
        char *pem = slurp(argv[2], &pl);
        if (argc > 3) secret = slurp(argv[3], &sn);
        k = vfips_key_load_tss2(pem, pl, secret, sn, &w, why, sizeof why);
    } else if (!strcmp(argv[1], "pem")) {
        size_t pl;
        char *pem = slurp(argv[2], &pl);
        k = vfips_key_load_pem(pem, pl, why, sizeof why);
        memset(&w, 0, sizeof w);
    } else {
        fprintf(stderr, "unknown kind %s\n", argv[1]);
        return 2;
    }
    if (!k) { printf("refused: %s\n", why); return 3; }
    char pub[VFIPS_PUB_HEX_MAX], sig[VFIPS_SIG_HEX_MAX];
    vfips_pubkey_hex(k, pub, sizeof pub);
    printf("store=%d pub=%s\n", vfips_key_store(k), pub);
    if (w.provider_module[0]) printf("provider_module=%s\n", w.provider_module);
    if (w.token_module[0]) printf("token_module=%s\n", w.token_module);
    if (w.token_known)
        printf("token label=%s manufacturer=%s model=%s serial=%s\n", w.token_label,
               w.token_manufacturer, w.token_model, w.token_serial);
    static const char msg[] = "a run_start record";
    int s = vfips_sign(k, msg, sizeof msg - 1, sig, sizeof sig);
    int v = s > 0 ? vfips_verify(pub, msg, sizeof msg - 1, sig) : -1;
    printf("sign=%s verify=%s\n", s > 0 ? "ok" : "FAILED", v == 1 ? "ok" : "FAILED");
    EVP_PKEY *pk = ((struct vfips_key_view *)k)->pkey;
    BIGNUM *priv = NULL;
    unsigned char *der = NULL;
    // The private scalar, either from the key or from the key its encoding
    // decodes to. (A TPM key's encoding is its TSS2 blob, wrapped by the
    // TPM: it decodes only to the TPM's handle again.)
    int scalar = EVP_PKEY_get_bn_param(pk, "priv", &priv);
    int dl = i2d_PrivateKey(pk, &der);
    EVP_PKEY *exported = NULL;
    if (dl > 0) {
        const unsigned char *q = der;
        exported = d2i_AutoPrivateKey_ex(NULL, &q, dl, NULL, "provider=default");
    }
    BIGNUM *xpriv = NULL;
    int xscalar = exported && EVP_PKEY_get_bn_param(exported, "priv", &xpriv);
    ERR_clear_error();
    printf("private=%s\n", scalar || xscalar ? "READABLE" : "not readable");
    vfips_key_free(k);
    return s > 0 && v == 1 ? 0 : 1;
}
