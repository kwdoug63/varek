// SPDX-License-Identifier: MIT
// varek_keyspec.h — v1.49 step 3: how a signing key is named, shared by the
// Warden and the tools (docs/security/v1.49-hardware-roots.md, A1 and A2).
//
// A key is named by one of:
//   * a path to a PEM private key file (ECDSA P-384, from varek_keygen);
//   * a path to a TSS2 key file (a TPM 2.0 key);
//   * a pkcs11: URI, its token's module and PIN file in its query (RFC 7512):
//     pkcs11:token=...;object=...?module-path=/abs/module.so&pin-source=file:/abs/pin
// A PIN or auth value is only ever read from a root-only file.
#ifndef VAREK_KEYSPEC_H
#define VAREK_KEYSPEC_H

#include "varek_fips.h"
#include <stddef.h>

// Split a pkcs11: URI into its path part (what the provider is given) and
// the two query attributes VAREK takes: module-path and pin-source (a file).
// Refused: pin-value anywhere, module-name, any other query attribute, a URI
// that is not printable ASCII, no module-path. 0, or -1 with why.
int vks_uri_split(const char *uri, char *base, size_t bn, char *module, size_t mn,
                  char *pin_src, size_t pn, char *why, size_t wn);

// Open a PIN or auth value's file with a credential file's checks: an
// absolute path; the directory and each one above it root's and writable by
// no other user (unless sticky); a regular file, not a link, root's, readable
// by no group or other user. A caller who is not root (an approver signing
// with varek_keygen, v1.49 step 4) may also use its own file, in directories
// of its own. An open fd, or -1 with why.
int vks_secret_open(const char *path, char *why, size_t wn);

// Read a secret from an fd vks_secret_open returned (closed here): at most
// cap - 1 bytes, one trailing newline dropped. 0, or -1 with why.
int vks_secret_read(int fd, char *buf, size_t cap, size_t *len, char *why, size_t wn);

// Load the key spec names (the forms above). pin_path: a PIN or auth value's
// file besides one in the URI (NULL: none). w: where the key is held. NULL
// with why.
vfips_key *vks_load(const char *spec, const char *pin_path, vfips_key_where *w, char *why, size_t wn);

// ---- A9: a key hand-over (varek_keygen --rotate) ----
//
// A file of exactly seven lines, each ending in "\n":
//   VAREK-KEY-HANDOVER-1
//   old_key <the old key's public point, hex>
//   new_key <the new key's public point, hex>
//   time_ns <when it was made: nanoseconds since the epoch>
//   reason <printable ASCII, 1 to 200 characters>
//   old_sig <the old key's signature over the first five lines, hex>
//   new_sig <the new key's signature over the same, hex>
// The old key vouches for the new one; the new one proves it is held. A
// run's run_start names the file's SHA-256 (--key-handover).
#define VKS_HANDOVER_MAX 2048

typedef struct {
    char old_key[VFIPS_PUB_HEX_MAX + 1], new_key[VFIPS_PUB_HEX_MAX + 1];
    long long time_ns;
    char reason[201];
    char old_sig[VFIPS_SIG_HEX_MAX + 1], new_sig[VFIPS_SIG_HEX_MAX + 1];
    size_t signed_len;                  // the first five lines' length
} vks_handover;

// The first five lines into out. Its length, or -1 (a reason that is not 1
// to 200 printable ASCII characters, or no room).
int vks_handover_body(char *out, size_t n, const char *old_key, const char *new_key,
                      long long time_ns, const char *reason);

// Parse buf[0..n) strictly, and verify both signatures under the keys it
// names. 0, or -1 with why.
int vks_handover_check(const char *buf, size_t n, vks_handover *h, char *why, size_t wn);

#endif
