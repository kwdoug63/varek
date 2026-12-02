// SPDX-License-Identifier: MIT
// mcp_nfc.h — v1.48 step 2 (docs/security/v1.48-mcp-arguments.md, D4):
// Unicode Normalization Form C (UAX #15), for the strings of an MCP call's
// arguments, in warden-proxy. A policy compares a string with its literal
// byte for byte, so a call that writes "é" as e and U+0301 is read as the
// same string as one that writes U+00E9.
//
// The tables (mcp_nfc_tables.h) are generated from Python's unicodedata by
// tools/gen_nfc_tables.py; the header names their Unicode version. Unicode's
// stability policy keeps an assigned character's NFC unchanged in later
// versions; a character the tables' version does not assign is left as it is
// (combining class 0, no decomposition), as NFC of that version does.

#ifndef VAREK_MCP_NFC_H
#define VAREK_MCP_NFC_H

#include <stddef.h>
#include <stdint.h>

/* The NFC of s[0, n), valid UTF-8 (no surrogate, nothing past U+10FFFF, no
 * overlong form), into *out (malloc'd, the caller frees it; NUL-terminated
 * after *on bytes). 0, or -1: s is not valid UTF-8, or memory ran out. */
int mn_nfc(const uint8_t *s, size_t n, uint8_t **out, size_t *on);

/* The tables' Unicode version, as "15.1.0" */
const char *mn_unicode_version(void);

#endif
