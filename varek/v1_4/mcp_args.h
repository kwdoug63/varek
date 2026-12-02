// SPDX-License-Identifier: MIT
// mcp_args.h — v1.48 step 2 (docs/security/v1.48-mcp-arguments.md, D2 to D4):
// what an MCP tools/call's arguments hold at the pointers a policy names, read
// by warden-proxy from the body the server will act on (after mj_call has
// read the whole body as strict JSON: one value per member name, valid UTF-8).
//
// A pointer is RFC 6901's ('/' and tokens, ~1 for '/' and ~0 for '~' in a
// token). Each token selects an object's member by its decoded name, or an
// array's element by a decimal index without leading zeros; anything else (a
// member or element not there, a scalar on the way) leaves the pointer absent.
// What a pointer reaches is:
//   MA_ABSENT    nothing;
//   MA_PRESENT   an object or an array (written P? in the object, D4);
//   MA_VALUE     a scalar: a string, as its decoded bytes in NFC (mcp_nfc.h);
//                a number, true, false or null, as written. The Warden writes
//                its canonical JSON (vdp_mcp_json_canon, vdp_mcp_json_str);
//   MA_OVER      a scalar too long to write (over MA_VAL_MAX bytes): a call
//                that needs it is UNKNOWN.
// Strings are compared and written after NFC: a call cannot pass a rule's
// literal by writing the same text in another normal form.

#ifndef VAREK_MCP_ARGS_H
#define VAREK_MCP_ARGS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define MA_MAX_PTRS 64          /* pointers a policy may name in all (the Warden refuses more) */
#define MA_PTR_MAX  256         /* a pointer's bytes (VDP_ARG_PTR) */
#define MA_VAL_MAX  4095        /* a value's bytes (an object is at most 4,095: VDP_STR_MAX) */

enum { MA_ABSENT = 0, MA_PRESENT = 1, MA_VALUE = 2, MA_OVER = 3 };
enum { MA_STRING = 1, MA_LITERAL = 2 };
/* what the call's params.arguments is */
enum { MA_ARGS_NONE = 0, MA_ARGS_OBJECT = 1, MA_ARGS_OTHER = 2 };

typedef struct {
    int    state;               /* MA_* */
    int    kind;                /* MA_VALUE: MA_STRING or MA_LITERAL */
    size_t off, len;            /* MA_VALUE: the value, buf[off, off + len) */
} ma_val_t;

typedef struct {
    int      args;              /* MA_ARGS_*: absent arguments are read as {} */
    uint32_t top;               /* the object's members (MA_ARGS_OBJECT) */
    size_t   n;
    ma_val_t v[MA_MAX_PTRS];
    uint8_t *buf;               /* the values, one after another (malloc'd: ma_free) */
    size_t   blen, bcap;
} ma_result_t;

/* Resolve ptrs[0, np) (np <= MA_MAX_PTRS) in the arguments a[0, an), the
 * JSON text of params.arguments (present false: the call has none). 0, or
 * -1 with why (and r freed): memory ran out, or the text is not JSON as
 * mj_call reads it (which it has read before: so never, for the proxy). On
 * 0, the caller frees r with ma_free. */
int  ma_resolve(const uint8_t *a, size_t an, bool present, const char *const *ptrs, size_t np, ma_result_t *r,
                char *why, size_t wn);
void ma_free(ma_result_t *r);

/* v1.48 step 4 (D5): narrow a call's arguments. Each mod, in order, on
 * params.arguments of the JSON-RPC body body[0, n) (which mj_call read):
 * MA_DROP removes the member its pointer names (none there: nothing to do);
 * MA_SET makes it val (canonical JSON, a scalar), in place, or added to its
 * parent object. A pointer is followed through objects only: an array, a
 * scalar or a missing member on the way, or no arguments object for a
 * MA_SET, fails the call (why). The result, malloc'd, is in *out (*on bytes);
 * the caller reads it again with mj_call before it sends it. 0, or -1. */
enum { MA_DROP = 1, MA_SET = 2 };
typedef struct {
    int  op;
    char ptr[MA_PTR_MAX + 1];
    char val[129];
} ma_mod_t;
int ma_rewrite(const uint8_t *body, size_t n, const ma_mod_t *mods, size_t nm, uint8_t **out, size_t *on,
               char *why, size_t wn);

/* Is p a pointer as D2 bounds it ('/' and 1 to 8 tokens of 0x21 to 0x7e,
 * '~' only as ~0 or ~1, no token "-", at most MA_PTR_MAX bytes)? */
bool ma_ptr_ok(const char *p);

#endif
