// SPDX-License-Identifier: MIT
// mcp_args_test.c — v1.48 step 2: warden-proxy's reading of an MCP call's
// arguments (mcp_args.c, mcp_nfc.c), built with AddressSanitizer and UBSan
// (make tests/mcp_args_test), for tests/test_v1480.sh section 2:
//
//   mcp_args_test nfc         each stdin line, hex: its NFC in hex, or "error"
//   mcp_args_test resolve     each stdin line, "HEX(body) [POINTER...]": the
//                             body read as the proxy reads it (mj_call), then
//                             ma_resolve on its arguments: "refused WHY", or
//                             "args=A top=N" and, per pointer, " S" (absent,
//                             present, over) or " v:K:HEX" (a value, K s or l)
//   mcp_args_test fuzz N      N bodies mutated from a corpus: none crashes
//                             the two readers; any body mj_call accepts,
//                             ma_resolve reads (never -1), every string it
//                             gives is valid UTF-8 and its own NFC, and every
//                             literal is a JSON number, true, false or null;
//                             and narrowed (ma_rewrite: drops and sets) it is
//                             still one call mj_call reads
//
// Built with -DMA_LIBFUZZER (make fuzz-mcp-args), it is a libFuzzer target:
// each input a body, read by both, with a fixed set of pointers.
#include "../mcp_args.h"
#include "../mcp_json.h"
#include "../mcp_nfc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *const FIXED[] = { "/a", "/a/b", "/a/0", "/b", "/c~1d", "/e~0f", "/0", "/x/y/z", "/s", "/n" };

static int unhex(const char *h, uint8_t *out, size_t outn) {
    size_t hl = strlen(h);
    if (!strcmp(h, "=")) return 0;
    if (hl % 2 || hl / 2 > outn) return -1;
    for (size_t i = 0; i < hl / 2; i++) {
        unsigned v;
        if (sscanf(h + 2 * i, "%2x", &v) != 1) return -1;
        out[i] = (uint8_t)v;
    }
    return (int)(hl / 2);
}

/* the invariants of one reading; 0 or -1 (and why printed) */
static int check(const uint8_t *body, size_t n, const char *const *ptrs, size_t np, int print) {
    mj_call_t *c = calloc(1, sizeof *c);
    char why[128] = "";
    if (!c) return -1;
    if (mj_call(body, n, c, why, sizeof why) < 0) {
        if (print) printf("refused %s\n", why);
        free(c);
        return 0;
    }
    ma_result_t r;
    int rc = ma_resolve(body + (c->has_args ? c->args_off : 0), c->has_args ? c->args_len : 0, c->has_args, ptrs, np,
                        &r, why, sizeof why);
    free(c);
    if (rc < 0) {
        printf("%sma_resolve refused what mj_call read: %s\n", print ? "" : "FAIL ", why);
        return -1;
    }
    if (print) printf("args=%d top=%u", r.args, r.top);
    int bad = 0;
    for (size_t k = 0; k < r.n; k++) {
        const ma_val_t *v = &r.v[k];
        if (v->state != MA_VALUE) {
            if (print) printf(" %s", v->state == MA_ABSENT ? "absent" : v->state == MA_PRESENT ? "present" : "over");
            continue;
        }
        if (v->off + v->len > r.blen) { printf("FAIL a value outside the buffer\n"); bad = 1; continue; }
        const uint8_t *b = r.buf + v->off;
        if (v->kind == MA_STRING) {
            uint8_t *nf;
            size_t nl;
            if (mn_nfc(b, v->len, &nf, &nl) < 0 || nl != v->len || memcmp(nf, b, nl)) {
                printf("FAIL a string not valid UTF-8 in NFC\n");
                bad = 1;
            }
            free(nf);
        } else if (!((v->len == 4 && (!memcmp(b, "true", 4) || !memcmp(b, "null", 4))) ||
                     (v->len == 5 && !memcmp(b, "false", 5)) || (v->len && (b[0] == '-' || (b[0] >= '0' && b[0] <= '9'))))) {
            printf("FAIL a literal not a number, true, false or null\n");
            bad = 1;
        }
        if (print) {
            printf(" v:%c:", v->kind == MA_STRING ? 's' : 'l');
            for (size_t q = 0; q < v->len; q++) printf("%02x", b[q]);
            if (!v->len) printf("=");
        }
    }
    if (print) printf("\n");
    ma_free(&r);
    /* v1.48 step 4: narrowed, the body must still be one call mj_call reads */
    if (!print) {
        static const ma_mod_t mods[4] = { { MA_DROP, "/a", "" }, { MA_SET, "/n", "5" }, { MA_SET, "/a/b", "\"x\"" },
                                          { MA_DROP, "/s", "" } };
        uint8_t *o;
        size_t on;
        char w2[128];
        mj_call_t *c2 = calloc(1, sizeof *c2);
        if (c2 && ma_rewrite(body, n, mods, 4, &o, &on, w2, sizeof w2) == 0) {
            if (mj_call(o, on, c2, w2, sizeof w2) < 0) {
                printf("FAIL a narrowed body is no call: %s\n", w2);
                bad = 1;
            }
            free(o);
        }
        free(c2);
    }
    return bad ? -1 : 0;
}

#ifdef MA_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
    if (check(d, n, FIXED, sizeof FIXED / sizeof FIXED[0], 0) < 0) abort();
    return 0;
}
#else

static const char *CORPUS[] = {
    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"x\",\"arguments\":{\"a\":{\"b\":[1,{\"c\":\"\\u00e9\"}],\"0\":true},\"s\":\"e\\u0301\",\"n\":-1.5e3,\"c/d\":null,\"e~f\":\"\\ud83d\\ude00\"}}}",
    "{\"jsonrpc\":\"2.0\",\"id\":\"q\",\"method\":\"tools/call\",\"params\":{\"name\":\"x\",\"arguments\":{\"a\":[\"x\",\"y\",[]],\"b\":{},\"s\":\"\\u1100\\u1161\\u11a8 A\\u030a\"}}}",
    "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"x\"}}",
    "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"x\",\"arguments\":[1,2]}}",
    "{ \"jsonrpc\" : \"2.0\" , \"id\" : 4 , \"method\" : \"tools/call\" , \"params\" : { \"arguments\" : { \"a\" : { \"b\" : \"\\\"q\\\\\" } , \"0\" : 0 } } }",
};

static uint32_t rnd(uint64_t *s) {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    return (uint32_t)(*s >> 11);
}

static int fuzz(long iters) {
    uint64_t seed = 0x9e3779b97f4a7c15ULL;
    static const char pieces[][8] = { "{", "}", "[", "]", ",", ":", "\"", "\\", "\\u", "0", "1e9", "-", "true",
                                      "null", "\"a\"", "\"b\":", "\xcc\x81", "\xe1\x84\x80", "\xf0\x9f\x98\x80",
                                      "\\ud83d", "\\ude00", " ", "\\u0301", "\\u00e9", "\"0\":", "\xed\xa0\x80" };
    long accepted = 0;
    uint8_t *buf = malloc(8192);
    if (!buf) return 1;
    for (long it = 0; it < iters; it++) {
        const char *base = CORPUS[rnd(&seed) % (sizeof CORPUS / sizeof CORPUS[0])];
        size_t n = strlen(base);
        memcpy(buf, base, n);
        int muts = 1 + (int)(rnd(&seed) % 4);
        for (int m = 0; m < muts; m++) {
            size_t at = n ? rnd(&seed) % n : 0;
            uint32_t how = rnd(&seed) % 3;
            if (how == 0 && n) {                                    /* delete a run */
                size_t k = 1 + rnd(&seed) % 4;
                if (at + k > n) k = n - at;
                memmove(buf + at, buf + at + k, n - at - k);
                n -= k;
            } else {                                                /* insert a piece, or overwrite a byte */
                const char *p = pieces[rnd(&seed) % (sizeof pieces / sizeof pieces[0])];
                size_t pl = strlen(p);
                if (how == 1 && n + pl < 8192) {
                    memmove(buf + at + pl, buf + at, n - at);
                    memcpy(buf + at, p, pl);
                    n += pl;
                } else if (n) buf[at] = (uint8_t)p[0];
            }
        }
        mj_call_t c;
        char why[128];
        if (mj_call(buf, n, &c, why, sizeof why) == 0) accepted++;
        if (check(buf, n, FIXED, sizeof FIXED / sizeof FIXED[0], 0) < 0) {
            printf("FAIL on: ");
            fwrite(buf, 1, n, stdout);
            printf("\n");
            free(buf);
            return 1;
        }
    }
    free(buf);
    printf("mcp_args_test: %ld mutated bodies, %ld read as calls by mj_call and then by ma_resolve: PASS\n", iters,
           accepted);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "fuzz")) return fuzz(atol(argv[2]));
    if (argc != 2 || (strcmp(argv[1], "nfc") && strcmp(argv[1], "resolve") && strcmp(argv[1], "rewrite"))) {
        fprintf(stderr, "usage: %s nfc|resolve|rewrite|fuzz N\n", argv[0]);
        return 2;
    }
    char *ln = NULL;
    size_t lc = 0;
    ssize_t ll;
    static uint8_t b[1 << 21];
    while ((ll = getline(&ln, &lc, stdin)) >= 0) {
        while (ll > 0 && (ln[ll - 1] == '\n' || ln[ll - 1] == '\r')) ln[--ll] = '\0';
        char *save = NULL, *h = strtok_r(ln, " ", &save);
        int n = h ? unhex(h, b, sizeof b) : -1;
        if (n < 0) { printf("error\n"); continue; }
        if (argv[1][0] == 'n') {
            uint8_t *o;
            size_t on;
            if (mn_nfc(b, (size_t)n, &o, &on) < 0) { printf("error\n"); continue; }
            for (size_t i = 0; i < on; i++) printf("%02x", o[i]);
            printf("\n");
            free(o);
            continue;
        }
        if (argv[1][0] == 'r' && argv[1][2] == 'w') {
            /* v1.48 step 4: "HEX(body) OP:HEX(ptr)[:HEX(val)]...": the body
             * narrowed (ma_rewrite), then read again by mj_call: its hex, or
             * "fail WHY" */
            static ma_mod_t mods[16];
            size_t nm = 0;
            char *t, *why_s = NULL;
            int bad = 0;
            while (!bad && nm < 16 && (t = strtok_r(NULL, " ", &save))) {
                char *c1 = strchr(t, ':'), *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
                if (!c1) { bad = 1; break; }
                *c1 = '\0';
                if (c2) *c2 = '\0';
                memset(&mods[nm], 0, sizeof mods[nm]);
                mods[nm].op = atoi(t);
                uint8_t tmp[300];
                int pl = unhex(c1 + 1, tmp, sizeof tmp - 1);
                if (pl < 0) { bad = 1; break; }
                memcpy(mods[nm].ptr, tmp, (size_t)pl);
                int vl = c2 ? unhex(c2 + 1, tmp, 128) : 0;
                if (vl < 0) { bad = 1; break; }
                memcpy(mods[nm].val, tmp, (size_t)vl);
                nm++;
            }
            uint8_t *o;
            size_t on;
            char why[128];
            mj_call_t *c = calloc(1, sizeof *c);
            if (bad || !c) printf("fail malformed\n");
            else if (ma_rewrite(b, (size_t)n, mods, nm, &o, &on, why, sizeof why) < 0) printf("fail %s\n", why);
            else {
                if (mj_call(o, on, c, why, sizeof why) < 0) printf("fail not a call: %s\n", why);
                else {
                    for (size_t i = 0; i < on; i++) printf("%02x", o[i]);
                    printf("\n");
                }
                free(o);
            }
            free(c);
            (void)why_s;
            continue;
        }
        const char *ptrs[MA_MAX_PTRS];
        size_t np = 0;
        char *t;
        while (np < MA_MAX_PTRS && (t = strtok_r(NULL, " ", &save))) ptrs[np++] = t;
        if (check(b, (size_t)n, ptrs, np, 1) < 0) printf("\n");
    }
    free(ln);
    fflush(stdout);
    return 0;
}
#endif
