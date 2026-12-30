// SPDX-License-Identifier: MIT
// node_json_fuzz.c — v1.61 (D9): the node agent's JSON reader (node_json.c)
// on mutated container states and config.json files, under ASan and UBSan.
//
//   node_json_fuzz fuzz N   N mutated documents (the same ones each run)
//   node_json_fuzz make N   those documents, written as read takes them
//   node_json_fuzz read     documents from stdin, each a 4-byte little-endian
//                           length and its bytes; a line each: "refused", or
//                           "ok" and what each path below holds, for
//                           tests/node_json_compare.py to compare with
//                           Python's json
//
// Of each document checked: a value found lies in the document, is itself a
// document the check takes, is found the same again, and reads as a string
// or an integer or neither, never both. Built with -DNJ_LIBFUZZER:
// libFuzzer's target.
#include "../node_json.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NP 9
static const char *const PATHS[NP][3] = {
    { "pid" }, { "fds", "#0" }, { "state", "id" }, { "state", "pid" }, { "state", "bundle" },
    { "process", "args", "#0" }, { "process", "args", "#1" }, { "annotations", "varek.dev/policy" }, { "" },
};
static const size_t DEPTH[NP] = { 1, 2, 2, 2, 2, 3, 3, 2, 1 };
#define STR 64                                  /* the buffer strings are read into */

#define MUST(c) do { if (!(c)) { fprintf(stderr, "node_json_fuzz: line %d: %s\n", __LINE__, #c); abort(); } } while (0)

static int one(const uint8_t *in, size_t n, FILE *out) {
    char *d = malloc(n ? n : 1), why[128] = "";     /* of its exact size: a byte past it is ASan's */
    MUST(d);
    if (n) memcpy(d, in, n);
    int ok = nj_check(d, n, why, sizeof why) == 0;
    MUST(ok || why[0]);
    if (out) fprintf(out, ok ? "ok" : "refused");
    for (int p = 0; p < NP; p++) {
        const char *v = NULL, *w = NULL;
        size_t vn = 0, wn = 0;
        /* of a refused document too: nothing calls it so, and it must still end */
        int f = nj_find(d, n, PATHS[p], DEPTH[p], &v, &vn);
        if (f == 0) MUST(v >= d && vn > 0 && vn <= n && (size_t)(v - d) <= n - vn);
        if (!ok) continue;
        if (f != 0) { if (out) fprintf(out, " -"); continue; }
        MUST(nj_check(v, vn, why, sizeof why) == 0);
        MUST(nj_find(d, n, PATHS[p], DEPTH[p], &w, &wn) == 0 && w == v && wn == vn);
        char s[STR];
        long long x = 0;
        int st = nj_string(v, vn, s, sizeof s), it = nj_int(v, vn, &x);
        MUST(st != 0 || it != 0);
        if (st == 0) MUST(strlen(s) < sizeof s);
        if (!out) continue;
        if (it == 0) fprintf(out, " i%lld", x);
        else if (st == 0) {
            fprintf(out, " s");
            for (const char *c = s; *c; c++) fprintf(out, "%02x", (unsigned char)*c);
        } else fprintf(out, " v");
    }
    if (out) fprintf(out, "\n");
    free(d);
    return ok;
}

#ifdef NJ_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n) { one(data, n, NULL); return 0; }
#else

static const char *const SEED[] = {
    "{\"ociVersion\":\"1.2.1\",\"fds\":[\"seccompFd\"],\"pid\":4242,\"metadata\":\"\",\"state\":{\"ociVersion\":\"1.2.1\","
    "\"id\":\"c1\",\"status\":\"creating\",\"pid\":4242,\"bundle\":\"/run/b/c1\",\"annotations\":{\"a\":\"b\"}}}",
    "{\"process\":{\"user\":{\"uid\":0,\"gid\":0},\"args\":[\"/bin/sh\",\"-c\",\"echo \\u00e9\\ud83d\\ude00\"],\"env\":[\"A=b\"]},"
    "\"annotations\":{\"varek.dev/policy\":\"p\",\"x\":\"\\\"\\\\\\/\\b\\f\\n\\r\\t\"},\"root\":{\"path\":\"rootfs\",\"readonly\":true}}",
    " { \"\" : [ -0 , 1.5e+3 , null , [ ] , { } ] , \"pid\" : -9223372036854775808 , \"P\xc5\xbf\" : \"\xe2\x84\xaa\" } ",
};
static const char *const PIECE[] = {
    "{", "}", "[", "]", ",", ":", "\"", "\\", "\\u0000", "\\ud800", "\\udc00", "\"pid\":", "\"PID\":", "\"args\":", "null",
    "true", "-", "0", "1e9", "9223372036854775808", "\xc5\xbf", "\xe2\x84\xaa", "\xed\xa0\x80", "\xf4\x90\x80\x80", "\xc0\x80",
    "[[[[[[[[[[[[[[[[", "]]]]]]]]]]]]]]]]", "\xef\xbb\xbf", " ", "\n",
};
#define COUNT(a) (sizeof (a) / sizeof (a)[0])

static uint64_t g_r = 0x9E3779B97F4A7C15ULL;    /* xorshift64*: the same inputs each run */
static uint32_t rnd(uint32_t m) {
    g_r ^= g_r >> 12; g_r ^= g_r << 25; g_r ^= g_r >> 27;
    return (uint32_t)((g_r * 0x2545F4914F6CDD1DULL) >> 33) % m;
}

static void splice(char *b, size_t *n, size_t cap, size_t at, size_t cut, const char *add, size_t an) {
    if (cut > *n - at) cut = *n - at;
    if (*n - cut + an > cap) return;
    memmove(b + at + an, b + at + cut, *n - at - cut);
    memmove(b + at, add, an);
    *n = *n - cut + an;
}

static size_t mutant(char *b, size_t cap) {
    const char *s = SEED[rnd(COUNT(SEED))];
    size_t n = strlen(s);
    memcpy(b, s, n);
    for (uint32_t k = rnd(6); k > 0; k--) {
        size_t at = rnd((uint32_t)n + 1);
        char t[256];
        switch (rnd(5)) {
        case 0: if (at < n) b[at] = (char)rnd(256); break;
        case 1: splice(b, &n, cap, at, 1 + rnd(8), "", 0); break;
        case 2: { const char *p = PIECE[rnd(COUNT(PIECE))]; splice(b, &n, cap, at, rnd(3), p, strlen(p)); break; }
        case 3: {                               /* a part of it, once more elsewhere */
            size_t len = 1 + rnd(sizeof t - 1);
            if (len > n - at) len = n - at;
            memcpy(t, b + at, len);
            splice(b, &n, cap, rnd((uint32_t)n + 1), 0, t, len);
            break;
        }
        default: if (rnd(4) == 0) n = at;       /* cut short */
        }
    }
    return n;
}

int main(int argc, char **argv) {
    static char b[8192];
    if (argc == 3 && !strcmp(argv[1], "fuzz")) {
        long n = strtol(argv[2], NULL, 10), ok = 0;
        for (long i = 0; i < n; i++) ok += one((const uint8_t *)b, mutant(b, sizeof b), NULL);
        printf("node_json_fuzz: %ld documents, %ld taken, %ld refused; nothing else\n", n, ok, n - ok);
        return ok > 0 && ok < n ? 0 : 1;        /* both kinds met */
    }
    if (argc == 3 && !strcmp(argv[1], "make")) {   /* the same documents, for the comparison */
        for (long i = strtol(argv[2], NULL, 10); i > 0; i--) {
            size_t n = mutant(b, sizeof b);
            unsigned char l[4] = { (unsigned char)n, (unsigned char)(n >> 8), (unsigned char)(n >> 16), 0 };
            fwrite(l, 1, 4, stdout);
            fwrite(b, 1, n, stdout);
        }
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "read")) {
        unsigned char l[4];
        while (fread(l, 1, 4, stdin) == 4) {
            size_t n = l[0] | (size_t)l[1] << 8 | (size_t)l[2] << 16;
            uint8_t *d = malloc(n ? n : 1);
            if (!d || fread(d, 1, n, stdin) != n) return 2;
            one(d, n, stdout);
            free(d);
        }
        return 0;
    }
    fprintf(stderr, "usage: node_json_fuzz fuzz N | make N | read\n");
    return 2;
}
#endif
