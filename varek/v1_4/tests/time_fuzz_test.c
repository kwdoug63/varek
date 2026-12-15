// SPDX-License-Identifier: MIT
/*
 * time_fuzz_test.c — v1.54 (docs/security/v1.54-arg-compare.md, D9): the
 * two RFC 3339 readers, the decision procedure's vdp_time_parse and the
 * certificate checker's vdpc_time_parse, on near-times and mutated times,
 * under ASan and UBSan.
 *
 * For each string: both read it as a time or both don't (D3's grammar:
 * YYYY-MM-DDTHH:MM:SS, a fraction of 1 to 9 digits or none, Z or +HH:MM or
 * -HH:MM; uppercase T and Z; years 1970 to 9999; real days; no :60); when
 * both do, the same instant, its fraction below 10^9 and its second within
 * the years' range moved by at most a day's offset.
 *
 *   time_fuzz_test fuzz N     N strings (make fuzz-time)
 *   time_fuzz_test emit N     the same, each written as "HEX\t-" or
 *                             "HEX\tSEC\tNS" for the Python readers
 *                             (tests/v1540_time_fuzz.py, the third)
 *   (built with -DTF_LIBFUZZER: libFuzzer's entry point, make fuzz-time-libfuzzer)
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../smt_decide.h"
#include "../checker/vdp_checker.h"

/* times both read, with the instant each is */
static const struct { const char *s; long long sec; long ns; } GOOD[] = {
    { "1970-01-01T00:00:00Z", 0, 0 },
    { "2026-12-18T13:20:00Z", 1797600000, 0 },
    { "2026-12-18T14:20:00+01:00", 1797600000, 0 },
    { "2026-12-18T13:20:00-00:00", 1797600000, 0 },
    { "2026-12-18T13:20:00.5Z", 1797600000, 500000000 },
    { "2026-12-18T13:20:00.000000001Z", 1797600000, 1 },
    { "2024-02-29T00:00:00Z", 1709164800, 0 },
    { "2000-03-01T00:00:00+05:30", 951849000, 0 },
    { "2100-02-28T23:59:59Z", 4107542399, 0 },
    { "9999-12-31T23:59:59-23:59", 253402387139, 0 },
    { "9999-12-31T23:59:59.999999999Z", 253402300799, 999999999 },
    { "1970-01-01T00:00:00+00:01", -60, 0 },
    { "1970-01-01T00:00:00+23:59", -86340, 0 },
};

/* strings neither reads as a time */
static const char *BAD[] = {
    "", "2026-12-18T13:20:00", "2026-12-18T13:20:00z", "2026-12-18t13:20:00Z", "2026-02-29T00:00:00Z",
    "2100-02-29T00:00:00Z", "2026-04-31T00:00:00Z", "2026-12-18T24:00:00Z", "2026-12-18T23:60:00Z",
    "2026-12-18T23:59:60Z", "2026-12-18T13:20:00+24:00", "2026-12-18T13:20:00+23:60", "1969-12-31T23:59:59Z",
    "2026-12-18T13:20:00.Z", "2026-12-18T13:20:00.0123456789Z", "2026-12-18T13:20:00Zx", "2026-12-18 13:20:00Z",
    "2026-00-18T13:20:00Z", "2026-13-18T13:20:00Z", "2026-12-00T13:20:00Z", "2026-12-18T13:20:00+0100",
    "2026-12-18T13:20:00+01", "2026-12-18T13:20:00+1:00", "2026-12-18T13:20:00 Z", "+2026-12-18T13:20:00Z",
    "26-12-18T13:20:00Z", "2026-12-18T13:20Z", "2026-12-18T13:20:00,5Z", "2026-1218T13:20:00Z",
    "2026-12-18T13:20:00.5", "2026-12-18T13:20:00+01:00Z", "2026-12-18T13:20:00Z\n", "0000-01-01T00:00:00Z",
};

static int fail(const char *what, const uint8_t *d, size_t n) {
    fprintf(stderr, "time_fuzz_test: %s, for the string (%zu bytes): \"", what, n);
    for (size_t i = 0; i < n; i++)
        fprintf(stderr, d[i] >= 0x20 && d[i] < 0x7f && d[i] != '"' && d[i] != '\\' ? "%c" : "\\x%02x", d[i]);
    fputs("\"\n", stderr);
    return -1;
}

/* 0 if both readers agree on d and the instant is in range, -1 if not; *ok
 * whether they read a time, with its instant */
static int check(const uint8_t *d, size_t n, int *ok, long long *sec, long *ns) {
    long long vs = 0, cs = 0;
    long vn = 0, cn = 0;
    /* a copy of exactly n bytes, so a reader that looks past its end is caught */
    char *c = malloc(n ? n : 1);
    if (!c) return -1;
    memcpy(c, d, n);
    int va = vdp_time_parse(c, n, &vs, &vn);
    int ca = vdpc_time_parse(c, n, &cs, &cn);
    free(c);
    *ok = va;
    *sec = vs;
    *ns = vn;
    if (va != ca)
        return fail(va ? "the procedure reads a time, the checker does not" : "the checker reads a time, the procedure does not", d, n);
    if (!va) return 0;
    if (vs != cs || vn != cn) {
        char m[160];
        snprintf(m, sizeof m, "the readers read different instants, %lld.%09ld and %lld.%09ld", vs, vn, cs, cn);
        return fail(m, d, n);
    }
    if (vn < 0 || vn > 999999999) return fail("a fraction out of range", d, n);
    if (vs < -86340 || vs > 253402300799LL + 86340) return fail("an instant out of the years' range", d, n);
    return 0;
}

#ifdef TF_LIBFUZZER
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
    int ok;
    long long s;
    long ns;
    if (n <= 64 && check(d, n, &ok, &s, &ns) < 0) abort();
    return 0;
}
#else

static uint32_t rnd(uint64_t *s) {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    return (uint32_t)(*s >> 11);
}

/* a number of w digits, mostly in [lo, hi], now and then any */
static void digits(uint64_t *s, char *out, int w, int lo, int hi) {
    int v = rnd(s) % 8 ? lo + (int)(rnd(s) % (uint32_t)(hi - lo + 1)) : (int)(rnd(s) % 10000);
    for (int k = w - 1; k >= 0; k--, v /= 10) out[k] = (char)('0' + v % 10);
}

/* a near-time: each field near its edges, a fraction of 0 to 10 digits, a
 * zone of Z or an offset near its edges, now and then a wrong separator or
 * case; then 0 to 3 byte mutations */
static size_t gen(uint64_t *s, char *b) {
    static const int years[] = { 1969, 1970, 1971, 1999, 2000, 2024, 2026, 2100, 2400, 9998, 9999 };
    char *p = b;
    if (rnd(s) % 3) {
        int y = years[rnd(s) % (sizeof years / sizeof years[0])];
        for (int k = 3; k >= 0; k--, y /= 10) p[k] = (char)('0' + y % 10);
    } else
        digits(s, p, 4, 0, 9999);
    p += 4;
    *p++ = rnd(s) % 40 ? '-' : '/';
    digits(s, p, 2, 0, 13), p += 2;
    *p++ = '-';
    digits(s, p, 2, 0, 32), p += 2;
    *p++ = "TTTTTTTTTTTTTTtx "[rnd(s) % 17];
    digits(s, p, 2, 0, 25), p += 2;
    *p++ = ':';
    digits(s, p, 2, 0, 60), p += 2;
    *p++ = rnd(s) % 40 ? ':' : '.';
    digits(s, p, 2, 0, 61), p += 2;
    if (rnd(s) % 3 == 0) {
        *p++ = '.';
        int nd = (int)(rnd(s) % 11);
        for (int k = 0; k < nd; k++) *p++ = (char)('0' + rnd(s) % 10);
    }
    uint32_t z = rnd(s) % 10;
    if (z < 4) *p++ = 'Z';
    else if (z == 4) *p++ = 'z';
    else if (z < 9) {
        *p++ = rnd(s) % 2 ? '+' : '-';
        digits(s, p, 2, 0, 24), p += 2;
        *p++ = rnd(s) % 30 ? ':' : '-';
        digits(s, p, 2, 0, 60), p += 2;
    }
    size_t n = (size_t)(p - b);
    static const char bytes[] = "0123456789-:T Z.+tz\n";
    for (int m = (int)(rnd(s) % 4) - 1; m > 0; m--) {
        size_t at = rnd(s) % (n + 1);
        uint32_t how = rnd(s) % 4;
        char c = rnd(s) % 8 ? bytes[rnd(s) % (sizeof bytes - 1)] : (char)(rnd(s) & 0xff);
        if (how == 0 && at < n) {                                  /* delete a byte */
            memmove(b + at, b + at + 1, n - at - 1);
            n--;
        } else if (how == 1 && at < n)                             /* replace one */
            b[at] = c;
        else if (how == 2)                                         /* cut the end */
            n = at;
        else {                                                     /* insert one */
            memmove(b + at + 1, b + at, n - at);
            b[at] = c;
            n++;
        }
    }
    return n;
}

static int run(long iters, int emit) {
    uint64_t seed = 0x9e3779b97f4a7c15ULL;
    long read = 0, errors = 0;
    int ok;
    long long sec;
    long ns;
    for (size_t i = 0; i < sizeof GOOD / sizeof GOOD[0]; i++) {
        const char *g = GOOD[i].s;
        if (check((const uint8_t *)g, strlen(g), &ok, &sec, &ns) < 0) errors++;
        else if (!ok || sec != GOOD[i].sec || ns != GOOD[i].ns) {
            fprintf(stderr, "time_fuzz_test: %s is not read as %lld.%09ld\n", g, GOOD[i].sec, GOOD[i].ns);
            errors++;
        }
    }
    for (size_t i = 0; i < sizeof BAD / sizeof BAD[0]; i++) {
        if (check((const uint8_t *)BAD[i], strlen(BAD[i]), &ok, &sec, &ns) < 0) errors++;
        else if (ok) {
            fprintf(stderr, "time_fuzz_test: \"%s\" is read as a time\n", BAD[i]);
            errors++;
        }
    }
    if (errors) return 1;
    char b[96];
    for (long it = 0; it < iters && errors < 5; it++) {
        size_t n = gen(&seed, b);
        if (check((const uint8_t *)b, n, &ok, &sec, &ns) < 0) {
            errors++;
            continue;
        }
        read += ok;
        if (emit) {
            for (size_t k = 0; k < n; k++) printf("%02x", (unsigned char)b[k]);
            if (!n) putchar('.');
            if (ok) printf("\t%lld\t%ld\n", sec, ns);
            else fputs("\t-\n", stdout);
        }
    }
    fprintf(stderr, "time_fuzz_test: %ld strings, %ld read as times by both readers, %ld disagreements\n",
            iters, read, errors);
    return errors ? 1 : 0;
}

int main(int argc, char **argv) {
    if (argc != 3 || (strcmp(argv[1], "fuzz") != 0 && strcmp(argv[1], "emit") != 0)) {
        fprintf(stderr, "usage: time_fuzz_test fuzz|emit N\n");
        return 2;
    }
    return run(atol(argv[2]), !strcmp(argv[1], "emit"));
}
#endif
