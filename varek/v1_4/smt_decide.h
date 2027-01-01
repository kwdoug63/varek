// SPDX-License-Identifier: MIT
// smt_decide.h — VAREK SMT decision procedure for the Warden (v1.14; the v1.10
// verification program: v1.13 added the flag fragment, v1.14 the bounded
// string fragment).
//
// A policy is compiled into a quantifier-free formula over two variables per
// action:
//
//   s : a bounded string (the canonical path, "host:port", or exec path),
//       length 0..VDP_STR_MAX over bytes 1..255;
//   f : a 32-bit bitvector (the open flags; the kernel's `int flags`, so the
//       width is ABI-faithful: openat() ignores the upper 32 bits of the
//       register, and so does this model).
//
// Each rule r_i is  verb_i  S_i(s) AND B_i(f)  where
//
//   S_i is one string atom:
//        prefix(c, s) | s == c | host(c, s)                         (v1.13)
//        suffix(c, s) | contains(c, s) | s in glob(c)               (v1.14)
//        host(c, s) := s == c  OR  (portless(c) AND prefix(c ++ ":", s))
//          portless(c): c names an address or (v1.24) a host name without a
//          port; decided once at load (see vdp_policy_load).
//        glob(c) is the regular language of a path glob (see the grammar
//        below): literal bytes, ?, [...] classes, * (no '/'), ** (any bytes)
//        and the unit /**/ (zero or more whole path segments).
//   B_i is one bitvector atom:  (f & m_i) == v_i   (m_i == 0 means true)
//
// Rules of one action kind are ordered; the first rule whose formula holds
// decides (first match wins). The verdict is
//
//   SATISFIED    the first rule that holds is an allow rule
//   UNSATISFIED  the first rule that holds is a deny rule
//   UNKNOWN      no rule holds, or the action lies outside the fragment
//
// and UNKNOWN is suppressed to DENY by the caller (symmetric suppression).
//
// Fragment boundary (soundness obligations). An action outside the fragment
// is UNKNOWN, never a guessed SATISFIED:
//
//   - length guard: a string longer than VDP_STR_MAX is UNKNOWN (the caller
//     also refuses to truncate; see xproc_read_str);
//   - conservative mask: a flags value with any bit outside the ABI-defined
//     open(2) flag set (VDP_KNOWN_OFLAGS) is UNKNOWN, whatever the rules say;
//   - access mode 3 (O_WRONLY|O_RDWR, the kernel's "ioctl-only" mode, which
//     still honours O_TRUNC and O_CREAT) matches none of access=ro|wo|rw and
//     is UNKNOWN;
//   - bounded enumeration: a non-ground query whose relevant flag bits
//     exceed VDP_MAX_ENUM_BITS returns UNKNOWN rather than an unproved answer.
//
// Two query forms use the same procedure:
//
//   vdp_decide()          a concrete action (s and, for paths, f given). The
//                         satisfiability check of  policy AND s = v AND f = w
//                         reduces to evaluating the formula.
//   vdp_decide()          with has_flags == false: f is symbolic. SATISFIED
//                         only if EVERY admissible f is SATISFIED, UNSATISFIED
//                         only if every f is UNSATISFIED, else UNKNOWN. Used by
//                         the --plan gate, whose file_open actions carry no
//                         flags.
//   vdp_rule_reachable()  is there ANY (s, f) for which rule i is the first
//                         rule that holds? Decided exactly over the abstract
//                         domain (any byte string up to the bound, any in-
//                         fragment flags value). For prefix / exact / host
//                         atoms, by a finite witness set over the constants'
//                         trie; once a kind has a suffix, contains or glob
//                         rule, by a breadth-first search of the product of
//                         the rules' automata (shortest witness first, so the
//                         length bound is exact). Both use a bounded bitvector
//                         enumeration for the flags; past the enumeration or
//                         state budget the answer is UNKNOWN. Over the actions
//                         that really occur it errs toward REACHABLE (the safe
//                         direction for a warning). Used at policy load to
//                         report rules that can never fire.
//
// What a flag clause constrains. A clause constrains the flags the agent passes
// to openat(), checked when the Warden opens the object. That is sound for
// readonly: the access mode, O_TRUNC and O_CREAT take effect at open and cannot
// be changed afterwards. It is NOT a persistent property for bits fcntl(F_SETFL)
// can change later (O_APPEND, O_NONBLOCK, O_ASYNC, O_DIRECT, O_NOATIME) or bits
// the kernel adjusts (O_LARGEFILE is forced on 64-bit; the __O_SYNC bit alone
// gains O_DSYNC). vdp_rule_advisory() reports such clauses.
//
// Every answer this procedure gives is cross-checked against an SMT solver by
// tools/smt_crosscheck.py (differential, zero-disagreement gate).

#ifndef VAREK_SMT_DECIDE_H
#define VAREK_SMT_DECIDE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VDP_STR_MAX        4095     /* bound on s, bytes (PATH_LIMIT - 1) */
#define VDP_HOOK_AUD_MAX  255    /* v1.56 step 1: a `hook copilot` line's audience= (step 2: as warden-secrets holds one) */
#define VDP_HOOK_LIST_MAX 4127   /* v1.56 step 1: its environments= or agents=, 32 IDs of 128 and their commas */
#define VDP_HOOK_HEADER_MAX 64  /* v1.57 step 1: a `hook chatgpt` line's user-header= */
#define VDP_HOOK_GW_MAX   320   /* v1.60 step 1: a `hook agent-gateway` line's gateway= */
#define VDP_HOOK_ROUTE_MAX (VDP_HOOK_AUD_MAX + 1 + 253 + 6 + VDP_STR_MAX)  /* v1.57 step 1: base, '/', host[:port], path */
#define VDP_MAX_RULES      512      /* v1.31: 256 until 1.31 (room for confined subjects' own rules) */
#define VDP_MAX_ENUM_BITS  16       /* bounded bitvector enumeration */
#define VDP_GLOB_MAX_WILD  32       // wildcards per glob (* ** ? [...] and the /**/ unit)
#define VDP_GLOB_MAX_TOTAL 4096     // glob tokens per policy: bounds the work per decision (v1.16: was 65536)

/* The x86_64 open(2) flag bits (uapi asm-generic/fcntl.h). Anything outside
 * this set is outside the fragment. */
#define VDP_KNOWN_OFLAGS   0x007fffc3u  /* checked against <fcntl.h> in smt_decide.c */

typedef enum { VDP_KIND_PATH = 0, VDP_KIND_HOST = 1, VDP_KIND_EXEC = 2,
               VDP_KIND_REQUEST = 3 /* v1.26.1 */, VDP_KIND_MCP = 4 /* v1.31 */ } vdp_kind_t;
/* v1.42 (docs/security/v1.42-step-up-defer.md): VDP_STEP_UP, a rule whose
 * calls a person must approve. Decided alone it refuses (UNSATISFIED, like
 * VDP_DENY); a call it decides is allowed only by a grant under it
 * (vdp_decide_grant). */
/* v1.42 step 5: VDP_DEFER, a conditional allow: `defer ... until=FILE`.
 * Decided alone it refuses (UNSATISFIED); the Warden allows a call it
 * decides while its marker passes, and defers (holds) it otherwise. With
 * `escalate`, a grant under it may allow the call, as under a step_up rule. */
typedef enum { VDP_ALLOW = 0, VDP_DENY = 1, VDP_STEP_UP = 2, VDP_DEFER = 3 } vdp_verb_t;
typedef enum {
    VDP_STR_PREFIX = 0, VDP_STR_EQ = 1, VDP_STR_HOST = 2,          /* v1.13 */
    VDP_STR_SUFFIX = 3, VDP_STR_CONTAINS = 4, VDP_STR_GLOB = 5,    /* v1.14 */
} vdp_str_op_t;

struct vdp_prog;    /* a compiled glob (smt_decide.c) */

typedef enum {
    VDP_UNKNOWN = 0,
    VDP_SATISFIED = 1,
    VDP_UNSATISFIED = 2,
} vdp_verdict_t;

typedef enum {
    VDP_REACH_UNKNOWN = 0,
    VDP_REACHABLE = 1,
    VDP_DEAD = 2,
} vdp_reach_t;

typedef struct {
    vdp_str_op_t      op;
    size_t            len;
    char              c[VDP_STR_MAX + 1];  /* the constant; for glob, the pattern */
    struct vdp_prog  *prog;                /* glob only: compiled at load */
    bool              portless;            /* host only: no port, so every port matches */
    bool              name;                /* host only (v1.24): a host name rule */
    bool              wild;                /* host only (v1.25): a wildcard *.suffix rule, held as a glob */
    /* request only (v1.26.1 review): a rule whose URL has no query (no '?').
     * VDP_Q_ALLOW: it holds on no object with a '?' (it allows no query);
     * VDP_Q_DENY: it holds when its glob matches the object up to its first
     * '?' (it denies its paths with any query). 0: the glob alone decides. */
    uint8_t           qmode;
} vdp_str_atom_t;
enum { VDP_Q_ALLOW = 1, VDP_Q_DENY = 2 };

typedef struct {
    uint32_t mask;      /* 0 = no constraint */
    uint32_t value;     /* value & ~mask == 0 */
    bool     neg;       /* v1.46 step 5: holds where (f & mask) == value does not (`write`) */
} vdp_bv_atom_t;

enum { VDP_SU_GRANT = 0, VDP_SU_HOLD = 1 };          /* su_mode */
enum { VDP_SCOPE_THREAD = 0, VDP_SCOPE_RUN = 1 };    /* su_scope */
#define VDP_SU_TIMEOUT_DEFAULT 300                   /* seconds */
#define VDP_SU_TIMEOUT_MAX     3600
#define VDP_MAX_COUNT_MAX      1000000  /* v1.51 step 1: max_count=N's N, a grant's own count range */
#define VDP_SU_NOTIFY_MAX      512                   /* notify= URL, bytes */
#define VDP_DF_UNTIL_MAX       255                   /* until= path, bytes (v1.42 step 5) */
#define VDP_IDP_GROUP_MAX      128                   /* approvers=idp:GROUP, bytes (v1.47 step 1) */

/* v1.42 step 6: an approver's pinned key (`approver key=HEX group=G [name=N]`) */
#define VDP_MAX_APPROVERS     16
#define VDP_APPROVER_KEY_HEX  194          /* the uncompressed P-384 point 04||X||Y, as hex */
typedef struct {
    char key[VDP_APPROVER_KEY_HEX + 1];
    char group[33];
    char name[33];
    int  line;
} vdp_approver_t;

typedef struct {
    vdp_verb_t     verb;
    vdp_kind_t     kind;
    vdp_str_atom_t s;
    vdp_bv_atom_t  b;
    int            line;   /* policy file line, for diagnostics and records */
    /* v1.25 (section 4): a wildcard allow rule's budgets, `names=N` (distinct
     * new names per run) and `rate=N` (distinct new names per minute); 0 when
     * the rule does not set them (the Warden's defaults apply). They bound the
     * Warden's stub resolver and do not take part in any decision. */
    uint32_t       names, rate;
    /* v1.26.1: a request rule's `max_body=N` (bytes; 0: none), and the host
     * and port its URL names (for the load-time checks; the rule is decided
     * by its glob alone). req_wild: req_host is the suffix of *.<suffix>. */
    uint32_t       max_body;
    char           req_host[254];
    bool           req_wild;
    unsigned       req_port;
    /* v1.28 (docs/security/v1.28-credential-release.md): an allow request
     * rule's `credential=NAME header=HEADER[:SCHEME]`: the credential the
     * request may carry (1 + its index in vdp_policy_t.creds; 0: none), the
     * header it goes in and the scheme word before it ("" : the whole value).
     * Not part of any decision. */
    int            cred;
    char           cred_hdr[65];
    char           cred_scheme[33];
    /* v1.28.1 (docs/security/v1.28.1-delegation-chain.md): an allow exec
     * rule's `subagent=NAME` ("" : none); the program it admits is a
     * sub-agent. Not part of any decision. */
    char           subagent[33];
    /* v1.31 (docs/security/v1.31-standards.md, section 2): the subject whose
     * calls the rule decides: 0, the agent (and every sub-agent that is not
     * confined); k > 0, the confined subject vdp_policy_t.subjects[k - 1]
     * (`for=NAME`). A call is decided by its subject's rules only. */
    int            subj;
    /* v1.31: this allow exec rule launches a confined subject: an `mcp server`
     * line (mcp_server), or `subagent=NAME confined`. confined_subj is the
     * subject it starts (1 + its index), 0 if none. sha256: the launch file's
     * pin (`mcp server ... sha256=HEX`, lowercase hex), "" if none. */
    int            confined_subj;
    bool           mcp_server;
    char           sha256[65];
    /* v1.42: a step_up rule's options (not part of any decision):
     * `mode=grant|hold` (su_mode; default grant), `approvers=GROUP` (a Unix
     * group, "" : any user but root alone), `timeout=N` (seconds, 1 to
     * VDP_SU_TIMEOUT_MAX; 0: the default, VDP_SU_TIMEOUT_DEFAULT),
     * `scope=thread|run` (su_scope; default thread) and `notify=URL` (an
     * https:// webhook, "" : none). */
    uint8_t        su_mode;
    uint8_t        su_scope;
    uint32_t       su_timeout;
    char           su_approvers[33];
    /* v1.47 step 1 (docs/security/v1.47-approver-identity.md, D2):
     * `approvers=` may also name an identity provider's group, `idp:GROUP`
     * (at most one, beside at most one Unix group: `approvers=ops,idp:G`),
     * after `require warden 1.47` and with a `trust approver-issuer` line.
     * "" : none. Not part of any decision. */
    char           su_idp[VDP_IDP_GROUP_MAX + 1];
    char           su_notify[VDP_SU_NOTIFY_MAX + 1];
    /* v1.42 step 5: a defer rule's `until=FILE` (its marker, an absolute
     * path) and `escalate`; its approvers=, timeout= and scope= are the su_
     * fields (scope default run; su_mode is hold: a deferral is held). Not
     * part of any decision. */
    bool           su_escalate;
    /* v1.51 step 1 (docs/security/v1.51-grant-count.md, D1): a grantable
     * line's cap on its grants: `max_count=N` (su_max_count N, 1 to
     * VDP_MAX_COUNT_MAX) or `single_use` (su_single_use, and su_max_count 1);
     * 0 and false: no cap. Not part of any decision. */
    uint32_t       su_max_count;
    bool           su_single_use;
    char           df_until[VDP_DF_UNTIL_MAX + 1];
    /* v1.46 step 1 (docs/security/v1.46-data-flow.md): the run's labels, as
     * bits of the policy's label table. lbl_gain: `label=NAME[,NAME...]`, the
     * labels an allowed call confers (allow path, request and mcp rules
     * only); lbl_need: `holding=NAME[,NAME...]`, the rule takes part only
     * while one of them is held. 0: none. */
    uint64_t       lbl_gain;
    uint64_t       lbl_need;
    /* v1.48 step 1 (docs/security/v1.48-mcp-arguments.md): an mcp tools/call
     * rule's arguments (`arg POINTER MATCHER`, `only`, `record-args=hash`),
     * NULL when it names none. Owned by the policy (vdp_policy_free). */
    struct vdp_args *args;
} vdp_rule_t;

/* v1.48 step 1 (docs/security/v1.48-mcp-arguments.md, D2 to D5, D7): an mcp
 * rule's argument matchers. A pointer is RFC 6901's: '/' then 1 to
 * VDP_ARG_DEPTH tokens, each 1 or more bytes of 0x21 to 0x7e ('~' only as ~0
 * or ~1; no token "-"), at most VDP_ARG_PTR bytes in all, held as written.
 * A literal is a JSON scalar: a string (its decoded bytes 0x20 to 0x7e: an
 * ASCII string is its own NFC), a number, true, false or null, held in its
 * canonical form (vdp_mcp_json_canon). */
#define VDP_ARG_MAX     8          /* arg matchers a rule (D2) */
#define VDP_ARG_DEPTH   8          /* a pointer's tokens (D2) */
#define VDP_ARG_PTR     256        /* a pointer's bytes */
#define VDP_ARG_NIN     16         /* values in an `in` list */
#define VDP_ARG_VAL     128        /* a literal's canonical bytes */
#define VDP_ARG_INT_MAX 9007199254740991LL   /* 2^53 - 1: an integer below 2^53 is exact in a double,
                                             * and 2^53 + 1 as written is not read as 2^53 */
typedef enum {
    VDP_ARG_EQ = 1,      /* =LITERAL */
    VDP_ARG_IN,          /* in [LITERAL,...] */
    VDP_ARG_RANGE,       /* range LO..HI: an integer, LO <= v <= HI */
    VDP_ARG_PREFIX,      /* prefix "s": a string starting with s */
    VDP_ARG_GLOB,        /* glob "p": a string the glob matches (path globs: '*' not over '/') */
    VDP_ARG_ABSENT,      /* absent */
    VDP_ARG_DROP,        /* drop: MODIFY, the member removed (D5; allow rules only) */
    VDP_ARG_SET,         /* set LITERAL: MODIFY, the member set to it (D5; allow rules only) */
    VDP_ARG_BIND,        /* v1.53 (docs/security/v1.53-bind.md, D1): bind: holds on every value and on
                          * absence, and names the pointer so an approval binds it (step_up, defer) */
    VDP_ARG_CMP,         /* v1.54 (docs/security/v1.54-arg-compare.md, D1, D2): OP POINTER, comparing
                          * with a second argument (cop, ptr2) */
    VDP_ARG_TIME,        /* v1.54 (D3, D4): before T, after T, within T1..T2: an RFC 3339 time against
                          * the Warden's clock (@now), T = now+lo (within: now+lo..now+hi), seconds */
} vdp_arg_op_t;
/* v1.54 (D1): a comparison's operator; (D3) a time matcher's form */
enum { VDP_CMP_EQ = 1, VDP_CMP_NE, VDP_CMP_LT, VDP_CMP_LE, VDP_CMP_GT, VDP_CMP_GE };
enum { VDP_TIME_BEFORE = 1, VDP_TIME_AFTER, VDP_TIME_WITHIN };
#define VDP_TIME_OFF_MAX (3650LL * 86400)   /* D3: |N| at most 3,650 days */
typedef struct {
    vdp_arg_op_t      op;
    char              ptr[VDP_ARG_PTR + 1];
    int               nval;                              /* EQ, SET: 1; IN: 1 to VDP_ARG_NIN */
    char              val[VDP_ARG_NIN][VDP_ARG_VAL + 1];  /* canonical JSON; PREFIX, GLOB: the decoded string */
    long long         lo, hi;                            /* RANGE; TIME: the offsets from now, in seconds */
    struct vdp_prog  *prog;                              /* GLOB: compiled at load */
    int               cop;                               /* CMP: VDP_CMP_* */
    char              ptr2[VDP_ARG_PTR + 1];             /* CMP: the pointer compared with (read, not named) */
    int               tk;                                /* TIME: VDP_TIME_* */
} vdp_arg_t;
struct vdp_args {
    int        n;
    vdp_arg_t  a[VDP_ARG_MAX];
    bool       only;       /* D3: no top-level member beyond the first tokens the rule names */
    bool       hash;       /* D7: record-args=hash */
    bool       constrains; /* a matcher (not drop, set or bind) or `only`: the rule holds on some arguments only */
    bool       cmp;        /* v1.54: a comparison of two arguments (VDP_ARG_CMP) */
    bool       now;        /* v1.54: a time matcher (VDP_ARG_TIME): the call's object carries @now (D4) */
};
typedef struct vdp_args vdp_args_t;

/* v1.46 step 1: `label NAME [open]`, at most VDP_MAX_LABELS (D7: one machine
 * word). NAME is a lowercase letter, then up to 31 lowercase letters, digits
 * or '_'. A label is sticky (D4) unless `open`. */
#define VDP_MAX_LABELS 64
#define VDP_LABEL_OPT_MAX 4          /* names in one label= or holding= */
typedef struct {
    char name[33];
    bool open;
    int  line;
} vdp_label_t;

#define VDP_PROXY_MAX_PORTS 16
#define VDP_PROXY_MAX_PASS  64
#define VDP_MAX_GATEWAYS    16   /* v1.43: `mcp gateway` lines */
#define VDP_MAX_BODY_LIMIT  1073741824u   /* max_body= at most 1 GiB */

/* v1.28: `credential NAME from STORE:REF`, after `require warden 1.28`.
 * NAME is [a-z][a-z0-9_]{0,31}, each once, at most VDP_MAX_CREDS. STORE:REF
 * is one of
 *   file:PATH         an absolute path, no "." or ".." segment, no "//", not
 *                     ending in "/";
 *   vault:PATH#FIELD  one '#'; PATH not starting with '/'; FIELD of
 *                     [A-Za-z0-9_.-];
 *   aws-sm:ARN        starting "arn:" and holding ":secretsmanager:";
 * REF is 1 to 1024 bytes of 0x21 to 0x7e. A credential must be named before
 * a request rule uses it. The certificate checker and the cross-check oracle
 * read it the same way. Not part of any decision. */
#define VDP_MAX_CREDS 32
enum { VDP_CRED_FILE = 1, VDP_CRED_VAULT = 2, VDP_CRED_AWSSM = 3 };
typedef struct {
    char name[33];
    int  store;                 /* VDP_CRED_* */
    char ref[1025];             /* after "STORE:" */
    int  line;
    /* v1.31: `audience=URL [opaque]`: an MCP access token for the server at
     * URL, held in canonical form (vdp_mcp_url); "" : none */
    char audience[VDP_STR_MAX + 1];
    bool opaque;
} vdp_cred_t;

/* v1.28.1: the identities a run accepts, after `require warden 1.28`.
 *   trust issuer URL audience AUD [jwks URL]
 *       URL and the jwks URL begin "https://" and have a host; URL is at
 *       most 255 bytes, AUD 1 to 255, the jwks URL at most 1024, each of
 *       0x21 to 0x7e. Each issuer once, at most VDP_MAX_ISSUERS.
 *   trust spiffe DOMAIN bundle PATH
 *       DOMAIN is 1 to 255 bytes of [a-z0-9._-], starting with a letter or
 *       digit; PATH is an absolute path as a file credential's. Each
 *       domain once, at most VDP_MAX_SPIFFE.
 *   require on-behalf-of
 *       a run without a verified user token refuses to start (once).
 * The certificate checker and the cross-check oracle read them the same
 * way. None is part of any decision. */
#define VDP_MAX_ISSUERS 8
#define VDP_MAX_SPIFFE  8
typedef struct {
    char iss[256];
    char aud[256];
    char jwks[1025];            /* "" : the issuer's discovery document */
    int  line;
} vdp_issuer_t;

/* v1.47 step 1 (docs/security/v1.47-approver-identity.md, D2): the issuers
 * whose ID tokens may approve, after `require warden 1.47`:
 *   trust approver-issuer URL audience AUD [jwks URL] [groups=CLAIM]
 *       URL, AUD and the jwks URL as `trust issuer`'s; CLAIM, the claim
 *       holding the user's groups ("groups" when not given), 1 to 128 bytes
 *       of 0x21 to 0x7e. Each issuer once, at most VDP_MAX_APV_ISSUERS. An
 *       issuer and audience both trusted for user tokens (`trust issuer`)
 *       are refused, so a user's token can never approve.
 * Not part of any decision. */
#define VDP_MAX_APV_ISSUERS 4
typedef struct {
    char iss[256];
    char aud[256];
    char jwks[1025];            /* "" : the issuer's discovery document */
    char groups[VDP_IDP_GROUP_MAX + 1];   /* the groups claim's name */
    int  line;
} vdp_apv_issuer_t;
typedef struct {
    char domain[256];
    char bundle[1025];
    int  line;
} vdp_spiffe_t;

/* v1.31: `trust mcp-resource URL [audience AUD]`: an issuer of the run's user
 * token found through the protected resource metadata of the MCP server at
 * URL (an https URL in canonical form, at most 255 bytes as written); AUD the
 * audience its tokens must carry ("" : URL itself). Each URL once, at most
 * VDP_MAX_MCPRES. Not part of any decision. */
#define VDP_MAX_MCPRES 8
typedef struct {
    char url[256];              /* as written */
    char aud[256];
    int  line;
} vdp_mcpres_t;

/* v1.31: a confined subject, declared by `mcp server NAME exec PATH` or by an
 * allow exec rule with `subagent=NAME confined`. Its calls are decided by the
 * rules marked `for=NAME` only. At most VDP_MAX_SUBJECTS. */
#define VDP_MAX_SUBJECTS 32
typedef struct {
    char name[33];
    int  rule;                  /* the rule that launches it */
    bool mcp;                   /* declared by `mcp server` */
    int  line;
} vdp_subject_t;

typedef struct {
    vdp_rule_t rules[VDP_MAX_RULES];
    size_t     n;
    /* v1.26: `proxy on` (the egress proxy, SNI mode) and `proxy ports P...`
     * (0 ports: the default, 80 and 443). Not part of any decision. */
    bool       proxy;
    unsigned   proxy_ports[VDP_PROXY_MAX_PORTS];
    size_t     proxy_nports;
    /* v1.26 section 5: `proxy upstream http://HOST:PORT`, the customer's proxy
     * the Warden's proxy forwards to after deciding (port 0: none). HOST is a
     * host name (lowercase) or an IPv4 address. */
    char       proxy_up_host[254];
    unsigned   proxy_up_port;
    /* v1.26.1: `proxy inspect` (inspecting mode; proxy is then true too) and
     * `proxy passthrough host NAME`, the hosts kept in SNI mode. */
    bool       proxy_inspect;
    char       proxy_pass[VDP_PROXY_MAX_PASS][254];
    size_t     proxy_npass;
    /* v1.43 (docs/security/v1.43-palantir-ontology-mcp.md, D3): `mcp gateway
     * URL`. The agent reaches the MCP server at URL (https) as plain HTTP on
     * port 80 of URL's host, over the socket the Warden hands it; the proxy
     * reads and decides each call as inspecting mode does, against URL, and
     * speaks TLS to URL's host and port itself (verified against the host's
     * trust bundle). No certificate is minted and the agent trusts no CA.
     * gw_url: canonical (vdp_mcp_url); gw_host, gw_port: what it names. A
     * gateway host is reached on its port only through its gateway. Not part
     * of any decision. */
    char       gw_url[VDP_MAX_GATEWAYS][VDP_STR_MAX + 1];
    char       gw_host[VDP_MAX_GATEWAYS][254];
    unsigned   gw_port[VDP_MAX_GATEWAYS];
    int        gw_line[VDP_MAX_GATEWAYS];
    size_t     ngw;
    /* v1.27 (docs/security/v1.27-program-launches.md): `require warden 1.27`
     * (or later) was given, so launches after the first are decided by the
     * exec rules. Without it every later launch is refused, as in v1.26,
     * whatever the exec rules say. Not part of any decision. */
    bool       launches;
    /* v1.29 (docs/security/v1.29-varek-run.md, section 1): `require warden
     * 1.29` (or later) was given, so the Warden opens each file it hands the
     * agent with the agent's own user, group and supplementary groups. Not
     * part of any decision. */
    bool       open_as_agent;
    /* v1.28: the credentials the policy names, in order */
    vdp_cred_t creds[VDP_MAX_CREDS];
    size_t     ncreds;
    /* v1.28.1: the trusted issuers and SPIFFE trust domains, in order, and
     * `require on-behalf-of` */
    vdp_issuer_t issuers[VDP_MAX_ISSUERS];
    size_t       nissuers;
    vdp_spiffe_t spiffe[VDP_MAX_SPIFFE];
    size_t       nspiffe;
    bool         require_obo;
    /* v1.35 step 4 (D7): `require plan`, after `require warden 1.35`: a run
     * without a plan, or not held to it, refuses to start. Not part of any
     * decision. */
    bool         require_plan;
    /* v1.42: `max_held N` (calls held at once in a run; default
     * VDP_MAX_HELD_DEFAULT) and `max_pending N` (proposed grants awaiting an
     * answer; default VDP_MAX_PENDING_DEFAULT), each 1 to VDP_MAX_HELD_LIMIT.
     * 0: not given. Not part of any decision. */
    uint32_t     max_held;
    uint32_t     max_pending;
    /* v1.42 step 5: `on unknown defer escalate [timeout=N] [scope=thread|run]
     * [approvers=GROUP]` (unk_line its line; 0: `on unknown deny`, the
     * default): a call no rule holds is held as a STEP_UP after every rule
     * of the policy (a grant's `step_up line` may name this line). Not part
     * of any decision. */
    int          unk_line;
    uint32_t     unk_timeout;
    uint8_t      unk_scope;
    char         unk_approvers[33];
    char         unk_idp[VDP_IDP_GROUP_MAX + 1];  /* v1.47 step 1: approvers=idp:GROUP */
    uint32_t     unk_max_count;                    /* v1.51 step 1: max_count= (0: none; 1 with single_use) */
    bool         unk_single_use;                   /* v1.51 step 1: single_use */
    /* v1.42 step 5b: `on outside_plan defer [timeout=N] [scope=thread|run]
     * [approvers=GROUP]` (op_line its line; 0: `on outside_plan deny`, the
     * default): under --hold-to-plan, a call the policy allows but no plan
     * step covers is held until a plan extension covers it. Not part of any
     * decision. */
    int          op_line;
    uint32_t     op_timeout;
    uint8_t      op_scope;
    char         op_approvers[33];
    char         op_idp[VDP_IDP_GROUP_MAX + 1];   /* v1.47 step 1: approvers=idp:GROUP */
    /* v1.42 step 6: `approver key=HEX group=GROUP [name=NAME]`: an
     * approver's signing key, pinned by its value (the uncompressed P-384
     * point, as varek_keygen writes KEY.pub), so the policy's digest covers
     * it. Standing grants, plan approvals and signed runtime grants are
     * checked against these. Not part of any decision. */
    vdp_approver_t approvers[VDP_MAX_APPROVERS];
    size_t       napprovers;
    /* v1.47 step 1: `trust approver-issuer ...`, in order */
    vdp_apv_issuer_t apv_issuers[VDP_MAX_APV_ISSUERS];
    size_t       napv_issuers;
    /* v1.31: the confined subjects (subject k is subjects[k - 1]) and the
     * MCP resources trusted for the user's token */
    vdp_subject_t subjects[VDP_MAX_SUBJECTS];
    size_t        nsubjects;
    vdp_mcpres_t  mcpres[VDP_MAX_MCPRES];
    size_t        nmcpres;
    /* v1.46 step 1: the label table (label k is bit k) and the sticky ones,
     * those declared without `open` */
    vdp_label_t   labels[VDP_MAX_LABELS];
    size_t        nlabels;
    uint64_t      sticky;
    int           req_maj, req_min;  /* v1.53: the highest `require warden` (0.0: none), for lint's hints */
    /* v1.55 step 1 (docs/security/v1.55-claude-enterprise.md, D4, D11):
     * `hook claude tenant=UUID`, the one organization whose inference-hook
     * frames the policy decides (hook_line 0: none; such a policy is for a
     * run with an agent, and one with the line is for --decide-hooks) */
    char          hook_tenant[37];
    int           hook_line;
    /* v1.56 step 1 (docs/security/v1.56-copilot-studio.md, D4, D11): `hook
     * copilot tenant=UUID app=UUID audience=AUD [environments=LIST]
     * [agents=LIST]`, Copilot Studio's tool calls (hook_copilot; hook_tenant
     * and hook_line as above). The lists are kept as written, comma-separated
     * ("" : not given). */
    bool          hook_copilot;
    char          hook_app[37];
    char          hook_aud[VDP_HOOK_AUD_MAX + 1];
    char          hook_envs[VDP_HOOK_LIST_MAX + 1];
    char          hook_agents[VDP_HOOK_LIST_MAX + 1];
    /* v1.57 step 1 (docs/security/v1.57-chatgpt-enterprise.md, D3, D12):
     * `hook chatgpt issuer=URL base=URL [clients=LIST] [user-header=NAME]`,
     * ChatGPT's calls to the policy's gateways (hook_chatgpt; hook_line as
     * above): the identity provider whose users' tokens the Warden accepts,
     * VAREK's public base URL (each gateway's route is under it, and a
     * token's aud is its route's URL), the OAuth clients a token may name
     * ("" : any) and the header the verified user is sent to the upstream in
     * ("" : none). */
    bool          hook_chatgpt;
    char          hook_issuer[VDP_HOOK_AUD_MAX + 1];
    char          hook_base[VDP_HOOK_AUD_MAX + 1];
    char          hook_clients[VDP_HOOK_LIST_MAX + 1];
    char          hook_user_header[VDP_HOOK_HEADER_MAX + 1];
    /* v1.58 step 1 (docs/security/v1.58-gemini-enterprise.md, D3, D11):
     * `hook gemini issuer=URL base=URL [audience=AUD] clients=LIST
     * [user-header=NAME]`, Gemini's calls to the policy's gateways
     * (hook_gemini; hook_line, hook_issuer, hook_base, hook_clients and
     * hook_user_header as a chatgpt line's). hook_aud is what a token's aud
     * must be on every route ("" : the route's URL, as ChatGPT's). */
    bool          hook_gemini;
    /* v1.60 step 1 (docs/security/v1.60-agent-gateway.md, D4, D13): `hook
     * agent-gateway gateway=projects/P/locations/L/agentGateways/N`, the
     * calls that one Google-managed Agent Gateway asks VAREK about, to the
     * policy's `mcp gateway` servers (hook_agw; hook_line as above). */
    bool          hook_agw;
    char          hook_gateway[VDP_HOOK_GW_MAX + 1];
} vdp_policy_t;

/* v1.58 step 1 (D2): is the policy's `hook` line one whose calls the Warden
 * forwards to its gateways (chatgpt or gemini)? */
static inline bool vdp_hook_forwards(const vdp_policy_t *p) { return p->hook_chatgpt || p->hook_gemini; }

/* v1.60 step 1: is it one whose calls are to the policy's `mcp gateway`
 * servers, with no agent and no proxy of the policy's: those, or Agent
 * Gateway's, which are decided and not forwarded? */
static inline bool vdp_hook_gateways(const vdp_policy_t *p) { return vdp_hook_forwards(p) || p->hook_agw; }

#define VDP_MAX_HELD_DEFAULT    8
#define VDP_MAX_PENDING_DEFAULT 16
#define VDP_MAX_HELD_LIMIT      1024

/* Why a verdict was reached (for records). */
typedef enum {
    VDP_WHY_RULE = 0,          /* a rule decided; see *rule_index */
    VDP_WHY_NO_RULE,           /* no rule holds -> UNKNOWN */
    VDP_WHY_LENGTH_GUARD,      /* string over VDP_STR_MAX -> UNKNOWN */
    VDP_WHY_UNKNOWN_FLAGS,     /* flag bits outside the ABI set -> UNKNOWN */
    VDP_WHY_SYMBOLIC_MIXED,    /* symbolic f: outcomes differ -> UNKNOWN */
    VDP_WHY_ENUM_BOUND,        /* too many relevant bits -> UNKNOWN */
    VDP_WHY_ACCESS_MODE_3,     /* O_ACCMODE == 3: outside the fragment -> UNKNOWN */
} vdp_why_t;

const char *vdp_verdict_name(vdp_verdict_t v);
const char *vdp_why_name(vdp_why_t w);
const char *vdp_kind_name(vdp_kind_t k);
const char *vdp_verb_name(vdp_verb_t v);   /* v1.42: allow, deny, step_up */

// Parse a policy file. Returns 0, or -1 with a message in err. Refuses (never
// silently drops) a policy with more than VDP_MAX_RULES rules, a line of more
// than 64 tokens, an empty constant, an unknown token, a malformed glob, glob
// patterns over VDP_GLOB_MAX_TOTAL tokens in all, or a contradictory flag
// clause. Release with vdp_policy_free().
//
// Line format:
//   <allow|deny> <path|host|exec> [matcher] <constant> [flag-clause...]
// matcher (v1.14; path and exec rules only):
//   exact      s == constant
//   prefix     s starts with constant    (the default for path)
//   suffix     s ends with constant
//   contains   constant occurs in s
//   glob       s matches the glob constant, anchored at both ends:
//                ?        one byte other than '/'
//                [...]    one byte from a set: a, a-z, [!...] or [^...] to
//                         negate; never matches '/' (a '/' inside is refused).
//                         A ']' first in the set and a '-' last are literal;
//                         \x inside a set is the byte x.
//                *        zero or more bytes, none of them '/'
//                **       zero or more bytes of any value
//                /**/     a '/', then zero or more whole segments each ending
//                         in '/' (so /a/**/b matches /a/b and /a/x/y/b); only
//                         with an unescaped '/' before the ** (\/**/ is a
//                         '/' then ** then '/')
//                \x       the byte x literally
//              at most VDP_GLOB_MAX_WILD wildcards; *** is refused.
// Without a matcher, path is prefix, exec is exact, and host is host[:port] (a
// bare host matches any port). A matcher keyword is read as a matcher only
// when a constant follows it that is not itself a flag clause, so every v1.13
// policy keeps its meaning (write `prefix glob` for a constant named glob).
// After `require warden 1.14` (or later) a matcher keyword with no constant
// after it is an error, not a prefix rule for the word. Tokens are separated
// by ASCII whitespace and a token starting with '#' starts a comment, so a
// constant can contain neither whitespace nor a leading '#'.
// flag-clause (path rules only):
//   readonly                              (access=ro -O_CREAT -O_TRUNC)
//   write                                 v1.46 step 5 (after `require warden
//                                          1.46`): an open readonly refuses:
//                                          access=wo, access=rw, or a read with
//                                          O_CREAT or O_TRUNC; alone on its rule
//   access=ro | access=wo | access=rw     (the O_ACCMODE bits only; note that
//                                          O_RDONLY|O_TRUNC truncates and
//                                          O_RDONLY|O_CREAT creates on Linux)
//   +O_NAME                               (bit must be set)
//   -O_NAME                               (bit must be clear)
// A constant (glob patterns included) may not contain control bytes
// (0x00-0x1f, 0x7f).
//
// Directive:
//   require warden <major>.<minor>
// refuses to load on an older procedure. Put it first in any policy that uses
// flag clauses: a v1.12 Warden fails to load it (unknown verb) instead of
// silently ignoring the clauses, which v1.12's parser did. A policy that uses
// matchers should say `require warden 1.14`; a v1.13 Warden refuses matcher
// lines in any case (it reads the constant as an unknown flag clause), and the
// directive makes the reason explicit.
// v1.24: a host rule names a host (`allow host api.example.com:443`) only
// after `require warden 1.24` (or later); a Warden before 1.24 then refuses
// the policy instead of loading name rules it cannot match. After the
// directive a host constant in name form that is not a valid name is refused
// (see vdp_host_name_form). Without it, such a constant keeps its v1.21
// meaning (an exact string no connect produces; a load-time note says so), and
// a `require warden 1.24` that follows such a rule is refused, so that one
// policy cannot hold host names under both meanings.
//
// v1.26.1, inspecting mode (docs/security/v1.26.1-inspecting-mode.md), after
// `require warden 1.26`:
//   proxy inspect                       the proxy in inspecting mode (not with
//                                       `proxy on`); `proxy ports` and `proxy
//                                       upstream` apply to it as to `proxy on`
//   proxy passthrough host NAME         NAME (a host name, no port, no
//                                       wildcard) stays in SNI mode; at most
//                                       VDP_PROXY_MAX_PASS
//   <allow|deny> request METHOD URL [max_body=N]
// METHOD is `*` or 1 to 20 bytes A-Z. URL is
//   https:// or http://, then HOST[:PORT], then a path starting with '/'
// HOST is a host name or *.<suffix> (as in host rules; no addresses), PORT
// 1 to 65535 (default 443 or 80). The path (and query) is bytes 0x21-0x7e
// other than '\', ';' and '#'; '%' must start an escape %XX that encodes
// neither '/', '\' nor an unreserved byte (A-Z a-z 0-9 - . _ ~); before the first
// '?', no empty segment except a trailing one ('//' is refused) and no '.'
// or '..' segment. '*', '**' and '[...]' in the path are glob wildcards as
// above; '?' is the query's literal '?', never a wildcard, and a URL has at
// most one (v1.26.1 review: so has a request the proxy reads, so a rule's
// '?' meets only the request's, and its path wildcards only the path).
// A rule whose URL has no '?' (v1.26.1 review): an allow rule holds on no
// request with a query (not even an empty one, "PATH?"); a deny rule holds on
// a request whose path (the object up to its '?') its glob matches, whatever
// the query. So `deny request GET https://h/v1/secret` refuses
// /v1/secret?x=1 too, and `allow request GET https://h/v1/items/*/tag` does
// not allow /v1/items/42?/tag. The rule is held
// as a glob over the request object "METHOD scheme://host:port/path?query":
//   <METHOD or *> <scheme>://<host, or ?*.<suffix>>:<port><path, each ? as \?>
// max_body=N (allow rules only): N decimal (1 to 7 digits, no leading zero)
// with an optional k (x1024) or m (x1048576), at most VDP_MAX_BODY_LIMIT.
// It bounds the bytes of the body as sent: a chunked body's framing (chunk
// sizes and line ends) counts, so it passes the limit before its data alone
// would (review: stated, as the proxy counts and hashes what it sends).
// v1.27, decided program launches (docs/security/v1.27-program-launches.md):
//   require warden 1.27
// turns on the exec rules for launches after the first (the agent's own
// launch is allowed by being named). Without it, as in v1.26, every later
// launch is refused whatever the exec rules say. The rules themselves are
// unchanged: `<allow|deny> exec [matcher] CONSTANT`, exact by default.
//
// v1.31 (docs/security/v1.31-standards.md), each after `require warden 1.31`:
//   mcp server NAME exec PATH [sha256=HEX]
//       declares a confined subject NAME (a lowercase letter, then up to 31
//       lowercase letters, digits or '_'), and is the rule `allow exec PATH
//       subagent=NAME` at its place among the agent's rules. PATH is an
//       absolute path (at most 1024 bytes; no ".", "..", "//" or trailing
//       "/") whose basename is not a shell, an interpreter, the loader or a
//       launcher (npx, uvx, docker, env, ...: vdp_exec_is_interpreter and
//       exec_is_launcher). sha256= pins the file (64 lowercase hex digits).
//   <allow> exec ... subagent=NAME confined
//       declares a confined sub-agent. A name is confined everywhere or
//       nowhere: a confined name may not also be an unconfined subagent=, and
//       each confined subject is declared once (at most VDP_MAX_SUBJECTS).
//   for=NAME   on any rule (path, host, exec, request, mcp): the rule decides
//       the calls of the confined subject NAME, declared on an earlier line,
//       and no one else's. A rule without it decides the agent's (and every
//       unconfined sub-agent's). A subject's calls are decided by its own
//       rules only (vdp_decide_subj).
//   <allow|deny> mcp URL METHOD [NAME] [max_body=N] [credential=C [header=H[:S]]] [for=NAME]
//       URL as vdp_mcp_url (held in canonical form); METHOD 1 to 128 of
//       A-Z a-z 0-9 '_' '.' '/' '-', '*' a wildcard (a path glob: '*' does not
//       match '/', so `*` is no method with a '/', such as tools/call, and
//       `**` is every method; lint notes a method glob that matches none
//       with a '/'); NAME a glob as for path globs over the tool, prompt or
//       resource the call names, bytes 0x21 to 0x7e but '#' (v1.31 review:
//       no object has one there, so a NAME with one could never match) (a
//       NAME starting with "max_body=", "credential=", "header=" or "for=" is
//       written with a leading '\'). No NAME: any name, or none.
//       The rule is the glob  <canonical URL>#<METHOD>#<NAME or **>  over the
//       object vdp_mcp_object builds; neither a method nor a name the Warden
//       decides contains '#', so the two '#' split the object unambiguously.
//       max_body=, credential= and header= on allow rules only, as for
//       request rules; without header=, a credential goes in
//       Authorization: Bearer. credential= only on an https:// URL.
//   credential NAME from STORE:REF [audience=URL [opaque]]
//       audience=: the credential is an MCP access token for the server at
//       URL (https only); only an allow mcp rule for that URL may carry it,
//       in Authorization: Bearer (a request rule may not). opaque: it is not
//       a JWT (its audience cannot be read).
//   trust mcp-resource URL [audience AUD]   (vdp_mcpres_t)
//
// v1.35 (docs/security/v1.35-frameworks.md, D7), after `require warden 1.35`:
//   require plan
//       a run without a plan (`--plan`), or not held to it
//       (`--hold-to-plan`), refuses to start (once). Not part of any decision.
//
// v1.46 step 1 (docs/security/v1.46-data-flow.md), each after `require warden 1.46`:
//   label NAME [open]
//       declares a label of the run (D1), NAME a lowercase letter, then up to
//       31 lowercase letters, digits or '_', each once, at most 64 (D7). It is
//       sticky (D4) unless `open`, which makes it advisory.
//   label=NAME[,NAME...]   on an allow path, request or mcp rule (D2): a call
//       it allows confers the labels (the Warden's, from v1.46 step 2).
//   holding=NAME[,NAME...] on any rule (D3): the rule takes part only while
//       one of the labels is held (vdp_decide_lbl).
//       Each names 1 to 4 labels declared on an earlier line, each once, and
//       is given at most once a rule, anywhere after the rule's third token
//       (before a step_up or defer rule's own options, or after them).
//
// v1.48 step 1 (docs/security/v1.48-mcp-arguments.md), on an mcp rule whose
// METHOD is tools/call, after its NAME (or in place of it), each after
// `require warden 1.48` (before it, a NAME "arg" or "only" is a name):
//   arg POINTER MATCHER   (D2) at most VDP_ARG_MAX a rule, each pointer once;
//       POINTER as vdp_args_t says; MATCHER one of
//         =LITERAL            the member is present and equals LITERAL
//         in [LITERAL,...]    ... equals one of them (1 to 16, no spaces,
//                             each once in canonical form)
//         range LO..HI        ... is an integer from LO to HI (each
//                             -?(0|[1-9][0-9]*), below 2^53 in magnitude)
//         prefix "S"          ... is a string starting with S
//         glob "P"            ... is a string the path glob P matches
//         absent              the member is absent
//         drop | set LITERAL  MODIFY (D5), on allow rules only: no condition
//                             (the member is dropped or set from step 4)
//       A LITERAL is a JSON scalar: a string whose decoded bytes are 0x20 to
//       0x7e (so its own NFC; \u0020 for a space), a number (at most 64
//       bytes as written; an integer below 2^53 in magnitude), true, false or
//       null. S and P are JSON strings of the same bytes, 1 to VDP_ARG_VAL of
//       them decoded (P not empty). Literals are held canonical (D4).
//   only   (D3): every top-level member of the arguments is the first token
//       of one of the rule's pointers.
//   record-args=hash   (D7): the call's record holds its arguments' digest,
//       not their values (from step 3).
//   The rule holds on an object (D8) when its glob holds on the object's base
//   (the bytes before a third '#', v1.31's object) and, if it names
//   arguments, they hold on the object's arguments part (vdp_mcp_args_object):
//   each pointer it names has its segment and its matcher holds; with only,
//   each segment whose first token is none of its pointers' is absent, and
//   +N is +0. A malformed part holds nothing (a value not in canonical form,
//   segments out of order). On v1.31's object (no arguments part) a rule
//   whose matchers or only constrain holds on nothing. Such a rule's
//   reachability is not decided (UNKNOWN, "arguments"), and it shadows no
//   later rule. The Warden decides them (v1.48 step 3,
//   warden_pxdecide.inc.c), narrows an allowed call by its rule's drops and
//   sets (step 4: vdp_mcp_narrow; the proxy rewrites the body), and refuses
//   at load a rule whose drops and sets overlap. A grant's rule (step 5, D6)
//   may name matchers and only, never drop, set or record-args=, each
//   pointer one its step_up rule names or the first token of one (none under
//   the `on unknown` line); a step_up rule's proposal names the call's values
//   at its pointers (vdp_mcp_grant_args).
//
// Refused at the end of the file: request or mcp rules or passthrough hosts
// without `proxy inspect`; a request or mcp rule on a port that is not
// proxied; a request or mcp rule whose host is, or (a wildcard) covers, a
// passthrough host.
int vdp_policy_load(const char *path, vdp_policy_t *p, char *err, size_t errlen);

/* v1.31: as vdp_decide, for the calls of subject subj (0: the agent; k > 0:
 * the confined subject subjects[k - 1]): only the rules whose subj is subj
 * take part. vdp_decide is vdp_decide_subj with subj 0. A subj out of range
 * is UNKNOWN (VDP_WHY_NO_RULE). */
vdp_verdict_t vdp_decide_subj(const vdp_policy_t *p, int subj, vdp_kind_t kind, const char *s,
                              uint32_t flags, bool has_flags,
                              int *rule_index, vdp_why_t *why);

/* v1.46 step 1 (docs/security/v1.46-data-flow.md): as vdp_decide_subj, with
 * the run's labels held (bits of p->labels). A rule takes part only when
 * (vdp_rule_takes_part):
 *   - it has no holding=, or one of its holding= labels is held (D3); and
 *   - it is a deny rule, or not of an egress kind (host, request, mcp), or
 *     its holding= names every sticky label held (D4: while a sticky label is
 *     held, only rules that name it decide egress; a deny rule always takes
 *     part, so no deny line is lost).
 * The first rule that takes part and holds decides, as before. With held 0
 * this is vdp_decide_subj, which calls it so. */
vdp_verdict_t vdp_decide_lbl(const vdp_policy_t *p, int subj, uint64_t held, vdp_kind_t kind,
                             const char *s, uint32_t flags, bool has_flags,
                             int *rule_index, vdp_why_t *why);
bool vdp_rule_takes_part(const vdp_policy_t *p, const vdp_rule_t *r, uint64_t held);
/* v1.46 step 1: label NAME's index in p->labels, or -1; and a held set
 * from "NAME[,NAME...]" ("" or "-": none), 0 or -1 (an unknown name) */
int vdp_label_index(const vdp_policy_t *p, const char *name);
int vdp_label_set(const vdp_policy_t *p, const char *names, uint64_t *out);

/* v1.31: the object an MCP call is decided on,
 *   <canonical URL>#<method>#<name>
 * (the name empty when the call names none), written to out. The URL is
 * canonical (vdp_mcp_url); the method is 1 to 128 bytes of A-Z a-z 0-9 and
 * "_./-"; the name at most 4095 bytes of 0x20 to 0x7e other than '#'. Returns
 * the object's length, or -1 if a part is outside these forms or the object
 * does not fit (the call is then outside the fragment: UNKNOWN). */
int vdp_mcp_object(const char *url, const char *method, const char *name, char *out, size_t outn);

/* v1.48 step 1 (docs/security/v1.48-mcp-arguments.md, D4): the object of a
 * tools/call whose arguments some rule names,
 *   <canonical URL>#tools/call#<name>#<segments>
 * where <segments> is, for each pointer vdp_mcp_pointers gives, in that
 * order, one of
 *   P=V   the member is present, a scalar, V its canonical JSON (vdp_mcp_json_canon)
 *   P     the member is absent
 *   P?    the member is present and its value is not written (an object or
 *         an array; or a top-level member implied by a deeper pointer)
 * each followed by '&', and last `+N`: how many top-level members of
 * `arguments` are the first token of no pointer given (`only`, D3). In P and
 * V each byte outside 0x21 to 0x7e, and '%' '&' '#' '=' '?' '+', is written
 * %XX (uppercase hex). seg[i].state: 0 absent, 1 present (not written), 2 a
 * value. Returns the object's length, or -1 if a part is malformed or the
 * object is over VDP_STR_MAX (the call is then UNKNOWN). */
typedef struct {
    const char *ptr;
    int         state;
    const char *val;      /* state 2: canonical JSON */
} vdp_mcp_seg_t;
int vdp_mcp_args_object(const char *base, const vdp_mcp_seg_t *seg, size_t n, unsigned extra,
                        char *out, size_t outn);
/* v1.48 step 1: the pointers an object for (subject subj, base
 * "<canonical URL>#tools/call#<name>") must carry: every pointer named by an
 * mcp rule of subj with arguments whose glob holds on base, and the
 * top-level pointer ("/t") of each deeper one, sorted by bytes, each once.
 * Writes at most max to out (pointers into the policy, or into implied[],
 * which holds the implied ones). Returns how many, or -1 when over max or
 * nimplied. *needed: some such rule has arguments (pointers or `only`), so
 * the call's object carries its arguments (vdp_mcp_args_object, even with
 * no pointer: `+N` alone); false: the object is v1.31's (vdp_mcp_object). */
int vdp_mcp_pointers(const vdp_policy_t *p, int subj, const char *base, const char **out, size_t max,
                     char implied[][VDP_ARG_PTR + 1], size_t nimplied, bool *needed);
/* v1.48 step 1 (D4): the canonical JSON of one scalar written as JSON text
 * (a string, a number, true, false or null): a string re-escaped minimally
 * ('"' and '\' escaped, \b \f \n \r \t, other bytes below 0x20 as
 * \u00xx, everything else as its UTF-8, which the caller has normalised);
 * a number with an integral value as that integer (below 2^53 in
 * magnitude, else refused), any other as the shortest "%.Ng" that reads back
 * to the same double. ascii_only: a string's decoded bytes must be 0x20 to
 * 0x7e (a policy's literal). Returns the length, or -1. */
int vdp_mcp_json_canon(const char *j, size_t jl, bool ascii_only, char *out, size_t outn);
/* v1.48 step 2: the canonical JSON of a string given as its decoded bytes
 * s[0, sl) (UTF-8, already in NFC: the proxy's MA_STRING), as
 * vdp_mcp_json_canon writes a string. The length, or -1 (not valid UTF-8, or
 * over outn - 1). */
int vdp_mcp_json_str(const char *s, size_t sl, char *out, size_t outn);
/* v1.48 step 2: every pointer an mcp rule of the policy names (any subject,
 * any base), and the first token ("/t") of each deeper one, sorted by bytes,
 * each once: what the proxy reads a tools/call's arguments at (it does not
 * know which rules a call's name and subject bring in). Returns how many, or
 * -1 when over max (the Warden then refuses the policy). */
int vdp_mcp_policy_pointers(const vdp_policy_t *p, char (*out)[VDP_ARG_PTR + 1], size_t max);
/* v1.48 step 3: does rule i's string atom (an mcp rule: its glob) hold on
 * s? (Which rules a call's base brings in: their record-args=.) */
bool vdp_rule_glob_holds(const vdp_policy_t *p, size_t i, const char *s);
/* v1.48 step 4 (docs/security/v1.48-mcp-arguments.md, D5): the object of a
 * call that rule i allows, narrowed by the rule's drops and sets, in the
 * rule's order: a dropped pointer's segment absent, a set one's the rule's
 * literal, and every segment under either (its pointer the other's and '/')
 * absent; the rest, and +N, as they were. Returns the narrowed object's
 * length (written to out), 0 when the rule drops and sets nothing (out
 * untouched), or -1: obj is not an object with arguments, a set's parent is
 * absent or a scalar in it (a member cannot be set there: the call is
 * refused, mcp_modify), or out is too small. */
int vdp_mcp_narrow(const vdp_policy_t *p, size_t i, const char *obj, char *out, size_t outn);

/* v1.48 step 5 (D6): the arguments of the grant proposed for a call whose
 * object is obj, under step_up rule su: for each pointer su names, in su's
 * order, " arg P =LITERAL" (its segment's value) or " arg P absent", and
 * " only" when su says only, written to out. The approver so approves the
 * call on exactly the arguments its rule decided it on. A value is written
 * as a policy's literal is (printable ASCII, a space as \u0020, at most
 * VDP_ARG_VAL canonical bytes). Returns the length (0 and "" when su names
 * no arguments), or -1 with *why: the object lacks one of su's pointers, or
 * the member is an object or an array (no literal names it), or its value is
 * not one a literal can be, or out is too small. */
int vdp_mcp_grant_args(const vdp_rule_t *su, const char *obj, char *out, size_t outn, const char **why);

/* v1.54 (docs/security/v1.54-arg-compare.md, D4): does an mcp rule of
 * subject subj whose glob holds on base use the time (a time matcher)? Its
 * call's object then carries the Warden's clock as a last segment,
 * "@now=SECONDS" (vdp_mcp_args_object takes it as the pointer "@now", state
 * 2, a canonical integer of 0 or more), and only then. */
bool vdp_mcp_needs_now(const vdp_policy_t *p, int subj, const char *base);
/* v1.54 (D3): an RFC 3339 date-time, s[0, sl), as D3 takes it:
 * YYYY-MM-DDTHH:MM:SS, a fraction of 1 to 9 digits or none, then Z or +HH:MM
 * or -HH:MM; uppercase T and Z; years 1970 to 9999; real days; no :60.
 * true with the instant: *sec since 1970 (UTC; below 0 for an offset that
 * moves 1970-01-01 back) and *ns its fraction in nanoseconds. */
bool vdp_time_parse(const char *s, size_t sl, long long *sec, long *ns);
/* v1.54 (D3, D6): a time matcher written as a rule writes it, "before now+7d",
 * "within now-1h..now" (each offset in the largest of d, h, m, s that it is
 * a whole number of), to out. The length, or -1. */
int vdp_arg_time_text(const vdp_arg_t *g, char *out, size_t outn);

/* v1.31: the canonical form of an MCP server's URL: "https://" or "http://",
 * a host name (lowercase, as in host rules; no address, no wildcard), ':' and
 * the port (443 or 80 by default), and the path ("/" when none); no query,
 * fragment, userinfo, '*', '?', '[', ']', '\', ';', '#', "." or ".."
 * segment, "//", and '%' only as an escape that encodes neither '/', '\'
 * nor an unreserved byte. https_only refuses http://. NULL and the form in
 * out, or the reason. */
const char *vdp_mcp_url(const char *u, bool https_only, char *out, size_t outn);
/* v1.43: the index of the first `mcp gateway` whose host is name (exact,
 * lowercase as the parser holds it), or -1 */
int vdp_gateway_of(const vdp_policy_t *p, const char *name);

/* Decide a single action. s must be a NUL-terminated string. flags is used only
 * for VDP_KIND_PATH when has_flags is true; with has_flags false the flags are
 * treated as symbolic (see header comment). rule_index (optional) receives the
 * deciding rule's index, or -1. why (optional) receives the reason. */
vdp_verdict_t vdp_decide(const vdp_policy_t *p, vdp_kind_t kind, const char *s,
                         uint32_t flags, bool has_flags,
                         int *rule_index, vdp_why_t *why);

/* The rule's matcher as written ("glob ", "suffix ", ...), or "" when it is the
 * kind's default (prefix for path, exact for exec, host for host). */
const char *vdp_matcher_prefix(const vdp_rule_t *r);

/* As vdp_policy_load, from a buffer (v1.15: the Warden reads the policy file
 * once, and both this procedure and the certificate checker parse those same
 * bytes, whose SHA-256 it records). */
int vdp_policy_load_mem(const char *name, const char *buf, size_t len, vdp_policy_t *p,
                        char *err, size_t errlen);

/* v1.15: the certificate of a SATISFIED verdict (see checker/vdp_checker.h for
 * what it proves and how it is checked). rule is the deciding rule's index, or
 * -1 for a symbolic verdict several rules decide; the witness shows that
 * rule's string atom holds on s: none (prefix, exact, suffix, host), an offset
 * (contains), or one span of s per STAR / SEGS token of a glob, in order. */
enum { VDP_WIT_NONE = 0, VDP_WIT_OFFSET = 1, VDP_WIT_SPANS = 2 };
typedef struct {
    int      rule;
    int      wkind;
    uint32_t off;
    uint32_t nspan;
    uint32_t span[VDP_GLOB_MAX_WILD][2];
    uint64_t held;              /* v1.46 step 1: the labels held when it was decided */
} vdp_cert_t;

/* Fill the certificate for a SATISFIED verdict that vdp_decide reached with
 * rule_index on s. 0, or -1 if no witness could be built (which the checker
 * then refuses: the action is not authorized). */
int vdp_certificate(const vdp_policy_t *p, int rule_index, const char *s, vdp_cert_t *c);
/* v1.46 step 1: as vdp_certificate, for a verdict vdp_decide_lbl reached
 * with labels held: the certificate carries the set, and the checker checks
 * it against the run's own (vdpc_check_lbl). */
int vdp_certificate_lbl(const vdp_policy_t *p, int rule_index, uint64_t held, const char *s,
                        vdp_cert_t *c);

/* ------------------------------------------------------------------------ */
/* v1.42: grants (docs/security/v1.42-step-up-defer.md, "Grants")             */
/* ------------------------------------------------------------------------ */
/* A grant is what one approval allows: a few allow rules in the policy
 * grammar, under one step_up rule of the policy (its envelope), with a scope
 * and limits. Its text:
 *
 *     grant
 *     step_up line N                 the policy's step_up rule (its line)
 *     allow <kind> ...               1 to VDP_GRANT_MAX_RULES rules
 *     for [user=U] [subagent=S] [run=ID]           optional, once
 *     count N                        at least one of count and until
 *     until YYYY-MM-DDTHH:MM:SSZ
 *     holding NAME[,NAME...]         v1.46 step 4: optional, once: the run's
 *                                    labels the approver releases the call
 *                                    under, each declared and named once
 *     approver idp:ISSUER#SUB group=GROUP
 *                                    v1.47 step 1: optional, once, and the
 *                                    last line: the identity provider's
 *                                    subject who approved it. ISSUER is one
 *                                    of the policy's `trust approver-issuer`
 *                                    URLs, SUB 1 to 255 bytes of 0x21 to
 *                                    0x7e, GROUP the step_up rule's (or the
 *                                    `on unknown` line's) idp: group. The
 *                                    text as approved, which an approval's
 *                                    nonce covers (D1), is the grant's text
 *                                    without this line.
 *
 * v1.46 step 4: a grant applies only while the run holds exactly the labels
 * its holding line names (none, without the line): a label the run gains
 * after the approval is one the approver did not release (D6).
 *
 * Blank lines and '#' comments are allowed; nothing else. The allow rules
 * are of the step_up rule's kind and are read as the policy's own would be
 * (its proxy settings included), but without for=, credential=, header=,
 * subagent=, a wildcard host or an mcp server line. A grant allows a call
 * only when the step_up rule is the first of the policy's rules to hold on
 * it and one of the grant's rules is the first of the grant's to hold, so it
 * can neither widen the policy nor reach past its step_up rule. Scope and
 * limits are the Warden's to apply; they are not part of any decision. */
#define VDP_GRANT_MAX_RULES 8
#define VDP_GRANT_TEXT_MAX  16384

typedef struct {
    vdp_rule_t rules[VDP_GRANT_MAX_RULES];
    size_t     n;
    int        su_rule;         /* the step_up rule's index in the policy (-1: su_unknown) */
    int        su_line;         /* and its line */
    bool       su_unknown;      /* v1.42 step 5: under the `on unknown defer escalate` line */
    int        lines[VDP_GRANT_MAX_RULES];   /* each rule's line in the grant's text */
    char       user[256];       /* for user=, "" : any */
    char       subagent[33];    /* for subagent=, "" : any (the agent's own calls included) */
    char       run[65];         /* for run=, "" : any */
    uint32_t   count;           /* calls it allows; 0: no count */
    int64_t    until;           /* seconds since the epoch, UTC; 0: no time limit */
    uint64_t   held;            /* v1.46 step 4: `holding`, the labels it is approved under (0: none) */
    /* v1.47 step 1: `approver idp:ISSUER#SUB group=GROUP`, the grant's last
     * line: who approved it, from an identity provider ("" : not one). */
    char       apv_iss[256];
    char       apv_sub[256];
    char       apv_group[VDP_IDP_GROUP_MAX + 1];
    int        apv_line;
} vdp_grant_t;

/* Parse a grant's text against policy p (which holds the step_up rule).
 * 0, or -1 with the reason in err ("grant:LINE: ..."). On success free it
 * with vdp_grant_free. */
int  vdp_grant_parse(const vdp_policy_t *p, const char *text, size_t len, vdp_grant_t *g,
                     char *err, size_t errlen);
void vdp_grant_free(vdp_grant_t *g);

/* Decide a call within grants. As vdp_decide_subj, except: when the
 * policy's verdict is UNSATISFIED because step_up rule *rule_index decided
 * it, each grant in gs[0..ng) under that rule (in order) decides the call
 * among its own rules, and the first to reach SATISFIED allows it: then
 * *grant is its index in gs and *grant_rule the deciding rule's index in it
 * (-1 when several of its rules agree on symbolic flags). Otherwise *grant
 * is -1 and the verdict is the policy's. With symbolic flags a grant is
 * consulted only when one step_up rule decides every flags value. */
/* v1.42 step 5: may a grant be under rule r (a step_up rule, or a defer
 * rule with escalate)? */
bool vdp_rule_grantable(const vdp_rule_t *r);

vdp_verdict_t vdp_decide_grant(const vdp_policy_t *p, const vdp_grant_t *const *gs, size_t ng,
                               int subj, vdp_kind_t kind, const char *s,
                               uint32_t flags, bool has_flags,
                               int *rule_index, vdp_why_t *why, int *grant, int *grant_rule);
/* v1.46 step 4: as vdp_decide_grant, with the run's labels held: the
 * policy's half is decided by vdp_decide_lbl, and a grant takes part only
 * when its holding set is exactly held. vdp_decide_grant is this with held 0. */
vdp_verdict_t vdp_decide_grant_lbl(const vdp_policy_t *p, const vdp_grant_t *const *gs, size_t ng,
                                   int subj, uint64_t held, vdp_kind_t kind, const char *s,
                                   uint32_t flags, bool has_flags,
                                   int *rule_index, vdp_why_t *why, int *grant, int *grant_rule);

/* The certificate's second half, for an ALLOW under grant g: grant_rule's
 * witness on s, as vdp_certificate's. */
int vdp_grant_certificate(const vdp_grant_t *g, int grant_rule, const char *s, vdp_cert_t *c);

/* v1.32: does path rule r allow some open that writes (an access mode of
 * write or read-write, O_TRUNC, or O_CREAT)? The Warden mounts the
 * directories of such rules noexec when launches are decided. */
bool vdp_rule_may_write(const vdp_rule_t *r);
/* v1.32: the directory (or file) writable rule r asks the Warden to mount
 * noexec, into out; "" when the rule matches no absolute path; -1 when no
 * directory bounds it (the Warden then refuses to start). *exact: the rule
 * names one path. vdp_path_parent: s cut to its parent directory. */
int vdp_rule_noexec_target(const vdp_rule_t *r, char *out, size_t on, bool *exact);
void vdp_path_parent(char *s);

/* Release what vdp_policy_load allocated (compiled globs). */
void vdp_policy_free(vdp_policy_t *p);

/* v1.16: total glob tokens in the policy (<= VDP_GLOB_MAX_TOTAL). */
size_t vdp_policy_glob_tokens(const vdp_policy_t *p);

/* Can rule i ever be the first rule (of its kind) that holds? */
vdp_reach_t vdp_rule_reachable(const vdp_policy_t *p, size_t i);

/* As vdp_rule_reachable, and on VDP_REACHABLE also a witness: a string (at
 * most wcap - 1 bytes, NUL-terminated, length in *wlen) and a flags value for
 * which rule i is the first rule that holds. wit may be NULL. */
vdp_reach_t vdp_rule_reachable_witness(const vdp_policy_t *p, size_t i,
                                       char *wit, size_t wcap, size_t *wlen,
                                       uint32_t *wflags);

/* v1.53 (D9, docs/security/v1.53-bind.md): the covering lines of rule i (a
 * DEAD rule): the earlier rules of its kind and subject, among those its own
 * query takes, that are the first to hold on at least one action rule i
 * holds on. Their indices go to out (at most cap; ascending); returns how
 * many there are. *undecided: a query was not decided (past a budget), so
 * there may be others. On a rule that is not DEAD the list means the same
 * and may be empty. */
int vdp_rule_decided_by(const vdp_policy_t *p, size_t i, size_t *out, size_t cap, bool *undecided);

/* Testing only: decide every reachability query with the automaton search,
 * also for kinds the trie method covers (the cross-check runs both). */
extern bool vdp_reach_force_automaton;

/* Why the last reachability query in this thread returned VDP_REACH_UNKNOWN:
 * "enumeration_bound" (more than VDP_MAX_ENUM_BITS free flag bits),
 * "state_budget" (the automaton search's state or work budget), or
 * "witness_alphabet" (the trie method found a constant prefix followed by all
 * 255 byte values, so its witness set may be incomplete); v1.54 (D7):
 * "compares_time", "compares_arguments" (the rule's own time or comparison
 * matchers, left out of the search, may never hold together) or
 * "earlier_compares" (an earlier rule that compares was left out, so it may
 * decide first); "" if it did not. */
const char *vdp_reach_unknown_reason(void);

/* The same, as text for a load-time note. */
const char *vdp_reach_unknown_text(void);

/* Name <-> bit for flag clauses; returns 0 if unknown. */
uint32_t vdp_flag_bit(const char *name);

/* v1.30: open flags between the kernel's encoding on this architecture and
 * VAREK's (x86_64's uapi values, which rules, certificates and records use
 * on every architecture). The identity on x86_64; exact both ways. */
uint32_t vdp_oflags_from_native(uint32_t f);
uint32_t vdp_oflags_to_native(uint32_t k);

/* Advisory text for a rule (flag clauses that constrain only the open() call,
 * non-ASCII bytes in the constant). Writes a NUL-terminated message and returns
 * its length, or 0 if there is nothing to report. */
size_t vdp_rule_advisory(const vdp_rule_t *r, char *buf, size_t n);

/* v1.21: does a host rule's constant name an address without a port (so it
 * matches that address on every port)? See smt_decide.c. */
bool vdp_host_portless(const char *c, size_t cl);
bool vdp_host_is_ipv4(const char *c, size_t cl);

/* v1.21: can a connect produce this host constant (numeric address in the
 * Warden's spelling, optional decimal port, or unix:<absolute path)? When not,
 * writes the reason to why and returns false. Used for a load-time note. */
bool vdp_host_constant_ok(const char *c, size_t cl, char *why, size_t wn);

/* v1.24: host names. A host constant is in name form unless it starts with
 * '[' or "unix:", or the part before its first ':' is empty or only digits and
 * dots (those are numeric forms, as in v1.21). A constant in name form is
 *   <name>  or  <name>:<port>
 * where <name> is lowercase letters, digits, '-' and '.', labels of 1 to 63
 * bytes that neither start nor end with '-', at most 253 bytes, no trailing
 * dot, a last label that is not all digits, internationalized names as
 * A-labels (xn--...) only, and not the word "unix" (unix:/path names a Unix
 * socket); <port> is decimal, 0 to 65535, without leading zeros. Wildcards
 * (*.example.com) are not names (planned for v1.25).
 * Returns 0 if c is not in name form, 1 if it is a valid name constant, -1 if
 * it is in name form but invalid (the reason in why). */
int vdp_host_name_form(const char *c, size_t cl, char *why, size_t wn);

/* v1.25: a wildcard host constant, *.<suffix> or *.<suffix>:<port>, where
 * <suffix> is a valid v1.24 name of at least two labels and <port> as for a
 * name. *.example.com matches a name with one or more labels before
 * .example.com, never example.com itself. It is held as the glob
 *   ?*.<suffix>:<port>    or, without a port,    ?*.<suffix>:*
 * (names hold no glob metacharacters, and the strings a connect is decided on
 * are valid names, so the glob is exact), and decided, certified and analysed
 * as any glob. Returns 1 and writes the glob to out (outn bytes), 0 if c does
 * not start with "*.", or -1 if it is an invalid wildcard (the reason in why). */
int vdp_host_wildcard_glob(const char *c, size_t cl, char *out, size_t outn, char *why, size_t wn);

/* v1.24: can a connect ever match this host rule? A name rule (`require
 * warden 1.24` before it) can; a constant in name form without the directive
 * cannot, nor can a numeric constant vdp_host_constant_ok refuses. When not,
 * writes the reason to why and returns false. */
bool vdp_host_rule_ok(const vdp_rule_t *r, char *why, size_t wn);

/* v1.26.1: is request rule i's host (an exact name) refused on its port by
 * the host rules, so that no connection reaches the rule? true with the
 * reason in why; false for a wildcard host or one some host rule allows. */
bool vdp_request_host_refused(const vdp_policy_t *p, size_t i, char *why, size_t wn);

/* v1.56 step 1 (docs/security/v1.56-copilot-studio.md, D3): the address a
 * Copilot Studio tool of type TYPE (toolDefinition.type) is decided on:
 * TYPE is 1 to 128 of A-Z a-z 0-9; lowercased, a trailing "tooldefinition"
 * dropped (unless nothing would be left), 1 to 63 bytes are left, and the
 * address is https://<them>.copilot.invalid/ ("PrebuiltToolDefinition":
 * https://prebuilt.copilot.invalid/). 0 and the address in URL, or -1: the
 * type maps to none, and its calls are refused. A pure function; the oracle
 * (tools/smt_crosscheck.py) and the audit carry the same one. */
int vdp_copilot_tool_url(const char *type, char *url, size_t un);

/* v1.57 step 1 (docs/security/v1.57-chatgpt-enterprise.md, D12): the route
 * of gateway G in a `hook chatgpt` policy (v1.58 step 1: or a `hook gemini`
 * one; until v1.58 this was vdp_chatgpt_route), the URL ChatGPT is given for it:
 * the policy's base, '/', the gateway's host (and ':PORT' when it isn't
 * 443), and its path ("https://varek.example.com" and gateway
 * "https://jira-mcp.internal/mcp": "https://varek.example.com/jira-mcp.
 * internal/mcp"). A token's aud is compared with it byte for byte (D3). 0
 * and the route in URL, or -1 (no such gateway, no such line, or URL too
 * small). The oracle (tools/smt_crosscheck.py) carries the same one. */
int vdp_hook_route(const vdp_policy_t *p, size_t g, char *url, size_t un);

/* The Warden version this procedure implements, for `require warden X.Y`.
 * v1.21: host rules take effect (decided connections), and a bracketed IPv6
 * constant without a port ("[::1]") matches every port.
 * v1.24: host names (`allow host api.example.com:443`); a name without a port
 * matches every port. Name rules need `require warden 1.24` before them.
 * v1.25: wildcard host names (`allow host *.example.com:443`), after
 * `require warden 1.25`; see vdp_host_wildcard_glob.
 * v1.26: the egress proxy (`proxy on`, `proxy ports`, `proxy upstream`),
 * after `require warden 1.26`.
 * v1.26.1: inspecting mode (`proxy inspect`, `proxy passthrough host`,
 * request rules), also after `require warden 1.26`: a v1.26.0 Warden refuses
 * each of them, so the policy fails closed there.
 * v1.27: decided program launches, opt-in: `require warden 1.27` turns on
 * the exec rules for launches after the first (vdp_policy_t.launches). The
 * grammar of exec rules is unchanged; a v1.26 Warden refuses the directive,
 * so a policy that relies on launches fails closed there.
 * v1.28: credential release, `credential NAME from STORE:REF` and an allow
 * request rule's `credential=NAME header=HEADER[:SCHEME]`; a v1.27 Warden
 * refuses both, so the policy fails closed there.
 * v1.29: `require warden 1.29` has the Warden open files as the agent; a
 * v1.28 Warden refuses the directive, so the policy fails closed there.
 * v1.31 (docs/security/v1.31-standards.md): MCP servers and confined
 * subjects, MCP rules, MCP credentials and `trust mcp-resource`, each after
 * `require warden 1.31`; a v1.29 Warden refuses each, so the policy fails
 * closed there. (v1.30 adds no lines.) */
#define VDP_WARDEN_MAJOR 1
#define VDP_WARDEN_MINOR 60     /* the grammar: the highest `require warden` a policy may name
                                 * (v1.42: step_up rules, max_held, max_pending; v1.43: mcp
                                 * gateway; v1.46: label, label=, holding=, write; v1.47 step 1:
                                 * trust approver-issuer, approvers=idp:GROUP and a grant's
                                 * approver line, which the Warden refuses at load until v1.47
                                 * step 2 verifies approvers' tokens, so a policy naming them
                                 * fails closed; v1.48 step 1: an mcp rule's arg matchers, only
                                 * and record-args=hash, which the Warden refuses at load until
                                 * v1.48 step 3 decides them, so a policy naming them fails
                                 * closed; v1.51 step 1: max_count= and single_use on a
                                 * grantable line, which the Warden refuses at load until
                                 * v1.51 step 2 enforces them, so a policy naming them fails
                                 * closed; v1.53 step 1: an mcp rule's arg POINTER bind, on
                                 * step_up and defer rules; v1.54 step 1: arg P OP Q and the
                                 * time matchers before, after and within; v1.55 step 1: hook
                                 * claude tenant=UUID, a policy for Claude Enterprise's
                                 * inference hooks, which a Warden running an agent refuses;
                                 * v1.56 step 1: hook copilot tenant= app= audience=, one for
                                 * Copilot Studio's tool calls; v1.57 step 1: hook chatgpt
                                 * issuer= base=, one for ChatGPT's calls to its gateways;
                                 * v1.58 step 1: hook gemini issuer= base= clients=, one for
                                 * Gemini Enterprise's; v1.60 step 1: hook agent-gateway
                                 * gateway=, one for Google's Agent Gateway) */
/* v1.32 (D12): the Warden's own version, ahead of the grammar's when a
 * release adds no policy lines (v1.32.0: containers; v1.34.0: Kubernetes, the
 * node agent; the grammar stays 1.31; v1.36.0, docs/security/v1.36-
 * kubernetes-parity.md D12: Kubernetes at parity, the grammar stays 1.35;
 * v1.37.0: macOS, through a Linux VM, the grammar stays 1.35; v1.38.0:
 * hardening, the baseline's git rules, the VM's agent user and packet
 * filter, the grammar stays 1.35; v1.39.0: security operations, the OCSF
 * events sent to OpenTelemetry and Splunk, the grammar stays 1.35; v1.40.0:
 * Microsoft Sentinel, a failed export resumed, the sector packs at
 * `require warden 1.27`, the grammar stays 1.35; v1.41.0: every hash and
 * signature through the host's OpenSSL 3 provider (the FIPS provider on a
 * host in FIPS mode), the verdict stream in format chain-2 (SHA-384, ECDSA
 * P-384), libsodium no longer used, and the Defense build (make DEFENSE=1);
 * the grammar stays 1.35; v1.42.0: STEP_UP and DEFER, approvals as grants,
 * the grammar 1.42 with it; v1.43 and v1.44's work, released in v1.46.0
 * as previews: `mcp gateway` (the grammar 1.43) and the export to Google
 * Security Operations; v1.46.0: data flow across calls, the run's labels,
 * the grammar 1.46 with it; 1.43.0 to 1.45.0 were not released; v1.47:
 * approvers from an identity provider, the approval relay, revocation, and
 * approvals under the node agent, the grammar 1.47 with it (1.47.0 not
 * released as a number: its work is in 1.48.0); v1.48.0: an MCP
 * call's arguments decided, narrowed (MODIFY) and approved, the grammar 1.48
 * with it; v1.49.0: signing keys held in a token or a TPM, signed off the
 * decision path, made there and handed over, and a confidential-VM profile;
 * the grammar stays 1.48; v1.50.0: a tool-call gate for LangChain and
 * LangGraph, and a local model demo; the Warden's decisions and the grammar
 * stay as in 1.49.0; v1.51.0: a cap on a line's grants, max_count= and
 * single_use, each use certified, and an expired standing grant skipped, the
 * grammar 1.51 with it; v1.52.0: lint and the load-time analysis decide
 * whether a rule with arguments can fire, the grammar stays 1.51; v1.53.0: an
 * approval binds an argument its rule doesn't decide on (arg P bind), and an
 * approval's allow line is the proposal's, the grammar 1.53 with it; v1.54.0:
 * one argument compared with another (arg P OP Q) and times against the
 * clock (before, after, within), the grammar 1.54 with it; v1.55.0: Claude
 * Enterprise's inference hooks decided (hook claude tenant=), the grammar
 * 1.55 with it; v1.56.0: Copilot Studio's tool calls decided (hook copilot),
 * the grammar 1.56 with it; v1.57.0: ChatGPT's calls to custom MCP servers
 * decided and forwarded (hook chatgpt), the grammar 1.57 with it; v1.58.0:
 * Gemini Enterprise's calls to custom MCP servers (hook gemini), the grammar
 * 1.58 with it; v1.59.0: Google Security Operations' parser, the grammar
 * stays 1.58; v1.60.0: the calls Google's Agent Gateway asks about (hook
 * agent-gateway), the grammar 1.60 with it; v1.61.0: the node agent with the
 * capabilities it uses and no others, the grammar stays 1.60) */
#define VDP_WARDEN_REL_MINOR 61
#define VDP_WARDEN_PATCH 0      /* v1.27.1: the Warden's version beyond the grammar's
                                 * (v1.36.1: packaging for Red Hat's certification;
                                 * v1.36.2: the node key published again, a test
                                 * for varek-crds; v1.36.3: the container a
                                 * connection names, confirmed; v1.51.1: lint and
                                 * the load-time notes count the rules not
                                 * decided, and note an argument an approval
                                 * can't bind; v1.56.1: the license check
                                 * accepts a Microsoft Marketplace plan, and the
                                 * Azure image's build kit; v1.60.1: no container
                                 * outlives its supervisor) */

/* v1.27: a note on exec rule i, for lint and the Warden's load-time notes,
 * in buf (empty: none); returns its length. An allow exec rule naming a shell
 * or a general-purpose interpreter (any code it can read runs), and an exact
 * allow exec rule whose path the policy also lets the agent open for writing
 * (the file could be changed after the Warden hashed it). Matcher rules are
 * checked per file when the Warden expands them at startup. */
size_t vdp_exec_advisory(const vdp_policy_t *p, size_t i, char *buf, size_t n);

/* v1.51.1 (docs/security/v1.51.1-lint.md, D2): the j-th note (from 0) on
 * step_up rule i of kind mcp for a tools/call: a pointer another mcp rule of
 * the same subject for the same tool decides on (when rule i's tool is
 * exact, every rule whose glob holds on its base; when a glob, every rule
 * written the same) and rule i doesn't name, so an approval under it can't
 * bind it (v1.48 D6). One note per pointer, naming the first rule that names
 * it, with a matcher that holds on every value of the type that rule tests.
 * Writes the note to buf and returns 1, or returns 0 when there is no j-th.
 * Not part of any decision. */
int vdp_step_up_unbound(const vdp_policy_t *p, size_t i, int j, char *buf, size_t n);

/* v1.27: is the basename of path a shell or general-purpose interpreter
 * (sh, bash, python3.12, node, ...), or the dynamic loader (ld-linux*,
 * ld-musl*, ld.so), which runs any ELF file it can read? */
bool vdp_exec_is_interpreter(const char *path);
/* v1.31: an interpreter (above), or a launcher that fetches or starts another
 * program (npx, uvx, docker, env, time, strace, ...), by basename: what an
 * `mcp server` line may not name, as written or as the file it reaches */
bool vdp_exec_is_launcher(const char *path);

#endif /* VAREK_SMT_DECIDE_H */
