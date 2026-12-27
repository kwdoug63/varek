// SPDX-License-Identifier: MIT
// vdp_checker.h — VAREK certificate checker (v1.15).
//
// The SMT decision procedure (smt_decide.c) decides every Warden action. From
// v1.15 each SATISFIED verdict carries a certificate, and this checker must
// accept the certificate before the Warden authorizes the action. The checker
// is written separately from the procedure and shares no code with it: it has
// its own policy parser and its own matchers, and none of the procedure's
// optimizations (fast rejection, word-parallel automata, reachability search,
// enumeration pruning). An authorization therefore needs two independent
// implementations to agree, and a logic bug confined to the procedure cannot
// authorize an action. The trusted base for "no action is authorized that the
// policy does not allow" is this checker (and the kernel mechanisms around it),
// not the procedure. (Both run in the Warden's process, so this separation does
// not extend to memory corruption.) The checker is independent in code, not in
// design: it follows the same grammar, its glob parser mirrors the procedure's
// structure, and its matcher runs the same automaton one step at a time.
//
// ---------------------------------------------------------------------------
// The claim a certificate proves
// ---------------------------------------------------------------------------
//
// An action is (kind, s, f): kind is path, host or exec; s is the string the
// policy is matched against (the resolved canonical path, "host:port", or the
// exec path); f is the open flags for a path, or "any" for a symbolic query
// (the --plan gate), and ignored for host and exec.
//
// Ground claim (f given): rule r is the first rule of this kind that holds on
// (s, f), and r is an allow rule. A rule holds when its string atom holds on
// s and its flag atom (f & mask) == value holds on f. The action must lie in
// the fragment: |s| <= 4095 and, for a path, f has no bit outside the x86_64
// open(2) set and access mode is not 3.
//
// Symbolic claim (path, f = any): for EVERY admissible f (no bit outside the
// open(2) set, access mode not 3) the first rule that holds on (s, f) exists
// and is an allow rule.
//
// ---------------------------------------------------------------------------
// Certificate
// ---------------------------------------------------------------------------
//
//   r   the index (0-based, in file order, counting rules only) of the rule
//       that decides a ground claim; -1 is allowed for a symbolic claim, where
//       several rules may decide for different f.
//   w   a witness that rule r's string atom holds on s:
//         prefix / exact / suffix / host   none (the checker compares bytes)
//         contains c                       an offset k with s[k .. k+|c|) == c
//         glob                             one span [a, b) of s per stretch
//                                          token, in pattern order
//
// Stretch tokens of a glob are `*`, `**`, and the `/**/` unit. A glob is read
// as a sequence of tokens: a literal byte (also `\x`), a one-byte set (`?`,
// `[...]`), `*` (zero or more bytes, none '/'), `**` (zero or more bytes), and
// the `/**/` unit, which is the literal '/' followed by a SEGS token: zero
// bytes, or one or more bytes of which the last is '/'. The span of a `/**/`
// unit covers its SEGS part only (the bytes after the leading '/').
//
// Checking a ground certificate:
//   1. the action is in the fragment;
//   2. rule r exists, is an allow rule of this kind, and its flag atom holds;
//   3. the witness shows r's string atom holds (for a glob: walking the tokens
//      left to right, each literal and set token takes the next byte, each
//      stretch token takes exactly its span, which must start where the walk
//      is and satisfy the token, and the walk ends at |s|);
//   4. no earlier rule of this kind holds on (s, f) — decided here, with the
//      checker's own matchers.
// Checking a symbolic certificate: the checker computes which path rules'
// string atoms hold on s and enumerates every admissible value of the flag bits
// those rules test. A symbolic certificate that names one deciding rule (r >= 0)
// carries that rule's witness, which is checked too; r = -1 carries none.
//
// v1.26.1: a request is (request, s) with s the request object
// "METHOD scheme://host:port/path?query"; request rules are globs over it.
//
// v1.31: an MCP call is (mcp, s) with s "<canonical URL>#<method>#<name>";
// mcp rules are globs over it. Each rule decides for one subject (for=), and
// a certificate is checked against the calling subject's rules only.
//
// The checker implements the policy grammar of VAREK 1.31 (smt_decide.h). A
// policy it cannot parse is refused, so the Warden does not start.

#ifndef VAREK_VDP_CHECKER_H
#define VAREK_VDP_CHECKER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VDPC_GRAMMAR_MAJOR 1
#define VDPC_GRAMMAR_MINOR 60     /* v1.42: step_up rules, max_held, max_pending; v1.43: mcp gateway;
                                   * v1.46: label, label=, holding=, write; v1.47 step 1: trust
                                   * approver-issuer, approvers=idp:GROUP, a grant's approver line;
                                   * v1.48 step 1: an mcp rule's arg, only, record-args=hash;
                                   * v1.51 step 1: max_count= and single_use on grantable lines;
                                   * v1.53 step 1: arg POINTER bind on step_up and defer rules;
                                   * v1.54 step 1: arg P OP Q, and before, after, within;
                                   * v1.55 step 1: hook claude tenant=UUID;
                                   * v1.56 step 1: hook copilot tenant= app= audience=;
                                   * v1.57 step 1: hook chatgpt issuer= base=;
                                   * v1.58 step 1: hook gemini issuer= base= clients=;
                                   * v1.60 step 1: hook agent-gateway gateway= */

#define VDPC_MAX_S        4095
#define VDPC_MAX_RULES    512      /* v1.31: VDP_MAX_RULES */
#define VDPC_MAX_STRETCH  32          /* a glob has at most 32 wildcards */
#define VDPC_GLOB_MAX_TOTAL 4096      /* glob tokens per policy (v1.16; was 65536) */

enum { VDPC_PATH = 0, VDPC_HOST = 1, VDPC_EXEC = 2, VDPC_REQUEST = 3 /* v1.26.1 */, VDPC_MCP = 4 /* v1.31 */ };

typedef struct vdpc_rule vdpc_rule_t;

/* v1.28: `credential NAME from STORE:REF` (smt_decide.h has the form) */
#define VDPC_MAX_CREDS 32
typedef struct {
    char name[33];
    int  store;                       /* 1 file, 2 vault, 3 aws-sm */
    char ref[1025];
    int  line;
    char audience[4096];              /* v1.31: audience=URL, canonical; "" : none */
    int  opaque;                      /* v1.31: opaque */
} vdpc_cred_t;

/* v1.28.1: `trust issuer`, `trust spiffe` (smt_decide.h has the forms) */
#define VDPC_MAX_ISSUERS 8
#define VDPC_MAX_SPIFFE  8
typedef struct {
    char iss[256], aud[256], jwks[1025];
    int  line;
} vdpc_issuer_t;
typedef struct {
    char domain[256], bundle[1025];
    int  line;
} vdpc_spiffe_t;
/* v1.47 step 1: `trust approver-issuer URL audience AUD [jwks URL]
 * [groups=CLAIM]` (smt_decide.h has the form) */
typedef struct {
    char iss[256], aud[256], jwks[1025], groups[129];
    int  line;
} vdpc_apv_issuer_t;
/* v1.31: `trust mcp-resource URL [audience AUD]`, and the confined subjects
 * (`mcp server NAME ...`, `subagent=NAME confined`) */
typedef struct {
    char url[256], aud[256];
    int  line;
} vdpc_mcpres_t;
typedef struct {
    char name[33];
    int  rule, mcp, line;
} vdpc_subject_t;

typedef struct {
    vdpc_rule_t  *rules;
    size_t        n;
    unsigned char sha256[32];         /* of the policy bytes as loaded */
    int           proxy;              /* v1.26: `proxy on` */
    unsigned      proxy_ports[16];    /* v1.26: `proxy ports`, in order; none: the default */
    size_t        proxy_nports;
    char          proxy_up_host[254]; /* v1.26 section 5: `proxy upstream http://HOST:PORT` */
    unsigned      proxy_up_port;      /* 0: none */
    int           proxy_inspect;      /* v1.26.1: `proxy inspect` (proxy is then 1 too) */
    char          proxy_pass[64][254];/* v1.26.1: `proxy passthrough host NAME`, in order */
    size_t        proxy_npass;
    /* v1.43: `mcp gateway URL`, in order: the URL canonical (https), its host
     * and port. Not part of any decision. */
    char          gw_url[16][4096];
    char          gw_host[16][254];
    unsigned      gw_port[16];
    int           gw_line[16];
    size_t        ngw;
    int           launches;           /* v1.27: `require warden 1.27` (launches decided) */
    int           open_as_agent;      /* v1.29: `require warden 1.29` (files opened as the agent) */
    vdpc_cred_t   creds[VDPC_MAX_CREDS]; /* v1.28: the credentials, in order */
    size_t        ncreds;
    vdpc_issuer_t issuers[VDPC_MAX_ISSUERS]; /* v1.28.1 */
    size_t        nissuers;
    vdpc_spiffe_t spiffe[VDPC_MAX_SPIFFE];
    size_t        nspiffe;
    int           require_obo;        /* v1.28.1: `require on-behalf-of` */
    int           require_plan;       /* v1.35 step 4 (D7): `require plan` */
    uint32_t      max_held, max_pending; /* v1.42: `max_held N`, `max_pending N`; 0: not given */
    int           unk_line;           /* v1.42 step 5: `on unknown defer escalate`'s line, 0: none */
    uint32_t      unk_timeout;        /* ... its timeout=, 0: not set */
    int           unk_scope;          /* ... scope= (0 thread, 1 run; default run) */
    char          unk_approvers[33];  /* ... approvers= */
    char          unk_idp[129];       /* ... v1.47 step 1: approvers=idp:GROUP */
    uint32_t      unk_max_count;      /* ... v1.51 step 1: max_count= (0: none; 1 with single_use) */
    int           unk_single_use;     /* ... v1.51 step 1: single_use */
    int           op_line;            /* v1.42 step 5b: `on outside_plan defer`'s line, 0: none */
    uint32_t      op_timeout;         /* ... its timeout=, 0: not set */
    int           op_scope;           /* ... scope= (0 thread, 1 run; default run) */
    char          op_approvers[33];   /* ... approvers= */
    char          op_idp[129];        /* ... v1.47 step 1: approvers=idp:GROUP */
    struct { char key[195]; char group[33]; char name[33]; int line; }
                  approvers[16];      /* v1.42 step 6: `approver key=HEX group=G [name=N]` */
    size_t        napprovers;
    vdpc_apv_issuer_t apv_issuers[4]; /* v1.47 step 1: `trust approver-issuer` */
    size_t        napv_issuers;
    vdpc_subject_t subjects[32];      /* v1.31: subject k is subjects[k - 1] */
    size_t        nsubjects;
    vdpc_mcpres_t mcpres[8];          /* v1.31 */
    size_t        nmcpres;
    /* v1.46 step 1: `label NAME [open]` (label k is bit k), and the sticky
     * ones (declared without open) */
    struct { char name[33]; int open; int line; } labels[64];
    size_t        nlabels;
    uint64_t      sticky;
    /* v1.55 step 1: `hook claude tenant=UUID` (hook_line 0: none) */
    char          hook_tenant[37];
    int           hook_line;
    /* v1.56 step 1: `hook copilot tenant= app= audience= [environments=]
     * [agents=]` (hook_copilot; the lists as written, "" : not given) */
    int           hook_copilot;
    char          hook_app[37];
    char          hook_aud[256];
    char          hook_envs[4128];
    char          hook_agents[4128];
    /* v1.57 step 1: `hook chatgpt issuer= base= [clients=] [user-header=]`
     * (hook_chatgpt; "" : not given) */
    int           hook_chatgpt;
    char          hook_issuer[256];
    char          hook_base[256];
    char          hook_clients[4128];
    char          hook_user_header[65];
    /* v1.58 step 1: `hook gemini issuer= base= [audience=] clients=
     * [user-header=]` (hook_gemini; the values in the fields above, the
     * audience in hook_aud, "" : not given) */
    int           hook_gemini;
    /* v1.60 step 1: `hook agent-gateway gateway=` */
    int           hook_agw;
    char          hook_gateway[321];
} vdpc_policy_t;

typedef struct {
    int      r;                       /* deciding rule, or -1 (symbolic only) */
    int      wkind;                   /* 0 none, 1 contains offset, 2 glob spans */
    uint32_t off;                     /* contains: offset */
    uint32_t nspan;                   /* glob: number of spans */
    uint32_t span[VDPC_MAX_STRETCH][2];
    uint64_t held;                    /* v1.46 step 1: the labels held when it was decided */
} vdpc_cert_t;

/* Parse a policy from memory (the exact bytes the Warden loaded). 0, or -1
 * with a message. */
int  vdpc_load(const char *name, const char *buf, size_t len, vdpc_policy_t *p,
               char *err, size_t errlen);
void vdpc_free(vdpc_policy_t *p);

/* Check a certificate for a SATISFIED claim. has_flags false means the
 * symbolic claim (path only). Returns 1 if the certificate is accepted, 0 if
 * not (the reason in why). */
int vdpc_check(const vdpc_policy_t *p, int kind, const char *s, size_t sl,
               uint32_t flags, bool has_flags, const vdpc_cert_t *c,
               char *why, size_t whylen);

/* v1.31: as vdpc_check, for a call of subject subj (0: the agent and every
 * unconfined sub-agent; k > 0: the confined subject subjects[k - 1]), which
 * the Warden gives from its own attribution: the deciding rule must be that
 * subject's, and only that subject's earlier rules are checked.
 * vdpc_check is vdpc_check_subj with subj 0. */
int vdpc_check_subj(const vdpc_policy_t *p, int subj, int kind, const char *s, size_t sl,
                    uint32_t flags, bool has_flags, const vdpc_cert_t *c,
                    char *why, size_t whylen);

/* v1.46 step 1 (docs/security/v1.46-data-flow.md): as vdpc_check_subj, with
 * the run's labels held (bits of p->labels), which the Warden gives from its
 * own run set. The certificate must carry the same set (c->held), and only
 * the rules that take part with it count: a rule with holding= takes part
 * only while one of its labels is held, and while a sticky label is held an
 * allow, step_up or defer rule of an egress kind (host, request, mcp) takes
 * part only if its holding= names every sticky label held. vdpc_check_subj
 * is vdpc_check_lbl with held 0. */
int vdpc_check_lbl(const vdpc_policy_t *p, int subj, uint64_t held, int kind, const char *s, size_t sl,
                   uint32_t flags, bool has_flags, const vdpc_cert_t *c,
                   char *why, size_t whylen);
/* v1.46 step 1: a held set from "NAME[,NAME...]" by this parser's label
 * table ("" or "-": none): 0, or -1 for an unknown name */
int vdpc_label_set(const vdpc_policy_t *p, const char *names, uint64_t *out);

/* A parsed rule, for comparison with another parser (the Warden compares the
 * decision procedure's parse with this one at load). */
enum { VDPC_M_PREFIX, VDPC_M_EXACT, VDPC_M_SUFFIX, VDPC_M_CONTAINS, VDPC_M_GLOB, VDPC_M_HOST };
typedef struct {
    bool        allow;
    bool        step_up;              /* v1.42: a step_up rule (allow is then false) */
    int         su_mode, su_scope;    /* v1.42: mode= (0 grant, 1 hold), scope= (0 thread, 1 run) */
    uint32_t    su_timeout;           /* v1.42: timeout=, 0: not set */
    const char *su_approvers;         /* v1.42: approvers= ("" : none) */
    const char *su_idp;               /* v1.47 step 1: approvers=idp:GROUP ("" : none) */
    const char *su_notify;            /* v1.42: notify= ("" : none) */
    bool        defer;                /* v1.42 step 5: a defer rule (allow and step_up then false) */
    bool        su_escalate;          /* ... escalate */
    uint32_t    su_max_count;         /* v1.51 step 1: max_count= (0: none; 1 with single_use) */
    bool        su_single_use;        /* v1.51 step 1: single_use */
    const char *df_until;             /* ... until= ("" : none) */
    int         kind, match, line;
    const char *c;
    size_t      clen;
    uint32_t    mask, value;
    bool        neg;                  /* v1.46 step 5: the flag atom negated (`write`) */
    bool        portless;             /* host: no port, so every port matches */
    bool        name;                 /* host (v1.24): a host name rule */
    bool        wild;                 /* host (v1.25): a wildcard rule, held as a glob */
    uint32_t    names, rate;          /* host (v1.25): a wildcard allow rule's budgets, 0: not set */
    uint32_t    max_body;             /* request (v1.26.1): max_body=, 0: not set */
    int         cred;                 /* request (v1.28): 1 + the credential's index, 0: none */
    const char *cred_hdr;             /* request (v1.28): header=NAME ("" : none) */
    const char *cred_scheme;          /* request (v1.28): header=NAME:SCHEME ("" : none) */
    const char *subagent;             /* exec (v1.28.1): subagent=NAME ("" : none) */
    int         subj;                 /* v1.31: the subject the rule decides for (for=), 0: the agent */
    int         confined_subj;        /* v1.31: the confined subject it launches, 0: none */
    bool        mcp_server;           /* v1.31: an `mcp server` line */
    const char *sha256;               /* v1.31: its sha256= ("" : none) */
    uint64_t    lbl_gain, lbl_need;   /* v1.46 step 1: label=, holding= (bits of the label table) */
} vdpc_rule_info_t;
int vdpc_rule_info(const vdpc_policy_t *p, size_t i, vdpc_rule_info_t *out);

/* v1.48 step 1 (docs/security/v1.48-mcp-arguments.md): an mcp tools/call
 * rule's arguments, as this parser read them. vdpc_rule_args: 1 with *n
 * matchers, `only` and `record-args=hash`; 0 if the rule names none; -1 if
 * there is no rule i. vdpc_rule_arg: matcher k (0 to n - 1). */
enum { VDPC_ARG_EQ = 1, VDPC_ARG_IN, VDPC_ARG_RANGE, VDPC_ARG_PREFIX, VDPC_ARG_GLOB, VDPC_ARG_ABSENT,
       VDPC_ARG_DROP, VDPC_ARG_SET, VDPC_ARG_BIND,
       VDPC_ARG_CMP, VDPC_ARG_TIME };   /* v1.54 (docs/security/v1.54-arg-compare.md, D1, D3) */
typedef struct {
    int         op;                   /* VDPC_ARG_* */
    const char *ptr;                  /* the pointer, as written */
    int         nval;                 /* EQ, SET: 1; IN: 1 to 16; PREFIX, GLOB: 1; else 0 */
    const char *val[16];              /* EQ, IN, SET: canonical JSON; PREFIX, GLOB: the decoded string */
    long long   lo, hi;               /* RANGE; TIME: the bounds' offsets from now, in seconds */
    int         cop;                  /* CMP: 1 eq, 2 ne, 3 lt, 4 le, 5 gt, 6 ge */
    const char *ptr2;                 /* CMP: the pointer compared with */
    int         tk;                   /* TIME: 1 before, 2 after, 3 within */
} vdpc_arg_info_t;
int vdpc_rule_args(const vdpc_policy_t *p, size_t i, int *n, bool *only, bool *hash);
int vdpc_rule_arg(const vdpc_policy_t *p, size_t i, int k, vdpc_arg_info_t *out);

/* v1.46 step 2: does rule i take part with labels held (bits of p->labels),
 * as vdpc_check_lbl counts it? 1, 0, or -1 if there is no rule i. (The
 * Warden's check that no earlier host rule holds on another candidate of a
 * connect counts only the rules that take part.) */
int vdpc_rule_takes_part(const vdpc_policy_t *p, size_t i, uint64_t held);

/* Does rule i's string atom hold on s? (Testing and audit: which rules match
 * a path, by the checker's own matchers.) 1, 0, or -1 if there is no rule i. */
int vdpc_holds(const vdpc_policy_t *p, size_t i, const char *s, size_t sl);
/* v1.48 step 3: does rule i's string atom alone (an mcp rule: its glob, not
 * its arguments) hold on s? 1, 0, or -1 if there is no rule i. (Which rules a
 * call's base brings in, for the audit's check of the arguments an object
 * carries.) */
int vdpc_glob_holds(const vdpc_policy_t *p, size_t i, const char *s, size_t sl);
/* v1.48 step 4 (D5): is nar exactly orig narrowed by rule i's drops and sets
 * (in the rule's order: a dropped pointer absent, a set one the rule's
 * literal, everything under either absent, the rest and +N as they were),
 * and does rule i hold on nar? 1, or 0 with *why. */
int vdpc_check_narrow(const vdpc_policy_t *p, size_t i, const char *orig, size_t ol, const char *nar, size_t nl,
                      const char **why);

/* v1.16: 1 if some admissible open(2) flags value of an open of path s is
 * decided by an allow rule (the agent could open s), 0 if none is. */
int vdpc_path_openable(const vdpc_policy_t *p, const char *s, size_t sl);

/* v1.28.1: 1 if some admissible flags value that writes (O_WRONLY, O_RDWR or
 * O_TRUNC) of an open of path s is decided by an allow rule, 0 if none is. */
int vdpc_path_writable(const vdpc_policy_t *p, const char *s, size_t sl);
/* v1.54 (D3, D9): an RFC 3339 time as the checker reads it, d[0, n): true
 * with *sec (UTC seconds since 1970) and *ns (the fraction), or false. The
 * checker's own reading, apart from the procedure's vdp_time_parse; the two
 * are fuzzed against each other (make fuzz-time). */
bool vdpc_time_parse(const char *d, size_t n, long long *sec, long *ns);

/* v1.42: a grant (smt_decide.h has its text), read by this parser on its
 * own. Only what a certificate needs is kept: its rules and the step_up
 * rule they fall under. */
typedef struct {
    vdpc_rule_t *rules;
    size_t       n;
    int          su_rule;             /* the step_up rule's index in the policy (-1: su_unknown) */
    bool         su_unknown;          /* v1.42 step 5: under the `on unknown defer escalate` line */
    uint64_t     held;                /* v1.46 step 4: `holding NAME[,...]`, the labels it is approved under */
    char         apv_iss[256], apv_sub[256], apv_group[129]; /* v1.47 step 1: `approver idp:ISS#SUB group=G` */
    int          apv_line;            /* ... its line, 0: none */
    uint32_t     count;               /* v1.51 step 2: `count N` (0: none, until alone) */
    bool         run;                 /* ... `for run=` given */
} vdpc_grant_t;
int  vdpc_grant_load(const vdpc_policy_t *p, const char *text, size_t len, vdpc_grant_t *g,
                     char *err, size_t errlen);
void vdpc_grant_free(vdpc_grant_t *g);

/* v1.42: check an ALLOW under grant g, for a call of subject subj. su is
 * the policy's half: step_up rule g->su_rule decides the call (as
 * vdpc_check_subj checks an allow rule: the first of the subject's rules to
 * hold, or with symbolic flags the one rule every flags value reaches). gc
 * is the grant's half: one of its rules decides the call among the grant's
 * own, as an allow rule. 1 if both are accepted, else 0 with the reason. */
int vdpc_check_grant(const vdpc_policy_t *p, const vdpc_grant_t *g, int subj, int kind,
                     const char *s, size_t sl, uint32_t flags, bool has_flags,
                     const vdpc_cert_t *su, const vdpc_cert_t *gc, char *why, size_t whylen);
/* v1.46 step 4: as vdpc_check_grant, with the run's labels held: the
 * policy's half is checked as vdpc_check_lbl checks it (su carrying the
 * same set), and the grant's holding set must be exactly held.
 * vdpc_check_grant is this with held 0. */
/* v1.51 step 3 (docs/security/v1.51-grant-count.md, D5): a use's number and
 * the grant's count, as the record gives them (has_use: cert_grant_use and
 * cert_grant_count given). Under a capped line they are required: count the
 * grant's own, or (v1.51.0) a multiple of it, the text approved for that many
 * proposals and joined, within the line's cap, and 1 <= use <= count; under an
 * uncapped line they are absent. 1, or 0 with why. */
int vdpc_check_grant_use(const vdpc_policy_t *p, const vdpc_grant_t *g, int has_use, uint32_t use, uint32_t count,
                         char *why, size_t wn);
int vdpc_check_grant_lbl(const vdpc_policy_t *p, const vdpc_grant_t *g, int subj, uint64_t held, int kind,
                         const char *s, size_t sl, uint32_t flags, bool has_flags,
                         const vdpc_cert_t *su, const vdpc_cert_t *gc, char *why, size_t whylen);
/* v1.42 step 5: a grant under a defer rule with escalate checks as one
 * under a step_up rule; one under the `on unknown defer escalate` line has
 * no rule of the policy holding on the call (a ground call; su names no
 * rule) as its policy's half. */

/* v1.42 step 5: check an ALLOW under a defer rule whose marker the Warden
 * found passing: c names the defer rule deciding the call (as an allow
 * rule's certificate, the first of the subject's rules to hold, or with
 * symbolic flags the one rule every flags value reaches). The marker itself
 * is the Warden's to check, and the record's to show. 1, or 0 with why. */
int vdpc_check_defer(const vdpc_policy_t *p, int subj, int kind, const char *s, size_t sl,
                     uint32_t flags, bool has_flags, const vdpc_cert_t *c, char *why, size_t whylen);
/* v1.46 step 1: as vdpc_check_defer, with labels held (as vdpc_check_lbl) */
int vdpc_check_defer_lbl(const vdpc_policy_t *p, int subj, uint64_t held, int kind, const char *s, size_t sl,
                         uint32_t flags, bool has_flags, const vdpc_cert_t *c, char *why, size_t whylen);

/* Hex form of the policy digest (65 bytes with the NUL). */
void vdpc_digest_hex(const vdpc_policy_t *p, char out[65]);

/* SHA-256 (FIPS 180-4), used for the policy digest. */
void vdpc_sha256(const void *data, size_t len, unsigned char out[32]);

#endif /* VAREK_VDP_CHECKER_H */
