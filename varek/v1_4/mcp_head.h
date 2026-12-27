// SPDX-License-Identifier: MIT
// mcp_head.h — v1.60 step 1 (docs/security/v1.60-agent-gateway.md, D7): the
// header lines of an MCP call over HTTP, checked against its body. The same
// functions for the two programs that read such a call: warden-proxy
// (warden_proxy_mcp.inc.c, from which they come: v1.31) and warden-hooks,
// for the calls Google's Agent Gateway asks about.
//
// head[0, n) is the lines "Name: value", each ended by CR LF, without the
// request line; an empty line ends them.

#ifndef VAREK_MCP_HEAD_H
#define VAREK_MCP_HEAD_H

#include "mcp_json.h"

#include <stdio.h>
#include <string.h>
#include <strings.h>

/* The value of header name, spaces and tabs around it trimmed. 1 found
 * (once), 0 absent, -1 given more than once. */
static int mh_find(const uint8_t *head, size_t n, const char *name, const uint8_t **v, size_t *vn) {
    const uint8_t *line = head, *end = head + n;
    size_t nl = strlen(name);
    int found = 0;
    while (line < end) {
        const uint8_t *eol = memmem(line, (size_t)(end - line), "\r\n", 2);
        if (!eol || eol == line) break;
        const uint8_t *colon = memchr(line, ':', (size_t)(eol - line));
        if (colon && (size_t)(colon - line) == nl && !strncasecmp((const char *)line, name, nl)) {
            if (found++) return -1;
            const uint8_t *a = colon + 1, *b = eol;
            while (a < b && (*a == ' ' || *a == '\t')) a++;
            while (b > a && (b[-1] == ' ' || b[-1] == '\t')) b--;
            *v = a;
            *vn = (size_t)(b - a);
        }
        line = eol + 2;
    }
    return found;
}

/* v1.31 review: a Content-Type that says application/json in UTF-8: the
 * media type (any case), then at most a charset parameter of utf-8 (quoted
 * or not, any case), spaces and tabs around ';' and '=' allowed */
static bool mh_json_type(const uint8_t *v, size_t n) {
    static const char kType[] = "application/json";
    size_t tl = sizeof kType - 1, i = tl;
    if (n < tl || strncasecmp((const char *)v, kType, tl)) return false;
    while (i < n && (v[i] == ' ' || v[i] == '\t')) i++;
    if (i == n) return true;
    if (v[i++] != ';') return false;
    while (i < n && (v[i] == ' ' || v[i] == '\t')) i++;
    if (n - i < 7 || strncasecmp((const char *)v + i, "charset", 7)) return false;
    i += 7;
    while (i < n && (v[i] == ' ' || v[i] == '\t')) i++;
    if (i == n || v[i++] != '=') return false;
    while (i < n && (v[i] == ' ' || v[i] == '\t')) i++;
    bool q = i < n && v[i] == '"';
    if (q) i++;
    if (n - i < 5 || strncasecmp((const char *)v + i, "utf-8", 5)) return false;
    i += 5;
    if (q && (i == n || v[i++] != '"')) return false;
    while (i < n && (v[i] == ' ' || v[i] == '\t')) i++;
    return i == n;
}

/* v1.31 review: the body is read as UTF-8 JSON, so it must be sent as that:
 * one Content-Type, application/json, no charset but UTF-8, and no content
 * coding (a server that decodes by the charset or the coding would read
 * other bytes than the ones decided). 0, or -1 with why. */
static int mh_check_type(const uint8_t *head, size_t n, char *why, size_t wn) {
    const uint8_t *v;
    size_t vn;
    int r = mh_find(head, n, "Content-Type", &v, &vn);
    if (r != 1 || !mh_json_type(v, vn)) {
        snprintf(why, wn, "the Content-Type is not application/json in UTF-8");
        return -1;
    }
    r = mh_find(head, n, "Content-Encoding", &v, &vn);
    if (r < 0 || (r == 1 && !(vn == 8 && !strncasecmp((const char *)v, "identity", 8)))) {
        snprintf(why, wn, "the body has a Content-Encoding");
        return -1;
    }
    return 0;
}

/* The transport's own headers, when present, are the body's values. 0, or -1
 * with why. */
static int mh_check_names(const uint8_t *head, size_t n, const mj_call_t *c, char *why, size_t wn) {
    char hv[MJ_NAME_MAX];
    const uint8_t *v;
    size_t vn;
    int r = mh_find(head, n, "Mcp-Method", &v, &vn);
    if (r < 0 || (r == 1 && (mj_header_value((const char *)v, vn, hv, sizeof hv) < 0 || strcmp(hv, c->method)))) {
        snprintf(why, wn, "the Mcp-Method header does not match the body");
        return -1;
    }
    r = mh_find(head, n, "Mcp-Name", &v, &vn);
    if (r < 0 || (r == 1 && (!c->has_name || mj_header_value((const char *)v, vn, hv, sizeof hv) < 0 || strcmp(hv, c->name)))) {
        snprintf(why, wn, "the Mcp-Name header does not match the body");
        return -1;
    }
    return 0;
}

#endif
