"""The v1.60 probe's agent, on Google's Agent Runtime. It has no model: it
sends the one HTTP request it is told to send, and reports what came back."""
import gzip
import os
import ssl
import time

import httpx


def _send(spec, verify):
    body = spec.get("body", "").encode()
    if spec.get("fill"):
        body = body.replace(b"FILL", b"x" * int(spec["fill"]))
    if spec.get("gzip"):
        body = gzip.compress(body)
    content = body or None
    if spec.get("pause"):
        def parts():
            third = len(body) // 3 + 1
            for i in range(0, len(body), third):
                yield body[i:i + third]
                time.sleep(float(spec["pause"]))
        content = parts()
    t0 = time.monotonic()
    out = {"sent_bytes": len(body), "arrived_ms": []}
    with httpx.Client(verify=verify, timeout=60) as c:
        with c.stream(spec.get("method", "POST"), spec["url"],
                      headers=spec.get("headers", {}), content=content) as r:
            out["status"], out["http"] = r.status_code, r.http_version
            out["headers_ms"] = round((time.monotonic() - t0) * 1000)
            out["headers"] = [[k, v] for k, v in r.headers.multi_items() if k.lower() != "set-cookie"]
            text = b""
            for part in r.iter_raw():
                text += part
                if len(out["arrived_ms"]) < 40:
                    out["arrived_ms"].append(round((time.monotonic() - t0) * 1000))
    out["total_ms"] = round((time.monotonic() - t0) * 1000)
    out["bytes"], out["text"] = len(text), text[:3000].decode("utf-8", "replace")
    return out


class Agent:
    # Agent Runtime starts only an object with a method of this name (or with
    # stream_query and the like)
    def query(self, spec: dict) -> dict:
        first = None
        for how in ("httpx", "system"):
            try:
                out = _send(spec, True if how == "httpx" else ssl.create_default_context())
                out["trust"] = how
                break
            except Exception as e:  # reported, whatever it is
                out = {"error": type(e).__name__, "detail": str(e)[:500]}
                if first is None:
                    first = out
                if not isinstance(e, httpx.ConnectError):
                    break
        if first and first is not out:
            out["first_try"] = first
        out["environment"] = sorted(
            k for k in os.environ if any(w in k.upper() for w in ("PROXY", "CERT", "SSL", "GATEWAY", "CA_BUNDLE")))
        return out


root_agent = Agent()
