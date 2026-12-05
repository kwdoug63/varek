// SPDX-License-Identifier: MIT
// The hosted demo's page: sign in with a code, start a run, watch it, answer the held call.
"use strict";
(function () {
  const $ = (id) => document.getElementById(id);
  const TITLES = { secops: "Security Operations", healthcare: "Healthcare", defense: "Defense" };
  let run = null, timer = null, heldAt = null, retry = null;

  function show(id) {
    for (const s of ["signin", "choose", "run"]) $(s).hidden = s !== id;
  }

  async function api(method, path, body) {
    const opt = { method, credentials: "same-origin", headers: {} };
    if (body !== undefined) {
      opt.headers["Content-Type"] = "application/json";
      opt.body = JSON.stringify(body);
    }
    const r = await fetch(path, opt);
    let data = {};
    try { data = await r.json(); } catch (e) { /* not JSON */ }
    return { status: r.status, data };
  }

  function chooseView(me) {
    $("signout").hidden = false;
    if (me.paused) {
      $("runs-left").textContent = "The demo is paused just now. Please try again later.";
    } else if (me.runs_left > 0) {
      const until = me.expires ? new Date(me.expires * 1000).toLocaleString() : "";
      $("runs-left").textContent = me.runs_left + (me.runs_left === 1 ? " run" : " runs") +
        " left on your code" + (until ? ", until " + until : "") + ". Each run takes up to about two minutes.";
    } else {
      $("runs-left").textContent = "Your code has no runs left. Ask for another code to run more.";
    }
    for (const b of document.querySelectorAll(".card")) b.disabled = !(me.runs_left > 0) || me.paused;
    show("choose");
  }

  // resume: reopen the session's last run (on loading the page), not after "Run another"
  async function refresh(resume = true) {
    const { data } = await api("GET", "/api/me");
    if (!data.signed_in) { show("signin"); $("signout").hidden = true; return; }
    if (data.run && resume) { watch(data.run); return; }
    chooseView(data);
  }

  async function signin(code) {
    $("signin-error").textContent = "";
    const { status, data } = await api("POST", "/api/login", { code });
    if (status !== 200) { $("signin-error").textContent = data.error || "Sign-in failed."; show("signin"); return; }
    chooseView(data);
  }

  async function start(scenario) {
    $("choose-error").textContent = "";
    clearTimeout(retry);
    const { status, data } = await api("POST", "/api/run", { scenario });
    if (status === 200) { watch(data.run, scenario); return; }
    $("choose-error").textContent = data.error || "The run couldn't start.";
    if (data.busy) retry = setTimeout(() => start(scenario), 15000);
  }

  function watch(id, scenario) {
    run = id; heldAt = null;
    $("run-title").textContent = scenario ? TITLES[scenario] : "Your run";
    $("console").textContent = "";
    $("held").hidden = true; $("done").hidden = true;
    $("run-status").textContent = "Starting…";
    show("run");
    clearInterval(timer);
    poll();
    timer = setInterval(poll, 1000);
  }

  async function poll() {
    if (!run) return;
    const { status, data } = await api("GET", "/api/run/" + run);
    if (status !== 200) { clearInterval(timer); refresh(); return; }
    if (data.scenario) $("run-title").textContent = TITLES[data.scenario] || "Your run";
    if ($("console").textContent !== data.text) {
      $("console").textContent = data.text;
      $("console").scrollTop = $("console").scrollHeight;
    }
    if (data.held) {
      if (heldAt === null) heldAt = Date.now();
      const left = Math.max(0, 120 - Math.floor((Date.now() - heldAt) / 1000));
      $("countdown").textContent = "About " + left + " s left.";
      $("held").hidden = false;
    } else {
      $("held").hidden = true;
    }
    if (data.state === "running") {
      $("run-status").textContent = data.decision ? "You " + (data.decision === "approve" ? "approved" : "denied") +
        " the call. The run is finishing, then VAREK audits it from the saved evidence…" :
        "Running: the Warden is deciding each call the agent makes…";
    }
    if (data.state === "done") {
      clearInterval(timer);
      $("run-status").textContent = "Done.";
      $("result").textContent = data.result === "PASS" ?
        "DEMO RESULT: PASS. Every step was decided as the policy says, the audit passed, and each tampered copy was caught." :
        "This run didn't go as expected. The output above says where.";
      $("result").className = data.result === "PASS" ? "pass" : "error";
      $("evidence").hidden = !data.evidence;
      $("evidence").href = "/api/run/" + run + "/evidence";
      $("done").hidden = false;
    }
  }

  async function decide(decision) {
    $("approve").disabled = $("deny").disabled = true;
    const { status, data } = await api("POST", "/api/run/" + run + "/decide", { decision });
    if (status !== 200) $("run-status").textContent = data.error || "That didn't go through.";
    $("approve").disabled = $("deny").disabled = false;
    poll();
  }

  $("signin-form").addEventListener("submit", (e) => { e.preventDefault(); signin($("code").value); });
  for (const b of document.querySelectorAll(".card")) b.addEventListener("click", () => start(b.dataset.scenario));
  $("approve").addEventListener("click", () => decide("approve"));
  $("deny").addEventListener("click", () => decide("deny"));
  $("again").addEventListener("click", () => { run = null; clearInterval(timer); refresh(false); });
  $("signout").addEventListener("click", async () => {
    await api("POST", "/api/logout", {}); run = null; clearInterval(timer); refresh();
  });

  // A link with ?code=… signs in at once; the code then leaves the address bar.
  const code = new URLSearchParams(location.search).get("code");
  if (code) {
    history.replaceState(null, "", location.pathname);
    signin(code);
  } else {
    refresh();
  }
})();
