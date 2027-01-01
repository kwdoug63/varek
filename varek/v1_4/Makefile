# SPDX-License-Identifier: MIT
#
# VAREK Warden v1.4 reference build.

CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra -Wpedantic -Wno-unused-parameter \
           -D_GNU_SOURCE -std=gnu11
LDFLAGS ?=
LDLIBS  ?= -lseccomp

# v1.41: VAREK's one crypto backend. Every hash, signature and random byte the
# Warden, the checker and the tools use goes through varek_fips.c to the host's
# OpenSSL 3 provider; VAREK carries no cryptography of its own and no longer
# links libsodium (through v1.40 it did, for the audit chain and Ed25519).
CRYPTO  := varek_fips.c varek_fips.h varek_keyspec.c varek_keyspec.h

# v1.41: the Defense build, `make DEFENSE=1`. It differs from the open-source
# core in two ways, both fixed at build time:
#   VAREK_REQUIRE_FIPS     the Warden (and warden-secrets) refuse to start
#                          unless the host's FIPS 140-3 validated OpenSSL
#                          provider services their hashing and signing.
#   VAREK_NO_TLS_INSPECT   the egress proxy's TLS-inspecting mode (v1.26.1) is
#                          not compiled in: warden-proxy links no TLS or crypto
#                          library at all, proxy_ca.c is not built, and the
#                          Warden refuses a policy that says `proxy inspect`
#                          (and so request rules, mcp rules, credentials and
#                          passthrough hosts, which need it).
# (The two -D switches are added at the end of this file: see there.)
DEFENSE ?= 0
ifeq ($(DEFENSE),1)
PROXY_SRC  := warden_proxy_helper.c proxy_parse.c mcp_json.c
PROXY_LIBS :=
else
PROXY_SRC  := warden_proxy_helper.c proxy_parse.c proxy_ca.c mcp_json.c mcp_args.c mcp_nfc.c varek_fips.c
PROXY_LIBS := -lssl -lcrypto
endif

# v1.6 plan-graph integration. The Warden references these symbols
# directly; -I../../v1_6 lets warden.c #include the v1.6 headers.
V1_6_DIR  := ../../v1_6
V1_6_SRC  := $(V1_6_DIR)/execution_plan.c \
             $(V1_6_DIR)/plan_evaluator.c \
             $(V1_6_DIR)/warden_adapter.c \
             $(V1_6_DIR)/pathology.c \
             $(V1_6_DIR)/plan_parser.c
CFLAGS    += -I$(V1_6_DIR)

# v1.9.3 lifecycle coupling (supervisor/target lifetime).
V1_7_DIR  := ../../v1_7
LIFECYCLE := $(V1_7_DIR)/warden_lifecycle.c
CFLAGS    += -I$(V1_7_DIR)

# v1.18.0: the --plan gate's data-flow check (v1.7), refusal breaker (v1.8.2)
# and progress-safety check (v1.9), for --flow-policy.
FLOW_SRC  := $(V1_7_DIR)/plan_dataflow.c $(V1_7_DIR)/plan_dataflow_adapter.c \
             $(V1_7_DIR)/plan_dataflow_pathology.c $(V1_7_DIR)/plan_warden_binding.c \
             $(V1_7_DIR)/plan_policy_config.c $(V1_7_DIR)/plan_breaker.c \
             $(V1_7_DIR)/plan_progress.c

BINS := warden warden-proxy warden-secrets warden-notify warden-hooks target_demo bench_target tools/vdp_check tools/vdp_cert_check tools/varek_keygen tools/bench_workload

.PHONY: all deps deps-check deps-check-ssl preflight install uninstall test-cli clean run-demo run-bench run-bench-v14 run-plan-demo run-conformance check-kernel test-lifecycle test-v112 test-v1121 test-v1122 test-v1123 test-v1124 test-v1130 test-v1140 test-v1150 test-v1160 test-v1161 test-v1162 test-v1410 test-v1420 test-v1430 test-v1460 test-v1470 test-v1480 test-v1490 test-v1500 test-v1510 test-v1511 test-v1520 test-v1530 test-v1540 test-v1550 test-v1560 test-v1570 test-v1580 test-v1600 test-tables test-proxy-ca fips-acceptance test-v1170 test-v1180 test-v1190 test-v1200 test-v1210 test-v1211 test-v1240 test-v1250 test-v1260 test-v1261 test-v1270 test-v1271 test-v1280 test-v1281 test-v1290 test-v1310 test-v1311 test-v1320 test-v1321 test-v1340 test-v1350 test-v1300 test-v1300-oflags test-varek-k8s test-varek-chart sweep-v1340 test-v1340-kind test-v1340-apiserver varek-nri varek-admission varek-svid varek-extproc test-varek-extproc test-node-json test-mcp-json fuzz-mcp-args fuzz-mcp-args-libfuzzer fuzz-grant fuzz-grant-libfuzzer fuzz-node-json fuzz-node-json-libfuzzer fuzz-time fuzz-time-libfuzzer fuzz-hooks-front nfc-tables latency-v1260 latency-v1261 latency-v1270 latency-v1281 latency-v1290 latency-v1310 latency-v1420 latency-v1460 latency-v1480 latency-v1490 fuzz-proxy-parse fuzz-proxy-parse-libfuzzer crosscheck crosscheck-profiles harness video-v112

all: $(BINS)

# v1.16.1: the Warden needs the libseccomp headers and (v1.41) OpenSSL 3's;
# v1.26.1: warden-proxy needs OpenSSL's. Checked when (and only when) one of
# them is about to be built, naming the command that installs them; `make
# deps` runs that command.
deps-check:
	@printf '#include <seccomp.h>\n#include <openssl/evp.h>\n' | $(CC) -E -x c - >/dev/null 2>&1 || { \
	    echo "ERROR: the Warden needs the libseccomp and OpenSSL 3 (libcrypto) development headers."; \
	    echo "  Debian/Ubuntu: sudo apt-get update && sudo apt-get install -y build-essential libseccomp-dev libssl-dev"; \
	    echo "  Fedora/RHEL:   sudo dnf install -y gcc make libseccomp-devel openssl-devel"; \
	    echo "  or run: make deps"; exit 1; }

deps-check-ssl:
	@printf '#include <openssl/ssl.h>\n#include <openssl/pkcs12.h>\n' | $(CC) -E -x c - >/dev/null 2>&1 || { \
	    echo "ERROR: warden-proxy (the egress proxy) needs the OpenSSL development headers."; \
	    echo "  Debian/Ubuntu: sudo apt-get install -y libssl-dev"; \
	    echo "  Fedora/RHEL:   sudo dnf install -y openssl-devel"; \
	    echo "  or run: make deps"; exit 1; }

deps:
	@if command -v apt-get >/dev/null 2>&1; then \
	    sudo apt-get update && sudo apt-get install -y build-essential libseccomp-dev libssl-dev; \
	elif command -v dnf >/dev/null 2>&1; then \
	    sudo dnf install -y gcc make libseccomp-devel openssl-devel; \
	else echo "install libseccomp and OpenSSL 3 (development packages) with your package manager"; exit 1; fi

# v1.16.1: check a deployment before running it (dependencies, build, policy,
# the verdict stream / key / anchor locations the Warden refuses, and with
# --run a real trial run). Example:
#   make preflight POLICY=policies/finance.policy.txt LOG=/var/log/varek/verdicts.log
preflight:
	@./tools/varek_preflight.sh "$(POLICY)" $(if $(LOG),--log "$(LOG)") $(if $(KEY),--sign-key "$(KEY)") $(if $(ANCHOR),--anchor "$(ANCHOR)") $(if $(FLOW),--flow-policy "$(FLOW)") $(if $(STATE),--breaker-state "$(STATE)") $(if $(RUN),--run)

CHECKER := checker/vdp_checker.c checker/vdp_checker.h

# v1.24: the resolution table (warden_resolve.c) runs a resolver thread and
# uses the host's resolver library.
RESOLVE := warden_resolve.c warden_resolve.h warden_names.inc.c warden_stub.inc.c warden_synth.inc.c warden_pxdecide.inc.c warden_trust.inc.c shared_domains.c shared_domains.h warden_proxy.c warden_proxy.h proxy_parse.h warden_secrets.c warden_secrets.h warden_revoke.inc.c

warden: warden.c mcp_args.h warden_tables.h warden_proxy.h warden_node.inc.c node_json.c node_json.h warden_oci.c warden_oci.h warden_net.inc.c warden_names.inc.c warden_stub.inc.c warden_synth.inc.c warden_pxdecide.inc.c warden_chatgpt.inc.c warden_trust.inc.c warden_exec.inc.c warden_noexec.inc.c warden_subagent.inc.c warden_revoke.inc.c warden_grant.inc.c warden_signed.inc.c varek_approval.h warden_notify.inc.c warden_notify.h warden_asagent.inc.c warden_change.inc.c warden_hold.inc.c warden_credfile.inc.c warden_hwkey.inc.c warden_signer.inc.c warden_hooks.inc.c warden_agentgw.inc.c warden_hooks.h warden_baseline_filter.c smt_decide.c smt_decide.h $(CHECKER) $(CRYPTO) $(RESOLVE) $(LIFECYCLE) $(FLOW_SRC) $(V1_6_SRC)
	@$(MAKE) -s --no-print-directory deps-check
	@# v1.27: Landlock does not govern a memfd, so the agent must never make one
	@# (docs/security/v1.27-program-launches.md): memfd_create stays hard-denied
	@awk '/^static const char \*kHardDeny\[\]/,/NULL/' warden_baseline_filter.c | grep -q '"memfd_create"' || \
	    { echo "warden: memfd_create must stay in the filter's hard-deny set (v1.27)"; exit 1; }
	@# v1.32: a sub-agent launch is told by its memory layout, which only a
	@# launch or prctl(PR_SET_MM) changes, so PR_SET_MM (35) is never admitted,
	@# and a new prctl rule is a change to look at here
	@! awk '/^static const unsigned long kPrctlAdmit\[\]/,/^};/' warden_baseline_filter.c | grep -qE 'PR_SET_MM|\<35\>|0x23\>' || \
	    { echo "warden: prctl(PR_SET_MM) must stay refused (v1.32, the layout settling)"; exit 1; }
	@[ "$$(grep -c 'SCMP_ACT_ALLOW, SCMP_SYS(prctl)' warden_baseline_filter.c)" = 2 ] || \
	    { echo "warden: a prctl rule changed: check it admits no PR_SET_MM (v1.32), then this count"; exit 1; }
	$(CC) $(CFLAGS) -pthread $(LDFLAGS) -o $@ warden.c node_json.c warden_oci.c warden_baseline_filter.c smt_decide.c checker/vdp_checker.c varek_fips.c varek_keyspec.c warden_resolve.c shared_domains.c warden_proxy.c warden_secrets.c $(LIFECYCLE) $(FLOW_SRC) $(V1_6_SRC) $(LDLIBS) -lcrypto -lresolv

# v1.26.1: the egress proxy, its own program (the Warden starts it from a
# sealed copy whose SHA-256 it records). It links no libseccomp and never
# holds the signing key; v1.26.1 inspecting mode links OpenSSL here (through
# the v1.41 backend for its digests). v1.41 Defense build: inspecting mode is
# not compiled in and the proxy links no TLS or crypto library (PROXY_SRC,
# PROXY_LIBS above).
warden-proxy: warden_proxy_helper.c warden_proxy_mcp.inc.c mcp_head.h warden_proxy.h proxy_parse.c proxy_parse.h proxy_ca.c proxy_ca.h mcp_json.c mcp_json.h mcp_args.c mcp_args.h mcp_nfc.c mcp_nfc.h mcp_nfc_tables.h $(CRYPTO)
	@[ "$(DEFENSE)" = 1 ] || $(MAKE) -s --no-print-directory deps-check-ssl
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(PROXY_SRC) $(PROXY_LIBS)

# v1.55 step 1b: warden-hooks, the parser of Claude Enterprise's hook
# frames for warden --decide-hooks (warden_hooks.h); seccomp-confined
warden-hooks: warden_hooks_helper.c warden_hooks.h warden_proxy.h mcp_json.c mcp_json.h mcp_head.h node_json.c node_json.h mcp_args.c mcp_args.h mcp_nfc.c mcp_nfc.h mcp_nfc_tables.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ warden_hooks_helper.c node_json.c mcp_json.c mcp_args.c mcp_nfc.c -lseccomp

# v1.28: warden-secrets, the helper that fetches the credentials a policy
# names (file, HashiCorp Vault, AWS Secrets Manager). Its own program, as
# the proxy is, so the Warden links no TLS code; it never sees a value.
warden-secrets: warden_secrets_helper.c warden_secrets.h mcp_json.c mcp_json.h mcp_aud.h $(CRYPTO)
	@$(MAKE) -s --no-print-directory deps-check-ssl
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ warden_secrets_helper.c mcp_json.c varek_fips.c -lssl -lcrypto

# v1.42 step 7: warden-notify, the helper that posts each proposal of a
# `step_up ... notify=URL` rule to its webhook. Its own program, as
# warden-secrets is, so the Warden links no TLS code.
warden-notify: warden_notify_helper.c warden_notify.h $(CRYPTO)
	@$(MAKE) -s --no-print-directory deps-check-ssl
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ warden_notify_helper.c varek_fips.c -lssl -lcrypto

# v1.15, TEST ONLY: a Warden whose decision procedure has a planted bug (a path
# ending in /.inject is decided SATISFIED). test_v1150.sh uses it to show that
# the certificate checker refuses the wrong verdict. Never deploy it.
warden_faultinject: warden.c warden_node.inc.c node_json.c node_json.h warden_oci.c warden_oci.h warden_net.inc.c warden_exec.inc.c warden_noexec.inc.c warden_baseline_filter.c smt_decide.c smt_decide.h $(CHECKER) $(CRYPTO) $(RESOLVE) $(LIFECYCLE) $(FLOW_SRC) $(V1_6_SRC)
	@$(MAKE) -s --no-print-directory deps-check
	$(CC) $(CFLAGS) -DVDP_FAULT_INJECT -pthread $(LDFLAGS) -o $@ warden.c node_json.c warden_oci.c warden_baseline_filter.c smt_decide.c checker/vdp_checker.c varek_fips.c varek_keyspec.c warden_resolve.c shared_domains.c warden_proxy.c warden_secrets.c $(LIFECYCLE) $(FLOW_SRC) $(V1_6_SRC) $(LDLIBS) -lcrypto -lresolv

# v1.15: command-line front end to the certificate checker (policy digest,
# batch certificate checks). Links the checker only, never smt_decide.c.
tools/vdp_cert_check: tools/vdp_cert_check.c $(CHECKER) $(CRYPTO)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tools/vdp_cert_check.c checker/vdp_checker.c varek_fips.c -lcrypto

# v1.16: a key pair for signing the verdict stream (--sign-key); v1.41: ECDSA
# P-384 (PKCS#8 PEM), made by the host provider through the backend.
tools/varek_keygen: tools/varek_keygen.c varek_approval.h $(CRYPTO)
	@$(MAKE) -s --no-print-directory deps-check-ssl
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tools/varek_keygen.c varek_fips.c varek_keyspec.c -lcrypto

# v1.13: command-line front end to the SMT decision procedure (lint, analyze,
# batch queries); the same smt_decide.c the Warden runs.
tools/vdp_check: shared_domains.c shared_domains.h tools/vdp_check.c smt_decide.c smt_decide.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tools/vdp_check.c smt_decide.c shared_domains.c

target_demo: target_demo.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

bench_target: bench_target.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

# v1.22: the workload behind `varek bench`. Static where the host has a static
# libc (Debian/Ubuntu: libc6-dev; Fedora/RHEL/Amazon Linux: glibc-static), so a
# run under the Warden makes no loader opens; otherwise dynamic, and the bench
# adds read-only loader rules to the policy it runs with.
tools/bench_workload: tools/bench_workload.c
	@if printf 'int main(void){return 0;}\n' | $(CC) -static -x c -o $@.probe - 2>/dev/null; then \
	    rm -f $@.probe; \
	    echo "$(CC) $(CFLAGS) $(LDFLAGS) -static -o $@ $<"; \
	    $(CC) $(CFLAGS) $(LDFLAGS) -static -o $@ $<; \
	else \
	    rm -f $@.probe; \
	    echo "note: no static libc; building $@ dynamically (install glibc-static or libc6-dev for a static build)"; \
	    $(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<; \
	fi

check-kernel:
	@uname -r | awk -F. '{ \
	  if ($$1 < 5 || ($$1 == 5 && $$2 < 14)) { \
	    print "WARN: kernel " $$0 " < 5.14 — SECCOMP_ADDFD_FLAG_SEND missing"; \
	    exit 1; \
	  } else { \
	    print "OK:   kernel " $$0 " supports required seccomp features"; \
	  } \
	}'

run-demo: warden target_demo
	@sudo ./warden policy.txt -- ./target_demo

run-plan-demo: warden target_demo
	@sudo ./warden policy.txt --plan $(V1_6_DIR)/sample_plan.txt -- ./target_demo

# v1.22: `varek bench` (native vs Warden, per kind of call, every verdict
# checked). The v1.4 bench (Warden-side decision latency only) stays as
# run-bench-v14.
run-bench: warden tools/vdp_check tools/vdp_cert_check tools/bench_workload
	@sudo ./tools/varek bench --bare

run-bench-v14: warden bench_target
	@sudo ./warden policy.txt -- ./bench_target 10000 2> bench.log
	@python3 bench_summarize.py bench.log

# v1.9.3 lifecycle coupling, end to end: kills the Warden (SIGKILL and
# SIGTERM) and asserts the agent and its descendants die with it.
tests/lifecycle_target: tests/lifecycle_target.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

tests/test_v193_lifecycle: tests/test_v193_lifecycle.c $(LIFECYCLE)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

test-lifecycle: warden tests/lifecycle_target tests/test_v193_lifecycle
	@sudo ./tests/test_v193_lifecycle ./warden ./policy.txt $(abspath tests/lifecycle_target)

# v1.12 mediation regression: resolve-then-decide (traversal, symlink,
# /proc/self), audit-log soundness, and datagram-egress mediation. The probe is
# built static so its own loader opens stay out of policy.
tests/v112_probe: tests/v112_probe.c
	$(CC) $(CFLAGS) $(LDFLAGS) -static -o $@ $<

test-v112: warden tests/v112_probe
	@sudo ./tests/test_v112.sh ./warden tests/v112_policy.txt $(abspath tests/v112_probe)

# v1.12.1 regression: denied opens have no side effect, the verdict stream is
# authenticated (relayed agent stderr, run id, seq, framing; the exporter
# refuses forged or foreign records), and inbound networking is refused.
tests/v1121_probe: tests/v1121_probe.c
	$(CC) $(CFLAGS) $(LDFLAGS) -static -o $@ $<

test-v1121: warden tests/v1121_probe
	@sudo ./tests/test_v1121.sh ./warden tests/v1121_policy.txt $(abspath tests/v1121_probe) tools/varek_cyclonedx.py

# v1.12.2 regression: threads (clone3 answers ENOSYS so libc falls back to the
# inspectable clone), wait4/waitid, the narrow ioctl allowlist, and the kill
# report. Runs the filter unit test first, then the probe under the Warden.
tests/v1122_probe: tests/v1122_probe.c
	$(CC) $(CFLAGS) $(LDFLAGS) -static -pthread -o $@ $<

tests/test_v14_filter: tests/test_v14_filter.c warden_baseline_filter.c
	$(CC) $(CFLAGS) -I. $(LDFLAGS) -pthread -o $@ $^ $(LDLIBS)

test-v1122: warden tests/v1122_probe tests/test_v14_filter
	@sudo ./tests/test_v14_filter
	@sudo ./tests/test_v1122.sh ./warden tests/v1122_policy.txt $(abspath tests/v1122_probe) tools/varek_cyclonedx.py

# v1.12.3 regression: symlinks are followed and decided on the canonical path,
# so dynamically linked agents start; /proc/self maps to the agent; escapes and
# foreign /proc stay refused. The probe is built DYNAMICALLY on purpose (its own
# loader opens must succeed).
tests/v1123_probe: tests/v1123_probe.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $<

test-v1123: warden tests/v1123_probe
	@sudo ./tests/test_v1123.sh ./warden tests/v1123_policy.txt $(abspath tests/v1123_probe) tools/varek_cyclonedx.py

# v1.12.4 regression: the --plan gate authorizes plans that open policy-allowed
# files again (a file_open node was always UNKNOWN from v1.12.0 because the plan
# decider never filled the resolved path the file-open decision reads). No probe:
# it drives the Warden's pre-fork --plan path directly.
test-v1124: warden
	@sudo ./tests/test_v1124.sh ./warden

# v1.13: the SMT decision procedure in the enforcement path. Flag-fragment
# enforcement under a live Warden, load-time dead-rule analysis, parser
# refusals, lint of the shipped policies, the --plan gate's symbolic flags, the
# solver cross-check and the harness gate. Needs python3 and
# tools/requirements-crosscheck.txt.
tests/v1130_probe: tests/v1130_probe.c
	$(CC) $(CFLAGS) $(LDFLAGS) -static -o $@ $<

test-v1130: warden tools/vdp_check tests/v1130_probe
	@sudo ./tests/test_v1130.sh ./warden ./tools/vdp_check $(abspath tests/v1130_probe)

# v1.14: the bounded string fragment (exact / prefix / suffix / contains / glob
# matchers). Enforcement under a live Warden (on resolved paths, through a
# symlink), load-time analysis by the automaton search, parser refusals and
# v1.13 compatibility, the --plan gate, the cross-check and the harness gate.
tests/v1140_probe: tests/v1140_probe.c
	$(CC) $(CFLAGS) $(LDFLAGS) -static -o $@ $<

test-v1140: warden tools/vdp_check tests/v1140_probe
	@sudo ./tests/test_v1140.sh ./warden ./tools/vdp_check $(abspath tests/v1140_probe)

# v1.15: certificates. Every authorization carries a certificate the
# independent checker accepted in-line; the audit tool re-checks a saved
# stream; a planted procedure bug (warden_faultinject) is refused by the
# checker; the --plan gate; forged certificates; the cross-check with --cert.
tests/v1150_probe: tests/v1150_probe.c
	$(CC) $(CFLAGS) $(LDFLAGS) -static -o $@ $<

test-v1150: warden warden_faultinject tools/vdp_check tools/vdp_cert_check tests/v1150_probe
	@sudo ./tests/test_v1150.sh ./warden ./warden_faultinject ./tools/vdp_check ./tools/vdp_cert_check $(abspath tests/v1150_probe)

# v1.16: the verdict stream against its holder (hash chain, Ed25519-signed
# checkpoints, the external anchor, tampering by a holder with and without the
# key, anchor failures, startup refusals) and the 4,096-token glob cap.
tests/v1160_probe: tests/v1160_probe.c
	$(CC) $(CFLAGS) $(LDFLAGS) -static -o $@ $<

test-v1160: warden tools/vdp_check tools/vdp_cert_check tools/varek_keygen tests/v1160_probe
	@sudo ./tests/test_v1160.sh ./warden ./tools/vdp_check ./tools/vdp_cert_check ./tools/varek_keygen $(abspath tests/v1160_probe)

# v1.41: no cryptography of VAREK's own. The crypto backend alone (known
# answers, RFC 6979's P-384 vectors, the Defense switch's fail-closed init), no
# libsodium in any binary or source and no hash of VAREK's own, the Defense
# build (make DEFENSE=1, in a copy of the tree: its egress proxy links no TLS
# or crypto library, its Warden refuses to run off FIPS mode) and a policy
# with `proxy inspect` refused with inspecting mode left out. On a host in
# FIPS mode it also audits a Defense run with --require-fips; the full RHEL 9
# FIPS-mode acceptance is tests/fips_acceptance.sh (make fips-acceptance).
test-v1410: all
	@sudo ./tests/test_v1410.sh

# v1.42 (docs/security/v1.42-step-up-defer.md): approvals as grants, STEP_UP
# and DEFER. Step 1: the grammar, grants and the two-part certificate, in the
# decision procedure and the certificate checker; step 2: runtime grants in
# mode=grant, the approvers' socket, the audit (as root).
test-v1420: warden warden-proxy warden-notify tools/vdp_check tools/vdp_cert_check tools/varek_keygen
	@sudo ./tests/test_v1420.sh

# v1.43 step 4 (docs/security/v1.43-palantir-ontology-mcp.md): `mcp gateway`,
# the grammar in all three readings, and gateway mode under a real Warden
test-v1430: warden warden-proxy warden-secrets tools/vdp_check tools/vdp_cert_check
	@./tests/test_v1430.sh ./tools/vdp_check ./tools/vdp_cert_check ./warden

# v1.46 (docs/security/v1.46-data-flow.md): data flow across calls. Step 1:
# label, label= and holding=, the decision with labels held and its
# certificates, in the decision procedure, the certificate checker and the
# oracle; the Warden refuses a policy with labels until step 2 (no root)
test-v1460: warden warden-proxy tools/vdp_check tools/vdp_cert_check tests/v1281_sub
	@./tests/test_v1460.sh

# v1.47 (docs/security/v1.47-approver-identity.md): approvers from an
# identity provider. Step 1: trust approver-issuer, approvers=idp:GROUP and a
# grant's approver line, in the decision procedure, the certificate checker
# and the oracle (no root). Step 2: approvers' ID tokens, verified by
# warden-secrets and the Warden, and the audit's checks (root). Step 3a: the
# approval relay, with Slack and an IdP's sign-in (stand-ins; root). Step 3b:
# the relay for Teams (Bot Framework stand-ins; root). Step 4: revoking a
# grant (D7), by root, an approver, or the relay (root)
test-v1470: warden warden-secrets warden-notify tools/vdp_check tools/vdp_cert_check
	@sudo ./tests/test_v1470.sh

# v1.48 an MCP call's arguments (docs/security/v1.48-mcp-arguments.md).
# Step 1: arg, only and record-args=hash in the procedure, the checker and the
# oracle; calls with arguments decided on D4's object, their certificates
# checked; the Warden's refusal until step 3 (no root). Step 2: the proxy's
# reading of a call's arguments and its NFC, against Python's (no root).
# Step 3: calls decided on their arguments under a real Warden in gateway
# mode, recorded, and the audit's checks (root)
test-v1480: warden warden-proxy warden-secrets warden-notify tools/vdp_check tools/vdp_cert_check tests/mcp_args_test
	@sudo ./tests/test_v1480.sh

# v1.49: hardware-backed signing keys (docs/security/v1.49-hardware-roots.md):
# the run's key in a PKCS#11 token (SoftHSM2) and a TPM 2.0 (swtpm), through
# OpenSSL's pkcs11 and tpm2 providers. Needs softhsm2, opensc, pkcs11-provider,
# swtpm, swtpm-tools, tpm2-tools and tpm2-openssl; a part without them is skipped.
test-v1490: warden tools/vdp_cert_check tools/varek_keygen tools/vdp_check
	@sudo ./tests/test_v1490.sh

# v1.50: the tool-call gate and the local model demo, as root. VAREK_FW_PYTHON
# (a Python with adapters/requirements-frameworks.txt) adds the adapter on the
# demo agent; VAREK_TEST_DEMO=1 (VAREK installed) runs the demo end to end, its
# agent's packages from VAREK_DEMO_REQUIREMENTS if set (run-demo.sh).
test-v1500: warden tools/vdp_cert_check
	@sudo VAREK_FW_PYTHON="$(VAREK_FW_PYTHON)" VAREK_TEST_DEMO="$(VAREK_TEST_DEMO)" \
		VAREK_DEMO_REQUIREMENTS="$(VAREK_DEMO_REQUIREMENTS)" ./tests/test_v1500.sh ./warden

# v1.51: a cap on a line's grants (docs/security/v1.51-grant-count.md).
# Step 1: max_count= and single_use in the procedure, the checker and the
# oracle (no root). Step 2: grants under a cap in both parsers; standing
# grants, runtime approvals and an expired standing grant under a real
# Warden (root). Step 3: a use's certificate (cert_grant_use, the checker's
# check). Step 4: the audit's checks of caps, joins, uses and grant_skipped,
# with forged streams, and the OCSF, Sentinel and SecOps exports (root)
test-v1510: warden warden-proxy warden-secrets tools/vdp_check tools/vdp_cert_check tools/varek_keygen
	@sudo ./tests/test_v1510.sh

# v1.51.1 (docs/security/v1.51.1-lint.md): lint and the Warden's load summary
# count the rules not decided (D1), and note an argument an approval under a
# step_up rule can't bind (D2)
test-v1511: warden tools/vdp_check
	@./tests/test_v1511.sh ./tools/vdp_check ./warden

# v1.52.0 (docs/security/v1.52-arg-reachability.md): lint decides whether a
# rule with arguments can fire, with a witness call the Warden checks (D1-D6)
test-v1520: warden tools/vdp_check
	@./tests/test_v1520.sh ./tools/vdp_check ./warden

# v1.53.0 (docs/security/v1.53-bind.md): arg POINTER bind, an approval binding
# an argument its rule doesn't decide on (D1-D5), and an approval's allow line
# the proposal's (D4), live under a Warden; D4 also in test_v1420, test_v1480
# and test_v1510
test-v1530: warden warden-proxy warden-secrets tools/vdp_check tools/vdp_cert_check
	@sudo ./tests/test_v1530.sh ./tools/vdp_check ./tools/vdp_cert_check ./warden

# v1.54.0 (docs/security/v1.54-arg-compare.md): one argument compared with
# another (arg P OP Q) and an argument with the time (before, after, within):
# the grammar, the procedure and the checker (tests/v1540_compare.py), the
# Warden's @now and the record's time, a held call decided again at its
# release, proposals and grants, lint
test-v1540: warden warden-proxy warden-secrets tools/vdp_check tools/vdp_cert_check
	@sudo ./tests/test_v1540.sh ./tools/vdp_check ./tools/vdp_cert_check ./warden

# v1.55.0 (docs/security/v1.55-claude-enterprise.md): Claude Enterprise's
# inference hooks; step 1a: the grammar (hook claude tenant=UUID), lint, the
# Warden's refusal of a hook policy with an agent, the cross-check's stream;
# step 1b: warden --decide-hooks (tests/v1550_hooks.py)
test-v1550: warden warden-hooks tools/vdp_check tools/vdp_cert_check tools/varek_keygen
	@sudo ./tests/test_v1550.sh ./tools/vdp_check ./tools/vdp_cert_check ./warden

# v1.56.0 (docs/security/v1.56-copilot-studio.md): Copilot Studio's tool
# calls; step 1: the grammar (hook copilot tenant= app= audience=), lint, the
# Warden's refusal of a copilot policy, the tool-type mapping, the
# cross-check's stream; step 2: the Warden decides them (Entra tokens by
# warden-secrets, the body by warden-hooks), with a stand-in Entra; step 3:
# varek hooks serve|check --platform copilot, with a stand-in Copilot Studio;
# step 4: the audit, the OCSF export and the cross-check against a proxy run
test-v1560: warden warden-hooks warden-secrets warden-proxy tools/vdp_check tools/vdp_cert_check tools/varek_keygen
	@sudo ./tests/test_v1560.sh ./tools/vdp_check ./tools/vdp_cert_check ./warden

# v1.57.0: ChatGPT's calls to custom MCP servers (docs/security/v1.57-chatgpt-enterprise.md);
# step 1, the grammar; steps 2 and 3, the Warden and the front with a stand-in
# provider and MCP server; step 4, the audit, the OCSF export and the
# cross-check against a local agent's gateway run
test-v1570: warden warden-hooks warden-secrets warden-proxy tools/vdp_check tools/vdp_cert_check tools/varek_keygen
	@sudo ./tests/test_v1570.sh ./tools/vdp_check ./tools/vdp_cert_check ./warden

# v1.58.0: Gemini Enterprise's calls to custom MCP servers
# (docs/security/v1.58-gemini-enterprise.md); step 1, the grammar and three
# Warden fixes: two tables bounded (tests/tables_test.c, under ASan and UBSan)
# and a single_use call asked for again within the same second; steps 2 and 3,
# the Warden, the front and the Google Cloud Run door with stand-ins; step 4,
# the audit, the OCSF export, the cross-check and the soak's memory check
tests/tables_test: tests/tables_test.c warden_tables.h
	$(CC) -O1 -g -std=c11 -Wall -Wextra -Wshadow -Werror -D_GNU_SOURCE -fsanitize=address,undefined -fno-sanitize-recover=all -o $@ tests/tables_test.c

test-tables: tests/tables_test
	./tests/tables_test

test-v1580: warden warden-hooks warden-secrets warden-proxy tools/vdp_check tools/vdp_cert_check tools/varek_keygen tests/tables_test
	@sudo VAREK_DOOR_IMAGE="$(VAREK_DOOR_IMAGE)" ./tests/test_v1580.sh ./tools/vdp_check ./tools/vdp_cert_check ./warden

# v1.60.0: the calls Google's Agent Gateway asks VAREK about
# (docs/security/v1.60-agent-gateway.md); step 1, the grammar and the Warden
test-v1600: warden warden-hooks warden-secrets warden-proxy tools/varek_keygen tools/vdp_check tools/vdp_cert_check
	@sudo VAREK_ENVOY="$(VAREK_ENVOY)" ./tests/test_v1600.sh ./tools/vdp_check ./tools/vdp_cert_check ./warden

# v1.41: the Defense build's acceptance on RHEL 9 in FIPS mode (run there, as
# root): it refuses to run off FIPS mode, and writes its evidence to OUT.
fips-acceptance:
	@sudo ./tests/fips_acceptance.sh $(OUT)

# v1.16.1: deployment preflight. vdp_cert_check's openable check agrees with
# the Warden's startup refusal; varek_preflight.sh passes a good deployment and
# fails the ones the Warden would refuse; the dependency check names packages.
test-v1161: warden tools/vdp_cert_check tools/varek_keygen
	@sudo ./tests/test_v1161.sh ./warden ./tools/vdp_cert_check

# v1.17.0: the signing key, stream and anchor refused by identity (through a
# bind mount into the allowed tree); raw devices refused; stat/access/readlink
# mediated, recorded and audited; the agent unprivileged (--run-as).
tests/v1170_probe: tests/v1170_probe.c
	$(CC) $(CFLAGS) $(LDFLAGS) -static -o $@ $<

tests/v1180_probe: tests/v1180_probe.c
	$(CC) $(CFLAGS) $(LDFLAGS) -static -o $@ $<

test-v1170: warden tools/vdp_cert_check tools/varek_keygen tests/v1170_probe
	@sudo ./tests/test_v1170.sh ./warden ./tools/vdp_cert_check ./tools/varek_keygen $(abspath tests/v1170_probe)

# v1.18.0: where the published claims and the code disagreed. The --plan gate
# refuses connect/launch steps; --flow-policy runs the data-flow check, the
# refusal breaker (state kept across runs, protected from the agent) and the
# progress-safety check; refusals record EACCES; the CycloneDX export is derived
# from the stream, checks the policy, is signed (JSF Ed25519) and schema-valid;
# the Python suites collect. Also runs the v1.7 layer's checks (URL host
# matching, breaker state) and the live filter's io_uring probe. The schema
# check needs tools/requirements-test.txt.
test-v1180: warden tools/vdp_cert_check tools/varek_keygen tests/v1180_probe tests/test_v14_filter
	@$(MAKE) -s --no-print-directory -C $(V1_7_DIR) tests/test_v118
	@out="$$($(V1_7_DIR)/tests/test_v118)"; rc=$$?; printf '%s\n' "$$out" | tail -1; exit $$rc
	@sudo ./tests/test_v14_filter
	@sudo ./tests/test_v1180.sh ./warden ./tools/vdp_cert_check ./tools/varek_keygen $(abspath tests/v1180_probe)

# v1.19.0: a refusal limit per session. The breaker counted refusals per
# (session, plan), so a planner that changed one step each time was never
# stopped; session_refusal_budget bounds the session, whatever the plans.
test-v1190: warden tools/vdp_cert_check tests/v1180_probe
	@$(MAKE) -s --no-print-directory -C $(V1_7_DIR) tests/test_v119
	@out="$$($(V1_7_DIR)/tests/test_v119)"; rc=$$?; printf '%s\n' "$$out" | tail -1; exit $$rc
	@sudo ./tests/test_v1190.sh ./warden ./tools/vdp_cert_check $(abspath tests/v1180_probe)

# v1.20.0: fields on plan steps (key=value after the target), handed to the
# --flow-policy's rules as named arguments. Also runs the v1.6 parser's field
# tests.
test-v1200: warden tools/vdp_cert_check tests/v1180_probe
	@$(MAKE) -s --no-print-directory -C $(V1_6_DIR) tests/test_plan_fields
	@out="$$($(V1_6_DIR)/tests/test_plan_fields)"; rc=$$?; printf '%s\n' "$$out" | tail -1; exit $$rc
	@sudo ./tests/test_v1200.sh ./warden ./tools/vdp_cert_check $(abspath tests/v1180_probe)

# v1.21.0: decided connections. The Warden decides each connect on the
# destination it will dial, dials it outside the agent's network namespace and
# hands the connected socket over (SECCOMP_IOCTL_NOTIF_ADDFD). The probe
# (static) covers TCP, UDP, Unix, the destination-swap race, options carried
# over, relayed sends and every refusal; the script adds the plan gate, the
# records and their audit, then real clients (curl, Python requests, Node)
# and the per-connection latency (section 6 of tests/test_v1210.sh).
tests/v1210_probe: tests/v1210_probe.c
	$(CC) $(CFLAGS) $(LDFLAGS) -static -pthread -o $@ $<

tests/v1210_bench: tests/v1210_bench.c
	$(CC) $(CFLAGS) $(LDFLAGS) -static -o $@ $<

# v1.21.1: a plan step may declare how it opens its file (open=read,
# open=O_WRONLY|O_CREAT|...); the gate decides the step with those flags.
test-v1211: warden tools/vdp_cert_check tests/v1180_probe
	@sudo ./tests/test_v1211.sh ./warden ./tools/vdp_cert_check $(abspath tests/v1180_probe)

test-v1210: warden tools/vdp_check tools/vdp_cert_check tests/v1210_probe tests/v1210_bench tests/test_v14_filter
	@sudo ./tests/test_v14_filter
	@sudo ./tests/test_v1210.sh ./warden ./tools/vdp_cert_check $(abspath tests/v1210_probe) $(abspath tests/v1210_bench)

# v1.16.2: the off-host anchor. A receiver behind a private sshd on
# 127.0.0.1:2222 and the forwarder: a run anchored off-host audits "signed,
# anchored"; the receiver only appends; an outage loses nothing; preflight
# checks the FIFO's reader. Skipped without OpenSSH.
test-v1162: warden tools/vdp_cert_check tools/varek_keygen tests/v1160_probe
	@sudo ./tests/test_v1162.sh ./warden ./tools/varek_keygen $(abspath tests/v1160_probe)

# v1.24.0 (in progress): host names. The policy grammar in both parsers, the
# resolution table against a local test DNS server, and (as root) the Warden
# resolving a policy's names before and while the agent runs. Sections 1 and 2
# need no root (CI runs them); section 3 is skipped without it.
tests/test_v1240_resolve: tests/test_v1240_resolve.c $(RESOLVE)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_v1240_resolve.c warden_resolve.c -lresolv

# v1.24.0: connect latency on host names (numeric, 1 name, 15 names); root
latency-v1240: warden tests/v1210_bench
	@sudo ./tests/latency_v1240.sh ./warden tests/v1210_bench 3000

# v1.25.0: lookups through the stub, and connects decided over 1 and 40
# names on one address; root
latency-v1250: warden
	@sudo ./tests/latency_v1250.sh ./warden 1000

# v1.26.0: whole requests through the egress proxy (SNI mode), against
# direct dials and no Warden, and through Squid where installed; root
latency-v1260: warden warden-proxy
	@sudo ./tests/latency_v1260.sh ./warden 1000

# v1.26.1, step 8: the same table in SNI and inspecting mode, with kept-alive rows
latency-v1261: warden warden-proxy
	@sudo ./tests/latency_v1261.sh ./warden 1000

test-v1240: warden tools/vdp_check tools/vdp_cert_check tests/test_v1240_resolve
	@./tests/test_v1240.sh ./tools/vdp_check ./tools/vdp_cert_check ./tests/test_v1240_resolve \
	    $(if $(filter 0,$(shell id -u)),./warden)

# v1.25.0 (in progress): wildcard host names. The grammar in both parsers and
# the shared-domain refusals (shared_domains.c against an independent Python
# statement over the whole Public Suffix List). Needs no root; with root it
# also checks run_start.
tests/test_v1250_shared: tests/test_v1250_shared.c shared_domains.c shared_domains.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/test_v1250_shared.c shared_domains.c

test-v1250: warden tools/vdp_check tools/vdp_cert_check tests/test_v1250_shared
	@./tests/test_v1250.sh ./tools/vdp_check ./tools/vdp_cert_check ./tests/test_v1250_shared ./warden

# v1.26.0 (in progress): the egress proxy in SNI mode; the grammar so far
test-v1260: warden warden-proxy tools/vdp_check tools/vdp_cert_check tests/proxy_parse_test
	@./tests/test_v1260.sh ./tools/vdp_check ./tools/vdp_cert_check ./warden

# v1.26.1: the egress proxy's inspecting mode (step 1: the grammar)
test-v1261: warden warden-proxy tools/vdp_check tools/vdp_cert_check
	@./tests/test_v1261.sh ./tools/vdp_check ./tools/vdp_cert_check ./warden

# v1.27 (step 7): latency figures, tests/latency_v1.27.0.txt (root, Landlock)
latency-v1270: warden tools/vdp_check tools/vdp_cert_check tools/bench_workload
	@./tests/latency_v1270.sh

# v1.27: decided program launches (step 1: the grammar and the opt-in)
test-v1270: warden tools/vdp_check tools/vdp_cert_check
	@./tests/test_v1270.sh ./tools/vdp_check ./tools/vdp_cert_check ./warden

# v1.27.1: nothing written during the run is mapped executable
test-v1271: warden tools/vdp_check tools/vdp_cert_check
	@./tests/test_v1271.sh ./tools/vdp_check ./tools/vdp_cert_check ./warden

# v1.28 (docs/security/v1.28-credential-release.md): credential release
test-v1280: warden warden-proxy warden-secrets tools/vdp_check tools/vdp_cert_check
	@./tests/test_v1280.sh ./tools/vdp_check ./tools/vdp_cert_check ./warden

# v1.28.1: the on-behalf-of chain (docs/security/v1.28.1-delegation-chain.md)
# v1.28.1 step 7: attribution's cost per decision, and startup with a token
latency-v1281: warden warden-secrets tools/vdp_check tools/vdp_cert_check tools/bench_workload
	@./tests/latency_v1281.sh

# v1.29 step 8: the latency figures (opening as the agent, the baseline and
# profiles against a pack, a dry run's unlisted calls, startup)
tests/v1290_lat: tests/v1290_lat.c
	$(CC) -O2 -Wall -Wextra -o $@ $<

latency-v1290: warden tools/vdp_check tools/vdp_cert_check tools/bench_workload tests/v1290_lat
	@./tests/latency_v1290.sh

# v1.31 step 9: bench --for, bench --mcp and startup with MCP servers
latency-v1310: warden warden-proxy tools/vdp_check tools/vdp_cert_check tools/bench_workload
	@./tests/latency_v1310.sh

# v1.42 step 9: calls not held, against the v1.41.0 Warden built from its tag
latency-v1420: warden tests/v1290_lat
	@./tests/latency_v1420.sh

# v1.46 step 7: calls decided with no label held no slower than v1.42.0 (p50
# within 1 us), and with labels held within 3 us: tests/latency_v1.46.0.txt (root)
latency-v1460: warden tests/v1290_lat
	@./tests/latency_v1460.sh

# v1.48 step 7: MCP calls decided on their arguments, and narrowed, against the
# v1.47.0 Warden (its tag, or its release commit): tests/latency_v1.48.0.txt (root)
latency-v1480: warden warden-proxy warden-secrets
	@./tests/latency_v1480.sh

# v1.49 step 2: decisions with a key in a token (SoftHSM2) or a TPM (swtpm),
# their checkpoints signed by the signing thread, against the v1.48.0 Warden
# with a key file: tests/latency_v1.49.0.txt (root)
latency-v1490: warden tools/varek_keygen tests/v1290_lat
	@./tests/latency_v1490.sh

# v1.28.1 step 3: the sub-agent test program
tests/v1281_sub: tests/v1281_sub.c
	$(CC) -O2 -Wall -Wextra -pthread -o $@ $<

test-v1281: warden warden-proxy warden-secrets tools/vdp_check tools/vdp_cert_check tests/v1281_sub
	@./tests/test_v1281.sh ./tools/vdp_check ./tools/vdp_cert_check ./warden

# v1.29 step 1: the opening test program
tests/v1290_open: tests/v1290_open.c
	$(CC) -O2 -Wall -Wextra -o $@ $<

test-v1290: warden warden-proxy warden-secrets tools/vdp_check tools/vdp_cert_check tests/v1290_open
	@./tests/test_v1290.sh ./tools/vdp_check ./tools/vdp_cert_check ./warden

# v1.31 (docs/security/v1.31-standards.md)
# v1.30: the open flags between this architecture's kernel encoding and
# VAREK's (x86_64's), on each architecture the Warden builds for
tests/v1300_oflags: tests/v1300_oflags.c smt_decide.c smt_decide.h
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/v1300_oflags.c smt_decide.c
test-v1300-oflags: tests/v1300_oflags
	@./tests/v1300_oflags
# v1.30: the Warden on x86_64 and arm64 (the open flags in a run, records,
# certificates, run_start's architecture and the audit); run on each
test-v1300: warden tools/vdp_cert_check tests/v1300_oflags
	@sudo ./tests/test_v1300.sh ./tools/vdp_cert_check ./warden

tests/v1310_peek: tests/v1310_peek.c
	$(CC) -O2 -Wall -Wextra -o $@ $<

test-v1310: warden warden-proxy warden-secrets tools/vdp_check tools/vdp_cert_check tests/v1281_sub tests/v1310_peek
	@./tests/test_v1310.sh ./tools/vdp_check ./tools/vdp_cert_check ./warden

# v1.31.1: calls glibc and bash make, admitted under every policy
test-v1311: warden tools/vdp_check tools/vdp_cert_check
	@./tests/test_v1311.sh ./tools/vdp_check ./tools/vdp_cert_check ./warden

# v1.32: containers (docs/security/v1.32-containers.md); the suites inside a
# container: tests/container_sweep.sh
test-v1320: warden tools/vdp_check tools/vdp_cert_check
	@./tests/test_v1320.sh ./tools/vdp_check ./tools/vdp_cert_check ./warden

# v1.32.1: rootless Podman without --systemd=always (the bind remount in a
# user namespace)
test-v1321: warden tools/vdp_check tools/vdp_cert_check tests/v1281_sub
	@./tests/test_v1321.sh ./tools/vdp_check ./tools/vdp_cert_check ./warden

# v1.34 step 3: the launcher the NRI plugin puts first in a pod's command
# (varek_init.c), static: it runs from the node inside any image. Not in
# BINS, since a static build needs the C library's static archive.
varek-init: varek_init.c
	$(CC) -O2 -Wall -Wextra -static -o $@ varek_init.c

# v1.34 step 3: the NRI plugin; step 5: the admission webhook (k8s/, Go: one
# module, cmd/varek-nri and cmd/varek-admission), and their unit tests
varek-nri:
	cd k8s && go build -o ../varek-nri ./cmd/varek-nri

varek-admission:
	cd k8s && go build -o ../varek-admission ./cmd/varek-admission

# v1.36 step 6 (D5): the pod's SVID from the node's SPIRE agent, for the node agent
varek-svid:
	cd k8s && go build -o ../varek-svid ./cmd/varek-svid

# v1.60 step 2: the service Google's Agent Gateway asks (extproc/, Go), one
# static program; the warden decides (--decide-hooks)
varek-extproc:
	cd extproc && CGO_ENABLED=0 go build -trimpath -o ../varek-extproc .

test-varek-extproc:
	@cd extproc && test -z "$$(gofmt -l .)" && go vet ./... && go test -count=1 ./...

test-varek-k8s: warden warden-secrets varek-svid
	@cd k8s && test -z "$$(gofmt -l .)" && go vet ./... && VAREK_WARDEN="$(CURDIR)/warden" VAREK_SVID_BIN="$(CURDIR)/varek-svid" go test -count=1 ./...

# v1.34 step 6: the Helm chart (packaging/helm/varek) rendered under each of
# its settings, by helm on PATH or HELM; KUBECONFORM, if set, also checks
# each render against Kubernetes' schemas
test-varek-chart:
	python3 -m pytest -q tests/test_varek_chart.py tests/test_varek_node_export.py

# v1.34 step 7 (docs/security/v1.34-kubernetes.md, section 4):
#   sweep-v1340          the suites, each again with every agent it starts run
#                        as a pod's container under the node agent, each check
#                        compared (root, runc; SUITES= to name some)
#   test-v1340-kind      the chart on a kind cluster, with the node image
#                        IMAGE= (packaging/container/Containerfile --target node)
#   test-v1340-apiserver the chart's resource and webhook and the plugin's sync
#                        against a real API server, without a cluster (root,
#                        CRI-O; ENVTEST= the directory setup-envtest gives)
sweep-v1340:
	sudo tests/v1340_sweep.sh $(SUITES)

test-v1340-kind: tools/varek_keygen tools/vdp_cert_check
	tests/v1340_kind.sh --image $(IMAGE)

test-v1340-apiserver:
	sudo tests/v1340_apiserver.sh $(ENVTEST)

# v1.34 step 3: the plugin, the node agent and the launcher together under
# CRI-O (needs root, CRI-O with NRI, crictl and Go): tests/v1340_crio.sh

# v1.34 step 2: the node agent, a container runc starts under the Warden's
# filter handed to it (docs/security/v1.34-kubernetes.md); needs root and runc.
# Step 3: with the launcher, policies by name and D4.
test-v1340: warden warden-proxy warden-secrets warden-notify varek-init tools/vdp_check tools/vdp_cert_check tools/varek_keygen test-node-json
	@./tests/test_v1340.sh ./tools/vdp_check ./tools/vdp_cert_check ./warden ./varek-init

# v1.35 step 2: the present mismatches between a plan's decision and the
# runtime's (docs/security/v1.35-frameworks.md, D9); needs root.
test-v1350: warden warden-proxy tools/vdp_cert_check tools/vdp_check
	@./tests/test_v1350.sh ./warden

# v1.31: the strict JSON parser for MCP calls (mcp_json.c), under ASan and
# UBSan: its vectors, then MJ_N mutated inputs
MJ_N ?= 1000000
tests/mcp_json_test: tests/mcp_json_test.c mcp_json.c mcp_json.h
	$(CC) -O1 -g -std=gnu11 -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=all -o $@ tests/mcp_json_test.c mcp_json.c

test-mcp-json: tests/mcp_json_test
	@./tests/mcp_json_test $(MJ_N)

# v1.48 step 2: warden-proxy's reading of a tools/call's arguments at the
# policy's pointers (mcp_args.c) and its NFC (mcp_nfc.c, tables from
# tools/gen_nfc_tables.py), under ASan and UBSan: tests/test_v1480.sh section 2
# compares it with Python's json and unicodedata; fuzz-mcp-args mutates bodies
tests/mcp_args_test: tests/mcp_args_test.c mcp_args.c mcp_args.h mcp_nfc.c mcp_nfc.h mcp_nfc_tables.h mcp_json.c mcp_json.h
	$(CC) -O1 -g -std=gnu11 -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=all -o $@ tests/mcp_args_test.c mcp_args.c mcp_nfc.c mcp_json.c

MA_N ?= 300000
fuzz-mcp-args: tests/mcp_args_test
	./tests/mcp_args_test fuzz $(MA_N)

# With a clang that has libFuzzer's runtime: coverage-guided, for FUZZ_S seconds
fuzz-mcp-args-libfuzzer: tests/mcp_args_test.c mcp_args.c mcp_nfc.c mcp_json.c
	clang -O1 -g -DMA_LIBFUZZER -fsanitize=fuzzer,address,undefined -o tests/mcp_args_fuzzer tests/mcp_args_test.c mcp_args.c mcp_nfc.c mcp_json.c
	./tests/mcp_args_fuzzer -max_total_time=$(FUZZ_S) -max_len=4096

# v1.51 (docs/security/v1.51-grant-count.md, ship gate): the two grant
# parsers on mutated grant texts, under ASan and UBSan: both accept or both
# refuse each, agree on its line, count and run, and a grant under a capped
# line is within its cap (make fuzz-grant GF_N=5000000 for longer)
GF_SRC := tests/grant_fuzz_test.c smt_decide.c shared_domains.c checker/vdp_checker.c varek_fips.c
tests/grant_fuzz_test: $(GF_SRC) smt_decide.h checker/vdp_checker.h shared_domains.h varek_fips.h
	$(CC) -O1 -g -std=gnu11 -Wall -Wextra -Wno-unused-parameter -D_GNU_SOURCE -I../../v1_6 -I../../v1_7 -fsanitize=address,undefined -fno-sanitize-recover=all -o $@ $(GF_SRC) -lcrypto

GF_N ?= 200000
fuzz-grant: tests/grant_fuzz_test
	./tests/grant_fuzz_test fuzz $(GF_N)

# v1.61 (D9): the node agent's JSON reader on mutated states and config.json
# files, under ASan and UBSan; then what it takes and reads, compared with
# Python's json (make fuzz-node-json NF_N=5000000 for longer)
tests/node_json_fuzz: tests/node_json_fuzz.c node_json.c node_json.h
	$(CC) -O1 -g -std=gnu11 -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=all -o $@ tests/node_json_fuzz.c node_json.c

NF_N ?= 300000
fuzz-node-json: tests/node_json_fuzz
	./tests/node_json_fuzz fuzz $(NF_N)
	python3 tests/node_json_compare.py ./tests/node_json_fuzz

# With a clang that has libFuzzer's runtime: coverage-guided, for FUZZ_S seconds
fuzz-node-json-libfuzzer: tests/node_json_fuzz.c node_json.c node_json.h
	clang -O1 -g -DNJ_LIBFUZZER -fsanitize=fuzzer,address,undefined -o tests/node_json_fuzzer tests/node_json_fuzz.c node_json.c
	./tests/node_json_fuzzer -max_total_time=$(FUZZ_S) -max_len=4096

# With a clang that has libFuzzer's runtime: coverage-guided, for FUZZ_S seconds
fuzz-grant-libfuzzer: $(GF_SRC)
	clang -O1 -g -DGF_LIBFUZZER -D_GNU_SOURCE -I../../v1_6 -I../../v1_7 -fsanitize=fuzzer,address,undefined -o tests/grant_fuzzer $(GF_SRC) -lcrypto
	./tests/grant_fuzzer -max_total_time=$(FUZZ_S) -max_len=4096

# v1.54 (docs/security/v1.54-arg-compare.md, D9): the two RFC 3339 readers,
# the procedure's and the checker's, on near-times and mutated times under
# ASan and UBSan, then the audit's and the oracle's against them (make
# fuzz-time TF_N=5000000 for longer)
TF_SRC := tests/time_fuzz_test.c smt_decide.c shared_domains.c checker/vdp_checker.c varek_fips.c
tests/time_fuzz_test: $(TF_SRC) smt_decide.h checker/vdp_checker.h shared_domains.h varek_fips.h
	$(CC) -O1 -g -std=gnu11 -Wall -Wextra -Wno-unused-parameter -D_GNU_SOURCE -I../../v1_6 -I../../v1_7 -fsanitize=address,undefined -fno-sanitize-recover=all -o $@ $(TF_SRC) -lcrypto

TF_N ?= 1000000
TF_PY_N ?= 200000
fuzz-time: tests/time_fuzz_test
	./tests/time_fuzz_test fuzz $(TF_N)
	python3 tests/v1540_time_fuzz.py ./tests/time_fuzz_test $(TF_PY_N)

# With a clang that has libFuzzer's runtime: coverage-guided, for FUZZ_S seconds
fuzz-time-libfuzzer: $(TF_SRC)
	clang -O1 -g -DTF_LIBFUZZER -D_GNU_SOURCE -I../../v1_6 -I../../v1_7 -fsanitize=fuzzer,address,undefined -o tests/time_fuzzer $(TF_SRC) -lcrypto
	./tests/time_fuzzer -max_total_time=$(FUZZ_S) -max_len=64

# v1.55 step 2 (docs/security/v1.55-claude-enterprise.md, D7): the front's
# signature check on HF_N signed and changed cases, then HF_REQ raw HTTP
# requests against a live front whose Warden is a stand-in; only the
# well-formed, signed bodies may reach it (make fuzz-hooks-front HF_N=500000)
HF_N ?= 100000
HF_REQ ?= 3000
fuzz-hooks-front:
	python3 tests/fuzz_v1550_front.py --iterations $(HF_N) --requests $(HF_REQ)

# v1.48 step 2: the NFC tables, written again from this Python's unicodedata
nfc-tables:
	python3 tools/gen_nfc_tables.py > mcp_nfc_tables.h

# The run CA's name constraints (proxy_ca.c), under ASan and UBSan: every
# permitted and excluded name kept, up to PCA_MAX_NAMES of 253 characters
tests/proxy_ca_test: tests/proxy_ca_test.c proxy_ca.c proxy_ca.h
	$(CC) -O1 -g -std=gnu11 -D_GNU_SOURCE -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=all -o $@ tests/proxy_ca_test.c proxy_ca.c -lssl -lcrypto

test-proxy-ca: tests/proxy_ca_test
	@./tests/proxy_ca_test

# v1.26 step 5: the proxy's parsers, under ASan and UBSan: the vectors, then
# FUZZ_N mutated inputs (make fuzz-proxy-parse FUZZ_N=50000000 for longer).
FUZZ_N ?= 2000000
tests/proxy_parse_test: tests/proxy_parse_test.c proxy_parse.c proxy_parse.h
	$(CC) -O1 -g -std=gnu11 -Wall -Wextra -fsanitize=address,undefined -fno-sanitize-recover=all -o $@ tests/proxy_parse_test.c proxy_parse.c

fuzz-proxy-parse: tests/proxy_parse_test
	./tests/proxy_parse_test unit
	./tests/proxy_parse_test fuzz $(FUZZ_N) 1

# With a clang that has libFuzzer's runtime: coverage-guided, for FUZZ_S seconds.
FUZZ_S ?= 60
fuzz-proxy-parse-libfuzzer: tests/proxy_parse_test.c proxy_parse.c proxy_parse.h
	clang -O1 -g -DPP_LIBFUZZER -fsanitize=fuzzer,address,undefined -o tests/proxy_parse_fuzzer tests/proxy_parse_test.c proxy_parse.c
	./tests/proxy_parse_fuzzer -max_total_time=$(FUZZ_S) -max_len=40000

# Differential check of the decision procedure against an off-the-shelf SMT
# solver (tools/requirements-crosscheck.txt) and,
# for suffix / contains / glob reachability, a derivative-based oracle. These
# are exactly the runs RELEASE-v1.15.0.md quotes: every policy in the
# repository, then 300 fuzzed policies for each of seeds 1, 2 and 3 (v1.46
# step 1: and 200 policies with labels for each, decided with held sets;
# v1.48 step 1: and 200 whose mcp rules name a call's arguments; v1.51 step 1:
# and 200 with caps on their lines' grants). Its four parts run side by side
# (tests/crosscheck.sh).
crosscheck: tools/vdp_check tools/vdp_cert_check
	@./tests/crosscheck.sh

# v1.29 (step 7): the baseline and every shipped profile, as varek run
# writes them, cross-checked (minutes a policy; not part of crosscheck).
crosscheck-profiles: tools/vdp_check tools/vdp_cert_check
	@./tests/crosscheck_profiles.sh

# Verdict-distribution harness over the (synthetic) seed corpus.
harness: tools/vdp_check
	@python3 tools/verdict_harness.py --vdp tools/vdp_check harness/corpus/

# v1.12 before/after demo, video-capture friendly (see v112_video.sh header).
# Builds the pre-fix Warden from the v1.9.3 tag and runs the same adversarial
# agent under both; every verdict on screen is read from the live Warden.
video-v112: warden tests/v112_probe
	@sudo ./v112_video.sh

# Conformance target (Test Target 1). Built static so the loader's own
# library opens stay out of policy. Creates the work directory first: the
# target cannot create it under enforcement.
CONF_DIR := /tmp/varek_conf

target_conformance: target_conformance.c
	$(CC) $(CFLAGS) $(LDFLAGS) -static -o $@ $<

run-conformance: warden target_conformance
	@install -d -m 0755 $(CONF_DIR)
	@sudo ./warden conformance_policy.txt -- $(abspath target_conformance)

clean:
	rm -f $(BINS) target_conformance bench.log tests/lifecycle_target tests/test_v193_lifecycle tests/v112_probe tests/v1121_probe tests/v1122_probe tests/v1123_probe tests/v1130_probe tests/v1140_probe tests/v1150_probe tests/v1160_probe tests/v1170_probe tests/v1180_probe tests/v1210_probe tests/v1210_bench warden_faultinject tests/test_v14_filter tests/test_v1240_resolve tests/test_v1250_shared tests/proxy_parse_test tests/proxy_parse_fuzzer tests/mcp_args_test tests/mcp_args_fuzzer tests/grant_fuzz_test tests/grant_fuzzer tests/node_json_fuzz tests/node_json_fuzzer tests/tables_test tests/time_fuzz_test tests/time_fuzzer tests/v1281_sub tests/v1290_open tests/v1290_lat tests/v1310_peek tests/v1300_oflags tests/test_node_json tests/proxy_ca_test varek-init varek-nri varek-admission varek-svid

# v1.22: install the runtime and the `varek` command.
#   sudo make install                  -> /opt/varek, plus /usr/local/bin/varek
#   sudo make install PREFIX=/srv/varek BINDIR=/usr/bin
PREFIX ?= /opt/varek
BINDIR ?= /usr/local/bin
INSTALL_TOOLS := tools/varek tools/vdp_check tools/vdp_cert_check tools/varek_keygen \
	tools/varek_audit.py tools/varek_cyclonedx.py tools/varek_ocsf.py tools/varek_otel.py tools/varek_splunk.py tools/varek_sentinel.py tools/varek_falcon.py tools/varek_secops.py tools/varek_ed25519.py tools/varek_keychain.py \
	tools/varek_preflight.sh tools/varek_anchor_forward.py tools/varek_anchor_receiver.sh \
	tools/varek_license.py tools/varek_vm.py tools/varek_bench.py tools/varek_bench_proxy.py tools/bench_proxy_client.py tools/varek_bench_launch.py \
	tools/varek_baseline.py tools/varek_suggest.py tools/varek_container.py tools/varek_node_export.py tools/varek_mcp_tools.py \
	tools/varek_approval_relay.py tools/varek_relay_bridge.py tools/varek_demo.py tools/varek_cvm_check.py tools/varek_plancheck.py tools/varek_hooks.py \
	tools/bench_workload

install: warden warden-proxy warden-secrets warden-notify warden-hooks tools/vdp_check tools/vdp_cert_check tools/varek_keygen tools/bench_workload
	install -d -m 0755 $(DESTDIR)$(PREFIX)/tools $(DESTDIR)$(PREFIX)/policies $(DESTDIR)$(PREFIX)/data $(DESTDIR)$(BINDIR)
	install -m 0644 data/public_suffix_list.dat data/varek_shared_domains.txt $(DESTDIR)$(PREFIX)/data/
	install -m 0755 warden warden-proxy warden-secrets warden-notify warden-hooks $(DESTDIR)$(PREFIX)/
	install -m 0755 $(INSTALL_TOOLS) $(DESTDIR)$(PREFIX)/tools/
	install -m 0644 policies/*.policy.txt $(DESTDIR)$(PREFIX)/policies/
	install -d -m 0755 $(DESTDIR)$(PREFIX)/policies/agents
	install -m 0644 policies/agents/*.profile.txt $(DESTDIR)$(PREFIX)/policies/agents/
	install -d -m 0755 $(DESTDIR)$(PREFIX)/adapters        # v1.35 step 5: varek plan generate's adapters
	install -m 0644 adapters/*.py adapters/requirements-frameworks.txt $(DESTDIR)$(PREFIX)/adapters/
	# v1.39: the Splunk app, to copy into $$SPLUNK_HOME/etc/apps (integrations/splunk/README.md)
	install -d -m 0755 $(DESTDIR)$(PREFIX)/integrations/splunk/varek/default/data/ui/views \
	    $(DESTDIR)$(PREFIX)/integrations/splunk/varek/default/data/ui/nav $(DESTDIR)$(PREFIX)/integrations/splunk/varek/metadata
	install -m 0644 integrations/splunk/README.md $(DESTDIR)$(PREFIX)/integrations/splunk/
	install -m 0644 integrations/splunk/varek/default/*.conf $(DESTDIR)$(PREFIX)/integrations/splunk/varek/default/
	install -m 0644 integrations/splunk/varek/default/data/ui/views/*.xml $(DESTDIR)$(PREFIX)/integrations/splunk/varek/default/data/ui/views/
	install -m 0644 integrations/splunk/varek/default/data/ui/nav/*.xml $(DESTDIR)$(PREFIX)/integrations/splunk/varek/default/data/ui/nav/
	install -m 0644 integrations/splunk/varek/metadata/default.meta $(DESTDIR)$(PREFIX)/integrations/splunk/varek/metadata/
	# v1.40: Microsoft Sentinel's templates (integrations/sentinel/README.md)
	install -d -m 0755 $(DESTDIR)$(PREFIX)/integrations/sentinel
	install -m 0644 integrations/sentinel/README.md integrations/sentinel/*.json $(DESTDIR)$(PREFIX)/integrations/sentinel/
	# v1.50: the tool-call gate and its LangChain/LangGraph shim (integrations/langchain/README.md)
	install -d -m 0755 $(DESTDIR)$(PREFIX)/integrations/langchain
	install -m 0644 integrations/langchain/README.md integrations/langchain/varek_langchain.py \
	    integrations/langchain/varek-gate.service $(DESTDIR)$(PREFIX)/integrations/langchain/
	install -m 0755 integrations/langchain/varek_gate.py $(DESTDIR)$(PREFIX)/integrations/langchain/
	# v1.43: the Palantir Ontology MCP integration (integrations/palantir/README.md)
	install -d -m 0755 $(DESTDIR)$(PREFIX)/integrations/palantir/clients
	install -m 0644 integrations/palantir/README.md integrations/palantir/omcp.policy.example \
	    integrations/palantir/varek-omcp-token.service integrations/palantir/varek-omcp-token-user.service \
	    integrations/palantir/varek-mcp-tools-check.service \
	    integrations/palantir/varek-mcp-tools-check.timer $(DESTDIR)$(PREFIX)/integrations/palantir/
	install -m 0755 integrations/palantir/omcp_token.py integrations/palantir/omcp_measure.py integrations/palantir/demo_d5.py $(DESTDIR)$(PREFIX)/integrations/palantir/
	install -m 0644 integrations/palantir/clients/vscode-mcp.json integrations/palantir/clients/claude_agent_sdk.py \
	    $(DESTDIR)$(PREFIX)/integrations/palantir/clients/
	install -m 0755 integrations/palantir/clients/omcp_agent.py $(DESTDIR)$(PREFIX)/integrations/palantir/clients/
	# v1.43: Google Security Operations' YARA-L rules and dashboard (integrations/secops/README.md)
	install -d -m 0755 $(DESTDIR)$(PREFIX)/integrations/secops/rules
	install -m 0644 integrations/secops/README.md integrations/secops/varek-dashboard.json $(DESTDIR)$(PREFIX)/integrations/secops/
	install -m 0644 integrations/secops/rules/*.yaral $(DESTDIR)$(PREFIX)/integrations/secops/rules/
	# v1.59: Google Security Operations' parser for VAREK's OCSF events, with its samples
	install -d -m 0755 $(DESTDIR)$(PREFIX)/integrations/secops/parser/cbn/testdata/raw_logs \
	    $(DESTDIR)$(PREFIX)/integrations/secops/parser/cbn/testdata/expected_events
	install -m 0755 integrations/secops/parser/run_parser.py $(DESTDIR)$(PREFIX)/integrations/secops/parser/
	install -m 0644 integrations/secops/parser/cbn/default_varek.conf integrations/secops/parser/cbn/metadata.json \
	    integrations/secops/parser/cbn/README.md $(DESTDIR)$(PREFIX)/integrations/secops/parser/cbn/
	install -m 0644 integrations/secops/parser/cbn/testdata/raw_logs/*.json $(DESTDIR)$(PREFIX)/integrations/secops/parser/cbn/testdata/raw_logs/
	install -m 0644 integrations/secops/parser/cbn/testdata/expected_events/*.json $(DESTDIR)$(PREFIX)/integrations/secops/parser/cbn/testdata/expected_events/
	if [ -d tools/systemd ]; then install -d -m 0755 $(DESTDIR)$(PREFIX)/tools/systemd && \
	    install -m 0644 tools/systemd/* $(DESTDIR)$(PREFIX)/tools/systemd/; fi
	# v1.60: Agent Gateway's front, if it was built (make varek-extproc; it needs Go)
	if [ -x varek-extproc ]; then install -m 0755 varek-extproc $(DESTDIR)$(PREFIX)/; fi
	if [ -d tools/gemini-door ]; then install -d -m 0755 $(DESTDIR)$(PREFIX)/tools/gemini-door && \
	    install -m 0644 tools/gemini-door/Dockerfile tools/gemini-door/door.conf.template \
	        $(DESTDIR)$(PREFIX)/tools/gemini-door/; fi
	ln -sf $(PREFIX)/tools/varek $(DESTDIR)$(BINDIR)/varek
	@echo "installed in $(PREFIX); next: sudo varek doctor"

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/varek
	rm -rf $(DESTDIR)$(PREFIX)
	@echo "removed $(PREFIX); settings in /etc/varek and logs in /var/log/varek were kept"

test-cli: warden warden-proxy tools/vdp_check tools/vdp_cert_check tools/varek_keygen tools/bench_workload
	python3 -m pytest -q tests/test_varek_cli.py tests/test_varek_container.py tests/test_varek_license.py tests/test_add_free_trial.py tests/test_varek_vm.py tests/test_varek_bench.py tests/test_varek_bench_proxy.py tests/test_varek_bench_launch.py tests/test_varek_bench_mcp.py tests/test_varek_audit_stream.py tests/test_varek_node_keys.py tests/test_varek_v140_logs.py tests/test_varek_otel.py tests/test_varek_splunk.py tests/test_varek_sentinel.py tests/test_varek_falcon.py tests/test_varek_secops.py tests/test_varek_secops_content.py tests/test_varek_secops_parser.py tests/test_varek_secops_feed.py tests/test_varek_secops_live.py tests/test_same_warden.py tests/test_varek_export_resume.py tests/test_varek_ocsf_v142.py tests/test_varek_mcp_tools.py tests/test_palantir_integration.py tests/test_varek_demo.py tests/test_varek_cvm_check.py tests/test_varek_langchain_gate.py

# v1.34 step 2: the node agent's JSON reader (node_json.c)
test-node-json: tests/test_node_json.c node_json.c node_json.h
	@$(CC) $(CFLAGS) -o tests/test_node_json tests/test_node_json.c node_json.c && ./tests/test_node_json

# v1.41: the Defense build's compile-time switches (see DEFENSE near the top),
# applied last. In GNU make an `override` assignment makes every later plain
# `CFLAGS +=` in this file be ignored, so this must follow all of them.
# `override` keeps the switches even when CFLAGS is given on the command line:
# a Defense binary without its FIPS gate must not be buildable by accident.
ifeq ($(DEFENSE),1)
override CFLAGS += -DVAREK_REQUIRE_FIPS -DVAREK_NO_TLS_INSPECT
endif
