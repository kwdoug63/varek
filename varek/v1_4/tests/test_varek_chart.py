# SPDX-License-Identifier: MIT
"""Tests for VAREK's Helm chart (v1.34 step 6, docs/security/v1.34-kubernetes.md,
section 3): packaging/helm/varek rendered by `helm template` under each of its
settings, and what the node agent, the plugin and the webhook require of it
checked in what it renders. Run with `make test-varek-chart` (HELM names helm;
KUBECONFORM, if set, also checks each render against Kubernetes' schemas).
The chart installed on a cluster is step 7's (kind in CI)."""
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess

import pytest
import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
CHART = os.path.join(ROOT, "packaging", "helm", "varek")
# the custom resources, a chart of their own (Red Hat's chart certification)
CRDS = os.path.join(ROOT, "packaging", "helm", "varek-crds")
HELM = os.environ.get("HELM") or shutil.which("helm")
KUBECONFORM = os.environ.get("KUBECONFORM")
KUBE = "1.31.0"
VENDORED = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendored")
# the schemas of the kinds the chart renders, kept in the repository (no
# download); the two kinds that are not Kubernetes' own have none
SCHEMAS = os.path.join(VENDORED, "kubernetes-json-schema",
                       "{{.NormalizedKubernetesVersion}}-standalone{{.StrictSuffix}}", "{{.ResourceKind}}{{.KindSuffix}}.json")
NO_SCHEMA = "security.openshift.io/v1/SecurityContextConstraints,cert-manager.io/v1/Certificate"
NS = "varek-system"

pytestmark = pytest.mark.skipif(not HELM, reason="helm is not installed (HELM names it)")


def helm(*args, ok=True):
    p = subprocess.run([HELM, *args], capture_output=True, text=True, check=False)
    if ok:
        assert p.returncode == 0, p.stderr
    return p


def render(*sets, ok=True):
    args = ["template", "t", CHART, "-n", NS, "--kube-version", KUBE]
    for s in sets:
        args += ["--set", s]
    p = helm(*args, ok=ok)
    if not ok:
        return p
    if KUBECONFORM:
        k = subprocess.run([KUBECONFORM, "-strict", "-summary", "-kubernetes-version", KUBE,
                            "-schema-location", SCHEMAS, "-skip", NO_SCHEMA], input=p.stdout, capture_output=True, text=True, check=False)
        assert k.returncode == 0, k.stdout + k.stderr
    return [d for d in yaml.safe_load_all(p.stdout) if d]


def test_vendored_files_are_as_published():
    """tests/vendored: every file has its digest in SHA256SUMS, and is that file"""
    want = dict(reversed(x.split("  ./")) for x in open(os.path.join(VENDORED, "SHA256SUMS")).read().splitlines())
    have = {}
    for d, _, files in os.walk(VENDORED):
        for f in files:
            p = os.path.join(d, f)
            with open(p, "rb") as fh:
                have[os.path.relpath(p, VENDORED)] = hashlib.sha256(fh.read()).hexdigest()
    assert have.pop("README.md") and have.pop("SHA256SUMS")
    assert have == want


@pytest.mark.skipif(not KUBECONFORM, reason="KUBECONFORM names kubeconform")
def test_a_kind_with_no_schema_here_is_not_passed():
    """a built-in kind whose schema was not added to tests/vendored fails, not skipped; so does a wrong field"""
    def run(doc):
        return subprocess.run([KUBECONFORM, "-strict", "-kubernetes-version", KUBE, "-schema-location", SCHEMAS,
                               "-skip", NO_SCHEMA], input=doc, capture_output=True, text=True, check=False)
    meta = "metadata: {name: x}\n"
    assert run("apiVersion: v1\nkind: ConfigMap\n" + meta).returncode == 0
    assert run("apiVersion: v1\nkind: ConfigMap\nnope: 1\n" + meta).returncode != 0
    k = run("apiVersion: batch/v1\nkind: CronJob\n" + meta)
    assert k.returncode != 0 and "could not find schema" in k.stdout + k.stderr


def render_crds(*args, ok=True):
    """the varek-crds chart's render: the CRDs and its helm test's pod"""
    p = helm("template", "c", CRDS, "-n", NS, "--kube-version", KUBE, *args, ok=ok)
    if not ok:
        return p
    return [d for d in yaml.safe_load_all(p.stdout) if d]


def one(docs, kind, name=None):
    found = [d for d in docs if d["kind"] == kind and (name is None or d["metadata"]["name"] == name)]
    assert len(found) == 1, (kind, name, [d["metadata"]["name"] for d in found])
    return found[0]


def kinds(docs):
    return sorted(d["kind"] for d in docs)


def pod(docs, kind):
    return one(docs, kind)["spec"]["template"]["spec"]


def ctr(spec, name, init=False):
    return [c for c in spec["initContainers" if init else "containers"] if c["name"] == name][0]


def arg(c, flag):
    cmd = c["command"]
    return cmd[cmd.index(flag) + 1]


def mounts(c):
    return {m["mountPath"]: m for m in c.get("volumeMounts", [])}


def volumes(spec):
    return {v["name"]: v for v in spec["volumes"]}


def host_path(spec, c, path):
    """the node's path a container's path is, by its mount"""
    for mp, m in sorted(mounts(c).items(), key=lambda kv: -len(kv[0])):
        if path == mp or path.startswith(mp.rstrip("/") + "/"):
            v = volumes(spec)[m["name"]]
            assert "hostPath" in v, (path, v)
            return v["hostPath"]["path"] + path[len(mp):]
    raise AssertionError(f"{c['name']}: {path} is on no mount")


def test_lint_strict():
    p = helm("lint", "--strict", CHART, "--kube-version", KUBE)
    assert "0 chart(s) failed" in p.stdout, p.stdout


def test_the_default_render():
    docs = render()
    assert kinds(docs) == ["ClusterRole", "ClusterRole", "ClusterRoleBinding", "ClusterRoleBinding",
                           "DaemonSet", "Deployment",
                           "MutatingWebhookConfiguration", "Pod", "PodDisruptionBudget", "ResourceQuota", "Secret",
                           "Service", "ServiceAccount", "ServiceAccount", "ValidatingWebhookConfiguration"]
    for d in docs:
        if d["kind"] not in ("CustomResourceDefinition", "ClusterRole", "ClusterRoleBinding",
                             "ValidatingWebhookConfiguration", "MutatingWebhookConfiguration"):
            assert d["metadata"]["namespace"] == NS, d["metadata"]
    images = {c["image"] for k in ("DaemonSet", "Deployment") for key in ("containers", "initContainers")
              for c in pod(docs, k).get(key, [])}
    # the image's tag is the chart's appVersion, which a release sets to its tag
    app = yaml.safe_load(open(os.path.join(CHART, "Chart.yaml")))["appVersion"]
    assert images == {f"ghcr.io/kwdoug63/varek-node:{app}"}


def test_each_path_is_the_nodes_own():
    """the runtime binds the launcher and dials the listener by the paths
    the plugin names (it opens neither), which are the node agent's: each
    path the node agent and the plugin open is the same path on the node"""
    spec = pod(render(), "DaemonSet")
    agent, plugin = ctr(spec, "node-agent"), ctr(spec, "plugin")
    for c, flag in ((agent, "--node-agent"), (agent, "--node-streams"), (agent, "--node-launcher"),
                    (agent, "--node-approvals"), (plugin, "-socket"), (plugin, "-policies")):
        path = arg(c, flag)
        assert host_path(spec, c, path) == path, (c["name"], flag, path)
    assert agent["command"][1] == arg(plugin, "-policies") == "/var/lib/varek/policies"
    assert arg(agent, "--node-launcher") == arg(plugin, "-launcher") == "/opt/varek/bin/varek-init"
    assert arg(agent, "--node-agent") == arg(plugin, "-listener") == "/run/varek-node/node.sock"
    assert arg(plugin, "-socket") == "/var/run/nri/nri.sock"
    # v1.47 step 5 (D6): the approvals' endpoint, where the relay's bridge on the node writes
    assert arg(agent, "--node-approvals") == "/run/varek-approve/node.sock"
    assert "-sync" in plugin["command"]
    # the init container installs the launcher where both name it
    init = ctr(spec, "prepare", init=True)
    script = init["command"][-1]
    assert "/host/bin/varek-init" in script and host_path(spec, init, "/host/bin") == "/opt/varek/bin"


def test_the_unsupervised_profile():
    """step 8 review (G-1): VAREK's unsupervised profile, every call refused,
    put whole under the kubelet's seccomp root, where each container of a
    supervised pod names it (the webhook requires it) and the plugin
    replaces it"""
    spec = pod(render(), "DaemonSet")
    init = ctr(spec, "prepare", init=True)
    script = init["command"][-1]
    assert host_path(spec, init, "/host/seccomp/varek/unsupervised.json") == "/var/lib/kubelet/seccomp/varek/unsupervised.json"
    m = re.search(r"printf '%s\\n' '(\{.*\})' > /host/seccomp/varek/\.unsupervised\.json\.new", script)
    assert m, script
    assert json.loads(m.group(1)) == {"defaultAction": "SCMP_ACT_ERRNO", "defaultErrnoRet": 1, "syscalls": []}
    assert "mv -f /host/seccomp/varek/.unsupervised.json.new /host/seccomp/varek/unsupervised.json" in script
    spec = pod(render("node.seccompRoot=/var/lib/k/seccomp"), "DaemonSet")
    assert volumes(spec)["seccomp"]["hostPath"]["path"] == "/var/lib/k/seccomp"
    # v1.36 (D8): the release's image is for amd64 and arm64, so every Linux node gets the node agent
    assert spec["nodeSelector"] == {"kubernetes.io/os": "linux"}


def test_the_exporters_state():
    spec = pod(render(), "DaemonSet")
    ex = ctr(spec, "exporter")
    assert host_path(spec, ex, arg(ex, "--state")) == "/var/lib/varek/export/done"
    assert arg(ex, "--max-followers") == "256"
    assert arg(ex, "--max-audits") == "4"
    assert "-m 0700 /host/socket /host/streams /host/control /host/export" in ctr(spec, "prepare", init=True)["command"][-1]


def test_runtime_handlers_and_dns():
    spec = pod(render(), "DaemonSet")
    assert arg(ctr(spec, "plugin"), "-runtime-handlers") == "runc,crun"
    # helm template sees no cluster: no DNS service looked up, none given
    assert "--dns-server" not in ctr(spec, "node-agent")["command"]
    spec = pod(render("node.dnsServer=10.96.0.10:53"), "DaemonSet")
    assert arg(ctr(spec, "node-agent"), "--dns-server") == "10.96.0.10:53"
    spec = pod(render("node.dnsServer=none"), "DaemonSet")
    assert "--dns-server" not in ctr(spec, "node-agent")["command"]
    c = ctr(pod(render(), "Deployment"), "admission")
    assert "-runtime-classes" not in c["command"]
    c = ctr(pod(render("admission.runtimeClasses={runc,fast}"), "Deployment"), "admission")
    assert arg(c, "-runtime-classes") == "runc,fast"


# v1.61 (D1): the node agent's capabilities (docs/security/node-agent-privilege.md)
NINE = ["SYS_ADMIN", "SYS_PTRACE", "SYS_CHROOT", "SETUID", "SETGID", "KILL", "DAC_READ_SEARCH", "SETPCAP",
        "NET_BIND_SERVICE"]


def test_who_may_write_what():
    spec = pod(render(), "DaemonSet")
    assert spec["hostPID"] is True and not spec.get("hostNetwork")
    agent, plugin, exporter = (ctr(spec, n) for n in ("node-agent", "plugin", "exporter"))
    # v1.61 (D1, D2): what it uses, named, and no more
    assert agent["securityContext"] == {
        "runAsUser": 0, "privileged": False, "capabilities": {"drop": ["ALL"], "add": NINE},
        "seccompProfile": {"type": "RuntimeDefault"}, "appArmorProfile": {"type": "Unconfined"},
        "seLinuxOptions": {"type": "spc_t"}}
    # test_v1340.sh runs it with the same
    with open(os.path.join(ROOT, "varek", "v1_4", "tests", "test_v1340.sh")) as f:
        assert '\nCAPS="%s"\n' % ",".join(NINE).lower() in f.read()
    # the policies: written by the plugin's -sync only; the launcher by the init container only
    assert mounts(agent)["/var/lib/varek/policies"]["readOnly"] is True
    assert not mounts(plugin)["/var/lib/varek/policies"].get("readOnly")
    assert mounts(agent)["/opt/varek/bin"]["readOnly"] is True
    assert mounts(exporter)["/var/log/varek"]["readOnly"] is True
    state = mounts(agent)["/run/containerd"]
    assert state["readOnly"] is True and state["mountPropagation"] == "HostToContainer"
    for c in (plugin, exporter):
        sc = c["securityContext"]
        assert sc["capabilities"] == {"drop": ["ALL"]} and sc["allowPrivilegeEscalation"] is False
        assert sc["readOnlyRootFilesystem"] is True
        # the pod shares the node's PID namespace (the node agent's): theirs filtered still
        assert sc["seccompProfile"] == {"type": "RuntimeDefault"}
    init = ctr(spec, "prepare", init=True)
    assert set(init["securityContext"]["capabilities"]["add"]) == {"CHOWN", "DAC_OVERRIDE", "FOWNER"}
    script = init["command"][-1]
    assert re.search(r"-m 0700 /host/socket /host/streams /host/control", script)
    assert re.search(r"-m 0755 /host/policies /host/bin", script)
    # written whole, then renamed over the old one
    assert "mv -f /host/bin/.varek-init.new /host/bin/varek-init" in script
    assert spec["tolerations"] == [{"operator": "Exists"}] and spec["priorityClassName"] == "system-node-critical"


def test_the_critical_priority_quota():
    # GKE (November 2026): the DaemonSet created no pod in the release's
    # namespace, "insufficient quota to match these scopes: [{PriorityClass
    # In [system-node-critical system-cluster-critical]}]", until a quota
    # scoped to the class was there; it never binds
    q = one(render(), "ResourceQuota")
    assert q["metadata"]["name"] == "t-critical-pods" and q["metadata"]["namespace"] == NS
    assert q["spec"]["hard"] == {"pods": "1G"}
    assert q["spec"]["scopeSelector"]["matchExpressions"] == [
        {"scopeName": "PriorityClass", "operator": "In", "values": ["system-node-critical"]}]
    q = one(render("priorityClassName=system-cluster-critical"), "ResourceQuota")
    assert q["spec"]["scopeSelector"]["matchExpressions"][0]["values"] == ["system-cluster-critical"]
    # none for a class no cluster limits, none when turned off
    assert "ResourceQuota" not in kinds(render("priorityClassName=varek-node"))
    assert "ResourceQuota" not in kinds(render("priorityClassName="))
    assert "ResourceQuota" not in kinds(render("criticalPodsQuota=false"))
    assert render("criticalPodsQuota=maybe", ok=False).returncode != 0


def test_the_runtime_chooses_the_state_directory():
    for runtime, state in (("containerd", "/run/containerd"), ("cri-o", "/run/containers")):
        spec = pod(render(f"runtime={runtime}"), "DaemonSet")
        assert volumes(spec)["state"]["hostPath"]["path"] == state
        assert state in mounts(ctr(spec, "node-agent"))
        # v1.36.3 (D2): the bundles' directory, under that state directory
        sub = "io.containerd.runtime.v2.task/k8s.io" if runtime == "containerd" else "storage/overlay-containers"
        assert arg(ctr(spec, "node-agent"), "--node-bundle-root") == f"{state}/{sub}"
    p = render("runtime=docker", ok=False)
    assert p.returncode != 0 and 'runtime "docker": give containerd or cri-o' in p.stderr
    # a state directory of the platform's own (k3s's containerd): the bundles' follows it
    spec = pod(render("node.state.containerd=/run/k3s/containerd"), "DaemonSet")
    assert arg(ctr(spec, "node-agent"), "--node-bundle-root") == "/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io"


def test_signing_and_the_anchor():
    spec = pod(render(), "DaemonSet")
    agent, exporter = ctr(spec, "node-agent"), ctr(spec, "exporter")
    assert "--sign-key" not in agent["command"] and "--anchor" not in agent["command"]
    assert "key" not in volumes(spec)
    spec = pod(render("signing.secretName=varek-key", "signing.checkpointEvery=64", "anchor.enabled=true"), "DaemonSet")
    agent, exporter = ctr(spec, "node-agent"), ctr(spec, "exporter")
    # v1.36 step 9 (D10): one key for every node, in place of each node's own
    assert "--node-key" not in agent["command"] and "node-key" not in volumes(spec)
    key = arg(agent, "--sign-key")
    # a file (subPath), not the Secret volume's link: the Warden opens its key O_NOFOLLOW
    m = mounts(agent)[key]
    assert m["subPath"] == "key" and m["readOnly"] is True
    assert volumes(spec)["key"]["secret"] == {"secretName": "varek-key", "defaultMode": 0o400}
    assert arg(agent, "--checkpoint-every") == "64"
    assert mounts(exporter)[arg(exporter, "--pubkey")]["subPath"] == "key.pub"
    assert key not in mounts(exporter), "the exporter is given the public key only"
    assert arg(agent, "--anchor") == arg(exporter, "--anchor") == "/var/log/varek/anchor"


def test_the_exporter_is_optional():
    spec = pod(render("exporter.enabled=false"), "DaemonSet")
    assert [c["name"] for c in spec["containers"]] == ["node-agent", "plugin"]


def test_a_digest_pins_every_image():
    d = "sha256:" + "ab" * 32
    docs = render(f"image.digest={d}", "image.tag=9.9.9")
    for k in ("DaemonSet", "Deployment"):
        s = pod(docs, k)
        for c in s["containers"] + s.get("initContainers", []):
            assert c["image"] == f"ghcr.io/kwdoug63/varek-node@{d}"


def test_the_webhook():
    docs = render("admission.excludeNamespaces={kube-system,monitoring}")
    vwc = one(docs, "ValidatingWebhookConfiguration")
    hooks = {h["name"]: h for h in vwc["webhooks"]}
    assert set(hooks) == {"varekpolicy.varek.dev", "varekplan.varek.dev", "varekgrant.varek.dev",
                          "varekcredential.varek.dev", "vareknodekey.varek.dev", "pod.varek.dev",
                          "pod-required.varek.dev"}
    secret = one(docs, "Secret")
    assert secret["type"] == "kubernetes.io/tls"
    svc = one(docs, "Service")
    for h in hooks.values():
        cc = h["clientConfig"]
        assert cc["service"] == {"name": svc["metadata"]["name"], "namespace": NS,
                                 "path": "/" + h["name"].split(".")[0], "port": 443}
        assert cc["caBundle"] == secret["data"]["ca.crt"]
        assert h["failurePolicy"] == "Fail" and h["sideEffects"] == "None"
    assert hooks["varekpolicy.varek.dev"]["rules"][0]["resources"] == ["varekpolicies"]
    assert hooks["varekpolicy.varek.dev"]["rules"][0]["operations"] == ["CREATE", "UPDATE"]
    # v1.35 step 4c (D11): the plans
    assert hooks["varekplan.varek.dev"]["rules"] == [{"apiGroups": ["varek.dev"], "apiVersions": ["v1alpha1"],
                                                       "operations": ["CREATE", "UPDATE"], "resources": ["varekplans"]}]
    assert "namespaceSelector" not in hooks["varekplan.varek.dev"]
    # v1.47 step 5b (D6): the standing grants, each checked
    assert hooks["varekgrant.varek.dev"]["rules"] == [{"apiGroups": ["varek.dev"], "apiVersions": ["v1alpha1"],
                                                        "operations": ["CREATE", "UPDATE"], "resources": ["varekgrants"]}]
    # v1.36 step 4 (D2): the credentials, cluster-scoped, each checked
    assert hooks["varekcredential.varek.dev"]["rules"] == [{"apiGroups": ["varek.dev"], "apiVersions": ["v1alpha1"],
                                                            "operations": ["CREATE", "UPDATE"],
                                                            "resources": ["varekcredentials"]}]
    assert "namespaceSelector" not in hooks["varekcredential.varek.dev"]
    # v1.36 step 9 (D10): the nodes' keys: made, changed and removed, each checked, never without the webhook
    assert hooks["vareknodekey.varek.dev"]["rules"] == [{"apiGroups": ["varek.dev"], "apiVersions": ["v1alpha1"],
                                                         "operations": ["CREATE", "UPDATE", "DELETE"],
                                                         "resources": ["vareknodekeys"]}]
    assert "namespaceSelector" not in hooks["vareknodekey.varek.dev"]
    vwc = one(render("admission.failurePolicy=Ignore"), "ValidatingWebhookConfiguration")
    assert {h["name"]: h["failurePolicy"] for h in vwc["webhooks"]}["vareknodekey.varek.dev"] == "Fail"
    for name in ("pod.varek.dev", "pod-required.varek.dev"):
        # G-3: an update is sent too (the annotation is not changed)
        assert hooks[name]["rules"][0]["operations"] == ["CREATE", "UPDATE"]
    for name, op in (("pod.varek.dev", "NotIn"), ("pod-required.varek.dev", "In")):
        ex = hooks[name]["namespaceSelector"]["matchExpressions"]
        assert {"key": "varek.dev/policy-required", "operator": op, "values": ["true"]} in ex
        # the chart's own namespace is never checked: its pods start while the webhook is down
        assert {"key": "kubernetes.io/metadata.name", "operator": "NotIn",
                "values": [NS, "kube-system", "monitoring"]} in ex
    # the certificate names the service, and the CA signed it
    pem = base64.b64decode(secret["data"]["tls.crt"])
    assert pem.startswith(b"-----BEGIN CERTIFICATE-----")
    ca = base64.b64decode(secret["data"]["ca.crt"])
    try:
        from cryptography import x509
    except ImportError:
        return
    cert, cacert = x509.load_pem_x509_certificate(pem), x509.load_pem_x509_certificate(ca)
    names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
    assert f"t-admission.{NS}.svc" in names
    assert cert.issuer == cacert.subject
    cacert.public_key().verify(cert.signature, cert.tbs_certificate_bytes,
                               *_padding(cert))


def _padding(cert):
    from cryptography.hazmat.primitives.asymmetric import padding
    return padding.PKCS1v15(), cert.signature_hash_algorithm


def test_the_webhooks_pod():
    docs = render()
    pdb = one(docs, "PodDisruptionBudget")
    assert pdb["spec"]["minAvailable"] == 1
    assert "PodDisruptionBudget" not in kinds(render("admission.replicas=1"))
    spec = pod(docs, "Deployment")
    anti = spec["affinity"]["podAntiAffinity"]["preferredDuringSchedulingIgnoredDuringExecution"][0]["podAffinityTerm"]
    assert anti["topologyKey"] == "kubernetes.io/hostname"
    assert anti["labelSelector"]["matchLabels"] == pdb["spec"]["selector"]["matchLabels"]
    c = ctr(spec, "admission")
    assert spec["securityContext"]["runAsNonRoot"] is True and spec["securityContext"]["runAsUser"] == 65532
    assert c["securityContext"]["capabilities"] == {"drop": ["ALL"]}
    assert arg(c, "-warden") == "/opt/varek/warden"
    assert c["readinessProbe"]["httpGet"]["path"] == "/healthz"
    assert mounts(c)[os.path.dirname(arg(c, "-tls-cert"))]["readOnly"] is True


def test_the_webhooks_certificate_three_ways():
    docs = render("admission.tls.certManager.enabled=true", "admission.tls.certManager.issuerName=ca")
    assert "Secret" not in kinds(docs)
    cert = one(docs, "Certificate")
    assert cert["spec"]["issuerRef"] == {"kind": "Issuer", "name": "ca"}
    assert f"t-admission.{NS}.svc" in cert["spec"]["dnsNames"]
    vwc = one(docs, "ValidatingWebhookConfiguration")
    assert vwc["metadata"]["annotations"]["cert-manager.io/inject-ca-from"] == f"{NS}/t-admission"
    assert all("caBundle" not in h["clientConfig"] for h in vwc["webhooks"])
    p = render("admission.tls.certManager.enabled=true", ok=False)
    assert p.returncode != 0 and "issuerName" in p.stderr
    # a Secret of the operator's: its CA is needed (helm template sees no cluster)
    p = render("admission.tls.secretName=mine", ok=False)
    assert p.returncode != 0 and "give admission.tls.caBundle" in p.stderr
    docs = render("admission.tls.secretName=mine", "admission.tls.caBundle=Q0E=")
    assert "Secret" not in kinds(docs)
    assert all(h["clientConfig"]["caBundle"] == "Q0E=" for h in one(docs, "ValidatingWebhookConfiguration")["webhooks"])
    assert volumes(pod(docs, "Deployment"))["tls"]["secret"]["secretName"] == "mine"


def test_rbac_reads_only():
    docs = render()
    rules = {d["metadata"]["name"]: d["rules"] for d in docs if d["kind"] == "ClusterRole"}
    res = ["varekpolicies", "varekplans", "varekgrants"]     # v1.35 step 4c: the plans too; v1.47 step 5b: the grants
    # v1.36 step 4 (D2): the node lists and watches the credentials; the webhook lists them
    cred = ["varekcredentials"]
    # v1.36 step 7 (D7b): the plugin gets a pod, for its service account (a flow policy's session)
    # v1.36 step 9 (D10): it makes its node's key, and reads it back; changes or removes none
    # v1.36 step 11 (review): the credentials never got one by one
    assert rules == {"t-node": [{"apiGroups": ["varek.dev"], "resources": res, "verbs": ["get", "list", "watch"]},
                                {"apiGroups": ["varek.dev"], "resources": cred, "verbs": ["list", "watch"]},
                                {"apiGroups": ["varek.dev"], "resources": ["vareknodekeys"], "verbs": ["get", "create"]},
                                {"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}],
                     "t-admission": [{"apiGroups": ["varek.dev"], "resources": res, "verbs": ["get"]},
                                     {"apiGroups": ["varek.dev"], "resources": cred, "verbs": ["list"]}]}
    for b in (d for d in docs if d["kind"] == "ClusterRoleBinding"):
        assert b["subjects"] == [{"kind": "ServiceAccount", "name": b["roleRef"]["name"], "namespace": NS}]
    assert pod(docs, "DaemonSet")["serviceAccountName"] == "t-node"
    assert pod(docs, "Deployment")["serviceAccountName"] == "t-admission"


def test_openshift():
    docs = render("openshift.enabled=true", "runtime=cri-o")
    # the node agent's SCC is the varek-crds chart's, so that it exists before
    # the DaemonSet's first pod (Helm creates an SCC after a DaemonSet); it
    # names no one, and this chart grants its node service account alone its
    # use, by a ClusterRole bound in the release's namespace
    assert [d["metadata"]["name"] for d in docs if d["kind"] == "SecurityContextConstraints"] == ["t-supervised"]
    scc = one(render_crds("--api-versions", "security.openshift.io/v1"), "SecurityContextConstraints", "varek-node-agent")
    assert scc["users"] == [] and scc["groups"] == []
    assert "SecurityContextConstraints" not in kinds(render_crds())
    role = one(docs, "ClusterRole", "t-node-scc")
    assert role["rules"] == [{"apiGroups": ["security.openshift.io"], "resources": ["securitycontextconstraints"],
                              "resourceNames": ["varek-node-agent"], "verbs": ["use"]}]
    bind = one(docs, "RoleBinding", "t-node-scc")
    assert bind["metadata"]["namespace"] == NS
    assert bind["roleRef"] == {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "t-node-scc"}
    assert bind["subjects"] == [{"kind": "ServiceAccount", "name": "t-node", "namespace": NS}]
    assert "RoleBinding" not in kinds(render())
    assert scc["allowPrivilegedContainer"] is False and scc["allowHostPID"] and scc["allowHostDirVolumePlugin"]
    assert set(NINE) <= set(scc["allowedCapabilities"])
    # privileged for a node's key in its TPM alone
    tpm = one(render_crds("--api-versions", "security.openshift.io/v1", "--set", "openshift.privileged=true"),
              "SecurityContextConstraints", "varek-node-agent")
    assert tpm == {**scc, "allowPrivilegedContainer": True}
    assert not scc["allowHostNetwork"]
    spec = pod(docs, "DaemonSet")
    init = ctr(spec, "prepare", init=True)
    assert set(init["securityContext"]["capabilities"]["add"]) <= set(scc["allowedCapabilities"])
    used = {next(k for k in v if k != "name") for v in spec["volumes"]} | {"projected"}
    assert used <= set(scc["volumes"]), used - set(scc["volumes"])
    # the webhook under restricted-v2: the namespace's user, none of the chart's
    sc = pod(docs, "Deployment")["securityContext"]
    assert sc["runAsNonRoot"] is True and "runAsUser" not in sc and "runAsGroup" not in sc
    assert "SecurityContextConstraints" not in kinds(render())
    # step 9: the node's own as spc_t (SELinux: the node's paths, the NRI
    # socket), the launcher labelled for containers
    for c in (ctr(spec, "prepare", init=True), ctr(spec, "plugin"), ctr(spec, "exporter")):
        assert c["securityContext"]["seLinuxOptions"] == {"type": "spc_t"}, c["name"]
    assert "chcon -t container_ro_file_t /host/bin/.varek-init.new" in ctr(spec, "prepare", init=True)["command"][-1]
    assert "seLinuxOptions" not in ctr(pod(render(), "DaemonSet"), "plugin")["securityContext"]
    # supervised pods: restricted-v2 with the unsupervised profile admitted,
    # used through a ClusterRole a namespace binds
    sup = one(docs, "SecurityContextConstraints", "t-supervised")
    assert sup["seccompProfiles"] == ["runtime/default", "localhost/varek/unsupervised.json"]
    assert sup["requiredDropCapabilities"] == ["ALL"] and not sup["allowPrivilegeEscalation"]
    assert sup["runAsUser"] == {"type": "MustRunAsRange"} and not sup["allowHostDirVolumePlugin"]
    assert sup["users"] == [] and sup["groups"] == []
    role = one(docs, "ClusterRole", "t-supervised-scc")
    assert role["rules"] == [{"apiGroups": ["security.openshift.io"], "resources": ["securitycontextconstraints"],
                              "resourceNames": ["t-supervised"], "verbs": ["use"]}]


def test_the_crd_names_what_the_node_agent_takes():
    docs = render_crds()
    kube = open(os.path.join(ROOT, "varek", "v1_4", "k8s", "internal", "kube", "kube.go")).read()
    go = re.search(r"var Name = regexp\.MustCompile\(`([^`]*)`\)", kube).group(1)
    # v1.35 step 4c (D11): VarekPlan beside VarekPolicy, its text spec.plan
    for name, kind, field in (("varekpolicies.varek.dev", "VarekPolicy", "policy"), ("varekplans.varek.dev", "VarekPlan", "plan")):
        crd = one(docs, "CustomResourceDefinition", name)
        assert crd["spec"]["scope"] == "Namespaced" and crd["spec"]["names"]["kind"] == kind
        v = crd["spec"]["versions"][0]
        assert v["name"] == "v1alpha1" and v["served"] and v["storage"]
        rule = v["schema"]["openAPIV3Schema"]["x-kubernetes-validations"][0]["rule"]
        assert f"matches('{go}')" in rule, (rule, go)
        spec = v["schema"]["openAPIV3Schema"]["properties"]["spec"]
        assert spec["required"] == [field] and spec["properties"][field]["type"] == "string"
    # v1.47 step 5b (D6): a VarekPlan's approval, and VarekGrant: its policy, grant and signature
    plan = one(docs, "CustomResourceDefinition", "varekplans.varek.dev")["spec"]["versions"][0]["schema"]
    assert plan["openAPIV3Schema"]["properties"]["spec"]["properties"]["approval"]["maxLength"] == 1024
    crd = one(docs, "CustomResourceDefinition", "varekgrants.varek.dev")
    assert crd["spec"]["scope"] == "Namespaced" and crd["spec"]["names"]["kind"] == "VarekGrant"
    v = crd["spec"]["versions"][0]
    assert v["name"] == "v1alpha1" and v["served"] and v["storage"]
    assert f"matches('{go}')" in v["schema"]["openAPIV3Schema"]["x-kubernetes-validations"][0]["rule"]
    spec = v["schema"]["openAPIV3Schema"]["properties"]["spec"]
    assert spec["required"] == ["policy", "grant", "signature"]
    assert spec["properties"]["policy"]["pattern"] == "^" + go.strip("^$") + "$"
    assert spec["properties"]["grant"]["maxLength"] == 16384


def _conf(docs):
    """warden-secrets' configuration the chart writes, as key = value"""
    text = one(docs, "Secret", "t-node-secrets-conf")["stringData"]["secrets.conf"]
    return dict(l.split(" = ", 1) for l in text.splitlines() if l and not l.startswith("#"))


def test_credentials():
    """v1.36 step 4 (D1, D2): a file: source under the node agent's directory,
    each Secret there; warden-secrets' configuration for vault: and aws-sm:,
    each sign-in's token the kubelet projects for the node agent"""
    docs = render()
    spec = pod(docs, "DaemonSet")
    agent = ctr(spec, "node-agent")
    assert arg(agent, "--node-credentials") == "/var/lib/varek/credentials"
    assert "--secrets-conf" not in agent["command"]
    assert "t-node-secrets-conf" not in {d["metadata"]["name"] for d in docs if d["kind"] == "Secret"}
    # the webhook names a file: source by the node agent's directory
    assert arg(ctr(pod(docs, "Deployment"), "admission"), "-credentials-dir") == "/var/lib/varek/credentials"

    docs = render("credentials.secrets={gh-token,db}", "credentials.vault.addr=https://vault:8200",
                  "credentials.vault.caSecret=vca", "credentials.vault.kubernetesAuth.role=agents",
                  "credentials.aws.region=us-east-2", "credentials.aws.roleArn=arn:aws:iam::1:role/r")
    spec = pod(docs, "DaemonSet")
    agent, m, v = ctr(spec, "node-agent"), mounts(ctr(spec, "node-agent")), volumes(spec)
    for s in ("gh-token", "db"):
        mp = m[f"/var/lib/varek/credentials/{s}"]
        assert mp["readOnly"] and v[mp["name"]]["secret"] == {"secretName": s, "defaultMode": 0o400}
    conf = arg(agent, "--secrets-conf")
    assert conf == "/etc/varek/secrets/secrets.conf"
    assert v[m[os.path.dirname(conf)]["name"]]["secret"] == {"secretName": "t-node-secrets-conf", "defaultMode": 0o400}
    c = _conf(docs)
    assert c == {"vault_addr": "https://vault:8200", "vault_ca": "/etc/varek/vault-ca/ca.crt",
                 "vault_k8s_role": "agents", "vault_k8s_jwt_file": "/var/run/varek/tokens/vault/token",
                 "vault_k8s_mount": "kubernetes", "aws_region": "us-east-2",
                 "aws_role_arn": "arn:aws:iam::1:role/r",
                 "aws_web_identity_token_file": "/var/run/varek/tokens/aws/token"}
    # each key is one warden-secrets reads
    helper = open(os.path.join(ROOT, "varek", "v1_4", "warden_secrets_helper.c")).read()
    assert set(c) <= set(re.findall(r"\bK\((\w+)\)", helper)), set(c) - set(re.findall(r"\bK\((\w+)\)", helper))
    # each file it names is on a mount: the CA, and each token, projected with its audience
    assert v[m["/etc/varek/vault-ca"]["name"]]["secret"]["secretName"] == "vca"
    for key, aud in (("vault_k8s_jwt_file", "vault"), ("aws_web_identity_token_file", "sts.amazonaws.com")):
        vol = v[m[os.path.dirname(c[key])]["name"]]["projected"]
        assert vol["defaultMode"] == 0o400
        assert vol["sources"] == [{"serviceAccountToken": {"audience": aud, "expirationSeconds": vol["sources"][0]["serviceAccountToken"]["expirationSeconds"],
                                                           "path": os.path.basename(c[key])}}]
    # OpenShift admits each of these volumes
    sdocs = render("openshift.enabled=true", "runtime=cri-o", "credentials.secrets={gh-token}",
                   "credentials.vault.addr=https://vault:8200", "credentials.vault.kubernetesAuth.role=agents")
    used = {next(k for k in x if k != "name") for x in pod(sdocs, "DaemonSet")["volumes"]}
    node_scc = one(render_crds("--api-versions", "security.openshift.io/v1"), "SecurityContextConstraints", "varek-node-agent")
    assert used <= set(node_scc["volumes"])

    # EKS Pod Identity: the node's agent, with the token its audience names
    docs = render("credentials.aws.podIdentity=true")
    c = _conf(docs)
    assert c == {"aws_container_credentials_uri": "http://169.254.170.23/v1/credentials",
                 "aws_container_token_file": "/var/run/varek/tokens/aws/token"}
    spec = pod(docs, "DaemonSet")
    vol = volumes(spec)[mounts(ctr(spec, "node-agent"))["/var/run/varek/tokens/aws"]["name"]]
    assert vol["projected"]["sources"][0]["serviceAccountToken"]["audience"] == "pods.eks.amazonaws.com"
    # the node's instance role: a region alone, and no token
    docs = render("credentials.aws.region=us-east-2")
    assert _conf(docs) == {"aws_region": "us-east-2"}
    assert "/var/run/varek/tokens/aws" not in mounts(ctr(pod(docs, "DaemonSet"), "node-agent"))

    for sets, why in ((("credentials.aws.roleArn=arn:aws:iam::1:role/r", "credentials.aws.podIdentity=true"), "not both"),
                      (("credentials.vault.kubernetesAuth.role=agents",), "need vault.addr"),
                      (("credentials.vault.caSecret=vca",), "need vault.addr")):
        p = render(*sets, ok=False)
        assert p.returncode != 0 and why in p.stderr, (sets, p.stderr)


def test_on_behalf_of():
    """v1.36 step 6 (D5): a pod acting for a user. The mutating hook gives it
    its token's volume and the init container (the node image); the node
    agent reads the kubelet's copy, by the same path on the node, seen as
    the kubelet mounts it; its SVID from the SPIRE agent's admin socket"""
    docs = render("admission.excludeNamespaces={kube-system,monitoring}", "image.digest=sha256:" + "a" * 64)
    image = "ghcr.io/kwdoug63/varek-node@sha256:" + "a" * 64
    mwc = one(docs, "MutatingWebhookConfiguration")
    assert [h["name"] for h in mwc["webhooks"]] == ["pod-mutate.varek.dev"]
    h = mwc["webhooks"][0]
    secret = one(docs, "Secret")
    assert h["clientConfig"]["service"] == {"name": "t-admission", "namespace": NS, "path": "/pod-mutate", "port": 443}
    assert h["clientConfig"]["caBundle"] == secret["data"]["ca.crt"]
    assert h["rules"] == [{"apiGroups": [""], "apiVersions": ["v1"], "operations": ["CREATE"], "resources": ["pods"]}]
    assert h["reinvocationPolicy"] == "Never" and h["failurePolicy"] == "Fail" and h["sideEffects"] == "None"
    # every namespace's pods but the excluded (a namespace that requires a policy too)
    assert h["namespaceSelector"]["matchExpressions"] == [
        {"key": "kubernetes.io/metadata.name", "operator": "NotIn", "values": [NS, "kube-system", "monitoring"]}]
    vwc = one(docs, "ValidatingWebhookConfiguration")
    for v in vwc["webhooks"]:
        if v["name"].startswith("pod"):
            assert v["rules"][0]["resources"] == ["pods", "pods/ephemeralcontainers"], v["name"]
    adm = ctr(pod(docs, "Deployment"), "admission")
    assert arg(adm, "-obo-image") == image and arg(adm, "-obo-user") == "65534"
    spec = pod(docs, "DaemonSet")
    agent, plugin = ctr(spec, "node-agent"), ctr(spec, "plugin")
    assert arg(plugin, "-obo-image") == image
    assert arg(agent, "--node-kubelet") == "/var/lib/kubelet"
    m = mounts(agent)["/var/lib/kubelet/pods"]
    assert m["readOnly"] is True and m["mountPropagation"] == "HostToContainer"
    assert host_path(spec, agent, "/var/lib/kubelet/pods") == "/var/lib/kubelet/pods"
    assert "--node-spire-socket" not in agent["command"] and "/etc/varek/spire-bundle" not in mounts(agent)
    # SPIRE: the admin socket's directory, the node agent's own ID, the bundle
    sock = "/run/spire/admin-sockets/admin.sock"
    me = "spiffe://example.org/ns/varek-system/sa/t-node"
    spec = pod(render("spire.adminSocket=" + sock, "spire.self=" + me, "spire.bundleConfigMap=spire-bundle"), "DaemonSet")
    agent = ctr(spec, "node-agent")
    assert arg(agent, "--node-spire-socket") == sock and arg(agent, "--node-spire-self") == me
    assert host_path(spec, agent, sock) == sock
    # projected (in memory): a configMap volume's directory is the node's, writable by all
    assert volumes(spec)[mounts(agent)["/etc/varek/spire-bundle"]["name"]]["projected"]["sources"] == [
        {"configMap": {"name": "spire-bundle"}}]
    assert mounts(agent)["/etc/varek/spire-bundle"]["readOnly"] is True
    p = render("spire.self=" + me, ok=False)
    assert p.returncode != 0 and "spire.self: give spire.adminSocket too" in p.stderr
    # the issuers' CA: the cluster's own (kube-root-ca.crt), in warden-secrets' configuration
    docs = render("onBehalfOf.issuerCaConfigMap=kube-root-ca.crt")
    agent, spec = ctr(pod(docs, "DaemonSet"), "node-agent"), pod(docs, "DaemonSet")
    assert _conf(docs)["oidc_ca"] == "/etc/varek/issuer-ca/ca.crt"
    assert arg(agent, "--secrets-conf") == "/etc/varek/secrets/secrets.conf"
    v = volumes(spec)[mounts(agent)["/etc/varek/issuer-ca"]["name"]]["projected"]
    assert v["sources"] == [{"configMap": {"name": "kube-root-ca.crt", "items": [{"key": "ca.crt", "path": "ca.crt"}]}}]
    assert "configMap" not in volumes(spec)[mounts(agent)["/etc/varek/issuer-ca"]["name"]]
    assert "issuer-ca" not in volumes(pod(render(), "DaemonSet"))
    # the init container's user: the value, or on OpenShift the namespace's
    assert arg(ctr(pod(render("onBehalfOf.user=1001"), "Deployment"), "admission"), "-obo-user") == "1001"
    assert arg(ctr(pod(render("openshift.enabled=true", "runtime=cri-o"), "Deployment"), "admission"), "-obo-user") == "0"


def test_dry_run_flow_policy_and_trust_bundles():
    """v1.36 step 7 (D6, D7, D7b): the VarekPolicy's fields; a flow policy's
    breaker table on the node (root's host path); the trust bundles'
    ConfigMap, projected (in memory: a configMap volume's directory is the
    node's, writable by all)"""
    docs = render()
    crd = one(render_crds(), "CustomResourceDefinition", "varekpolicies.varek.dev")
    props = crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]
    assert props["dryRun"]["type"] == "boolean" and props["flowPolicy"]["type"] == "string"
    kube = open(os.path.join(ROOT, "varek", "v1_4", "k8s", "internal", "kube", "kube.go")).read()
    go = re.search(r"var TrustKey = regexp\.MustCompile\(`([^`]*)`\)", kube).group(1)
    assert props["trustBundle"]["pattern"] == go, (props["trustBundle"], go)
    spec = pod(docs, "DaemonSet")
    agent = ctr(spec, "node-agent")
    assert arg(agent, "--node-flow-state") == "/var/lib/varek/flow"
    assert host_path(spec, agent, "/var/lib/varek/flow") == "/var/lib/varek/flow"
    assert "--node-trust-bundles" not in agent["command"] and "/etc/varek/trust-bundles" not in mounts(agent)
    spec = pod(render("trustBundles.configMap=corp-roots", "flowPolicy.stateDir=/var/lib/varek/breaker"), "DaemonSet")
    agent = ctr(spec, "node-agent")
    assert arg(agent, "--node-trust-bundles") == "/etc/varek/trust-bundles"
    assert arg(agent, "--node-flow-state") == "/var/lib/varek/breaker"
    m = mounts(agent)["/etc/varek/trust-bundles"]
    assert m["readOnly"] is True
    v = volumes(spec)[m["name"]]
    assert v["projected"]["sources"] == [{"configMap": {"name": "corp-roots"}}] and "configMap" not in v


def test_the_api_token_in_the_plugin_alone():
    """v1.36 step 11 (review): the node's service account token is not in
    every container of the DaemonSet (the exporter could publish a node's key
    with it, a credential's process log in with it): the plugin's alone,
    bound to the pod, as the kubelet would automount it"""
    spec = pod(render("exporter.enabled=true"), "DaemonSet")
    assert spec["automountServiceAccountToken"] is False
    sa = "/var/run/secrets/kubernetes.io/serviceaccount"
    for c in spec["containers"] + spec["initContainers"]:
        assert (sa in mounts(c)) == (c["name"] == "plugin"), c["name"]
    assert mounts(ctr(spec, "plugin"))[sa] == {"name": "api-token", "mountPath": sa, "readOnly": True}
    src = volumes(spec)["api-token"]["projected"]["sources"]
    assert src[0]["serviceAccountToken"]["path"] == "token" and "audience" not in src[0]["serviceAccountToken"]
    assert src[1]["configMap"]["name"] == "kube-root-ca.crt" and src[2]["downwardAPI"]["items"][0]["path"] == "namespace"
    p = render("credentials.vault.addr=https://vault.example", "credentials.vault.kubernetesAuth.role=r",
               "credentials.vault.kubernetesAuth.audience=", ok=False)
    assert p.returncode != 0 and "binds its tokens to an audience" in p.stderr


@pytest.mark.parametrize("sets, why", [
    (["streams.rotateBytes=1000"], "65536 or more"),
    (["streams.rotateBytes=1.5"], "a whole number of bytes"),
    (["signing.nodeKey.pubDir=/var/lib/varek/key"], "each a directory of its own"),
    (["signing.nodeKey.pubDir=/var/lib/varek/key/pub"], "each a directory of its own"),
    (["signing.nodeKey.dir=/var/log/varek/key"], "node.streams (/var/log/varek) and signing.nodeKey.dir"),
    (["credentials.dir=/var/lib/varek/policies/c"], "credentials.dir (/var/lib/varek/policies/c) and node.policies"),
    (["signing.nodeKey.dir=/var/lib/varek/../x"], "an absolute path, with no .."),
    (["signing.nodeKey.dir=key"], "an absolute path"),
])
def test_values_refused_at_render(sets, why):
    """v1.36 step 11 (review): what the node would refuse, or would expose,
    refused when the chart renders"""
    p = render(*sets, ok=False)
    assert p.returncode != 0 and why in p.stderr, p.stderr


def test_values_the_checks_let_through():
    render("streams.rotateBytes=0")
    render("streams.rotateBytes=65536")
    # one Secret signing every node: the node key's directories are not used, so not checked
    render("signing.secretName=k", "signing.nodeKey.dir=/var/log/varek/key")
    # a Secret's name with dots: its volume named by its place
    spec = pod(render("credentials.secrets={gh.token,aws}"), "DaemonSet")
    assert volumes(spec)["cred-0"]["secret"]["secretName"] == "gh.token"
    assert mounts(ctr(spec, "node-agent"))["/var/lib/varek/credentials/gh.token"]["name"] == "cred-0"
    # the SPIRE agent's directory, read-only, never made here
    spec = pod(render("spire.adminSocket=/run/spire/admin-sockets/admin.sock"), "DaemonSet")
    assert mounts(ctr(spec, "node-agent"))["/run/spire/admin-sockets"]["readOnly"] is True
    assert volumes(spec)["spire-admin"]["hostPath"]["type"] == "Directory"
    # the exporter's audit keeps what it holds back on the node's disk, not in the plugin's memory volume
    spec = pod(render(), "DaemonSet")
    assert mounts(ctr(spec, "exporter"))["/tmp"]["name"] == "exporter-scratch"
    assert volumes(spec)["exporter-scratch"]["emptyDir"] == {"sizeLimit": "4Gi"}
    assert mounts(ctr(spec, "plugin"))["/tmp"]["name"] == "tmp"


def test_stream_rotation():
    """v1.36 step 8 (D9): the node agent rotates each stream at the chart's
    size, given in bytes as a whole number (never as a float); 0, none"""
    agent = ctr(pod(render(), "DaemonSet"), "node-agent")
    assert arg(agent, "--node-stream-rotate") == "268435456"
    agent = ctr(pod(render("streams.rotateBytes=1073741824"), "DaemonSet"), "node-agent")
    assert arg(agent, "--node-stream-rotate") == "1073741824"
    agent = ctr(pod(render("streams.rotateBytes=0"), "DaemonSet"), "node-agent")
    assert "--node-stream-rotate" not in agent["command"]


def test_require_approved_plan():
    """v1.47 step 5b (D6): the node agent runs no pod whose plan is not
    approved, when the chart says so; off by default"""
    agent = ctr(pod(render(), "DaemonSet"), "node-agent")
    assert "--require-approved-plan" not in agent["command"]
    agent = ctr(pod(render("nodeAgent.requireApprovedPlan=true"), "DaemonSet"), "node-agent")
    assert "--require-approved-plan" in agent["command"]


RELAY = ["relay.enabled=true", "relay.publicUrl=https://approvals.example.com", "relay.secretName=relay-secrets",
         "relay.oidc.issuer=https://idp.example.com", "relay.oidc.clientId=varek-relay", "relay.slack.channel=C0APPROVE"]


def conf(text):
    return dict(ln.split(" ", 1) for ln in text.splitlines() if ln.strip())


def test_the_relay_and_its_bridges():
    """v1.47 step 5c (D4, D6): the relay, one pod behind a Service, and its
    bridge in each node agent's pod (where warden-notify posts, from the node
    agent's network namespace), writing to the node agent's endpoint; neither
    root, neither with a capability; off by default"""
    docs = render()
    assert not [d for d in docs if d["metadata"]["name"].startswith("t-relay")]
    assert "bridge" not in [c["name"] for c in pod(docs, "DaemonSet")["containers"]]
    # the node agent's endpoint, its directory made by the init container, root's and written by no one else
    spec = pod(docs, "DaemonSet")
    assert "install -d -o 0 -g 0 -m 0755 /host/approve" in ctr(spec, "prepare", init=True)["command"][-1]
    assert host_path(spec, ctr(spec, "prepare", init=True), "/host/approve") == "/run/varek-approve"
    docs = render(*RELAY)
    cm = one(docs, "ConfigMap", "t-relay")
    rc, bc = conf(cm["data"]["relay.conf"]), conf(cm["data"]["bridge.conf"])
    assert rc == {"listen": "0.0.0.0:8471", "public_url": "https://approvals.example.com",
                  "notify_token_file": "/etc/varek-relay/secrets/notify-token",
                  "bridge_key_file": "/etc/varek-relay/secrets/bridge-key",
                  "oidc_issuer": "https://idp.example.com", "oidc_client_id": "varek-relay",
                  "oidc_client_secret_file": "/etc/varek-relay/secrets/oidc-client-secret",
                  "slack_channel": "C0APPROVE",
                  "slack_signing_secret_file": "/etc/varek-relay/secrets/slack-signing-secret",
                  "slack_bot_token_file": "/etc/varek-relay/secrets/slack-bot-token"}, rc
    assert bc == {"listen": "127.0.0.1:8471", "relay_url": "http://t-relay.varek-system.svc:8471",
                  "bridge_key_file": "/etc/varek-relay/secrets/bridge-key",
                  "node_approvals": "/run/varek-approve/node.sock"}, bc
    svc = one(docs, "Service", "t-relay")
    assert svc["spec"]["selector"] == {"app.kubernetes.io/instance": "t", "app.kubernetes.io/component": "relay"}
    dep = one(docs, "Deployment", "t-relay")
    assert dep["spec"]["replicas"] == 1 and dep["spec"]["strategy"] == {"type": "Recreate"}
    rs = dep["spec"]["template"]["spec"]
    relay = ctr(rs, "relay")
    assert relay["command"] == ["python3", "-I", "/opt/varek/tools/varek_approval_relay.py", "--config",
                                "/etc/varek-relay/relay.conf"]
    assert relay["securityContext"] == {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                        "capabilities": {"drop": ["ALL"]}}
    psc = rs["securityContext"]
    assert psc["runAsNonRoot"] is True and psc["runAsUser"] == psc["runAsGroup"] == psc["fsGroup"] == 65532
    assert rs["automountServiceAccountToken"] is False and not rs.get("hostNetwork")
    # the secrets' files the group's: the relay refuses a file others may read
    assert volumes(rs)["secrets"]["secret"]["defaultMode"] == 0o440
    assert mounts(relay)["/etc/varek-relay/secrets"]["readOnly"] is True
    # the bridge: a container of each node agent's pod (warden-notify posts from its network namespace)
    assert [d["metadata"]["name"] for d in docs if d["kind"] == "DaemonSet"] == ["t-node"]
    ds = pod(docs, "DaemonSet")
    bridge, agent = ctr(ds, "bridge"), ctr(ds, "node-agent")
    assert not ds.get("hostNetwork") and "fsGroup" not in ds.get("securityContext", {})
    sc = bridge["securityContext"]
    assert sc["runAsNonRoot"] is True and sc["runAsUser"] == sc["runAsGroup"] == 65532
    assert sc["capabilities"] == {"drop": ["ALL"]} and sc["allowPrivilegeEscalation"] is False
    assert sc["readOnlyRootFilesystem"] is True and sc["seccompProfile"] == {"type": "RuntimeDefault"}
    # its key: the init container's copy, the bridge's user's alone, in memory; of the Secret, that key alone
    assert volumes(ds)["relay-secret"]["secret"] == {"secretName": "relay-secrets", "defaultMode": 0o400,
                                                    "items": [{"key": "bridge-key", "path": "bridge-key"}]}
    assert volumes(ds)["bridge-key"]["emptyDir"]["medium"] == "Memory"
    init = ctr(ds, "prepare", init=True)
    assert "install -o 65532 -g 65532 -m 0400 /relay-secret/bridge-key /host/bridge-key/bridge-key" in init["command"][-1]
    assert mounts(bridge)["/etc/varek-relay/secrets"]["name"] == "bridge-key"
    for c in ds["containers"]:
        names = {m["name"] for m in c.get("volumeMounts", [])}
        assert c["name"] == "bridge" or not names & {"relay-secret", "bridge-key"}, c["name"]
    assert "relay-secret" not in {m["name"] for m in bridge["volumeMounts"]}
    # the node agent's endpoint, read-only, the node agent's own path
    assert mounts(bridge)["/run/varek-approve"]["readOnly"] is True
    assert host_path(ds, bridge, bc["node_approvals"]) == "/run/varek-approve/node.sock"
    assert arg(agent, "--node-approvals") == bc["node_approvals"]
    assert bridge["command"][-6:] == ["--node", "$(NODE_NAME)", "--ip", "$(POD_IP)", "--port", "8472"]
    env = {e["name"]: e["valueFrom"]["fieldRef"]["fieldPath"] for e in bridge["env"]}
    assert env == {"NODE_NAME": "spec.nodeName", "POD_IP": "status.podIP"}
    # Teams, a CA, a scope; and the paths moved
    docs = render(*RELAY, "relay.slack.channel=", "relay.teams.appId=a", "relay.teams.tenantId=b",
                  "relay.teams.serviceUrl=https://smba.example/amer/", "relay.teams.conversationId=c",
                  "relay.caConfigMap=idp-ca", "relay.oidc.scope=openid email", "node.approvals=/run/va",
                  "relay.bridge.notifyPort=9471", "relay.bridge.answerPort=9472")
    cm = one(docs, "ConfigMap", "t-relay")
    rc, bc = conf(cm["data"]["relay.conf"]), conf(cm["data"]["bridge.conf"])
    assert "slack_channel" not in rc and rc["teams_app_id"] == "a" and rc["teams_conversation_id"] == "c"
    assert rc["teams_app_password_file"] == "/etc/varek-relay/secrets/teams-app-password"
    assert rc["ca_file"] == "/etc/varek-relay/ca/ca.crt" and rc["oidc_scope"] == "openid email"
    assert bc["listen"] == "127.0.0.1:9471" and bc["node_approvals"] == "/run/va/node.sock"
    rs = one(docs, "Deployment", "t-relay")["spec"]["template"]["spec"]
    assert volumes(rs)["ca"]["projected"]["sources"][0]["configMap"]["name"] == "idp-ca"
    assert ctr(pod(docs, "DaemonSet"), "bridge")["command"][-1] == "9472"
    # http:// on a loopback address, a port-forward's, as the relay takes it (the kind test's)
    cm = one(render(*RELAY, "relay.publicUrl=http://127.0.0.1:18471"), "ConfigMap", "t-relay")
    assert conf(cm["data"]["relay.conf"])["public_url"] == "http://127.0.0.1:18471"


@pytest.mark.parametrize("sets, why", [
    (["relay.publicUrl="], "relay.publicUrl: https://"),
    (["relay.publicUrl=http://approvals.example.com"], "relay.publicUrl: https://"),
    (["relay.secretName="], "relay.secretName"),
    (["relay.oidc.issuer=http://idp.example.com"], "relay.oidc.issuer"),
    (["relay.oidc.clientId="], "relay.oidc.clientId"),
    (["relay.slack.channel="], "no chat"),
    (["relay.teams.appId=a"], "appId, tenantId, serviceUrl and conversationId together"),
    (["relay.bridge.answerPort=8471"], "notifyPort and answerPort differ"),
    (["openshift.enabled=true"], "not yet on OpenShift"),
])
def test_the_relays_values_refused(sets, why):
    p = render(*RELAY, *sets, ok=False)
    assert p.returncode != 0 and why in p.stderr, p.stderr


def test_node_keys():
    """v1.36 step 9 (D10): each node agent makes its own key, in a directory
    only it mounts; its public key, apart, read by the plugin (which
    publishes it as the node's VarekNodeKey) and the exporter (which pins
    it); the webhook told the node agent's service account"""
    docs = render("anchor.enabled=true")
    spec = pod(docs, "DaemonSet")
    agent, plugin, exporter = (ctr(spec, n) for n in ("node-agent", "plugin", "exporter"))
    key, pub = arg(agent, "--node-key"), arg(agent, "--node-key-pub")
    assert key == "/var/lib/varek/key/node.key" and pub == "/var/lib/varek/key-pub/node.key.pub"
    assert host_path(spec, agent, key) == key and host_path(spec, agent, pub) == pub
    assert arg(agent, "--node-name") == "$(NODE_NAME)" and "--sign-key" not in agent["command"]
    assert arg(agent, "--checkpoint-every") == "256"
    for c in (agent, plugin):
        assert {"name": "NODE_NAME", "valueFrom": {"fieldRef": {"fieldPath": "spec.nodeName"}}} in c["env"]
    assert arg(plugin, "-node-key-pub") == pub and arg(plugin, "-node") == "$(NODE_NAME)"
    assert arg(exporter, "--pubkey") == pub
    for c in (plugin, exporter):
        assert mounts(c)[os.path.dirname(pub)]["readOnly"] is True and host_path(spec, c, pub) == pub
        assert os.path.dirname(key) not in mounts(c), f"{c['name']} is given the public key only"
    assert not mounts(agent)[os.path.dirname(key)].get("readOnly")
    script = ctr(spec, "prepare", init=True)["command"][-1]
    assert "install -d -o 0 -g 0 -m 0700 /host/key\n" in script and "chmod 0700 /host/key\n" in script
    assert "-m 0755 /host/key-pub" in script
    adm = ctr(pod(docs, "Deployment"), "admission")
    assert arg(adm, "-node-agent-sa") == f"system:serviceaccount:{NS}:t-node"
    # v1.36.3 (D6): the node agent's socket's directory, which no pod it serves mounts
    assert arg(adm, "-node-socket-dir") == "/run/varek-node"
    # off: no key, and nothing published
    spec = pod(render("signing.nodeKey.enabled=false"), "DaemonSet")
    agent, plugin = ctr(spec, "node-agent"), ctr(spec, "plugin")
    assert "--node-key" not in agent["command"] and "-node-key-pub" not in plugin["command"]
    assert "node-key" not in volumes(spec) and arg(agent, "--node-name") == "$(NODE_NAME)"



# v1.49 step 4c (docs/security/v1.49-hardware-roots.md): the node's key held
# in a device on the node
P11 = "pkcs11:token=node;object=nodekey;type=private?module-path=/opt/token/libsofthsm2.so"
DEVICE = [f"signing.nodeKey.device.pkcs11={P11}", "signing.nodeKey.device.pinSecret=node-key-pin",
          "signing.nodeKey.device.hostPaths[0].path=/opt/token",
          "signing.nodeKey.device.hostPaths[1].path=/var/lib/token",
          "signing.nodeKey.device.hostPaths[1].readOnly=false",
          "signing.nodeKey.device.env[0].name=SOFTHSM2_CONF",
          "signing.nodeKey.device.env[0].value=/var/lib/token/softhsm2.conf"]


def test_the_node_key_in_a_token():
    """a token's key: the URI to --node-key, the public key where the plugin
    and the exporter read it, the PIN a Secret's file (0400, by subPath: the
    Warden opens it O_NOFOLLOW), the token's module and store at the node's
    own paths, its settings in the node agent's environment, and
    --require-hardware-key, so that no key file is made in its place"""
    spec = pod(render(*DEVICE, "signing.requireHardwareKey=true"), "DaemonSet")
    agent, plugin, exporter = (ctr(spec, n) for n in ("node-agent", "plugin", "exporter"))
    assert arg(agent, "--node-key") == P11 and "--require-hardware-key" in agent["command"]
    pub = arg(agent, "--node-key-pub")
    assert pub == "/var/lib/varek/key-pub/node.key.pub" and host_path(spec, agent, pub) == pub
    assert arg(plugin, "-node-key-pub") == pub and arg(exporter, "--pubkey") == pub
    pin = arg(agent, "--node-key-pin")
    m = mounts(agent)[pin]
    assert pin == "/etc/varek/node-key-pin" and m["subPath"] == "pin" and m["readOnly"] is True
    assert volumes(spec)[m["name"]]["secret"] == {"secretName": "node-key-pin", "defaultMode": 0o400,
                                                   "items": [{"key": "pin", "path": "pin"}]}
    for path, ro in (("/opt/token", True), ("/var/lib/token", False)):
        assert mounts(agent)[path]["readOnly"] is ro and host_path(spec, agent, path) == path
        assert volumes(spec)[mounts(agent)[path]["name"]]["hostPath"]["type"] == "Directory"
    assert {"name": "SOFTHSM2_CONF", "value": "/var/lib/token/softhsm2.conf"} in agent["env"]
    for c in (plugin, exporter):
        assert pin not in mounts(c) and "/opt/token" not in mounts(c), f"{c['name']} is given no part of the device"
        assert not any(e["name"] == "SOFTHSM2_CONF" for e in c.get("env", []))


def test_the_node_key_in_a_tpm():
    """a TPM's key: the TSS2 key file in the node agent's key directory,
    made there before it starts (a missing one is refused, under
    --require-hardware-key); its auth value, if it has one, a Secret's file"""
    spec = pod(render("signing.nodeKey.device.tpm2=true"), "DaemonSet")
    # a device: from a host path to a privileged container alone (v1.61, D1)
    assert ctr(spec, "node-agent")["securityContext"] == {"runAsUser": 0, "privileged": True}
    agent = ctr(spec, "node-agent")
    key = arg(agent, "--node-key")
    assert key == "/var/lib/varek/key/node.key" and host_path(spec, agent, key) == key
    assert "--require-hardware-key" in agent["command"] and "--node-key-pin" not in agent["command"]
    assert "node-key-pin" not in volumes(spec)
    spec = pod(render("signing.nodeKey.device.tpm2=true", "signing.nodeKey.device.pinSecret=tpm-auth"), "DaemonSet")
    agent = ctr(spec, "node-agent")
    assert arg(agent, "--node-key-pin") == "/etc/varek/node-key-pin"
    assert volumes(spec)["node-key-pin"]["secret"]["secretName"] == "tpm-auth"
    # a key file, as before: no device's flag, mount or setting
    agent = ctr(pod(render(), "DaemonSet"), "node-agent")
    assert "--require-hardware-key" not in agent["command"] and "--node-key-pin" not in agent["command"]
    assert [e["name"] for e in agent["env"]] == ["NODE_NAME"]


@pytest.mark.parametrize("sets,why", [
    (["signing.requireHardwareKey=true"], "signing.requireHardwareKey: the node's key held in a device"),
    (["signing.requireHardwareKey=true", "signing.secretName=k"], "signing.requireHardwareKey"),
    ([*DEVICE, "signing.secretName=k"], "not both"),
    ([*DEVICE, "signing.nodeKey.enabled=false"], "give signing.nodeKey.enabled=true"),
    ([*DEVICE, "signing.nodeKey.device.tpm2=true"], "pkcs11 or tpm2, not both"),
    (["signing.nodeKey.device.pkcs11=token=node", "signing.nodeKey.device.pinSecret=p"], "a pkcs11: URI"),
    (["signing.nodeKey.device.pkcs11=pkcs11:token=node", "signing.nodeKey.device.pinSecret=p"], "module-path="),
    ([f"signing.nodeKey.device.pkcs11={P11}&pin-source=file:/p", "signing.nodeKey.device.pinSecret=p"],
     "no pin-source= or pin-value="),
    ([f"signing.nodeKey.device.pkcs11={P11}"], "needs its PIN"),
    (["signing.nodeKey.device.pinSecret=p"], "for a key in a device"),
    ([*DEVICE, "signing.nodeKey.device.hostPaths[0].path=opt/token"], "hostPaths[0].path: an absolute path"),
    ([*DEVICE, "signing.nodeKey.device.hostPaths[1].path=/var/lib/../etc"], "hostPaths[1].path: an absolute path"),
    ([*DEVICE, "signing.nodeKey.device.hostPaths[0].path=/"], "not /"),
])
def test_the_node_key_in_a_device_refused(sets, why):
    p = render(*sets, ok=False)
    assert p.returncode != 0 and why in p.stderr, p.stderr


def test_the_vareknodekey_crd():
    crd = one(render_crds(), "CustomResourceDefinition", "vareknodekeys.varek.dev")
    assert crd["spec"]["scope"] == "Cluster" and crd["spec"]["names"]["kind"] == "VarekNodeKey"
    v = crd["spec"]["versions"][0]
    assert v["name"] == "v1alpha1" and v["served"] and v["storage"]
    spec = v["schema"]["openAPIV3Schema"]["properties"]["spec"]
    assert spec["required"] == ["node", "publicKey"]
    assert spec["x-kubernetes-validations"][0]["rule"] == "self == oldSelf"
    # the names and keys the webhook takes (k8s/internal/kube/nodekeys.go)
    go = open(os.path.join(ROOT, "varek", "v1_4", "k8s", "internal", "kube", "nodekeys.go")).read()
    # (by name, whatever spaces gofmt aligns the block with: v1.41's comment in
    # the block took nodeName's second space away)
    for field, var in (("node", "nodeName"), ("publicKey", "publicKey")):
        m = re.search(var + r"\s+=\s+regexp\.MustCompile\(`([^`]*)`\)", go)
        assert m, f"nodekeys.go declares no {var} pattern"
        assert spec["properties"][field]["pattern"] == m.group(1), field


def test_the_varekcredential_crd():
    crd = one(render_crds(), "CustomResourceDefinition", "varekcredentials.varek.dev")
    assert crd["spec"]["scope"] == "Cluster" and crd["spec"]["names"]["kind"] == "VarekCredential"
    v = crd["spec"]["versions"][0]
    assert v["name"] == "v1alpha1" and v["served"] and v["storage"]
    spec = v["schema"]["openAPIV3Schema"]["properties"]["spec"]
    assert spec["required"] == ["credential", "source", "namespaces"]
    # the names and sources the node agent takes (k8s/internal/kube/credentials.go)
    go = open(os.path.join(ROOT, "varek", "v1_4", "k8s", "internal", "kube", "credentials.go")).read()
    name = re.search(r"var CredentialName = regexp\.MustCompile\(`([^`]*)`\)", go).group(1)
    assert spec["properties"]["credential"]["pattern"] == name
    src = spec["properties"]["source"]
    assert src["pattern"] == "^(file|vault|aws-sm):[!-~]+$" and src["maxLength"] == len("aws-sm:") + 1024
    assert spec["properties"]["namespaces"]["minItems"] == 1


def test_the_chart_version_is_the_wardens():
    chart = yaml.safe_load(open(os.path.join(CHART, "Chart.yaml")))
    assert chart["version"] == chart["appVersion"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", chart["version"])


def test_ci_and_the_release_build_check_and_sign_the_node_image_and_the_chart():
    wf = os.path.join(ROOT, ".github", "workflows")
    ci = " ".join(s.get("run", "") for s in yaml.safe_load(open(os.path.join(wf, "container.yml")))["jobs"]["image"]["steps"])
    assert "--target node" in ci and "node_check.sh" in ci
    ci = " ".join(s.get("run", "") for s in yaml.safe_load(open(os.path.join(wf, "warden-build.yml")))["jobs"]["build"]["steps"])
    assert "test-varek-chart" in ci and "KUBECONFORM=" in ci and re.search(r"kubeconform@v\d+\.\d+\.\d+", ci)
    jobs = yaml.safe_load(open(os.path.join(wf, "container-release.yml")))["jobs"]
    rel = jobs["publish"]["steps"]
    run = [s.get("run", "") for s in rel]
    joined = " ".join(run)
    # v1.36 (D8): arm64's node image built and checked on the arm64 runner, before publish
    arm = jobs["node-arm64"]
    assert arm["runs-on"] == "ubuntu-24.04-arm" and "node-arm64" in jobs["publish"]["needs"]
    # v1.36 step 11: nothing is pushed until both matrices pass on the tag's commit
    assert jobs["matrix"]["uses"] == "./.github/workflows/matrix.yml"
    assert jobs["matrix-vm"]["uses"] == "./.github/workflows/matrix-vm.yml"
    assert jobs["scale"]["uses"] == "./.github/workflows/scale.yml"      # v1.61 (D6)
    for j in ("node-arm64", "publish"):
        assert {"matrix", "matrix-vm", "scale"} <= set(jobs[j]["needs"]), j
    for m in ("matrix.yml", "matrix-vm.yml", "scale.yml"):
        assert "workflow_call" in yaml.safe_load(open(os.path.join(wf, m)))[True], m
    # the VM cells run once for a tag: the release's call, not their own trigger too
    assert "push" not in yaml.safe_load(open(os.path.join(wf, "matrix-vm.yml")))[True]
    armrun = " ".join(s.get("run", "") for s in arm["steps"])
    for w in ("--target node", 'node_check.sh "$NODE:$VERSION-arm64"', "= linux/arm64 ]",
              'docker push "$NODE:$VERSION-arm64"', '"digest=$digest" >> "$GITHUB_OUTPUT"'):
        assert w in armrun, w
    # v1.36 step 11 (review): the arm64 image signed as it is pushed, not left unsigned while publish runs
    assert 'cosign sign --yes "$digest"' in armrun and arm["permissions"]["id-token"] == "write"
    assert armrun.index('docker push "$NODE:$VERSION-arm64"') < armrun.index('cosign sign --yes "$digest"')
    for w in ("--target node", 'node_check.sh "$NODE:$VERSION-amd64"', "= linux/amd64 ]", 'docker push "$NODE:$VERSION-amd64"',
              'docker buildx imagetools create -t "$NODE:$VERSION" "$amd64" "$ARM64"',
              "platforms.py node-index.json linux/amd64 linux/arm64", 'cosign sign --yes --recursive "$node"',
              'cosign attest --yes --type cyclonedx --predicate "sbom-node-$a.cdx.json" "$d"', "helm lint --strict",
              "helm package", 'helm push', 'cosign sign --yes "$CHARTS/varek@$d"',
              "helm package packaging/helm/varek-crds", 'cosign sign --yes "$CHARTS/varek-crds@$d"',
              '"$CRDS_DIGEST" > /dev/null',
              '"$NODE_DIGEST" > /dev/null', 'for d in "$NODE_AMD64" "$NODE_ARM64"', '"$CHART_DIGEST" > /dev/null',
              'docker buildx imagetools create -t "$NODE:$t" "$NODE_DIGEST"'):
        assert w in joined, w
    # helm pinned; the chart's version the tag's; its image the digest just signed
    assert re.search(r"helm\.sh/helm/v3/cmd/helm@v\d+\.\d+\.\d+", joined)
    assert "for f in version appVersion" in joined and 'd="${NODE_DIGEST#*@}"' in joined
    # each in order: published, then signed, then verified, then the tags moved
    at = lambda w: next(i for i, r in enumerate(run) if w in r)
    assert at('docker push "$NODE:$VERSION-amd64"') < at("helm package") < at("helm push") < at('"$CHART_DIGEST" > /dev/null') < at('imagetools create -t "$NODE:$t"')
    assert at('cosign sign --yes "$CHARTS/varek-crds@$d"') < at('"$CRDS_DIGEST" > /dev/null')
    # the platforms checked before the image for both is signed
    pub = run[at("platforms.py")]
    assert pub.index("platforms.py") < pub.index("cosign sign")


def test_the_release_signs_and_verifies_each_platform_image_not_an_index_of_it():
    """v1.37.0: Docker's containerd image store pushes one platform's image as
    an index (the image and its build's attestation). The index for both
    platforms lists the image, so cosign sign --recursive signs the image and
    not that one platform's index; the release takes each platform's image
    digest (platforms.py --image) before signing and verifying it"""
    wf = open(os.path.join(ROOT, ".github", "workflows", "container-release.yml")).read()
    for a in ("amd64", "arm64"):
        assert f"platforms.py --image node-{a}.json linux/{a}" in wf, a
    assert wf.index("platforms.py --image node-amd64.json") < wf.index('docker buildx imagetools create -t "$NODE:$VERSION" "$amd64" "$ARM64"')
    assert wf.index("platforms.py --image node-arm64.json") < wf.index('cosign sign --yes "$digest"')
    py = os.path.join(ROOT, "packaging", "container", "platforms.py")
    idx = "application/vnd.oci.image.index.v1+json"
    one = {"mediaType": idx, "manifests": [
        {"digest": "sha256:" + "a" * 64, "platform": {"os": "linux", "architecture": "amd64"}},
        {"digest": "sha256:" + "b" * 64, "platform": {"os": "unknown", "architecture": "unknown"}}]}
    image = {"mediaType": "application/vnd.oci.image.manifest.v1+json", "layers": []}

    def run(m, plat, tmp):
        f = os.path.join(tmp, "m.json")
        json.dump(m, open(f, "w"))
        return subprocess.run(["python3", py, "--image", f, plat], capture_output=True, text=True)

    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        r = run(one, "linux/amd64", tmp)
        assert r.returncode == 0 and r.stdout.strip() == "sha256:" + "a" * 64
        r = run(image, "linux/amd64", tmp)
        assert r.returncode == 0 and r.stdout == ""
        r = run(one, "linux/arm64", tmp)
        assert r.returncode == 1 and "0 times" in r.stderr
        two = {"mediaType": idx, "manifests": one["manifests"][:1] * 2}
        r = run(two, "linux/amd64", tmp)
        assert r.returncode == 1 and "2 times" in r.stderr


def test_red_hat_chart_certification():
    """Red Hat's chart certification (chart-verifier, partner profile): no CRD
    in the chart (they are varek-crds'), a values schema, a helm test, the
    annotations; each CRD kept on an uninstall"""
    assert not os.path.exists(os.path.join(CHART, "crds"))
    assert not [d for d in render() if d["kind"] == "CustomResourceDefinition"]
    meta = yaml.safe_load(open(os.path.join(CHART, "Chart.yaml")))
    assert meta["annotations"]["charts.openshift.io/name"] == "VAREK"
    assert set(meta["annotations"]["charts.openshift.io/archs"].split(",")) == {"x86_64", "aarch64"}
    assert os.path.exists(os.path.join(CHART, "values.schema.json"))
    crds = [d for d in render_crds() if d["kind"] == "CustomResourceDefinition"]
    assert sorted(d["metadata"]["name"] for d in crds) == ["varekcredentials.varek.dev", "varekgrants.varek.dev",
                                                           "vareknodekeys.varek.dev", "varekplans.varek.dev",
                                                           "varekpolicies.varek.dev"]
    assert all(d["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep" for d in crds)
    crdm = yaml.safe_load(open(os.path.join(CRDS, "Chart.yaml")))
    assert (crdm["version"], crdm["appVersion"]) == (meta["version"], meta["appVersion"])
    # the helm test: the webhook's health, its certificate verified
    t = one(render(), "Pod")
    assert t["metadata"]["annotations"]["helm.sh/hook"] == "test"
    # kept until the next run, so helm test --logs can read it
    assert t["metadata"]["annotations"]["helm.sh/hook-delete-policy"] == "before-hook-creation"
    c = t["spec"]["containers"][0]
    # the Service's address from the kubelet, the certificate checked for its name
    assert 'host = "t-admission.varek-system.svc"' in c["command"][2] and "GET /healthz" in c["command"][2]
    assert "T_ADMISSION_SERVICE_HOST" in c["command"][2] and "server_hostname=host" in c["command"][2]
    assert t["spec"]["securityContext"]["runAsNonRoot"] and c["securityContext"]["capabilities"] == {"drop": ["ALL"]}
    assert "runAsUser" not in one(render("openshift.enabled=true"), "Pod")["spec"]["securityContext"]
    # with the operator's Secret and its CA given as a value
    t = one(render("admission.tls.secretName=mine", "admission.tls.caBundle=Q0E="), "Pod")
    assert t["spec"]["containers"][0]["env"] == [{"name": "VAREK_CA_B64", "value": "Q0E="}] and "volumes" not in t["spec"]


def test_the_crds_chart_test_schema_and_annotations():
    """varek-crds: no crds/ directory, the annotations, a values schema, a
    helm test that the API server serves the four kinds, in the varek
    chart's node image; nothing but the four CRDs and the test pod. (Not a
    certified chart: chart-verifier's not-contains-crds flags CRDs in
    templates/ too, packaging/helm/varek-crds/README.md.)"""
    assert not os.path.exists(os.path.join(CRDS, "crds"))
    p = helm("lint", "--strict", CRDS, "--kube-version", KUBE)
    assert "0 chart(s) failed" in p.stdout, p.stdout
    meta = yaml.safe_load(open(os.path.join(CRDS, "Chart.yaml")))
    assert meta["annotations"]["charts.openshift.io/name"] == "VAREK CRDs"
    assert meta["annotations"]["charts.openshift.io/provider"] == "Sober Agentic Infrastructure, Inc."
    assert set(meta["annotations"]["charts.openshift.io/archs"].split(",")) == {"x86_64", "aarch64"}
    assert meta["kubeVersion"] and os.path.exists(os.path.join(CRDS, "README.md"))
    assert os.path.exists(os.path.join(CRDS, "values.schema.json"))
    docs = render_crds()
    assert sorted(d["kind"] for d in docs) == ["CustomResourceDefinition"] * 5 + ["Pod"]   # v1.47 step 5b: VarekGrant
    t = one(docs, "Pod")
    assert t["metadata"]["name"] == "c-test-served"
    assert t["metadata"]["annotations"] == {"helm.sh/hook": "test", "helm.sh/hook-delete-policy": "before-hook-creation"}
    c = t["spec"]["containers"][0]
    # the varek chart's node image, the chart's version: the image Red Hat certified
    assert c["image"] == f"ghcr.io/kwdoug63/varek-node:{meta['appVersion']}"
    code = c["command"][2]
    assert '/apis/varek.dev/v1alpha1' in code and "KUBERNETES_SERVICE_HOST" in code and 'cafile=sa + "/ca.crt"' in code
    plurals = {d["spec"]["names"]["plural"] for d in docs if d["kind"] == "CustomResourceDefinition"}
    assert all(f'"{n}"' in code for n in plurals) and len(plurals) == 5   # v1.47 step 5b: varekgrants
    assert all(d["spec"]["versions"][0]["name"] == "v1alpha1" for d in docs if d["kind"] == "CustomResourceDefinition")
    # as restricted-v2 allows; the user the namespace's on OpenShift
    assert t["spec"]["securityContext"]["runAsNonRoot"] and t["spec"]["securityContext"]["runAsUser"] == 65532
    assert c["securityContext"] == {"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                                    "capabilities": {"drop": ["ALL"]}}
    ocp = one(render_crds("--api-versions", "security.openshift.io/v1"), "Pod")
    assert "runAsUser" not in ocp["spec"]["securityContext"] and "runAsGroup" not in ocp["spec"]["securityContext"]
    # pinned by digest, and the schema refusing a value of the wrong type
    d = "sha256:" + "a" * 64
    assert one(render_crds("--set", "image.digest=" + d), "Pod")["spec"]["containers"][0]["image"] == \
        "ghcr.io/kwdoug63/varek-node@" + d
    for bad in ("image.pullPolicy=Sometimes", "image.digest=latest"):
        p = render_crds("--set", bad, ok=False)
        assert p.returncode != 0, bad


def test_the_openshift_certification_values(tmp_path):
    """packaging/helm/certification/values-openshift.yaml: CRI-O and the chart's SCCs, the chart's own image"""
    vals = os.path.join(ROOT, "packaging", "helm", "certification", "values-openshift.yaml")
    # the chart as the release packages it (container-release.yml): its
    # values.yaml given the node image's digest, the multi-arch list's
    released = tmp_path / "varek"
    shutil.copytree(CHART, released)
    v = released / "values.yaml"
    text = v.read_text()
    assert '\n  digest: ""\n' in text
    v.write_text(text.replace('\n  digest: ""\n', '\n  digest: "sha256:' + "0" * 64 + '"\n', 1))
    p = helm("template", "t", str(released), "-n", NS, "--kube-version", KUBE, "-f", vals)
    docs = [d for d in yaml.safe_load_all(p.stdout) if d]
    one(docs, "ClusterRole", "t-node-scc")
    one(docs, "RoleBinding", "t-node-scc")
    one(docs, "SecurityContextConstraints", "t-supervised")
    meta = yaml.safe_load(open(os.path.join(CHART, "Chart.yaml")))
    ds = one(docs, "DaemonSet")
    images = {c["image"] for c in ds["spec"]["template"]["spec"]["containers"]}
    assert images == {f"ghcr.io/kwdoug63/varek-node:{meta['appVersion']}"}, images
    # every image by its tag: chart-verifier's images-are-certified matches a
    # digest only against the catalog's per-arch digests, and the chart's
    # default digest is the multi-arch list's
    every = set(re.findall(r"^\s*image:\s*(\S+)", p.stdout, re.M))
    assert every == images, every
    # CRI-O's state, read-only (the runtime the values name)
    vols = {v["name"]: v for v in ds["spec"]["template"]["spec"]["volumes"]}
    assert vols["state"]["hostPath"]["path"] == "/run/containers"


def test_the_values_schema():
    """values.schema.json: a value of the wrong type refused at render"""
    # Helm names the value by its path, dotted (3.16) or as a JSON pointer
    # (3.22, as CI runs it: /signing/nodeKey/enabled)
    def names(err, path):
        return path in err or "/" + path.replace(".", "/") in err
    p = render("signing.nodeKey.enabled=yes-please", ok=False)
    assert p.returncode != 0 and names(p.stderr, "signing.nodeKey.enabled")
    p = render("admission.replicas=two", ok=False)
    assert p.returncode != 0 and names(p.stderr, "admission.replicas")
