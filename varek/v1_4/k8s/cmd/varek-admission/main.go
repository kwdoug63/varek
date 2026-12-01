// SPDX-License-Identifier: MIT
//
// varek-admission — v1.34 step 5 (docs/security/v1.34-kubernetes.md, D7):
// VAREK's admission webhook. It fails at deploy what the node agent would
// refuse at the container's start:
//
//	/varekpolicy   a VarekPolicy created or changed: its name is one the node
//	               agent takes, and the Warden loads its text and carries it in
//	               a pod (warden POLICY --oci-filter: both parsers, and nothing
//	               the node agent does not carry yet; v1.36 carries
//	               credentials, step 4, sub-agents and confined MCP servers,
//	               step 5, and the on-behalf-of chain, step 6);
//	/pod           a pod annotated varek.dev/policy: NAME names a VarekPolicy
//	               of its namespace that the Warden loads, and each of its
//	               containers runs as the node agent requires: no privilege
//	               escalation, not privileged, every capability dropped and
//	               none added, not as root (runAsNonRoot or a runAsUser above
//	               0, and no group 0), a command named by an absolute path
//	               where the pod gives one, a read-only root when the policy
//	               decides launches (D4), none of the node's namespaces
//	               (hostNetwork, hostPID, hostIPC: D5) and no PID namespace
//	               shared between its containers, the cluster's DNS (no
//	               dnsPolicy None, no nameservers of its own: the Warden
//	               resolves the policy's names through the pod's), a runtime
//	               class that runs the Warden's filter, and VAREK's
//	               unsupervised seccomp profile (Localhost
//	               varek/unsupervised.json), which the NRI plugin replaces
//	               with the Warden's filter: a container it does not adjust
//	               does not run (step 8 review, G-1). On an update, the
//	               annotation is not added, changed or removed;
//	/pod-required  a pod without the annotation, refused: the webhook
//	               configuration sends here the pods of the namespaces that
//	               require a policy (a namespaceSelector).
//
// v1.35 step 4c (D11): plans.
//
//	/varekplan     a VarekPlan created or changed: its name is one the node
//	               agent takes, and the Warden reads it and carries it in a
//	               pod (warden --oci-filter --plan: it reads; v1.36 carries
//	               each kind of step, credential from step 4, mcp_call and
//	               subagent from step 5);
//	/pod           and a pod annotated varek.dev/plan: NAME names a VarekPlan
//	               of its namespace, which the Warden checks with the pod's
//	               policy (--oci-filter --plan); a pod naming none is checked
//	               with --no-plan, which a policy saying `require plan`
//	               refuses. The plan's steps are decided by the node agent, in
//	               the container's view, as the container starts. On an
//	               update, the plan's annotation is fixed as the policy's is.
//
// v1.36 step 4 (docs/security/v1.36-kubernetes-parity.md, D2): credentials.
//
//	/varekcredential  a VarekCredential created or changed (cluster-scoped):
//	                  its credential's name as a policy writes it, its source
//	                  (file:, under -credentials-dir when given; vault:;
//	                  aws-sm:) and the namespaces given it;
//	/varekpolicy, /pod and a policy that names credentials: the Warden checks
//	                  each against the cluster's VarekCredential resources for
//	                  the policy's namespace (warden --oci-filter
//	                  --credential-list --pod-namespace): given to it, from
//	                  the source the policy names. The node agent checks the
//	                  same at the container's start, so a webhook that is down
//	                  or bypassed is not enough.
//
// v1.36 step 6 (D5): a pod acting for a user (varek.dev/on-behalf-of), its
// token's volume and init container (obo.go).
//
//	/pod-mutate       the volume and the init container given (a
//	                  MutatingWebhookConfiguration's); /pod holds the pod to
//	                  them.
//
// v1.36 step 9 (D10): a key for each node.
//
//	/vareknodekey     a VarekNodeKey made only by the node agent's service
//	                  account (-node-agent-sa), from the node it names (the
//	                  node's name the API server gives for its token), named
//	                  for its node and key; never changed; removed by anyone
//	                  but a node.
//
// Each answer that refuses says why; the API server shows it to whoever
// applied the object.
//
// The certificate is read again when its files change (a Secret rotated by
// cert-manager); the Warden's checks are bounded in number at once and kept
// by the policy's SHA-256.
//
//	varek-admission -warden FILE -tls-cert FILE -tls-key FILE [-listen :8443]
//	                [-runtime-classes NAME,...] [-credentials-dir DIR]
//	                [-obo-image REF] [-obo-user UID] [-node-agent-sa USER]
package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"varek.dev/varek-k8s/internal/kube"
)

const (
	annotation     = "varek.dev/policy"
	planAnnotation = "varek.dev/plan" // v1.35 step 4c
	// the seccomp profile every container of an annotated pod names (G-1)
	unsupervised = "varek/unsupervised.json"
	// the largest AdmissionReview read: an object and its old one, each at
	// most etcd's 1.5 MiB
	maxReview = 4 << 20
	// the Warden's checks at once, and the verdicts kept
	maxChecks = 4
	maxCached = 4096
)

// The AdmissionReview parts used (admission.k8s.io/v1)
type review struct {
	APIVersion string    `json:"apiVersion"`
	Kind       string    `json:"kind"`
	Request    *request  `json:"request,omitempty"`
	Response   *response `json:"response,omitempty"`
}

type request struct {
	UID       string          `json:"uid"`
	Namespace string          `json:"namespace"`
	Operation string          `json:"operation"`
	Object    json.RawMessage `json:"object"`
	OldObject json.RawMessage `json:"oldObject"`
	// v1.36 step 9 (D10): who asked (a node's key is admitted only from its node)
	UserInfo userInfo `json:"userInfo"`
}

type userInfo struct {
	Username string              `json:"username"`
	Extra    map[string][]string `json:"extra"`
}

// the node a service account's token was given on (the kubelet binds a pod's
// token to the pod and its node, and the API server says the node's name here)
const nodeNameExtra = "authentication.kubernetes.io/node-name"

// v1.36 step 11 (review): a token bound to a pod names it (one bound to a
// node, which names the node alone, is not the DaemonSet's)
const (
	podNameExtra = "authentication.kubernetes.io/pod-name"
	podUIDExtra  = "authentication.kubernetes.io/pod-uid"
)

type response struct {
	UID     string  `json:"uid"`
	Allowed bool    `json:"allowed"`
	Status  *status `json:"status,omitempty"`
	// v1.36 step 6: a mutating hook's
	PatchType *string `json:"patchType,omitempty"`
	Patch     []byte  `json:"patch,omitempty"`
}

type status struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// The pod's parts the node agent's checks are about
type secCtx struct {
	RunAsUser                *int64      `json:"runAsUser"`
	RunAsGroup               *int64      `json:"runAsGroup"`
	RunAsNonRoot             *bool       `json:"runAsNonRoot"`
	AllowPrivilegeEscalation *bool       `json:"allowPrivilegeEscalation"`
	ReadOnlyRootFilesystem   *bool       `json:"readOnlyRootFilesystem"`
	Privileged               *bool       `json:"privileged"`
	Capabilities             *caps       `json:"capabilities"`
	SeccompProfile           *seccompRef `json:"seccompProfile"`
	// the pod's only
	SupplementalGroups []int64 `json:"supplementalGroups"`
	FSGroup            *int64  `json:"fsGroup"`
}

type seccompRef struct {
	Type             string `json:"type"`
	LocalhostProfile string `json:"localhostProfile"`
}

type caps struct {
	Add  []string `json:"add"`
	Drop []string `json:"drop"`
}

type container struct {
	Name            string   `json:"name"`
	Command         []string `json:"command"`
	SecurityContext *secCtx  `json:"securityContext"`
	VolumeMounts    []struct {
		Name string `json:"name"`
	} `json:"volumeMounts"` // v1.36 step 6
	// v1.36 step 11 (review): a Secret reached by the environment
	Env []struct {
		ValueFrom *struct {
			SecretKeyRef *struct {
				Name string `json:"name"`
			} `json:"secretKeyRef"`
		} `json:"valueFrom"`
	} `json:"env"`
	EnvFrom []struct {
		SecretRef *struct {
			Name string `json:"name"`
		} `json:"secretRef"`
	} `json:"envFrom"`
}

type pod struct {
	Metadata struct {
		Name         string            `json:"name"`
		GenerateName string            `json:"generateName"`
		Namespace    string            `json:"namespace"`
		Annotations  map[string]string `json:"annotations"`
	} `json:"metadata"`
	Spec struct {
		HostNetwork           bool   `json:"hostNetwork"`
		HostPID               bool   `json:"hostPID"`
		HostIPC               bool   `json:"hostIPC"`
		ShareProcessNamespace *bool  `json:"shareProcessNamespace"`
		DNSPolicy             string `json:"dnsPolicy"`
		DNSConfig             *struct {
			Nameservers []string `json:"nameservers"`
		} `json:"dnsConfig"`
		RuntimeClassName *string     `json:"runtimeClassName"`
		SecurityContext  *secCtx     `json:"securityContext"`
		InitContainers   []container `json:"initContainers"`
		Containers       []container `json:"containers"`
		// v1.36 step 6: added by an update (pods/ephemeralcontainers)
		EphemeralContainers []container `json:"ephemeralContainers"`
		// v1.36.3 (D6): a hostPath that holds the node agent's socket
		Volumes []struct {
			Name     string `json:"name"`
			HostPath *struct {
				Path string `json:"path"`
			} `json:"hostPath"`
		} `json:"volumes"`
	} `json:"spec"`
}

type checked struct {
	why      string // "" when the Warden carries it
	launches bool
}

// the API server's part the webhook reads: a namespace's policy and plan;
// v1.36 step 4: the cluster's VarekCredential resources
type reader interface {
	GetPolicy(ctx context.Context, ns, name string) (*kube.Policy, error)
	GetPlan(ctx context.Context, ns, name string) (*kube.Policy, error)
	ListCredentials(ctx context.Context) ([]*kube.Policy, error)
}

type server struct {
	warden  string
	api     reader
	classes map[string]bool // runtime classes whose handler runs the Warden's filter (G-4)
	credDir string          // v1.36 step 4: where a file: source must be (the chart's), or ""
	// v1.36 step 6: the init container's image (the node image) and user (0:
	// the platform's, as OpenShift's restricted-v2 gives one)
	oboImage string
	oboUser  int64
	// v1.36 step 9 (D10): the node agent's service account
	// (system:serviceaccount:NAMESPACE:NAME), the only one whose VarekNodeKey
	// is admitted, and only for the node its token was given on
	nodeAgent string
	// v1.36.3 (D6): the node agent's socket's directory on each node, or ""
	socketDir string

	mu    sync.Mutex
	cache map[[32]byte]checked // by the SHA-256 of what was checked (W2): the policy, and the pod's plan
	slots chan struct{}        // the Warden's checks at once (W2)
}

// `require warden X.Y` from 1.27 on turns decided launches on (v1.27); the
// Warden splits a line on the same white space (review, G-6)
var requireLine = regexp.MustCompile(`(?m)^[ \t\r\v\f]*require[ \t\r\v\f]+warden[ \t\r\v\f]+(\d+)\.(\d+)`)

func decidesLaunches(text string) bool { return requiresWarden(text, 1, 27) }

// v1.36 step 4: a policy naming a credential (the Warden splits a line on
// the same white space); only then is the cluster's list read for its check
var credentialLine = regexp.MustCompile(`(?m)^[ \t\r\v\f]*credential[ \t\r\v\f]`)

// requiresWarden: the policy says `require warden X.Y` of at least major.minor
func requiresWarden(text string, major, minor int) bool {
	for _, m := range requireLine.FindAllStringSubmatch(text, -1) {
		a, _ := strconv.Atoi(m[1])
		b, _ := strconv.Atoi(m[2])
		if a > major || (a == major && b >= minor) {
			return true
		}
	}
	return false
}

// What a check is of (v1.35 step 4c): a policy alone (a VarekPolicy), or a
// pod's policy with its plan, or with none
type checkOf int

const (
	policyAlone checkOf = iota
	podWithPlan
	podNoPlan
)

// planCarrier is the policy a VarekPlan is checked with on its own: the
// plan's text and kinds are what is checked, its steps are decided with the
// pod's policy, in the pod
const planCarrier = "require warden 1.35\n"

// Whether the Warden loads text and carries it in a pod: why not, or "".
// Its verdict is kept; a check that did not finish (the request's time, a
// failure of the webhook's own) is not. v1.35 step 4c: with a pod's plan
// (of podWithPlan), or for a pod naming none (podNoPlan).
func (s *server) check(ctx context.Context, text, ns string) checked {
	return s.checkPlan(ctx, text, extras{}, policyAlone, "", ns)
}

// v1.36 step 7 (D6, D7b): what a VarekPolicy says beside its policy that the
// Warden checks with it: its dry run (--dry-run) and its flow policy
// (--flow-policy)
type extras struct {
	dry  bool
	flow string
}

func extrasOf(p *kube.Policy) extras { return extras{dry: p.Spec.DryRun, flow: p.Spec.FlowPolicy} }

// v1.36 step 4 (D2): of the namespace ns, whose given credentials (the
// cluster's list, read only for a policy naming one) are checked with it
func (s *server) checkPlan(ctx context.Context, text string, x extras, of checkOf, plan, ns string) checked {
	list := ""
	if credentialLine.MatchString(text) {
		cs, err := s.api.ListCredentials(ctx)
		if err != nil {
			return checked{why: "the cluster's VarekCredential resources cannot be read from the API server: " + err.Error()}
		}
		list = kube.CredentialList(cs)
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%d\x00%d\x00%s\x00%d\x00%s\x00%s\x00%s\x00%t\x00%d\x00%s", of, len(text), text,
		len(plan), plan, ns, list, x.dry, len(x.flow), x.flow)))
	s.mu.Lock()
	c, ok := s.cache[sum]
	s.mu.Unlock()
	if ok {
		return c
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	case <-ctx.Done():
		return checked{why: "the webhook is busy (the request's time ran out waiting for the Warden)"}
	}
	c = checked{launches: decidesLaunches(text)}
	dir, err := os.MkdirTemp("", "varek-admission-")
	if err != nil {
		return checked{why: err.Error()}
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "policy")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		return checked{why: err.Error()}
	}
	args := []string{path, "--oci-filter"}
	if list != "" {
		lp := filepath.Join(dir, "credentials")
		if err := os.WriteFile(lp, []byte(list), 0o600); err != nil {
			return checked{why: err.Error()}
		}
		args = append(args, "--credential-list", lp, "--pod-namespace", ns)
	}
	if x.dry {
		args = append(args, "--dry-run")
	}
	if x.flow != "" {
		fp := filepath.Join(dir, "flow")
		if err := os.WriteFile(fp, []byte(x.flow), 0o600); err != nil {
			return checked{why: err.Error()}
		}
		args = append(args, "--flow-policy", fp)
	}
	planPath := filepath.Join(dir, "plan")
	switch of {
	case podWithPlan:
		if err := os.WriteFile(planPath, []byte(plan), 0o600); err != nil {
			return checked{why: err.Error()}
		}
		args = append(args, "--plan", planPath)
	case podNoPlan:
		args = append(args, "--no-plan")
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.warden, args...)
	var errb strings.Builder
	cmd.Stdout = io.Discard
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if ctx.Err() != nil || !errors.As(err, &ee) || !ee.Exited() {
			return checked{why: fmt.Sprintf("the Warden did not finish checking it (%v)", err)}
		}
		c.why = strings.ReplaceAll(strings.ReplaceAll(warden(errb.String(), path), " "+planPath, ""), filepath.Join(dir, "flow"), "the flow policy")
		if c.why == "" {
			c.why = err.Error()
		}
	}
	s.mu.Lock()
	if len(s.cache) >= maxCached {
		s.cache = map[[32]byte]checked{}
	}
	s.cache[sum] = c
	s.mu.Unlock()
	return c
}

// the Warden's reason: its last line, the temporary file's name taken out
func warden(stderr, path string) string {
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	l := strings.TrimSpace(lines[len(lines)-1])
	l = strings.ReplaceAll(l, path+":", "line ")
	l = strings.ReplaceAll(l, path, "the policy")
	return strings.TrimPrefix(l, "[warden] ")
}

func (s *server) varekPolicy(ctx context.Context, req *request) string {
	if req.Operation == "DELETE" {
		return ""
	}
	var p kube.Policy
	if err := json.Unmarshal(req.Object, &p); err != nil {
		return "the VarekPolicy does not read: " + err.Error()
	}
	if !kube.Name.MatchString(p.Metadata.Name) {
		return fmt.Sprintf("the VarekPolicy's name %q is not 1 to 63 of a-z, 0-9 and - (the node agent takes no other)", p.Metadata.Name)
	}
	ns := p.Metadata.Namespace
	if ns == "" {
		ns = req.Namespace
	}
	if !kube.Name.MatchString(ns) {
		return fmt.Sprintf("the namespace %q is not 1 to 63 of a-z, 0-9 and - (the node agent takes no other)", ns)
	}
	if len(p.Spec.Policy) > kube.MaxPolicy {
		return fmt.Sprintf("the policy is larger than %d bytes", kube.MaxPolicy)
	}
	if strings.TrimSpace(p.Spec.Policy) == "" {
		return "the policy is empty"
	}
	// v1.36 step 7 (D7): a trust bundle is a key of the chart's ConfigMap
	if p.Spec.TrustBundle != "" && !kube.TrustKeyOK(p.Spec.TrustBundle) {
		return fmt.Sprintf("its trustBundle %q is not a ConfigMap's key (1 to 253 of a-z, A-Z, 0-9, -, _ and .)", p.Spec.TrustBundle)
	}
	if len(p.Spec.FlowPolicy) > kube.MaxPolicy {
		return fmt.Sprintf("the flow policy is larger than %d bytes", kube.MaxPolicy)
	}
	if c := s.checkPlan(ctx, p.Spec.Policy, extrasOf(&p), policyAlone, "", ns); c.why != "" {
		return "the Warden refuses this policy: " + c.why
	}
	return ""
}

// v1.35 step 4c (D11): a VarekPlan
func (s *server) varekPlan(ctx context.Context, req *request) string {
	if req.Operation == "DELETE" {
		return ""
	}
	var p kube.Policy
	if err := json.Unmarshal(req.Object, &p); err != nil {
		return "the VarekPlan does not read: " + err.Error()
	}
	if !kube.Name.MatchString(p.Metadata.Name) {
		return fmt.Sprintf("the VarekPlan's name %q is not 1 to 63 of a-z, 0-9 and - (the node agent takes no other)", p.Metadata.Name)
	}
	ns := p.Metadata.Namespace
	if ns == "" {
		ns = req.Namespace
	}
	if !kube.Name.MatchString(ns) {
		return fmt.Sprintf("the namespace %q is not 1 to 63 of a-z, 0-9 and - (the node agent takes no other)", ns)
	}
	if len(p.Spec.Plan) > kube.MaxPolicy {
		return fmt.Sprintf("the plan is larger than %d bytes", kube.MaxPolicy)
	}
	if strings.TrimSpace(p.Spec.Plan) == "" {
		return "the plan is empty"
	}
	// v1.47 step 5b (D6): its approval, an approver's signature of kind plan
	// (its form; the node agent verifies it against the policy's pinned keys)
	if p.Spec.Approval != "" {
		if why := kube.SignatureProblem(p.Spec.Approval, "plan"); why != "" {
			return "the plan's approval: " + why
		}
	}
	if c := s.checkPlan(ctx, planCarrier, extras{}, podWithPlan, p.Spec.Plan, ns); c.why != "" {
		return "the Warden refuses this plan: " + c.why
	}
	return ""
}

// v1.47 step 5b (D6): a VarekGrant, a standing grant for the pods of its
// namespace whose policy is the VarekPolicy it names: its name and that
// policy's are ones the node agent takes, its grant is not empty or larger
// than a grant's text, and its signature is an approver's of kind grant (its
// form: the node agent verifies it against the policy's pinned keys, and
// refuses a pod whose grant does not verify)
func (s *server) varekGrant(_ context.Context, req *request) string {
	if req.Operation == "DELETE" {
		return ""
	}
	var g kube.Policy
	if err := json.Unmarshal(req.Object, &g); err != nil {
		return "the VarekGrant does not read: " + err.Error()
	}
	if !kube.Name.MatchString(g.Metadata.Name) {
		return fmt.Sprintf("the VarekGrant's name %q is not 1 to 63 of a-z, 0-9 and - (the node agent takes no other)", g.Metadata.Name)
	}
	ns := g.Metadata.Namespace
	if ns == "" {
		ns = req.Namespace
	}
	if !kube.Name.MatchString(ns) {
		return fmt.Sprintf("the namespace %q is not 1 to 63 of a-z, 0-9 and - (the node agent takes no other)", ns)
	}
	if !kube.Name.MatchString(g.Spec.Policy) {
		return fmt.Sprintf("the VarekPolicy it is for (spec.policy) %q is not 1 to 63 of a-z, 0-9 and -", g.Spec.Policy)
	}
	if strings.TrimSpace(g.Spec.Grant) == "" {
		return "the grant is empty"
	}
	if len(g.Spec.Grant) > kube.MaxGrant {
		return fmt.Sprintf("the grant is larger than %d bytes", kube.MaxGrant)
	}
	if !strings.HasPrefix(g.Spec.Grant, "grant\n") {
		return "a grant's text begins with the line `grant`"
	}
	if why := kube.SignatureProblem(g.Spec.Signature, "grant"); why != "" {
		return "the grant's signature: " + why
	}
	return ""
}

// v1.36 step 4 (D2): a VarekCredential
func (s *server) varekCredential(_ context.Context, req *request) string {
	if req.Operation == "DELETE" {
		return ""
	}
	var c kube.Policy
	if err := json.Unmarshal(req.Object, &c); err != nil {
		return "the VarekCredential does not read: " + err.Error()
	}
	if why := kube.CredentialProblem(&c); why != "" {
		return why
	}
	if src, ok := strings.CutPrefix(c.Spec.Source, "file:"); ok && s.credDir != "" {
		if clean := filepath.Clean(src); clean != src || !strings.HasPrefix(clean, strings.TrimRight(s.credDir, "/")+"/") {
			return fmt.Sprintf("a file: source is a file under %s, the node agent's credentials directory (the chart's "+
				"Secrets; D1), named plainly (it is %s)", s.credDir, src)
		}
	}
	return ""
}

// v1.36 step 9 (D10): a VarekNodeKey is made only by the node agent's
// plugin on the node it names (the node's name in its token), as the key
// that node agent made; it is never changed; and it is removed only by
// someone else (a cluster administrator), never by a node
func (s *server) varekNodeKey(_ context.Context, req *request) string {
	if req.Operation == "DELETE" {
		if s.nodeAgent != "" && req.UserInfo.Username == s.nodeAgent {
			return "a node does not remove a node's key (a cluster administrator does)"
		}
		return ""
	}
	var k kube.NodeKey
	if err := json.Unmarshal(req.Object, &k); err != nil {
		return "the VarekNodeKey does not read: " + err.Error()
	}
	if why := kube.NodeKeyProblem(&k); why != "" {
		return why
	}
	// v1.36 step 11 (review): a key is not removed by the collector for an
	// owner's sake (the streams it signed outlive whatever owned it)
	var meta struct {
		Metadata struct {
			OwnerReferences []json.RawMessage `json:"ownerReferences"`
		} `json:"metadata"`
	}
	if json.Unmarshal(req.Object, &meta) == nil && len(meta.Metadata.OwnerReferences) > 0 {
		return "a node's key has no owner: it is kept for the streams it signed until a cluster administrator removes it"
	}
	if req.Operation == "UPDATE" {
		if s.nodeAgent != "" && req.UserInfo.Username == s.nodeAgent {
			return "a node does not change a node's key, once published"
		}
		var old kube.NodeKey
		if err := json.Unmarshal(req.OldObject, &old); err != nil {
			return "the VarekNodeKey's old object does not read: " + err.Error()
		}
		if old.Spec != k.Spec {
			return "a node's key is not changed: a new key is a new VarekNodeKey (the one before is kept for the streams it signed)"
		}
		return ""
	}
	if s.nodeAgent == "" {
		return "this webhook was not given the node agent's service account (-node-agent-sa): it admits no node's key"
	}
	if req.UserInfo.Username != s.nodeAgent {
		return fmt.Sprintf("a node's key is published only by the node agent (%s), not %s", s.nodeAgent, req.UserInfo.Username)
	}
	if n := req.UserInfo.Extra[nodeNameExtra]; len(n) != 1 || n[0] != k.Spec.Node {
		return fmt.Sprintf("a node's key is published only from that node: the token was given on %s, the key names %s "+
			"(a cluster whose service account tokens do not name their node admits none)", strings.Join(n, ","), k.Spec.Node)
	}
	if pn, pu := req.UserInfo.Extra[podNameExtra], req.UserInfo.Extra[podUIDExtra]; len(pn) != 1 || pn[0] == "" ||
		len(pu) != 1 || pu[0] == "" {
		return "a node's key is published only with a token bound to the node agent's pod (this one names no pod)"
	}
	return ""
}

func (s *server) pod(ctx context.Context, req *request) string {
	var p pod
	if err := json.Unmarshal(req.Object, &p); err != nil {
		return "the pod does not read: " + err.Error()
	}
	// v1.36.3 (D6, docs/security/v1.36.3-bundle-confirmation.md): no pod the
	// webhook serves mounts the directory of the node agent's socket, or one
	// above it, whatever it names: a process that reaches the socket is
	// what the node agent must otherwise tell from the runtime (D1 to D3).
	// Read-only is no exception (a socket is connected to all the same).
	// VAREK's own namespace is not served. A pod's volumes are fixed once it
	// is created.
	if req.Operation != "UPDATE" {
		if why := socketMounted(s.socketDir, &p); why != "" {
			return why
		}
	}
	name, ok := p.Metadata.Annotations[annotation]
	plan, planned := p.Metadata.Annotations[planAnnotation]
	// G-3: what a pod was admitted as it stays; its spec is otherwise
	// fixed, and an update is not checked again (a policy deleted since
	// does not keep its pod from being changed and deleted)
	if req.Operation == "UPDATE" {
		var old pod
		if err := json.Unmarshal(req.OldObject, &old); err != nil {
			return "the pod's old object does not read: " + err.Error()
		}
		was, wasOK := old.Metadata.Annotations[annotation]
		if was != name || wasOK != ok {
			return fmt.Sprintf("its %s annotation is set when the pod is created, and not added, changed or removed after", annotation)
		}
		if wasPlan, wasPlanned := old.Metadata.Annotations[planAnnotation]; wasPlan != plan || wasPlanned != planned {
			return fmt.Sprintf("its %s annotation is set when the pod is created, and not added, changed or removed after", planAnnotation)
		}
		return oboUpdate(&p, &old, req.Object, req.OldObject) // v1.36 step 6
	}
	if !ok {
		if planned {
			return fmt.Sprintf("it names a plan (%s) and no policy (%s): a plan is held under a policy", planAnnotation, annotation)
		}
		if _, acting := p.Metadata.Annotations[oboAnnotation]; acting { // v1.36 step 6
			return fmt.Sprintf("it acts for a user (%s) and names no policy (%s): the chain is the node agent's to carry", oboAnnotation, annotation)
		}
		return ""
	}
	ns := p.Metadata.Namespace
	if ns == "" {
		ns = req.Namespace
	}
	if !kube.Name.MatchString(name) {
		return fmt.Sprintf("its policy name %q (%s) is not 1 to 63 of a-z, 0-9 and -", name, annotation)
	}
	if !kube.Name.MatchString(ns) {
		return fmt.Sprintf("its namespace %q is not a name a policy can be under", ns)
	}
	vp, err := s.api.GetPolicy(ctx, ns, name)
	if err != nil {
		return "its policy cannot be read from the API server: " + err.Error()
	}
	if vp == nil {
		return fmt.Sprintf("there is no VarekPolicy %s in namespace %s", name, ns)
	}
	var c checked
	if planned { // v1.35 step 4c (D11)
		if !kube.Name.MatchString(plan) {
			return fmt.Sprintf("its plan name %q (%s) is not 1 to 63 of a-z, 0-9 and -", plan, planAnnotation)
		}
		// v1.35 step 9 (review): a node whose plugin and Warden are older than
		// 1.35 never reads the plan and would run the pod under its policy
		// alone, not held (a rollout's window); a 1.35 grammar line makes such
		// a node refuse the container instead
		if !requiresWarden(vp.Spec.Policy, 1, 35) {
			return fmt.Sprintf("it names a plan (%s), and its policy %s does not say `require warden 1.35`: a node "+
				"older than 1.35 would run it not held to the plan", planAnnotation, name)
		}
		pl, err := s.api.GetPlan(ctx, ns, plan)
		if err != nil {
			return "its plan cannot be read from the API server: " + err.Error()
		}
		if pl == nil {
			return fmt.Sprintf("there is no VarekPlan %s in namespace %s", plan, ns)
		}
		if c = s.checkPlan(ctx, vp.Spec.Policy, extrasOf(vp), podWithPlan, pl.Spec.Plan, ns); c.why != "" {
			return fmt.Sprintf("the Warden refuses its policy %s with its plan %s: %s", name, plan, c.why)
		}
	} else if c = s.checkPlan(ctx, vp.Spec.Policy, extrasOf(vp), podNoPlan, "", ns); c.why != "" {
		return fmt.Sprintf("the Warden refuses its policy %s: %s", name, c.why)
	}
	// v1.36 step 6 (D5): a pod acting for a user; its init container, the
	// webhook's, is not the agent's and is checked as given
	whys, skip := s.oboWhys(req, &p, vp.Spec.Policy)
	if p.Spec.HostNetwork || p.Spec.HostPID || p.Spec.HostIPC {
		whys = append(whys, "it shares the node's network, PID or IPC namespace (hostNetwork, hostPID, hostIPC)")
	}
	if p.Spec.ShareProcessNamespace != nil && *p.Spec.ShareProcessNamespace {
		whys = append(whys, "its containers share a PID namespace (shareProcessNamespace; the node agent takes a container whose own it is)")
	}
	// R7: the Warden resolves the policy's host names through the pod's DNS
	// server, which is then the cluster's (or the node's), not the pod's
	if p.Spec.DNSPolicy == "None" || (p.Spec.DNSConfig != nil && len(p.Spec.DNSConfig.Nameservers) > 0) {
		whys = append(whys, "it names DNS servers of its own (dnsPolicy None, dnsConfig.nameservers): the Warden resolves "+
			"its policy's names through the pod's, which are to be the cluster's")
	}
	if rc := p.Spec.RuntimeClassName; rc != nil && *rc != "" && !s.classes[*rc] {
		whys = append(whys, fmt.Sprintf("its runtime class %q is not one whose handler runs the Warden's filter (-runtime-classes)", *rc))
	}
	if pc := p.Spec.SecurityContext; pc != nil {
		for _, g := range pc.SupplementalGroups {
			if g == 0 {
				whys = append(whys, "its supplementalGroups hold group 0 (root)")
				break
			}
		}
		if pc.FSGroup != nil && *pc.FSGroup == 0 {
			whys = append(whys, "its fsGroup is 0 (root)")
		}
	}
	all := append(append([]container{}, p.Spec.InitContainers...), p.Spec.Containers...)
	for i, k := range all {
		if i == skip {
			continue
		}
		pc, cc := p.Spec.SecurityContext, k.SecurityContext
		user := pick(cc, pc, func(x *secCtx) *int64 { return x.RunAsUser })
		group := pick(cc, pc, func(x *secCtx) *int64 { return x.RunAsGroup })
		nonRoot := pickb(cc, pc, func(x *secCtx) *bool { return x.RunAsNonRoot })
		w := func(f string, a ...interface{}) {
			whys = append(whys, fmt.Sprintf("container %s: ", k.Name)+fmt.Sprintf(f, a...))
		}
		if cc == nil || cc.AllowPrivilegeEscalation == nil || *cc.AllowPrivilegeEscalation {
			w("allowPrivilegeEscalation must be false (the node agent requires no new privileges)")
		}
		if cc != nil && cc.Privileged != nil && *cc.Privileged {
			w("it is privileged")
		}
		// v1.34 step 7: the node agent refuses a container holding a
		// capability (the Warden's agent holds none), which the runtime gives
		// a user other than root unless they are dropped
		if cc == nil || cc.Capabilities == nil || !dropsAll(cc.Capabilities.Drop) {
			w("capabilities must drop ALL (capabilities: drop: [ALL]; the agent holds none)")
		} else if len(cc.Capabilities.Add) > 0 {
			w("it adds capabilities %v (the agent holds none)", cc.Capabilities.Add)
		}
		if user != nil && *user == 0 {
			w("it runs as root (runAsUser 0)")
		} else if user == nil && (nonRoot == nil || !*nonRoot) {
			w("give runAsNonRoot: true or a runAsUser above 0 (the node agent refuses a container running as root)")
		}
		if group != nil && *group == 0 {
			w("its group is root (runAsGroup 0)")
		}
		if len(k.Command) > 0 && !strings.HasPrefix(k.Command[0], "/") {
			w("its command must be named by an absolute path (it is %q)", k.Command[0])
		}
		if c.launches && (cc == nil || cc.ReadOnlyRootFilesystem == nil || !*cc.ReadOnlyRootFilesystem) {
			w("its policy decides launches, so its root file system must be read-only (readOnlyRootFilesystem: true; D4)")
		}
		sp := (*seccompRef)(nil)
		if cc != nil && cc.SeccompProfile != nil {
			sp = cc.SeccompProfile
		} else if pc != nil {
			sp = pc.SeccompProfile
		}
		if sp == nil || sp.Type != "Localhost" || sp.LocalhostProfile != unsupervised {
			w("its seccompProfile must be {type: Localhost, localhostProfile: %s} (VAREK's unsupervised profile, which "+
				"the NRI plugin replaces with the Warden's filter: a container it does not adjust does not run)", unsupervised)
		}
	}
	return strings.Join(whys, "; ")
}

// socketMounted says why a pod's hostPath volume reaches DIR (the node
// agent's socket's directory): at it or above it, /var/run read as /run
// (one is a link to the other on the nodes the chart runs on); "" if none
func socketMounted(dir string, p *pod) string {
	if dir == "" {
		return ""
	}
	dir = path.Clean(dir)
	forms := []string{dir}
	if rest, ok := strings.CutPrefix(dir, "/run/"); ok {
		forms = append(forms, "/var/run/"+rest)
	} else if rest, ok := strings.CutPrefix(dir, "/var/run/"); ok {
		forms = append(forms, "/run/"+rest)
	}
	for _, v := range p.Spec.Volumes {
		if v.HostPath == nil {
			continue
		}
		hp := path.Clean("/" + v.HostPath.Path)
		for _, d := range forms {
			if hp == "/" || d == hp || strings.HasPrefix(d, hp+"/") {
				return fmt.Sprintf("its volume %s mounts the node's %s, which holds VAREK's node agent's socket (%s): "+
					"no pod but VAREK's own may reach it", v.Name, v.HostPath.Path, dir)
			}
		}
	}
	return ""
}

func newServer(warden string, api reader, classes string) *server {
	s := &server{warden: warden, api: api, classes: map[string]bool{}, cache: map[[32]byte]checked{}, oboUser: oboNobody,
		slots: make(chan struct{}, maxChecks)}
	for _, c := range strings.Split(classes, ",") {
		if c = strings.TrimSpace(c); c != "" {
			s.classes[c] = true
		}
	}
	return s
}

func dropsAll(d []string) bool {
	for _, x := range d {
		if strings.EqualFold(x, "ALL") {
			return true
		}
	}
	return false
}

func pick(c, p *secCtx, f func(*secCtx) *int64) *int64 {
	if c != nil && f(c) != nil {
		return f(c)
	}
	if p != nil {
		return f(p)
	}
	return nil
}

func pickb(c, p *secCtx, f func(*secCtx) *bool) *bool {
	if c != nil && f(c) != nil {
		return f(c)
	}
	if p != nil {
		return f(p)
	}
	return nil
}

func (s *server) handle(decide func(context.Context, *request) string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var rv review
		if r.Method != http.MethodPost || json.NewDecoder(http.MaxBytesReader(w, r.Body, maxReview)).Decode(&rv) != nil || rv.Request == nil {
			http.Error(w, "an AdmissionReview is expected", http.StatusBadRequest)
			return
		}
		why := decide(r.Context(), rv.Request)
		out := review{APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview",
			Response: &response{UID: rv.Request.UID, Allowed: why == ""}}
		if why != "" {
			out.Response.Status = &status{Code: http.StatusForbidden, Message: "VAREK: " + why}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}
}

// v1.36 step 6: a mutating hook's answer, with its JSON patch
func (s *server) handleMutate(w http.ResponseWriter, r *http.Request) {
	var rv review
	if r.Method != http.MethodPost || json.NewDecoder(http.MaxBytesReader(w, r.Body, maxReview)).Decode(&rv) != nil || rv.Request == nil {
		http.Error(w, "an AdmissionReview is expected", http.StatusBadRequest)
		return
	}
	ops, why := s.mutate(rv.Request)
	out := review{APIVersion: "admission.k8s.io/v1", Kind: "AdmissionReview",
		Response: &response{UID: rv.Request.UID, Allowed: why == ""}}
	if why != "" {
		out.Response.Status = &status{Code: http.StatusForbidden, Message: "VAREK: " + why}
	} else if len(ops) > 0 {
		b, err := json.Marshal(ops)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		pt := "JSONPatch"
		out.Response.PatchType, out.Response.Patch = &pt, b
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func (s *server) mux() *http.ServeMux {
	m := http.NewServeMux()
	m.HandleFunc("/pod-mutate", s.handleMutate) // v1.36 step 6
	m.HandleFunc("/varekpolicy", s.handle(s.varekPolicy))
	m.HandleFunc("/varekplan", s.handle(s.varekPlan))             // v1.35 step 4c
	m.HandleFunc("/varekgrant", s.handle(s.varekGrant))           // v1.47 step 5b
	m.HandleFunc("/varekcredential", s.handle(s.varekCredential)) // v1.36 step 4
	m.HandleFunc("/vareknodekey", s.handle(s.varekNodeKey))       // v1.36 step 9
	m.HandleFunc("/pod", s.handle(s.pod))
	m.HandleFunc("/pod-required", s.handle(func(ctx context.Context, r *request) string {
		var p pod
		if err := json.Unmarshal(r.Object, &p); err != nil {
			return "the pod does not read: " + err.Error()
		}
		if _, ok := p.Metadata.Annotations[annotation]; !ok && r.Operation != "UPDATE" {
			return "this namespace requires every pod to name its policy (" + annotation + ")"
		}
		return s.pod(ctx, r)
	}))
	m.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	return m
}

// W1: the certificate, read again when its files change (a Secret's
// volume is updated in place when cert-manager or the operator rotates it)
type certFiles struct {
	cert, key string
	mu        sync.Mutex
	at        time.Time // when last looked at
	mod       [2]time.Time
	c         *tls.Certificate
}

func (f *certFiles) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.c != nil && time.Since(f.at) < 10*time.Second {
		return f.c, nil
	}
	f.at = time.Now()
	a, err1 := os.Stat(f.cert)
	b, err2 := os.Stat(f.key)
	if f.c != nil && err1 == nil && err2 == nil && a.ModTime().Equal(f.mod[0]) && b.ModTime().Equal(f.mod[1]) {
		return f.c, nil
	}
	c, err := tls.LoadX509KeyPair(f.cert, f.key)
	if err != nil {
		if f.c != nil {
			fmt.Fprintln(os.Stderr, "varek-admission: the certificate does not read again (the one read before is kept):", err)
			return f.c, nil
		}
		return nil, err
	}
	if f.c != nil {
		fmt.Fprintln(os.Stderr, "varek-admission: the certificate read again")
	}
	f.c = &c
	if err1 == nil && err2 == nil {
		f.mod = [2]time.Time{a.ModTime(), b.ModTime()}
	}
	return f.c, nil
}

func main() {
	wardenPath := flag.String("warden", "", "the warden binary")
	listen := flag.String("listen", ":8443", "where to listen")
	cert := flag.String("tls-cert", "", "the webhook's certificate (the API server checks it against the configuration's caBundle)")
	key := flag.String("tls-key", "", "its key")
	api := flag.String("api", "", "the API server (default: the cluster's, from the service account)")
	apiToken := flag.String("api-token", "", "the service account's token file")
	apiCA := flag.String("api-ca", "", "the cluster's CA")
	classes := flag.String("runtime-classes", "", "the RuntimeClass names whose handler runs the Warden's filter (runc, crun); "+
		"a pod naming another is refused")
	credDir := flag.String("credentials-dir", "", "v1.36: the node agent's credentials directory (the chart's Secrets): a "+
		"VarekCredential's file: source must be under it")
	oboImage := flag.String("obo-image", "", "v1.36: the image of the init container a pod acting for a user is given (the "+
		"node image, by digest)")
	oboUser := flag.Int64("obo-user", oboNobody, "v1.36: its user and group (0: the platform's, as on OpenShift)")
	nodeAgent := flag.String("node-agent-sa", "", "v1.36: the node agent's service account (system:serviceaccount:NS:NAME): "+
		"a VarekNodeKey is admitted only from it, for the node its token was given on")
	socketDir := flag.String("node-socket-dir", "", "v1.36.3: the node agent's socket's directory on each node: no pod "+
		"the webhook serves may mount it, or one above it, as a hostPath (D6)")
	flag.Parse()
	if *socketDir != "" && !strings.HasPrefix(*socketDir, "/") {
		fmt.Fprintln(os.Stderr, "varek-admission: -node-socket-dir is an absolute path")
		os.Exit(2)
	}
	if !strings.HasPrefix(*wardenPath, "/") || *cert == "" || *key == "" {
		fmt.Fprintln(os.Stderr, "varek-admission: give -warden (an absolute path), -tls-cert and -tls-key")
		os.Exit(2)
	}
	c, err := kube.InCluster(*api, *apiToken, *apiCA)
	if err != nil {
		fmt.Fprintln(os.Stderr, "varek-admission:", err)
		os.Exit(2)
	}
	s := newServer(*wardenPath, c, *classes)
	s.credDir = *credDir
	s.oboImage, s.oboUser = *oboImage, *oboUser
	s.nodeAgent = *nodeAgent
	s.socketDir = *socketDir
	cf := &certFiles{cert: *cert, key: *key}
	if _, err := cf.get(nil); err != nil {
		fmt.Fprintln(os.Stderr, "varek-admission: the certificate:", err)
		os.Exit(2)
	}
	hs := &http.Server{Addr: *listen, Handler: s.mux(), ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: cf.get}}
	fmt.Fprintf(os.Stderr, "varek-admission: listening on %s\n", *listen)
	if err := hs.ListenAndServeTLS("", ""); err != nil {
		fmt.Fprintln(os.Stderr, "varek-admission:", err)
		os.Exit(1)
	}
}
