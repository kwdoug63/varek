#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# varek_preflight.sh — check a Warden deployment before you run it (v1.16.1).
#
#   tools/varek_preflight.sh <policy> [--log PATH] [--sign-key KEY [--sign-key-pin FILE] [--pubkey FILE]] [--anchor PATH]
#                            [--spool DIR] [--flow-policy CFG [--breaker-state FILE]
#                            [--gate-status FILE] [--session ID]] [--secrets-conf FILE]
#                            [--run] [--install-deps]
#
# Checks, in order, and prints PASS / WARN / FAIL for each:
#   1. The Warden and its tools are built and up to date; if not, the build
#      dependencies (compiler, libseccomp and OpenSSL 3 headers; v1.41: the
#      Warden's hashing and signing are OpenSSL's, and libsodium is no longer
#      used) are checked and the tools are built. --install-deps installs
#      missing dependencies with apt-get or dnf (sudo). A host with up-to-date
#      binaries needs neither a compiler nor the headers.
#   2. The policy loads in both parsers and lints.
#   3. The places the Warden refuses at startup, with the same check it uses
#      (the certificate checker's vdpc_path_openable, on the path an open would
#      reach; tools/vdp_cert_check <policy> openable):
#        --log PATH     the verdict stream file (2> PATH): must not be a file the
#                       policy lets the agent open, and must have one name; its
#                       directory must exist;
#        --sign-key K   a regular file (not a symlink) with one name, mode
#                       without group/other bits, a PKCS#8 PEM private key
#                       (v1.41: ECDSA P-384, from tools/varek_keygen; with the
#                       openssl command, the curve and K.pub are checked too),
#                       that the agent cannot open; v1.49: or a key in a
#                       device: a pkcs11: URI (its module path absolute, its
#                       PIN in pin-source=file:) or a TSS2 key file (the
#                       Warden loads and test-signs it at start: --run)
#        --sign-key-pin F  v1.49: the device key's PIN or auth value file:
#                       mode without group/other bits, the agent cannot open it
#        --pubkey F     v1.49: the key's public key, for the trial run's audit
#                       (default KEY.pub)
#        --anchor PATH  not a symlink; a regular file (one name), FIFO or
#                       character device, or a new file in an existing
#                       directory; the agent cannot open it;
#                       A FIFO anchor must have its reader (the forwarder,
#                       tools/varek_anchor_forward.py) running; a regular-file
#                       anchor on this host is a warning, since this host's root
#                       could rewrite it;
#        --spool DIR    the forwarder's spool: the agent must not open it;
#        with a key or an anchor, the agent must not be able to open a block
#        device, /dev/mem, /dev/kmem, /dev/port, /proc/kcore, /dev/sg*,
#        /dev/nvme* or /dev/bsg/*.
#      These checks cannot see everything the Warden sees (whether a FIFO has
#      a reader, for one); --run is the definitive test.
#   2b. v1.32, in a container: each setting the Warden needs of it (the ten
#      capabilities, seccomp, the AppArmor profile or SELinux type, the cgroup
#      namespace, a test of the Warden's mounts), as `varek doctor` checks
#      them (tools/varek_container.py), each missing one named with its flag.
#   3b. v1.21, with --flow-policy: the plan gate's configuration, checked by the
#      Warden itself (`warden <policy> --check-startup --flow-policy ...`, as
#      root, via sudo if needed): the flow policy loads, is progress-safe and
#      declares refusal_budget and session_refusal_budget (and
#      trust_declared_fields if its rules match plan fields); the breaker's
#      count file (--breaker-state, default /var/lib/varek/breaker.state): its
#      directory, lock and table are the Warden's user's, writable by no one
#      else, and closed to the agent; --gate-status likewise. Through v1.20.0
#      the preflight checked none of these, so a deployment it passed could
#      still refuse to start. The check creates the state directory (default
#      path only), the lock file and the --gate-status file if missing, as a
#      real start would (an existing --gate-status file is not truncated).
#   4. --run: a real trial run (`warden ... -- /bin/true`, as root, via sudo if
#      needed), its verdict stream written to a new temporary file (mktemp) in
#      the --log directory, which must belong to root and not be writable by
#      others (or be sticky, like /tmp); then the audit of that stream (with
#      KEY.pub if it exists, and the anchor if it is a regular file, or the
#      forwarder's spool (--spool) for a FIFO anchor). The
#      temporary file is removed. With --anchor, the trial run's checkpoints
#      are appended to the real anchor like any run's.
#
# Exit status 0 when nothing FAILed. Only --run and --install-deps use sudo; a
# key this user cannot read is reported, not read through sudo.
set -u

HERE="$(cd "$(dirname "$0")/.." && pwd)"          # varek/v1_4
POLICY="" LOG="" KEY="" KPIN="" KPUB="" ANCHOR="" SPOOL="" RUN=0 INSTALL=0
FLOW="" STATE="" GSTATUS="" SESSION="" SCONF=""
usage() { sed -n '6,9p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
need() { [ $# -ge 2 ] && [ -n "$2" ] || { echo "varek_preflight: $1 needs a value" >&2; usage; }; }
while [ $# -gt 0 ]; do
    case "$1" in
        --log)          need "$@"; LOG="$2"; shift 2 ;;
        --sign-key)     need "$@"; KEY="$2"; shift 2 ;;
        --sign-key-pin) need "$@"; KPIN="$2"; shift 2 ;;    # v1.49
        --pubkey)       need "$@"; KPUB="$2"; shift 2 ;;    # v1.49
        --anchor)       need "$@"; ANCHOR="$2"; shift 2 ;;
        --spool)        need "$@"; SPOOL="$2"; shift 2 ;;
        --flow-policy)  need "$@"; FLOW="$2"; shift 2 ;;
        --breaker-state) need "$@"; STATE="$2"; shift 2 ;;
        --gate-status)  need "$@"; GSTATUS="$2"; shift 2 ;;
        --session)      need "$@"; SESSION="$2"; shift 2 ;;
        --secrets-conf) need "$@"; SCONF="$2"; shift 2 ;;     # v1.28
        --run)          RUN=1; shift ;;
        --install-deps) INSTALL=1; shift ;;
        -h|--help)      usage ;;
        -*)             echo "varek_preflight: unknown option $1" >&2; usage ;;
        *)              [ -z "$POLICY" ] || usage; POLICY="$1"; shift ;;
    esac
done
[ -n "$POLICY" ] || usage
if [ -z "$FLOW" ] && [ -n "$STATE$GSTATUS$SESSION" ]; then
    echo "varek_preflight: --breaker-state, --gate-status and --session need --flow-policy" >&2; usage
fi

fails=0 warns=0
pass() { printf '  PASS  %s\n' "$1"; }
warn() { printf '  WARN  %s\n' "$1"; warns=$((warns + 1)); }
fail() { printf '  FAIL  %s\n' "$1"; fails=$((fails + 1)); }
abs() { case "$1" in /*) printf '%s' "$1" ;; *) printf '%s/%s' "$PWD" "$1" ;; esac; }
SUDO=""; [ "$(id -u)" -eq 0 ] || SUDO="sudo"
TOOLS=(warden tools/vdp_check tools/vdp_cert_check tools/varek_keygen)

echo "== 1. build"
installed_ok() { for t in "${TOOLS[@]}"; do [ -x "$HERE/$t" ] || return 1; done; }
if [ ! -f "$HERE/Makefile" ]; then
    # v1.22: an installed runtime (`make install`, the AMI) has no sources to build.
    if installed_ok; then
        pass "the Warden and its tools are installed ($HERE)"
    else
        fail "the installed runtime in $HERE is incomplete (need: ${TOOLS[*]})"
        echo "preflight: FAIL"; exit 1
    fi
elif make -q -C "$HERE" "${TOOLS[@]}" >/dev/null 2>&1; then
    pass "the Warden and its tools are built and up to date"
else
    have_header() { printf '#include <%s>\n' "$1" | ${CC:-cc} -E -x c - >/dev/null 2>&1; }
    missing_deps() {
        missing=""
        command -v "${CC:-cc}" >/dev/null 2>&1 || missing="$missing compiler"
        have_header seccomp.h || missing="$missing libseccomp"
        have_header openssl/evp.h || missing="$missing OpenSSL"
    }
    missing_deps
    if [ -n "$missing" ] && [ "$INSTALL" = 1 ]; then
        if command -v apt-get >/dev/null 2>&1; then
            $SUDO apt-get update && $SUDO apt-get install -y build-essential libseccomp-dev libssl-dev
        elif command -v dnf >/dev/null 2>&1; then
            $SUDO dnf install -y gcc make libseccomp-devel openssl-devel
        fi
        missing_deps
    fi
    if [ -n "$missing" ]; then
        fail "missing:$missing. Install with: sudo apt-get update && sudo apt-get install -y build-essential libseccomp-dev libssl-dev (Debian/Ubuntu) or sudo dnf install -y gcc make libseccomp-devel openssl-devel (Fedora/RHEL), or rerun with --install-deps"
        echo "preflight: FAIL (cannot build without the dependencies)"; exit 1
    fi
    pass "compiler, libseccomp and OpenSSL headers found"
    blog="$(mktemp)"
    if make -s -C "$HERE" "${TOOLS[@]}" >"$blog" 2>&1; then
        pass "the Warden and its tools built ($HERE)"
        rm -f "$blog"
    else
        fail "build failed: $(grep -m1 -iE 'error|no rule|stop' "$blog" || tail -1 "$blog")"
        rm -f "$blog"
        echo "preflight: FAIL"; exit 1
    fi
fi
VDP="$HERE/tools/vdp_check" CERT="$HERE/tools/vdp_cert_check" WARDEN="$HERE/warden"

echo "== 2. policy"
o="$("$VDP" "$POLICY" lint 2>&1)"; rc=$?
if [ "$rc" -eq 2 ] || grep -q "^policy error" <<<"$o"; then
    fail "the policy does not load: $(head -1 <<<"$o")"
    echo "preflight: FAIL"; exit 1
fi
if ! "$CERT" "$POLICY" digest >/dev/null 2>&1; then
    fail "the certificate checker refuses the policy: $("$CERT" "$POLICY" digest 2>&1 | head -1)"
else
    pass "the policy loads ($(grep -o 'glob tokens [0-9]* of [0-9]*' <<<"$o"), sha256 $("$CERT" "$POLICY" digest | cut -c1-16)…)"
fi
[ "$rc" -eq 1 ] && warn "lint: $(grep -c ' can never fire (' <<<"$o") rule(s) can never fire and $(grep -c 'so this rule can never match' <<<"$o") host rule(s) can never match a connect (tools/vdp_check $POLICY lint)"

# v1.27: a policy that decides launches needs Landlock for any to run
if [ "$("$VDP" "$POLICY" launches 2>/dev/null)" = on ]; then
    ll="$(python3 -c 'import ctypes; l=ctypes.CDLL(None, use_errno=True); l.syscall.restype=ctypes.c_long; r=l.syscall(ctypes.c_long(444), None, ctypes.c_size_t(0), ctypes.c_uint32(1)); print(r if r >= 1 else "errno %d" % ctypes.get_errno())' 2>/dev/null)"
    case "$ll" in
        [1-9]*) pass "Landlock ABI $ll: launches the policy allows can run" ;;
        *)      warn "the policy decides launches (require warden 1.27), but Landlock is not available here (${ll:-no python3 to probe it}): every launch after the agent's own will be refused" ;;
    esac
    # v1.27.1: the Warden mounts the policy's writable directories noexec in a mount namespace of its own
    # (v1.32 second review: when it has any, vdp_check's mounts)
    if [ "$(id -u)" = 0 ] && [ "$("$VDP" "$POLICY" mounts 2>/dev/null)" = on ]; then
        if python3 -c 'import ctypes,os,sys; pid=os.fork()
if pid == 0: os._exit(0 if ctypes.CDLL(None).unshare(0x20000) == 0 else 1)
sys.exit(os.waitpid(pid, 0)[1] != 0)' 2>/dev/null; then
            pass "mount namespaces: the Warden can mount the writable directories noexec"
        else
            warn "the Warden cannot make a mount namespace here: a run of this policy refuses to start unless given --writable-exec"
        fi
    fi
fi

# v1.32: in a container, each setting the Warden needs of it
# (packaging/container/README.md), as this policy needs it, as `varek run`
# counts it: control groups when the policy names a sub-agent or an MCP
# server, the mounts when it mounts writable directories noexec (vdp_check mounts)
if python3 "$HERE/tools/varek_container.py" --in-container 2>/dev/null; then
    echo "== 2b. the container"
    cflags=()
    "$CERT" "$POLICY" identity 2>/dev/null | grep -q -E '^(subagent|confined) ' && cflags+=(--cgroups)
    [ "$("$VDP" "$POLICY" mounts 2>/dev/null)" = on ] && cflags+=(--noexec)
    if cout="$(python3 "$HERE/tools/varek_container.py" --preflight ${cflags[@]+"${cflags[@]}"} 2>&1)"; then
        while IFS=$'\t' read -r lv text fix; do
            case "$lv" in
                ok)   pass "$text" ;;
                warn) warn "$text${fix:+ ($fix)}" ;;
                fail) fail "$text${fix:+ ($fix)}" ;;
            esac
        done <<< "$cout"
    else
        fail "the container's checks did not run (tools/varek_container.py): $(printf '%s' "$cout" | tail -1)"
    fi
fi

echo "== 3. what the Warden refuses at startup"
# The canonical path an open would reach, and whether the agent could open it.
openable() { printf '%s\n' "$1" | "$CERT" "$POLICY" openable | head -1; }
canon_of() { local r; r="$(openable "$1")"; printf '%s' "${r#* }"; }
LOGDIR=""
if [ -n "$LOG" ]; then
    L="$(abs "$LOG")"
    r="$(openable "$L")"; C="${r#* }"
    case "$r" in
        closed*)   pass "verdict stream $C: the agent cannot open it" ;;
        openable*) if [ -e "$C" ] && [ ! -f "$C" ]; then
                       warn "verdict stream $C is not a regular file (FIFO or device) the agent could open; the Warden only refuses regular files, but the agent could read or disturb it"
                   else
                       fail "verdict stream $C: the policy lets the agent open it, so the Warden will refuse to start. Put the log outside every allowed path (e.g. /var/log/varek/, with a 'deny path /var/log/varek/' before any broader /var/log/ allow)"
                   fi ;;
        *)         fail "verdict stream $L: $r" ;;
    esac
    case "$r" in
        error*) ;;
        *)  LOGDIR="$(dirname "$C")"
            if [ -f "$C" ] && [ "$(stat -c %h "$C")" != 1 ]; then
                fail "verdict stream $C has $(stat -c %h "$C") names (hard links); the Warden refuses it"
            fi
            [ -d "$LOGDIR" ] || fail "the log directory $LOGDIR does not exist (create it first; the Warden's stderr cannot be opened there)" ;;
    esac
else
    warn "no --log given: the verdict stream location is not checked (the Warden refuses a stream file the agent could open)"
fi
# v1.49 step 3: a PIN or auth value file is checked as the Warden opens it
secret_file() {   # WHAT PATH
    local P="$(abs "$2")"
    if [ -L "$P" ]; then fail "$1 $P is a symlink (refused)"
    elif [ ! -e "$P" ]; then fail "$1 $P not found, or not reachable as this user"
    elif [ ! -f "$P" ]; then fail "$1 $P is not a regular file"
    else
        local m; m="$(stat -c %a "$P")"
        [ $((8#$m & 8#077)) -eq 0 ] && pass "$1 mode $m" || fail "$1 mode $m: a group or other user can read or write it (chmod 600 $P)"
        case "$(openable "$P")" in
            closed*) pass "$1: the agent cannot open it" ;;
            *)       fail "$1: the policy lets the agent open it (refused)" ;;
        esac
    fi
}
DEVKEY=0
if [ -n "$KEY" ] && [ "${KEY#pkcs11:}" != "$KEY" ]; then
    # A key in a PKCS#11 token (v1.49): the URI names the module and the PIN file
    DEVKEY=1
    q="${KEY#*\?}"; [ "$q" = "$KEY" ] && q=""
    mod="$(tr '&' '\n' <<<"$q" | sed -n 's/^module-path=//p' | head -1)"
    pinf="$(tr '&' '\n' <<<"$q" | sed -n 's/^pin-source=file://p' | head -1)"
    pass "signing key is in a PKCS#11 token (the Warden loads it and signs a test message at start)"
    if [ -z "$mod" ]; then fail "the pkcs11: URI names no module-path= (the Warden needs the token's module, by absolute path)"
    elif [ "${mod#/}" = "$mod" ] || [ ! -f "$mod" ]; then fail "the token's module $mod is not an absolute path to a file"
    else pass "the token's module $mod"; fi
    grep -q 'pin-value=' <<<"$q" && fail "the URI carries the PIN (pin-value=): the Warden refuses it; use pin-source=file:"
    [ -n "$pinf" ] && secret_file "the token's PIN file" "$pinf"
    [ -n "$KPIN" ] && secret_file "the token's PIN file" "$KPIN"
    [ -n "$pinf$KPIN" ] || warn "no PIN file named: the token must need no login"
elif [ -n "$KEY" ] && [ -f "$(abs "$KEY")" ] && [ -r "$(abs "$KEY")" ] && [ "$(head -n 1 "$(abs "$KEY")")" = "-----BEGIN TSS2 PRIVATE KEY-----" ]; then
    # A key in a TPM (v1.49): the file holds it as that TPM wrapped it
    DEVKEY=1
    K="$(abs "$KEY")"
    m="$(stat -c %a "$K")"
    [ $((8#$m & 8#077)) -eq 0 ] && pass "TPM key file mode $m" || fail "TPM key file mode $m: readable or writable by group or others (chmod 600 $K)"
    pass "signing key is in a TPM (a TSS2 key file; the Warden loads it and signs a test message at start)"
    case "$(openable "$K")" in
        closed*) pass "TPM key file: the agent cannot open it" ;;
        *)       fail "TPM key file: the policy lets the agent open ${K} (refused)" ;;
    esac
    [ -n "$KPIN" ] && secret_file "the TPM key's auth value file" "$KPIN"
fi
if [ -n "$KEY" ] && [ "$DEVKEY" = 0 ]; then
    K="$(abs "$KEY")"
    [ -n "$KPIN" ] && fail "--sign-key-pin is for a key in a device; $K is a key file, which takes none"
    if [ -L "$K" ]; then fail "signing key $K is a symlink (the Warden opens it with O_NOFOLLOW and refuses)"
    elif [ ! -e "$K" ]; then fail "signing key $K not found, or not reachable as this user (make one with tools/varek_keygen $K)"
    elif [ ! -f "$K" ]; then fail "signing key $K is not a regular file"
    else
        m="$(stat -c %a "$K")"; nl="$(stat -c %h "$K")"
        [ $((8#$m & 8#077)) -eq 0 ] && pass "signing key mode $m" || fail "signing key mode $m: readable or writable by group or others (chmod 600 $K)"
        [ "$nl" = 1 ] && pass "signing key has one name" || fail "signing key has $nl names (hard links): refused"
        sz="$(stat -c %s "$K")"
        if [ -r "$K" ]; then
            # v1.41: a PKCS#8 PEM key (ECDSA P-384). A v1.40 key (an Ed25519
            # seed, 64 hex characters) is named as such: the Warden refuses it.
            first="$(head -n 1 "$K")"; last="$(grep -v '^$' "$K" | tail -n 1)"
            if [ "$sz" -le 65 ] && [[ "$(head -c 64 "$K")" =~ ^[0-9a-fA-F]{64}$ ]]; then
                fail "signing key is a v1.40 Ed25519 key (64 hex characters); v1.41 signs with ECDSA P-384: make a new key with tools/varek_keygen (logs the old key signed stay verifiable with its .pub)"
            elif [ "$first" = "-----BEGIN PRIVATE KEY-----" ] && [ "$last" = "-----END PRIVATE KEY-----" ] && [ "$sz" -le 4096 ]; then
                pass "signing key is a PKCS#8 PEM private key"
                if command -v openssl >/dev/null 2>&1; then
                    # Only the public half is derived (nothing of the private key
                    # is printed), its point uncompressed whatever the key's own form (RHEL 9.8's
                    # OpenSSL writes it compressed): P-384's OID, 1.3.132.0.34, in its DER form
                    spki="$(openssl pkey -in "$K" -pubout -outform DER -ec_conv_form uncompressed 2>/dev/null | od -An -tx1 | tr -d ' \n')"
                    if [ -z "$spki" ]; then fail "signing key: openssl cannot read it as a private key"
                    elif [[ "$spki" == *06052b81040022* ]]; then
                        pass "signing key is on curve P-384"
                        if [ -f "$K.pub" ]; then
                            [ "$(tr -d '\n' < "$K.pub")" = "${spki: -194}" ] && pass "$K.pub is the key's public half" \
                              || fail "$K.pub is not this key's public half: auditors would check against the wrong key"
                        fi
                    else fail "signing key is not on curve P-384 (v1.41 signs with ECDSA P-384; make one with tools/varek_keygen)"; fi
                else
                    warn "no openssl command: the key's curve was not checked here (the Warden checks it at start)"
                fi
            else
                fail "signing key is not a PKCS#8 PEM private key; make one with tools/varek_keygen"
            fi
        else
            warn "cannot read the signing key as this user, so its contents were not checked (run as root, or use --run)"
        fi
        r="$(openable "$K")"
        case "$r" in
            closed*) pass "signing key: the agent cannot open it" ;;
            *)       fail "signing key: the policy lets the agent open ${r#* } (refused)" ;;
        esac
        [ -f "$K.pub" ] || [ -n "$KPUB" ] || warn "no $K.pub next to the key: give auditors the public key (tools/varek_audit.py --pubkey)"
    fi
fi
if [ -n "$ANCHOR" ]; then
    A="$(abs "$ANCHOR")"
    ok=1
    if [ ! -x "$(dirname "$A")" ] && [ -e "$(dirname "$A")" ]; then
        warn "cannot look inside $(dirname "$A") as this user, so the anchor was not checked (run the preflight as root)"; ok=0; unchecked=1
    elif [ -L "$A" ]; then fail "anchor $A is a symlink (the Warden opens it with O_NOFOLLOW and refuses)"; ok=0
    elif [ -e "$A" ]; then
        if [ -f "$A" ]; then
            [ "$(stat -c %h "$A")" = 1 ] || { fail "anchor $A has $(stat -c %h "$A") names (hard links): refused"; ok=0; }
        elif [ -p "$A" ]; then
            # The Warden opens the anchor non-blocking for writing, which fails
            # (ENXIO) when no process has the FIFO open for reading.
            # The forwarder holds FIFO.lock while it runs; a FIFO merely held
            # open (a running Warden holds its anchor read-write) is not a
            # forwarder. Without a lock file (another kind of reader), only
            # the reader check applies.
            live="$(python3 -c 'import errno,fcntl,os,sys
fifo = sys.argv[1]
try:
    fd = os.open(fifo + ".lock", os.O_RDONLY | os.O_NOFOLLOW)
except OSError:
    fd = None
if fd is not None:
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)   # shared: never conflicts with another probe
        print("dead")
    except OSError:
        print("alive")
    sys.exit(0)
try:
    os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
    print("reader")
except OSError:
    print("none")' "$A" 2>/dev/null)"
            case "$live" in
                alive)  pass "anchor FIFO $A: the forwarder is running (it holds $A.lock)" ;;
                reader) warn "anchor FIFO $A has a reader, but not the VAREK forwarder (no $A.lock): a running Warden's own hold would look the same" ;;
                dead)   fail "anchor FIFO $A: the forwarder is not running ($A.lock is free); the Warden refuses it. Start the forwarder first"; ok=0 ;;
                *)      fail "anchor FIFO $A has no reader: start the forwarder (tools/varek_anchor_forward.py) first; the Warden refuses it otherwise"; ok=0 ;;
            esac
        elif [ -c "$A" ]; then :
        else fail "anchor $A is not a regular file, FIFO or character device"; ok=0; fi
    else
        [ -d "$(dirname "$A")" ] || { fail "the anchor's directory $(dirname "$A") does not exist"; ok=0; }
    fi
    if [ "$ok" = 1 ]; then
        r="$(openable "$A")"
        case "$r" in
            closed*) pass "anchor ${r#* }: the agent cannot open it" ;;
            *)       fail "anchor: the policy lets the agent open ${r#* } (refused)" ;;
        esac
    fi
    if [ -z "${unchecked:-}" ] && [ ! -p "$A" ] && [ ! -c "$A" ]; then
        warn "the anchor is a file on this host: it protects the stream against people who cannot write it, not against this host's root. To anchor off this host, point --anchor at a FIFO read by tools/varek_anchor_forward.py"
    fi
fi
if [ -n "$KEY" ] && [ -z "${unchecked:-}" ] && { [ -z "$ANCHOR" ] || { [ ! -p "$(abs "$ANCHOR")" ] && [ ! -c "$(abs "$ANCHOR")" ]; }; }; then
    warn "the signing key and the verdict streams are both on this host: the signatures protect against holders of the logs who are not root here; against this host's root only an off-host anchor helps"
fi
if [ -n "$SPOOL" ]; then
    S="$(abs "$SPOOL")"
    r="$(openable "$S/anchor.spool")"
    case "$r" in
        closed*) pass "forwarder spool ${r#* }: the agent cannot open it" ;;
        *)       fail "forwarder spool: the policy lets the agent open ${r#* }; keep the spool outside every allowed path" ;;
    esac
fi
if [ -n "$KEY$ANCHOR" ]; then
    raw="$( { find /dev \( -type b -o -type c \) 2>/dev/null | grep -E '^/dev/(mem|kmem|port|sg[^/]*|nvme[^/]*|bsg/.*)$'
              find /dev -maxdepth 5 -type b 2>/dev/null
              [ -e /proc/kcore ] && echo /proc/kcore; } | sort -u | "$CERT" "$POLICY" openable | grep '^openable' | head -5)"
    if [ -z "$raw" ]; then pass "no raw disk or memory device is open to the agent"
    else fail "the policy lets the agent open raw storage (refused with a key or anchor): $(tr '\n' ' ' <<<"${raw//openable /}")"; fi
fi

# v1.28: each credential the policy names is fetched, as a run would fetch it
# (warden --check-credentials: the values are not kept, and a Vault lease the
# check makes is revoked)
if "$CERT" "$POLICY" credentials 2>/dev/null | grep -q '^credential '; then
    if [ "$(id -u)" -ne 0 ]; then
        warn "the policy names credentials; run the preflight as root to fetch each (warden-secrets needs root)"; unchecked=1
    else
        o="$("$WARDEN" "$POLICY" ${SCONF:+--secrets-conf "$SCONF"} --check-credentials 2>&1)"; rc=$?
        while IFS= read -r ln; do pass "${ln#\[warden\] }"; done < <(grep '^\[warden\] credential .*: fetched, ' <<<"$o")
        if [ "$rc" -ne 0 ]; then
            why="$(grep -m1 'refusing to start' <<<"$o")"
            fail "credentials: ${why:-$(tail -1 <<<"$o")}"
        fi
    fi
fi

if [ -n "$FLOW" ]; then
    echo "== 3b. the plan gate (--flow-policy) and its count file"
    ga=("$POLICY" --check-startup --flow-policy "$(abs "$FLOW")")
    [ -n "$STATE" ] && ga+=(--breaker-state "$(abs "$STATE")")
    [ -n "$GSTATUS" ] && ga+=(--gate-status "$(abs "$GSTATUS")")
    [ -n "$SESSION" ] && ga+=(--session "$SESSION")
    o="$($SUDO "$WARDEN" "${ga[@]}" 2>&1)"; rc=$?
    if [ "$rc" -eq 0 ] && grep -q 'startup checks passed' <<<"$o"; then
        pass "the flow policy is progress-safe and declares its budgets; the breaker state ${STATE:-/var/lib/varek/breaker.state} is private to the Warden's user and closed to the agent${GSTATUS:+, and so is --gate-status}"
    else
        why="$(grep -m1 -E '^\[warden\] (--|the policy would|breaker|plan|cannot)' <<<"$o")"
        fail "the Warden would refuse to start: ${why:-$(tail -1 <<<"$o")}"
    fi
fi

if [ "$RUN" = 1 ]; then
    echo "== 4. trial run"
    dir="${LOGDIR:-/tmp}"
    downer="$(stat -c %u "$dir" 2>/dev/null)"; dmode="$(stat -c %a "$dir" 2>/dev/null)"
    if [ "$fails" -gt 0 ]; then
        fail "skipped: fix the failures above first"
    elif [ "$downer" != 0 ] || { [ $((8#$dmode & 8#022)) -ne 0 ] && [ $((8#$dmode & 8#1000)) -eq 0 ]; }; then
        fail "skipped: $dir must belong to root and not be writable by others (or be sticky, like /tmp): the Warden runs as root and writes its stream there"
    else
        T="$($SUDO mktemp "$dir/.varek-preflight.XXXXXXXX")" || T=""
        if [ -z "$T" ]; then
            fail "could not create a temporary file in $dir"
        else
            args=("$POLICY"); [ -n "$KEY" ] && args+=(--sign-key "$KEY"); [ -n "$KPIN" ] && args+=(--sign-key-pin "$KPIN"); [ -n "$ANCHOR" ] && args+=(--anchor "$ANCHOR")
            # The stream path is passed as an argument, never spliced into the
            # command text; mktemp created the file (O_EXCL, mode 600).
            err="$($SUDO sh -c 'out=$1; shift; exec "$@" 2>>"$out"' sh "$T" "$WARDEN" "${args[@]}" -- /bin/true 2>&1 >/dev/null)"; rc=$?
            if $SUDO grep -q '"event":"run_end"' "$T" 2>/dev/null; then
                pass "the Warden started, supervised /bin/true and closed its stream (rc $rc)"
                aa=(--policy "$POLICY" --checker "$CERT")
                if [ -n "$KPUB" ]; then aa+=(--pubkey "$(abs "$KPUB")")
                elif [ -n "$KEY" ] && [ "$DEVKEY$([ "${KEY#pkcs11:}" != "$KEY" ] && echo u)" != 1u ] && [ -f "$(abs "$KEY").pub" ]; then aa+=(--pubkey "$(abs "$KEY").pub"); fi
                [ -n "$ANCHOR" ] && [ -f "$(abs "$ANCHOR")" ] && aa+=(--anchor "$(abs "$ANCHOR")")
                # A FIFO anchor: the forwarder's spool holds what it received,
                # and its sent.offset shows whether it reached the anchor host.
                if [ -n "$ANCHOR" ] && [ -p "$(abs "$ANCHOR")" ]; then
                    if [ -n "$SPOOL" ]; then
                        # Delivered: the trial run's own run_end is in the spool,
                        # and the forwarder's sent offset is past it.
                        SPF="$(abs "$SPOOL")/anchor.spool" delivered=0
                        trid="$($SUDO grep -o '"event":"run_start","run":"[0-9a-f]*"' "$T" | head -1 | cut -d'"' -f8)"
                        for _ in $(seq 1 30); do
                            endb="$($SUDO grep -b "\"run\":\"$trid\",\"event\":\"run_end\"" "$SPF" 2>/dev/null | head -1)"
                            if [ -n "$trid" ] && [ -n "$endb" ]; then
                                pos="${endb%%:*}"; line="${endb#*:}"
                                need=$((pos + ${#line} + 1))
                                off="$($SUDO cat "$(abs "$SPOOL")/sent.offset" 2>/dev/null || echo 0)"
                                [ "$off" -ge "$need" ] 2>/dev/null && { delivered=1; break; }
                            fi
                            sleep 0.5
                        done
                        if [ "$delivered" = 1 ]; then pass "the forwarder delivered the trial run's records off-host"
                        else fail "the forwarder has not delivered the trial run's records off-host within 15 s: check the anchor host's name, the SSH key and the pinned host key (journalctl -u varek-anchor-forward)"; fi
                        aa+=(--anchor "$SPF")
                    else
                        warn "a FIFO anchor without --spool: the trial run's delivery off-host was not checked"
                    fi
                fi
                o="$($SUDO python3 "$HERE/tools/varek_audit.py" "${aa[@]}" "$T" 2>&1)"
                if grep -q "varek_audit: PASS" <<<"$o"; then pass "audit: $(grep -o 'integrity: .*' <<<"$o")"
                else fail "audit of the trial stream: $(grep -m1 -E 'PROBLEM|FAIL' <<<"$o")"; fi
            else
                why="$($SUDO grep -m1 -E '^\[warden\].*(refus|cannot|error|not )|^usage' "$T" 2>/dev/null)"
                fail "the Warden did not run: ${why:-${err:-no output (rc $rc)}}"
            fi
            $SUDO rm -f -- "$T"
        fi
    fi
fi

echo
[ -n "${unchecked:-}" ] && echo "preflight: some checks need root; run it as root for a complete check"
if [ "$fails" -eq 0 ]; then echo "preflight: PASS ($warns warning(s))"; else echo "preflight: FAIL ($fails failure(s), $warns warning(s))"; fi
[ "$fails" -eq 0 ]
