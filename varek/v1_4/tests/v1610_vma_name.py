#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""v1610_vma_name.py PROFILE allowed|refused

The start that never ended (v1.61, D7): runc loads a pod's filter, and only
then hands its listener to the node agent. A call Go's runtime makes by itself
in between must not be one the filter notifies. prctl(PR_SET_VMA), which names
a memory area, was, under a policy before grammar 1.29.

Loads PROFILE (warden POLICY --oci-filter) in a child, as a runtime does, with
a listener nobody reads, and makes the call: it must return at once, `allowed`
or `refused` (EPERM). prctl(PR_SET_NAME), still the node agent's to decide
before 1.29, is made the same way, and must wait: the listener is there.
"""
import ctypes, errno, json, os, select, signal, sys

PR_SET_VMA, PR_SET_NAME, WAIT = 0x53564D41, 15, 3
sec, libc = ctypes.CDLL("libseccomp.so.2"), ctypes.CDLL(None, use_errno=True)


class Cmp(ctypes.Structure):
    _fields_ = [("arg", ctypes.c_uint), ("op", ctypes.c_int), ("a", ctypes.c_uint64), ("b", ctypes.c_uint64)]


OPS = {"SCMP_CMP_" + n: i for i, n in enumerate(("NE", "LT", "LE", "EQ", "GE", "GT", "MASKED_EQ"), 1)}
sec.seccomp_init.restype = ctypes.c_void_p
sec.seccomp_init.argtypes = [ctypes.c_uint32]
sec.seccomp_rule_add_array.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint, ctypes.POINTER(Cmp)]
for f in (sec.seccomp_load, sec.seccomp_notify_fd):
    f.argtypes = [ctypes.c_void_p]
libc.prctl.argtypes = [ctypes.c_int] + [ctypes.c_ulong] * 4


def action(name, eno):
    return {"SCMP_ACT_ALLOW": 0x7FFF0000, "SCMP_ACT_NOTIFY": 0x7FC00000, "SCMP_ACT_KILL_PROCESS": 0x80000000,
            "SCMP_ACT_KILL_THREAD": 0, "SCMP_ACT_LOG": 0x7FFC0000, "SCMP_ACT_ERRNO": 0x00050000 | eno}[name]


def call(profile, option):
    """what the call came to under the filter: 'allowed', 'refused' or 'waits'"""
    area = ctypes.create_string_buffer(8192)
    page = (ctypes.addressof(area) + 4095) & ~4095
    text = ctypes.create_string_buffer(b"varek")
    args = (0, page, 4096, ctypes.addressof(text)) if option == PR_SET_VMA else (ctypes.addressof(text), 0, 0, 0)
    ctx = sec.seccomp_init(action(profile["defaultAction"], profile.get("defaultErrnoRet", 1)))
    for r in profile["syscalls"]:
        a = (Cmp * 6)(*[Cmp(x["index"], OPS[x["op"]], x["value"], x["valueTwo"]) for x in r["args"]])
        for n in r["names"]:
            rc = sec.seccomp_rule_add_array(ctx, action(r["action"], r.get("errnoRet", 1)),
                                            sec.seccomp_syscall_resolve_name(n.encode()), len(r["args"]), a)
            if rc:
                sys.exit(f"{n}: libseccomp refused the rule ({rc})")
    rd, wr = os.pipe()
    pid = os.fork()
    if pid == 0:
        said = b"load"
        if sec.seccomp_load(ctx) == 0 and sec.seccomp_notify_fd(ctx) >= 0:
            rc = libc.prctl(option, *args)
            # EINVAL: a kernel built without names for memory areas; it was asked
            said = b"allowed" if rc == 0 or ctypes.get_errno() == errno.EINVAL else \
                b"refused" if ctypes.get_errno() == errno.EPERM else b"errno %d" % ctypes.get_errno()
        os.write(wr, said)
        os._exit(0)
    os.close(wr)
    got = os.read(rd, 64).decode() if select.select([rd], [], [], WAIT)[0] else "waits"
    os.close(rd)
    os.kill(pid, signal.SIGKILL)
    os.waitpid(pid, 0)
    return got


prof = json.load(open(sys.argv[1]))
vma, name = call(prof, PR_SET_VMA), call(prof, PR_SET_NAME)
print(f"PR_SET_VMA {vma}, PR_SET_NAME {name}")
sys.exit(0 if (vma, name) == (sys.argv[2], "waits") else 1)
