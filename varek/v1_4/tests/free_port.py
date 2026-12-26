#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""free_port.py: a port for a test's own server.

    free_port.py [COUNT]     prints a port; it and the next COUNT - 1 are free

Free for TCP and UDP on 127.0.0.1 and on this machine's own address, the two
the tests' servers listen on, and below the range Linux takes the ports of
outgoing connections from (net.ipv4.ip_local_port_range), so that no
connection made between now and the server's start can take it. A port picked
at random from inside that range was sometimes in use: the server didn't
start, and the test failed for what it never answered.
"""
import random
import socket
import sys


def low():
    try:
        with open("/proc/sys/net/ipv4/ip_local_port_range") as fh:
            return int(fh.read().split()[0])
    except (OSError, ValueError, IndexError):
        return 32768


def addresses():
    """127.0.0.1, and the address the tests find with the same connect (nothing is sent)"""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("10.255.255.255", 1))
            return {"127.0.0.1", s.getsockname()[0]}
        except OSError:                 # no network but loopback
            return {"127.0.0.1"}


def is_free(port, on=None):
    for addr in on or addresses():
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            with socket.socket(socket.AF_INET, kind) as s:
                try:
                    s.bind((addr, port))
                except OSError:
                    return False
    return True


def free_port(count=1):
    top = low()
    if top < 12000:                     # a machine that gives out nearly every port: any that is free
        top = 61000
    on = addresses()
    for _ in range(1000):
        p = random.randrange(10000, top - count)
        if all(is_free(p + i, on) for i in range(count)):
            return p
    raise SystemExit("free_port: no free port found")


if __name__ == "__main__":
    print(free_port(int(sys.argv[1]) if len(sys.argv) > 1 else 1))
