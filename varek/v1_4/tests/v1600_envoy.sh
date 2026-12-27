#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# v1600_envoy.sh DIR image|PATH: the Envoy the v1.60 tests and the soak's run L
# use as Google's Agent Gateway. image: Envoy 1.40.0
# (envoyproxy/envoy:distroless-v1.40.0) taken with docker from its image, by
# its digest, into DIR/envoy (DOCKER=podman: with podman); PATH: that program. Prints the program's path.
set -u
D="${DOCKER:-docker}"
IMAGE=docker.io/envoyproxy/envoy@sha256:23b72ac1fa94908b2ca7ebf194cc6083cd0d4913210c7d7453e4b2008ca26c84
[ $# = 2 ] || { echo "usage: v1600_envoy.sh DIR image|PATH" >&2; exit 2; }
if [ "$2" != image ]; then
    [ -x "$2" ] || { echo "$2 is not a program" >&2; exit 1; }
    readlink -f "$2"; exit 0
fi
c="$("$D" create "$IMAGE")" || exit 1
"$D" cp "$c:/usr/local/bin/envoy" "$1/envoy" > /dev/null; r=$?
"$D" rm "$c" > /dev/null
[ "$r" = 0 ] && echo "$1/envoy"
exit "$r"
