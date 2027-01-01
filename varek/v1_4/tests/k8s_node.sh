# SPDX-License-Identifier: MIT
# k8s_node.sh: sourced by v1610_upgrade_kind.sh and v1610_scale.sh (v1.61):
# a command on the node, and the node image in the node's runtime, on a kind
# cluster or on this host's own (--host: node_cluster.sh's, in the matrix).
# As v1340_kind.sh does both for itself.
#   HOST=0|1  N=the kind node's container  OUT=the run's directory

on_node() { if [ "$HOST" = 1 ]; then sudo "$@"; else docker exec "$N" "$@"; fi; }

# the host's cluster answers; RT its runtime, CHART_RT the chart's word for it
# (the chart's `runtime`: where the node agent finds each container's bundle)
host_cluster() {
    for _ in $(seq 15); do kubectl get node > "$OUT/kubectl.log" 2>&1 && break; sleep 2; done
    kubectl get node > "$OUT/kubectl.log" 2>&1 || { cat "$OUT/kubectl.log"; echo "no cluster here (KUBECONFIG=${KUBECONFIG:-unset})" >&2; return 1; }
    RT="$(kubectl get node -o jsonpath='{.items[0].status.nodeInfo.containerRuntimeVersion}')"
    case "$RT" in
        cri-o://*) CHART_RT=cri-o ;;
        containerd://*) CHART_RT=containerd ;;
        *) echo "the runtime $RT is not one VAREK's chart knows" >&2; return 1 ;;
    esac
}

# IMAGE ARCHIVE: the image (docker save's archive) in the host's runtime;
# QUAL its full name (CRI-O looks a short one up nowhere)
host_load() {
    local img="$1" archive="$2" first="${1%%/*}"
    case "$img" in
        */*) case "$first" in *.*|*:*|localhost) QUAL="$img" ;; *) QUAL="docker.io/$img" ;; esac ;;
        *) QUAL="docker.io/library/$img" ;;
    esac
    # (the log is this user's file: only the command runs as root)
    # shellcheck disable=SC2024
    if [ "$CHART_RT" = cri-o ]; then
        if command -v skopeo > /dev/null; then
            sudo skopeo copy "docker-archive:$archive" "containers-storage:$QUAL" > "$OUT/load.log" 2>&1
        else
            sudo podman load -i "$archive" > "$OUT/load.log" 2>&1 && sudo podman tag "$img" "$QUAL" >> "$OUT/load.log" 2>&1
        fi
    else
        sudo ctr -n k8s.io images import "$archive" > "$OUT/load.log" 2>&1
    fi || { cat "$OUT/load.log"; echo "the image did not load into $RT" >&2; return 1; }
    # containerd's CRI plugin can miss an imported image for a moment
    for _ in $(seq 30); do sudo crictl inspecti "$QUAL" > /dev/null 2>&1 && return 0; sleep 1; done
    cat "$OUT/load.log"; echo "$QUAL is not in the node's runtime" >&2; return 1
}
