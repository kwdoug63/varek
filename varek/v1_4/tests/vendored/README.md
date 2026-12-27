# Files the tests use, kept here

Byte-for-byte copies of other projects' files. The tests used to download them
from raw.githubusercontent.com on every run, and failed whenever that server
did (HTTP 503). `SHA256SUMS` holds each file's digest;
`tests/test_varek_chart.py` checks them.

| Folder | From | Used by |
|---|---|---|
| `containerd/` | [containerd](https://github.com/containerd/containerd), tag v2.3.7: `containerd.service` (the same file in 2.2.10) | `tests/node_cluster.sh` |
| `kubernetes-json-schema/` | [yannh/kubernetes-json-schema](https://github.com/yannh/kubernetes-json-schema), `v1.31.0-standalone-strict`: the kinds the Helm chart renders | `tests/test_varek_chart.py` |

Both are under the Apache License 2.0, kept beside them. A chart that renders a
new built-in kind fails its test until that kind's schema is added here.
