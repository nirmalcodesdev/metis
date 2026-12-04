---
name: kubernetes
description: Kubernetes cluster security testing - RBAC, API exposure, container escapes, network policies, secrets, and supply chain
---

# Kubernetes Security Testing

Kubernetes pentest ladder: identity boundary (what does my token/kubeconfig allow) → workload-identity reachability (SA tokens, cloud metadata from pods) → RBAC confusion (subresource verbs, impersonation) → service-specific escalation (kubelet, etcd, ingress controllers). For SSRF-mediated cluster access, see the ssrf skill.

## Attack Surface

- API server (6443/443), kubelet (10250 authenticated; 10255 deprecated read-only), etcd (2379/2380 — all cluster state incl. secrets)
- Cloud metadata endpoints reachable from pods
- Container runtime sockets (containerd/CRI-O), service mesh sidecars, ingress controllers
- Management UIs: Dashboard, Rancher, ArgoCD

## Rung 1 — Identity Boundary

First question: **who am I and what can this credential do?**

Entry contexts and their grammars:
- **Mounted SA token** — `/var/run/secrets/kubernetes.io/serviceaccount/token` from a compromised pod (JWT bound to one SA, namespaced or cluster-scoped).
- **Kubeconfig client cert** — often found in CI configs, home dirs, cloud storage; cert CN/O = the identity.
- **OIDC/IRSA/WIF tokens** — EKS IRSA, GKE Workload Identity: cloud IAM mapped into K8s RBAC.
- **Anonymous** — enabled by default; unauthenticated requests become `system:anonymous`/`system:unauthenticated` with only explicitly bound permissions.

```bash
kubectl auth whoami                      # current identity
kubectl auth can-i --list                # full permission surface — always first
kubectl auth can-i create pods --as=system:serviceaccount:default:default
kubectl get clusterrolebindings,rolebindings -A -o json | \
  jq '.items[] | select(.subjects[]?.name == "system:anonymous" or .subjects[]?.kind == "Group" and .subjects[]?.name == "system:unauthenticated")'
```

**Decisive negative:** `kubectl auth can-i` says "no" and the token is namespace-bound with no escalation verbs — the pod is a dead end for cluster takeover; pivot to network or cloud rungs instead.

## Rung 2 — Workload Identity and Cloud Metadata

Second question: **from a compromised pod, what identities can I reach?**

- SA tokens in every pod by default (`automountServiceAccountToken: true`); tokens minted via the TokenRequest API on K8s ≥1.24 (no auto-created Secret objects).
- Cloud metadata from pods: AWS IMDS (GCP metadata requires `Metadata-Flavor: Google`; Azure requires `Metadata: true`) — see the aws/gcp/azure skills. EKS Pod Identity (`169.254.170.23`) and ECS (`169.254.170.2`) are separate endpoints.
- ServiceAccount annotations map pods to cloud IAM: `eks.amazonaws.com/role-arn`, `iam.gke.io/gcp-service-account`, `azure.workload.identity/client-id`. Check across namespaces that untrusted workloads cannot bind to a privileged cloud-identity SA.

**Decisive negative:** metadata endpoint unreachable from the pod (hop limit 1, network policy, `ECS_AWSVPC_BLOCK_IMDS=true`), and no SA annotation granting cloud roles — cloud pivot closed; note the reachable in-cluster surface instead.

## Rung 3 — RBAC Confusion

Third question: **which verbs/subresources and impersonation rights does my identity hold?**

Wildcard grants are obvious; the high-yield grants are subresource verbs:

| Grant | Escalation |
|---|---|
| `create` on `serviceaccounts/token` | mint tokens for any SA (1.24+ TokenRequest) |
| `create` pods (+ `automount`) | pod with any SA's token, incl. privileged/`hostPath` |
| `update`/`patch` on `pods/ephemeralcontainers` | inject a privileged ephemeral container into a running pod — no pod-create needed |
| `create`/`update` on `nodes/proxy` | reach kubelet APIs through the API server, bypassing node RBAC |
| `escalate`/`bind` | grant yourself any role the escalator/binder can reference |
| `impersonate` (+ headers sub/group) | act as any user/SA |
| `create`/`update` on `certificatesigningrequests/approval` | approve CSRs for client certs |
| `update` on namespaces (labels) | manipulate namespace labels used by NetworkPolicy/admission |

```bash
kubectl get clusterroles,roles -A -o json | jq -r '.items[] | select(.rules[]?.verbs | index("*")) | .metadata.name'
kubectl get secrets -A -o json | jq -r '.items[] | select(.type=="kubernetes.io/service-account-token") | .metadata.name'
```

Label manipulation: RBAC/NetworkPolicy selecting by label can be bypassed if you can set labels on your pod or namespace.

**Decisive negative:** `can-i` grants blocked by admission controllers (OPA/Kyverno/Gatekeeper) — the RBAC path exists on paper but is denied at write time; test with a dry-run before reporting.

## Rung 4 — Service-Specific Escalation

**API server / etcd / Dashboard:**
```bash
curl -sk https://<api>:6443/api/v1/namespaces          # 200 anon = permissive anonymous RBAC
etcdctl --endpoints=<host>:2379 get / --prefix --keys-only   # no client cert = total cluster state
```
Dashboard with skip-login or default token; `/metrics`, `/debug/pprof` leaking internal state.

**Kubelet (10250)** — accepts commands independently of the API server: anonymous `/runningpods/` or exec on any pod on the node. 10255 read-only still serves `/pods` in legacy clusters. Reachability of 10250 returning 401/403 = auth working, not a finding.

**Ingress-NGINX admission** — inventory validating-webhook reachability from the pod network and the controller's SA permissions. IngressNightmare (CVE-2025-1974) showed controller execution without a K8s account ([advisory](https://kubernetes.io/blog/2025/03/24/ingress-nginx-cve-2025-1974/)). Distinguish community ingress-nginx from other NGINX controllers and the Ingress API; check maintenance status and backports ([project notice](https://kubernetes.io/blog/2026/01/29/ingress-nginx-statement/)).

**Container escape** (needs in-pod execution):
```bash
cat /proc/1/status | grep -i cap        # capabilities; privileged: true or CAP_SYS_ADMIN
ls -la /var/run/docker.sock /run/containerd/containerd.sock   # mounted sockets = host takeover
ls /proc/*/cmdline                      # hostPID: true exposes host processes
```
`hostPID`, `hostNetwork`, privileged pods, writable `hostPath` to `/` or `/var/run`, and cgroup v1 `release_agent` (CAP_SYS_ADMIN + permissive AppArmor/seccomp) are the main escape primitives. Demonstrate host FS read or process visibility without destructive actions.

**Network policy gaps** — no NetworkPolicy = allow-all pod-to-pod; egress usually permits DNS (53), enabling tunneling; metadata reachability per Rung 2.
```bash
kubectl get networkpolicies -A
curl -s http://<other-pod>:<port>/      # lateral reach
```

**Secrets** — base64 in etcd (check encryption-at-rest config); env-var injection visible in `/proc/*/environ`; Helm release secrets (`sh.helm.release.v1.*` in kube-system) hold full chart values with credentials; ConfigMaps with connection strings.
```bash
kubectl get secrets -A -o json | jq '.items[].metadata.name'
kubectl get secret <name> -o json | jq '.data | map_values(@base64d)'
```

**Supply chain** — mutable `:latest` tags without digest pinning; unsigned images without admission policy; ESO/GitOps boundaries: namespace-scoped roles creating `ExternalSecret` resources referencing cluster-wide `SecretStore`s pull arbitrary cloud secrets into a local namespace.

**Admission bypass** — dry-run requests skip mutating webhooks; `failurePolicy: Ignore` silently skips validation when the webhook is down.

## Testing Methodology

1. **Rung 1** — `kubectl auth whoami` + `can-i --list`; classify token vs kubeconfig vs anonymous.
2. **Map the cluster** — namespaces, pods, services, nodes, labels.
3. **Rung 3** — subresource-verb sweep; anonymous bindings; impersonation test (`--as=`).
4. **Rung 2** — from any pod: SA token, annotations, cloud metadata.
5. **Probe APIs** — API server, kubelet 10250/10255, etcd, dashboard reachability.
6. **Inspect workloads** — securityContext, hostPID/hostNetwork, mounts, image tags.
7. **Extract secrets** — secrets, env, Helm values.
8. **Chain** — SA token + RBAC verb → privileged pod → node/cloud → cluster-admin.
9. **Benchmark** — `kube-bench` (CIS), `kubesec`, `trivy` for image CVEs.

## Validation

1. Cross-scope access proven (cross-namespace secret read, exec into another team's pod).
2. Escalation path from initial access to elevated identity, with each API call and result.
3. Extracted credential verified against its claimed access level.
4. Escape demonstrated non-destructively (host FS read / process visibility).
5. NetworkPolicy gap shown by successful cross-namespace or metadata connection.

## False Positives

- `can-i` grants blocked by admission controllers or OPA policies.
- Kubelet 10250 reachable but returning 401/403.
- NetworkPolicy absent where the CNI enforces default-deny (Calico GlobalNetworkPolicy).
- SA tokens mounted but admission prevents their abuse; tokens for SAs with no permissions.
- `:latest` images from a private registry with immutable tags.
- Webhook `failurePolicy: Ignore` claimed as bypassable while the webhook is always up — needs a down-webhook window to be real.

## Impact

- Cluster takeover from one RBAC binding or SA token.
- Cloud account compromise via pod→metadata (AWS keys, GCP tokens, Azure MSI).
- Lateral movement across namespaces; secret/PII exfiltration from etcd, ConfigMaps, volumes.
- Detection evasion via alert suppression or silent alertmanager/webhook abuse.

## Pro Tips

1. `kubectl auth can-i --list` defines your blast radius — run it before probing anything.
2. Mounted SA tokens are the first pivot from any compromised pod.
3. Test metadata reachability early — cloud credentials beat K8s escalation for speed.
4. `kube-system` controllers often hold cluster-admin-equivalent roles; check access there first.
5. DNS reveals service topology: `dig +short SRV *.*.svc.cluster.local`.
6. Helm release secrets in `kube-system` are a frequently-missed credential store.
7. Test impersonation (`--as=`) to enumerate what other SAs can do once you hold `impersonate`.

## Tooling

- **kubectl** — `auth whoami`/`auth can-i --list` for RBAC surface mapping; `--as` impersonation.
- **trivy / kube-bench** — image CVE scanning and CIS benchmark auditing.
- **jq** — RBAC/secret filtering as shown above.
- Sandbox note: `kubectl` may need installation (`sudo apt-get install kubectl` or the official static binary); all cluster interaction works over HTTPS from the sandbox when network reachability exists.

## Summary

Kubernetes failures chain: a single RBAC binding or missing network policy enables lateral movement → secret extraction → cloud credential access. Start from your auth context, enumerate what it can reach, and escalate methodically — test the chain, not isolated findings.
