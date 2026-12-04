---
name: gcp
description: GCP cloud security testing covering IAM misconfigurations, public storage buckets, metadata abuse, and service account privilege escalation
---

# Google Cloud Platform (GCP)

GCP pentest ladder: identity boundary → metadata reachability from the app's context → IAM confusion (`actAs` chains, WIF) → service-specific escalation. For SSRF-mediated metadata access, combine with the ssrf skill.

## Rung 1 — Identity Boundary

First question: **who am I and what can this credential do?**

```bash
gcloud auth list                     # active accounts
gcloud config get-value project      # default project
gcloud projects get-iam-policy PROJECT_ID
gcloud iam service-accounts list
```

Credential classes have different grammars:
- **SA JSON key file** (`GOOGLE_APPLICATION_CREDENTIALS`) — full key, no expiry; the worst leak.
- **OAuth user token** (gcloud/app-default) — scoped by consent, refreshable.
- **Metadata-derived SA token** — jump to Rung 2; check its OAuth scopes.
- **Federated/WIF token** — bounded by the provider's attribute conditions.

Map effective permissions:
```bash
gcloud projects get-iam-policy PROJECT --flatten="bindings[].members" --filter="bindings.members:user:YOU"
gcloud iam roles list --project=PROJECT          # custom roles — name is not a summary
```
Policy evaluation: identity bindings + role definitions + IAM Conditions on bindings; org policies (`constraints/*`, incl. `iam.disableServiceAccountKeyCreation`) can block paths regardless of bindings.

**Decisive negative:** credential rejected or scoped to a single service (e.g. `devstorage.read_only` on one bucket from a VM's limited access scope) — note the scope, not a full breach.

## Rung 2 — Metadata Reachability

Second question: **from the app's execution context, can I reach the metadata server?** The GCP metadata server (`metadata.google.internal`, also 169.254.169.254) requires the `Metadata-Flavor: Google` header — a GET-only SSRF cannot extract tokens. Like Azure IMDS, the decisive question is whether the SSRF primitive controls headers.

```bash
curl -H "Metadata-Flavor: Google" \
  http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token
curl -H "Metadata-Flavor: Google" \
  http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/email
# Recursive attributes: startup scripts, GKE kube-env (often contain secrets)
curl -H "Metadata-Flavor: Google" \
  "http://metadata.google.internal/computeMetadata/v1/instance/attributes/?recursive=true"
# OIDC identity token for service-to-service auth (Cloud Run/Functions/IAP audiences)
curl -H "Metadata-Flavor: Google" \
  "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity?audience=<target>"
```

Check the token's scopes and the SA email: legacy projects may still run the default Compute SA (`PROJECT_NUMBER-compute@developer.gserviceaccount.com`) with Editor; modern projects default to limited API scopes. **Where it still breaks:** SSRF with header control, containers/pods sharing the node's metadata, recursive attribute reads (startup scripts, `kube-env`), and the identity endpoint minting audience tokens for internal services.

**Decisive negative:** request without `Metadata-Flavor: Google` returns 403 from an edge (GCE blocks foreign traffic), or the context has no header control — path closed.

## Rung 3 — IAM Confusion (`actAs` and token chains)

Third question: **which service accounts can this principal act as?** `iam.serviceAccounts.actAs` is GCP's PassRole equivalent — the single most valuable permission to hunt.

| Permission | Escalation |
|---|---|
| `iam.serviceAccounts.actAs` + `compute.instances.create` | VM running as privileged SA → metadata token |
| `iam.serviceAccounts.actAs` + `cloudfunctions.functions.create` / `run.services.create` | deploy code under privileged SA |
| `iam.serviceAccounts.actAs` + `cloudbuild.builds.create` | Cloud Build executes under its SA (often Editor) |
| `iam.serviceAccountKeys.create` | export a durable key for a higher-priv SA |
| `iam.serviceAccounts.getAccessToken` / `signBlob` / `signJwt` | token/signing primitives without key creation |
| `iam.serviceAccounts.setIamPolicy` (on SA) | grant yourself `TokenCreator` |
| `storage.buckets.update` + `setIamPolicy` | open a bucket or self-grant |
| `compute.instances.setMetadata` | modify VM startup scripts → code exec in instance context |

Impersonation chain: `roles/iam.serviceAccountTokenCreator` on a target SA → mint short-lived access/ID tokens without any key. Walk the graph: your principal → SAs it can actAs → those SAs' project/role bindings.

**Workload Identity Federation:** audit `iam.workloadIdentityPools` providers — external OIDC assertions (GitHub Actions, etc.) must enforce strict `attribute-condition` bindings on repository/organization/workflow refs. Missing conditions = any repo/branch mints SA tokens.

**Decisive negative:** `actAs` blocked by org policy (`constraints/iam.disableServiceAccountCreation`-adjacent controls), no target SAs with meaningful bindings reachable, or WIF conditions you cannot satisfy.

## Rung 4 — Service-Specific Escalation

**Cloud Storage** — public exposure is mostly fixed on mature targets (org policies blocking `allUsers` grants are common). Where it still breaks: legacy buckets predating UBLA, per-object ACLs on old prefixes, signed URLs with excessive TTL/prefix, resource policies sharing with third-party accounts. Two distinct anonymous checks:
```bash
curl -I https://storage.googleapis.com/target-bucket/        # 403 = exists/private; 404 = absent
curl https://storage.googleapis.com/target-bucket/           # anonymous listing = public List (stronger finding)
```
Avoid `gsutil` for anonymous checks — it uses ambient credentials and fabricates false public findings. Search listable buckets for `*.json` SA keys and `terraform.tfstate` (plain-text secrets, resource map).

**GKE** — pivot to the `kubernetes` skill. GCP-specific rungs: Workload Identity not enforced (pods inherit node SA), node SA with broad scopes, cluster admin via GCP IAM on the cluster's control-plane SA.

**Cloud Functions/Run** — `--allow-unauthenticated` invokers; env vars with API keys (`gcloud functions describe`); overprivileged runtime SA (Editor); event triggers on attacker-influenced Pub/Sub/GCS events.

**BigQuery/Cloud SQL** — public datasets (`allUsers` on dataset IAM), Cloud SQL public IP, exports to GCS buckets your principal can read.

**Secret Manager/KMS** — `secretmanager.versions.access` for unintended principals; KMS keys with `allAuthenticatedUsers` (secret read without decrypt permission is still blocked — test the decrypt).

## Testing Methodology

1. **Discover credentials** — SA keys in repos/CI/`.env`, metadata, SSRF, listable buckets.
2. **Rung 1** — classify credential, map bindings and org policies.
3. **Rung 2** — from app context only; token, scopes, recursive attributes, identity endpoint.
4. **Rung 3** — `actAs` graph walk, token-creator roles, WIF conditions.
5. **Rung 4** — GCS/BigQuery/Functions/Secrets within confirmed permissions.
6. **GKE pivot** — from GCP IAM into the cluster (pair with `kubernetes` skill).

## Validation

1. Unauthorized GCS read/list with bucket URL and object key, or BigQuery rows.
2. IAM escalation with exact binding (role/member) and resulting `get-iam-policy` delta.
3. Metadata token theft from compute context with redacted token and its scope listed.
4. Root cause: project ID, resource name, IAM binding or WIF condition.
5. Confirm the specific fix blocks this principal/permission/resource combination.

## False Positives

- Intentionally public static-asset bucket with no sensitive objects.
- Metadata server unreachable from tested context (no RCE/SSRF, no header control).
- SA token with a single-bucket read scope noted as a full breach — it is a scope note, not exposure.
- `403` on bucket HEAD = existence, not readable content.
- BigQuery dataset shared with `allAuthenticatedUsers` reported as public to the internet — it requires *any* Google account, still significant but narrower.

## Impact

- Mass exfiltration from GCS/BigQuery/Cloud SQL exports.
- Project/org compromise via SA key export or `actAs` chains.
- Lateral movement from GKE pod to cloud control plane.
- WIF condition gaps convert any external repo/branch into project credentials.

## Pro Tips

1. Check both `gsutil iam get` and anonymous `curl` — IAM and ACL layers differ.
2. The `Metadata-Flavor: Google` header requirement is the fingerprint question for every GCP SSRF.
3. Default compute SA email format: `PROJECT_NUMBER-compute@developer.gserviceaccount.com`.
4. Firebase-hosted apps sit on a GCP project — pivot from web config to project ID, then to the `firebase` skill.
5. Prefer token minting (`getAccessToken`, `signJwt`) over key creation — quieter and often equally powerful.

## Tooling

- **gcloud** — primary: `gcloud projects get-iam-policy`, `gcloud iam service-accounts list`, storage/Run/Functions enumeration, `gcloud auth print-access-token` for API calls.
- **Prowler** — `prowler gcp` for automated configuration/IAM posture auditing; treat findings as leads, verify exploitability per principal.

## Summary

GCP security turns on the `actAs` graph: enumerate from any credential or shell, map which service accounts your principal can act as or mint tokens for, and chase metadata reachability from the app's own context. Even read-only GCS access often reveals escalation artifacts (`tfstate`, SA keys).
