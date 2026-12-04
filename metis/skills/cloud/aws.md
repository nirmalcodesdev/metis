---
name: aws
description: AWS cloud security testing covering IAM misconfigurations, S3 exposure, metadata abuse, and privilege escalation paths
---

# AWS Cloud Security

AWS pentest ladder: identity boundary → metadata reachability from the app's context → IAM confusion → service-specific escalation. Every rung has a fingerprint question and a decisive negative. For SSRF-mediated metadata access, combine with the ssrf skill.

## Rung 1 — Identity Boundary

First question: **who am I and what can this credential do?**

```bash
aws sts get-caller-identity          # principal ARN, account, session tags
aws sts get-access-key-info --access-key-id <AKIA...>   # map a found key to its principal
aws iam get-account-authorization-details 2>/dev/null > auth.json   # full IAM snapshot if permitted
```

The caller ARN tells you the credential class — each has a different escalation grammar:
- **IAM user key** (`arn:aws:iam::acct:user/...`) → inline/managed policy paths, `iam:*` self-grants.
- **Assumed role** (`arn:aws:sts::acct:assumed-role/...`) → the role's trust policy and boundaries matter more than identity policies.
- **Federated/SSO** → SCPs, permission sets, and session policies cap you.
- **Instance/task role** → jump to Rung 2; the role was assigned by deployment, often overbroad.

Enumerate effective permissions without guessing:
```bash
aws iam list-attached-user-policies --user-name <name>
aws iam simulate-principal-policy --policy-source-arn <arn> \
  --action-names iam:CreateAccessKey s3:PutObject sts:AssumeRole --resource-arns "*"
```
When you cannot read your own policy (no `iam:*`), brute-force callable APIs with `enumerate-iam` or CloudFox instead of simulating.

Effective permission = identity policies ∩ permission boundaries + SCPs + resource policies + session policies, and (since 2024-2025) **resource control policies (RCPs)** at the Organizations level, which can block access by external principals even where every identity-side policy allows. An identity-policy allow alone does not describe the effective permission ([AWS RCP docs](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html)).

**Decisive negative:** if `get-caller-identity` fails or the key is stale, the credential is dead — do not report policy findings from dry-run analysis. If simulation says `explicitDeny` via boundary/SCP, the path is blocked; report as candidate only.

## Rung 2 — Metadata Reachability

Second question: **from the app's execution context, can I reach a credential endpoint?** Test from the app's own context (SSRF, RCE, file read), not from your sandbox.

| Context | Endpoint | Prereq to exploit |
|---|---|---|
| EC2 IMDSv1 | `http://169.254.169.254/latest/meta-data/iam/security-credentials/` | `HttpTokens: optional` (v1 not disabled) |
| EC2 IMDSv2 | `PUT /latest/api/token` then GET with `X-aws-ec2-metadata-token` | SSRF must issue PUT + custom header; hop limit must permit the source |
| ECS task role | `http://169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` | path from `/proc/self/environ` — file-read + SSRF chain |
| EKS Pod Identity | `http://169.254.170.23/v1/credentials` with `Authorization: <projected SA token>` | header control + token contents |
| EKS IRSA | projected serviceaccount token file → `sts:AssumeRoleWithWebIdentity` | read the token file, exchange at STS |

IMDSv2 is now default on new instances (account-level defaults set `HttpTokens: required`, hop limit 2 for container hosts). IMDSv2 defeats most SSRF because the token request is a PUT, rejects callers sending `X-Forwarded-For`, and the response TTL caps at the hop limit. **Where it still breaks:** SSRF primitives that control method and headers (workflow HTTP-request steps, full-featured HTTP clients); containers at hop limit 2 inheriting the node role; open reverse proxies; SDK v1 fallback on legacy instances. IPv6 endpoint `fd00:ec2::254` is frequently forgotten in deny rules.

```bash
# IMDSv2 from a shell or a PUT-capable SSRF:
TOKEN=$(curl -s -X PUT 'http://169.254.169.254/latest/api/token' -H 'X-aws-ec2-metadata-token-ttl-seconds: 300')
curl -s -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/iam/security-credentials/
curl -s -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/user-data   # deploy scripts leak secrets
```

**Decisive negative:** no response to the v1 GET on an `HttpTokens: required` instance, or PUT refused (GET-only SSRF) — metadata path closed; do not chain it.

## Rung 3 — IAM Confusion

Third question: **what roles/trust chains can this principal redirect through?** Enumerate trust policies, not just permission policies.

High-yield escalation pairs (verify each with `simulate-principal-policy` before attempting):

| Permission | Escalation |
|---|---|
| `iam:CreatePolicyVersion` / `iam:SetDefaultPolicyVersion` | self-attach admin / roll back to old permissive version |
| `iam:PassRole` + `lambda:CreateFunction`/`ec2:RunInstances` | execute code under privileged role |
| `iam:PassRole` + `codebuild:StartBuild` / `ssm:SendCommand` / `ssm:StartSession` | execution-plane pivots without IAM-write |
| `sts:AssumeRole` on roles trusting `*` or broad external accounts | same-account or cross-account pivot |
| `iam:UpdateAssumeRolePolicy` | rewrite a privileged role's trust to include you |
| `iam:AttachUserPolicy` / `PutUserPolicy` / `CreateAccessKey` on other users | direct self-grant |

Trust-policy confusion:
- Service roles assuming other roles without external-ID conditions → classic confused deputy (third-party integrations, CI OIDC).
- GitHub OIDC federation (`token.actions.githubusercontent.com`) with missing/overbroad `sub` conditions (`repo:org/*`, wildcard branches) → any fork can mint credentials. The `sub` condition is the gating check; its absence is the finding.
- Role chains (`A → B → C`) where you sit at A with `sts:AssumeRole` and B trusts A broadly.

**Decisive negative:** `AssumeRole` denied by SCP/RCP, trust policy scoped to specific external IDs or `sts:ExternalId` conditions you cannot satisfy, or permission boundary blocking the grant — path closed, note as candidate.

## Rung 4 — Service-Specific Escalation

**S3** — mostly fixed on mature targets (Block Public Access on by default for new buckets, 2023+). Where it still breaks:
- Buckets created before BPA defaults, or BPA explicitly disabled for CloudFront/Integrations.
- Resource policies granting `s3:GetObject` to specific third-party accounts/roles (mis-scoped sharing, not `Principal:"*"`).
- Confused-deputy uploads: bucket policies trusting a service without condition keys.
- Guessable object keys on private buckets (`backup/`, `.env`, `terraform.tfstate`) — test via authorized `GetObject` with your principal, not anonymous listing.

Two distinct anonymous checks — never conflate:
```bash
aws s3api head-bucket --bucket target --no-sign-request   # 403 = exists/private; 404 = absent
aws s3 ls s3://target --no-sign-request                    # success = public ListBucket (stronger finding)
```

**Cognito** — split User Pools from Identity Pools. User Pool: writable `custom:*` attributes, unverified-email linking, signup Actions granting group membership. Identity Pool: unauthenticated/authenticated roles exchange tokens for STS credentials — an over-permissive identity-pool role is a direct Rung-1 credential grant. Decisive check: actually exchange the identity-pool token for STS credentials and run `get-caller-identity`.

**Lambda/Cloud Run-likes** — env vars with secrets via `lambda:GetFunctionConfiguration`; overbroad execution roles; function URLs without auth; event-source mappings on attacker-influenced queues/buckets.

**Secrets/KMS** — Secrets Manager readable by unintended roles; SSM `GetParameter`/`GetParametersByPath` on `/`-prefixed paths; KMS key policies with broad cross-account grants (blocks decryption even where the secret read succeeds — test the decrypt).

**Snapshots/AMIs** — `aws ec2 describe-snapshots --restorable-by-user-names all`; shared AMIs with baked keys; RDS snapshot shares to specific accounts.

## Testing Methodology

1. **Discover credentials** — env vars, `~/.aws/credentials`, source/JS bundles, CI logs, metadata (Rung 2), `.env`.
2. **Rung 1** — `get-caller-identity`, classify credential, map effective permissions.
3. **Rung 2** — from the app's context only; enumerate every container/serverless credential endpoint.
4. **Rung 3** — trust-policy sweep for the roles you hold or can reach; OIDC `sub` conditions.
5. **Rung 4** — S3/Cognito/Lambda/Secrets checks within confirmed permissions.
6. **Stop at demonstration** — no persistence (new keys, backdoor roles) unless explicitly in scope.

## Validation

1. Redacted temporary-credential output showing principal and its effective scope per rung.
2. Each escalation: exact API calls, before/after `get-caller-identity` or policy simulation.
3. Metadata theft: show token scope, not full credentials; state the SSRF capability (method/header control) that made it possible.
4. Root cause: policy statement ARN, trust condition, or metadata option that permits the path.
5. Confirm the specific fix (condition key, `HttpTokens: required`, SCP/RCP) blocks this principal/action/resource triple.

## False Positives

- `head-bucket` 403 reported as data exposure (existence, not access).
- Policy-simulation escalation blocked by boundary/SCP/RCP at execution time.
- Metadata unreachable from the tested context, or IMDSv2 enforced with GET-only SSRF.
- Public static-asset bucket with no sensitive keys.
- Cognito `custom:*` attributes writable only via admin API are not user-controllable.

## Impact

- Mass exfiltration from S3/RDS/snapshots; full account compromise via IAM escalation.
- Cloud-account pivot from a single SSRF where IMDSv1 or hop-limit-2 containers persist.
- OIDC trust gaps convert any repo fork into production credentials.

## Pro Tips

1. `get-caller-identity` first, always — you cannot reason about permissions without knowing the principal.
2. 403 vs 404 on S3 answer different questions; record both.
3. Read trust policies before permission policies — most 2024-2025 escalations are trust confusion, not policy wildcards.
4. Check the instance profile role, not just user keys, when you have workload context.
5. Dangling S3 CNAMEs → subdomain takeover; pair with recon skills.

## Tooling

The sandbox has `awscli`/`python`/`pipx`/`go`. Prefer credential-light, install-once tools:

- **awscli** — primary; always start with `aws sts get-caller-identity`.
- **enumerate-iam** (andresriancho) — brute-force callable APIs when `iam:*` is denied:
  ```
  pip install -r requirements.txt && python enumerate-iam.py --access-key AKIA... --secret-key ...
  ```
- **cloudsplaining** — offline IAM risk analysis of `get-account-authorization-details` JSON:
  ```
  pipx install cloudsplaining && cloudsplaining scan --input-file auth.json
  ```
- **CloudFox** — fast post-compromise inventory: `cloudfox aws --profile <profile> all-checks`.
- **Pacu** — exploitation framework; `run iam__enum_permissions` then `run iam__privesc_scan` automates the escalation table.
