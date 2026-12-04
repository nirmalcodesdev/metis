---
name: azure
description: "Microsoft Azure and Entra security testing covering RBAC, PIM, Conditional Access, service principals, managed identities, Storage SAS, Key Vault, and cross-plane privilege paths"
---

# Azure and Microsoft Entra Security

Azure spans two distinct control planes: **Microsoft Entra ID** (tenant identity: users, groups, app registrations, service principals, directory roles, Conditional Access) and **Azure Resource Manager (ARM)** (subscriptions, resources, Azure RBAC, managed identities, service data planes). Never equate an Entra directory role with an Azure resource role — a principal can be weak in one plane and privileged in the other, and the highest-yield paths cross between them.

Ladder per rung: identity boundary → metadata/imDS reachability from the app's context → IAM confusion (role chains, cross-plane bridges) → service-specific escalation.

## Rung 1 — Identity Boundary

Record before testing: tenant ID, cloud environment, management groups and in-scope subscriptions; current principal object ID and home tenant; direct and group-derived Entra roles; Azure role assignments with scope/inheritance/conditions/deny assignments; auth method, token audience, Conditional Access result, PIM activation state; test-vs-production and cross-tenant/B2B context.

```bash
az account show --output json                     # current context/tenant
az ad signed-in-user show --output json           # user principal (not valid for SPs/managed identities)
az role assignment list --all --include-inherited --output json
az role definition list --subscription <sub-id> --output json
```

For a service principal, resolve the current client explicitly from the credential context. Repeat the inventory per tenant and subscription; never infer identity from a display name.

### Azure RBAC review

An assignment joins principal + role definition + scope; inheritance runs management group → subscription → resource group → resource.

- Expand custom roles' `Actions`/`NotActions`/`DataActions`/`NotDataActions` — the role name is not a summary.
- Distinguish ARM control-plane from service data-plane permission: Contributor over a resource can still reach its data through code/config or a managed identity.
- Enumerate direct, group-derived, inherited, **eligible (PIM)**, and active assignments separately; inspect assignment conditions (ABAC), deny assignments, and cross-tenant principals.

### Credential-equivalent actions

| Surface | Action or state | Why it matters |
|---|---|---|
| Azure RBAC | `Microsoft.Authorization/roleAssignments/write` | grants new authority directly |
| Root scope | `Microsoft.Authorization/elevateAccess/action` | bridges Entra Global Administrator → User Access Administrator at `/`; persists after PIM deactivation until removed |
| Managed identity | host config write + `userAssignedIdentities/assign/action` | attaches a stronger identity to attacker-controlled code |
| App object | add secret/cert/federated credential or owner | application impersonation |
| Service principal | add credential/owner or modify federation | enterprise-app impersonation |
| Storage | `listKeys` / account-key disclosure | enables service/account SAS and broad account access |
| Storage | `generateUserDelegationKey` + data rights | user delegation SAS issuance |
| Key Vault | secret-value read, key sign/decrypt/wrap, or self-grant path | equivalent access without export |

## Rung 2 — Metadata / Managed-Identity Token Endpoints

Test from the app's execution context (SSRF, RCE, config read), not your sandbox:

| Context | Endpoint | Prereq |
|---|---|---|
| VM IMDS | `http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=<ARM/vault>` + header `Metadata: true` | header control; SSRF must send the header |
| App Service / Functions | `$IDENTITY_ENDPOINT` + `X-IDENTITY-HEADER` secret (both from environment) | file/env read + SSRF chain — the header secret is not guessable |
| Container Apps | `IDENTITY_ENDPOINT` + `IDENTITY_HEADER` env vars | same chain |
| AKS Workload Identity | projected service-account token exchange via `azclient`/OIDC federation | token file read |

Azure IMDS is closer to IMDSv1 (no PUT dance) but requires the `Metadata: true` header, which blocks trivial GET-only SSRF. App Service/Container Apps endpoints require the per-deployment `X-IDENTITY-HEADER` secret from the environment — a one-shot SSRF is not sufficient; chain environment read + request. Decisive negative: no `Metadata` header accepted, or endpoint unreachable from the tested context — path closed.

## Rung 3 — IAM Confusion and Cross-Plane Paths

High-value paths to model (each with exact principal, action, resource, scope, condition):

- Entra Global Administrator → `elevateAccess` → root-scope User Access Administrator → grant anything.
- `roleAssignments/write` at any scope → grant a stronger role.
- Workload control (VM, VMSS, App Service, Function, Container App, Automation runbook, deployment script, Logic App) → execute as that workload's identity and network context.
- Managed-identity attach/replace + host write → inherit downstream permissions.
- App/SP credential or federation write → impersonation. Application-object ownership and `Application.ReadWrite.*` are separate from service-principal ownership and `ServicePrincipal.ReadWrite.*`; admin consent is a third control plane.
- Credential-adjacent reads: deployment outputs, app settings, runbook variables, disks/snapshots/backups, diagnostic settings → recover secrets.
- Federated identity credentials (CI/CD OIDC on app registrations and user-assigned identities): audit issuer/subject/audience and repository/branch/environment claims for overbroad `subject` wildcards — same failure mode as AWS GitHub OIDC.

Check Azure Policy and deny assignments before declaring any theoretical path exploitable.

## Privileged Identity Management (PIM)

Terminology: **eligible** = must activate; **active** = usable without activation; **activated** = time-limited instance from eligibility.

Test:
- Permanent active assignments or eligibility where JIT is expected; activation without MFA/approval/justification/short duration.
- Approvers who can approve themselves; group-based eligibility where a lower-privileged principal can alter group ownership/membership (PIM for Groups).
- PIM on one privileged role but omitted from an equivalent custom role; Entra-role PIM while equivalent Azure resource roles remain permanently active.
- Standing service-principal/workload access — PIM eligibility is user-centric; SPs and managed identities keep standing or time-bounded active assignments.
- Sessions that survive past the window via cached tokens, delegated jobs, or downstream credentials.

Inventory schedules (follow `@odata.nextLink`; record the Graph permissions used — weak tokens silently under-enumerate):

```bash
az rest --method GET --url 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignmentScheduleInstances?$expand=principal,roleDefinition'
az rest --method GET --url "https://management.azure.com/subscriptions/<sub-id>/providers/Microsoft.Authorization/roleAssignmentScheduleInstances?api-version=2020-10-01&\$filter=atScope()"
```

Entra directory-role schedules need `RoleAssignmentSchedule.Read.Directory` (or equivalent); Azure resource-role PIM comes from ARM `Microsoft.Authorization` schedule resources — keep the two inventories separate.

## Conditional Access

- Inventory policy states (on/off/report-only) and coverage: users, groups, roles, apps, authentication contexts, workload identities; exclusions for break-glass/admins/service accounts/guests.
- CA applies to workload identities only in limited cases: directly targeted tenant-owned single-tenant SPs are controllable; managed identities, Microsoft-owned SPs, most third-party SaaS SPs, and multitenant registrations are not. Target the enterprise-application service principal, not the app registration, and verify at token issuance.
- Use sign-in logs' CA result to distinguish policy non-application from policy failure. Report-only is evidence of intent, not enforcement.

## Applications, Service Principals, Managed Identities

Inventory separately: app owners vs SP owners; delegated vs application permissions and admin consent; secrets/certs (expiry, stale, who can add); federated identity credentials; multitenant apps, publisher verification, consent grants, cross-tenant access settings; SP role assignments in both planes; CI connections reaching production.

**Managed identities:** system-assigned (tied to one resource) vs user-assigned (assignable to many). Enumerate attachments and downstream role assignments; check who can attach/detach, execute/deploy code in the host, or reach its token endpoint. Workload control is identity control. A secret's metadata proves age, not retrievability.

## Storage and SAS

SAS types: user delegation (Entra-secured, Blob/Data Lake only, ≤7-day delegation key), service (can bind to stored access policy), account (account-key derived). A SAS is a bearer credential — possession alone grants access with no visible role assignment.

Check: SAS permissions/start-expiry/protocol/IP scope; long-lived tokens in source, CI logs, tickets, browser history, public URLs; `listKeys` authority and rotation feasibility; public container/blob access and anonymous listing; network rules, private endpoints, trusted-service exceptions; who can mint user-delegation keys. Validate each token against its signed restrictions; a redacted/expired SAS in code is not current access.

## Key Vault

- Determine authorization model: `enableRbacAuthorization` (RBAC mode invalidates access-policy evaluation) vs legacy access policies (policy-write authority can self-grant).
- Who reads secrets/keys/certs, who changes access, who controls workloads with vault-reading identities.
- Public network access, firewall/private endpoints, soft delete, purge protection, logging, expiry/rotation.
- Key operations (sign/decrypt/wrap) ≠ key export ≠ secret-value read. Test backup/restore cross-subscription where in scope.

## Compute, Network, Data

- VM: Run Command, extensions, serial console, disks/snapshots, boot diagnostics.
- App Service/Functions: deployment slots, publishing credentials, SCM/Kudu, app settings, identity attachments.
- AKS: control-plane RBAC, workload identity federation, kubeconfig retrieval, node resource-group rights.
- Automation/Logic/Data Factory/deployment scripts/DevOps service connections.
- Networking reconfiguration (NSGs, peering, private endpoints, JIT) as an access path.
- SQL/Cosmos/Storage/Service Bus/Event Hubs data-plane authorization.

Ask per service: can a principal without direct data access reconfigure networking, identity, code, diagnostics, export, or deployment to gain equivalent capability?

## Testing Methodology

1. **Establish context** — tenant, subscription, principal, token audience, PIM state.
2. **Inventory both role planes** — Entra roles and Azure RBAC with groups, scope, inheritance, conditions, eligible/active state, custom definitions.
3. **Map identity objects** — apps, SPs, managed identities, owners, credentials, federation, consent.
4. **Review policy gates** — Conditional Access, PIM settings, Azure Policy, deny assignments, network restrictions.
5. **Metadata rung** — from app context, test VM IMDS / App Service / Container Apps token endpoints.
6. **Build effective-access paths** — principal → permission → resource change/identity → downstream privilege or data.
7. **Cross-check logs** — Entra sign-in/audit, PIM, Azure Activity, Defender/Sentinel where available.

## Validation

Per finding: tenant/subscription and exact object IDs; assignment source, role definition, scope, condition, PIM state; Conditional Access result; exact Azure/Graph action and target; effective permission or cross-plane path demonstrated; policy/deny/network/licensing prerequisites; remediation at the correct control plane.

## Common False Positives

- Role name looks privileged but custom `Actions`/`DataActions`, conditions, scope, or deny assignments block it.
- Contributor reported as role-grantor without `roleAssignments/write` or a workload/identity path.
- Eligible PIM assignment reported as standing access.
- CA policy exists but is report-only, excluded, or does not apply to the tested principal.
- App registration confused with its service principal in another tenant.
- Managed identity present but tester cannot control its host or obtain a token in context.
- Expired/revoked SAS or credential metadata reported as usable access.
- ARM access assumed to grant service data-plane access automatically.

## Tooling

- **Azure CLI + `az rest`** — primary for resource context and ARM/Graph queries; record API versions and permissions. Absence of results under a weak token is not proof objects don't exist.
- **Prowler** (conditional) — maintained Azure config checks; run with a dedicated read-only audit principal, pinned version, explicit subscription IDs; treat findings as configuration leads, not proven exploitability:
  ```
  python -m pip install 'prowler==<reviewed-version>'
  prowler azure --az-cli-auth --subscription-ids <sub-id>
  ```

## Web-to-Azure and Multi-Tenant OIDC Assessment

- **Tenant/federation discovery** — `/.well-known/openid-configuration` and realm discovery confirm tenant boundaries before authenticated testing.
- **Multi-tenant app claim validation** — for `/common` or `/organizations` sign-in, verify the backend strictly validates `tid`, `iss`, and verified-email domain ownership (`xms_edov`) rather than linking accounts on mutable `email`/`upn` claims from external tenants.
- **Federated identity credentials** — audit subject/branch/environment conditions on app registrations and user-assigned managed identities for overbroad wildcards.

## Summary

Azure security is an identity-and-scope graph across Entra and ARM. Test directory roles, Azure RBAC, PIM, Conditional Access, service principals, managed identities, delegated storage access, workload control, and service data planes as one system while preserving the distinction between each control plane.
