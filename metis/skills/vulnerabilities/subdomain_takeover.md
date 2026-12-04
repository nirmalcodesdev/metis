---
name: subdomain-takeover
description: Subdomain takeover testing for dangling CNAMEs, orphaned NS delegations, and forgotten vendor bindings with trust impact
class: subdomain_takeover
tier: conditional
display_name: Subdomain Takeover (Dangling DNS, CNAME Claiming)
cwe:
- 350
keywords:
- subdomain takeover
- cname takeover
- dangling dns
- dangling cname
triggers:
- cname
- dangling dns
- dns record
- subdomain
- heroku
- github pages
- s3 bucket
- azure cdn
- cloudfront
- netlify
- fastly
closure: every in-scope DNS record resolves to a live, claimed service (no provider 404 or NX honor pages), or takeover is proven
---
# Subdomain Takeover (Dangling DNS, CNAME Claiming)

## When this applies

- A subdomain resolves via CNAME, ALIAS, or A record to a third-party host: hosting, object storage, serverless, CDN, docs, status page, form builder, marketing tool.
- A provider-branded error page appears on a hostname that still belongs to the target: "NoSuchBucket", "No such app", "There isn't a GitHub Pages site here".
- A child zone is delegated (`NS`) to nameservers under a domain you can register or that has lapsed.
- Certificate Transparency shows a certificate for the subdomain issued to a provider default host rather than the target.
- The parent domain sets `Domain=.example.com` cookies, or an OAuth client, CSP `script-src`, or CORS policy trusts `*.example.com`.
- Old marketing, status, support, or regional subdomains exist that nobody in engineering remembers owning.

## Mature-program reality

Blanket "dangling CNAME = critical" no longer survives triage. Most large providers added ownership verification after 2020, and most mature programs have cleaned the obvious records. What is left:

- **The provider list is short and specific.** As of the last community fingerprint refresh, S3 website buckets (`The specified bucket does not exist`), Elastic Beanstalk (`NXDOMAIN`), the broad Azure family (`cloudapp.net`, `azurewebsites.net`, `blob.core.windows.net`, `azureedge.net`, `trafficmanager.net`, `azurecontainer.io`), Pantheon, Surge, WordPress.com, and Cargo remain claimable in the right configuration. CloudFront (`ViewerCertificateException`) and Fastly are not; GitHub Pages, Heroku, Netlify, Shopify, Vercel, and Tumblr are edge cases that depend on how the record was created.
- **Azure is the most reliable large-target finding.** Creating an app or storage account with the victim's exact name is a self-service action, and the dangling CNAME then resolves to your resource. The `asuid` TXT record protects binding a *custom domain to your app*; it does not stop you from registering the *provider name* the CNAME points at.
- **Forgotten vendor CNAMEs are the real remaining surface.** Docs portals, status pages, webinar tools, form builders, and regional microsites are owned by marketing, not engineering, and are rarely in the decommission runbook.
- **NS delegation is rarer but decisive.** A child zone delegated to nameservers under an expired registrable domain gives full control of every name below it, including ones with live cookies and OAuth clients.
- **Claimability, not the error page, is the finding.** A provider 404 with TXT enforcement is a hygiene ticket. A provider 404 where you can create the resource is a takeover.

## Fingerprint first

1. **Resolve the full chain.** `dig +short CNAME sub.example.com`, then `dig +short A` and `AAAA` on the final target, plus `NS`, `MX`, and `TXT` on the subdomain itself. The CNAME target's suffix identifies the provider; the final answer tells you whether the provider still has a resource there.
2. **Fetch the provider endpoint with the victim's Host.** Request `https://<cname-target>/` with `Host: sub.example.com` and no SNI override, and read the status, body, and `Server`. The exact error string maps to a provider and a claimability class. A `404` with the provider's generic page is a lead; a `403` from a CDN edge is usually a dead end.

Then answer one question before any claim attempt: **can a third party still create a resource with that exact name?** Check the provider's current behaviour — the fingerprint corpus is community-maintained and drifts. If the provider now requires TXT ownership for that product, record it as informational and move on. If it does not, proceed.

## Test ladder

**Rung 1 — inventory and chain resolution.** Aggregate CT logs (`crt.sh`, Certspotter), passive DNS, and the org's own asset lists; resolve every RR type; collapse CNAME chains to the external endpoint. Oracle: a subdomain whose chain terminates at a provider that does not own it. Proves a candidate, nothing more.

**Rung 2 — provider fingerprint.** Match the error body, status, and `Server` header against the provider corpus. Oracle: a known unclaimed-resource string. Proves the resource is missing, not that it is claimable.

**Rung 3 — claimability test.** In your own provider account, create a resource with the exact name the CNAME requires — the S3 bucket named `sub.example.com`, the Azure app named `sub`, the Pages site with that custom domain. Oracle: the provider accepts the name. Proves the takeover. If the program forbids creating resources, stop at a documented, reproducible claim path and say so; do not claim it silently.

**Rung 4 — control proof.** Serve a unique marker over HTTPS at the victim subdomain — a random string in the title and a file at `/.well-known/takeover-proof.txt`. Oracle: the marker is retrievable at `https://sub.example.com/` with a valid certificate. Proves control, not just resolution.

**Rung 5 — trust impact.** This is what turns a takeover into a payout. Test each that applies:
- Cookies: does `document.cookie` on the taken-over host contain a session cookie scoped to `.example.com`? Set one from the parent if needed to prove the scope.
- OAuth: is `https://sub.example.com/*` an accepted `redirect_uri` for the parent's identity provider? Complete an authorization and observe the code arriving at your host.
- CSP: is `sub.example.com` in `script-src` or `connect-src` of the main app? If so, the takeover is script injection on the main origin's trust boundary.
- CORS: does the API return `Access-Control-Allow-Origin: https://sub.example.com` with credentials? Then the takeover reads authenticated API responses.
- Email: does `MX` for the subdomain point at a decommissioned provider? Receiving mail for the subdomain enables password reset and sender trust.

**Rung 6 — NS delegation.** `dig NS sub.example.com`; `whois` the nameserver domain. Oracle: the NS domain is expired or registrable. Proves full zone control. Registering an expired domain is a real-world action with cost and legal implications — confirm scope before doing it, and prefer to report the delegation as the finding with the expiry date.

**Rung 7 — dangling A to a released cloud IP.** Resolve the A record; check the ASN and whether the IP is a released elastic IP or an unassigned cloud address. Oracle: the address is now allocatable in the same cloud. Rare, slow, and often out of scope; note it and move on unless the program explicitly covers it.

## Verification discipline

- The control is the same hostname before the claim: provider error page, no marker. The probe is after: your marker, valid TLS. Both are required.
- A takeover without a trust impact is still a finding, but severity depends on it. State explicitly whether cookies, OAuth, CSP, CORS, or email are affected, and prove the one you claim.
- Do not claim a resource you cannot cleanly release. Use a dedicated account, name the resource identically only for the minimum time, and remove it after evidence capture.
- For NS delegation, the proof is the delegation plus the expiry date, not a registered domain. Registering is a separate, higher-risk action.
- Do not treat a wildcard DNS record as a finding: `*.example.com` resolving to a catch-all is a soft 404, not a takeover.
- Re-check claimability at report time. Provider policies change monthly; a report that was true last quarter may be closed as "no longer exploitable".

## Evidence to file

- The DNS chain before the claim: every CNAME hop, the final A/AAAA, and the TTL.
- The HTTP response before the claim: status, body excerpt with the provider error string, `Server`, and the TLS certificate subject.
- The claim action: provider, resource name, region, and the API call or console step (redact account identifiers).
- The HTTP response after the claim: your marker, the certificate, and the timestamp.
- The trust-impact proof: the cookie read, the OAuth code arrival, the CSP directive, the CORS header, or the received email.
- For NS: the delegation, the nameserver domain, and its expiry date.

## Dead ends

- A dangling CNAME to CloudFront, Fastly, or any provider that now enforces certificate or TXT ownership: not claimable, not a finding.
- Reporting the provider 404 without a claim path. Triagers see these weekly and close them.
- GitHub Pages, Heroku, Netlify, Vercel, and Shopify without checking the specific product's current binding flow: most now require a TXT or a verified custom domain.
- Wildcard DNS and catch-all vhosts: every name resolves, nothing is takeable.
- `NXDOMAIN` on a CNAME target as proof of takeover: it proves the target is gone, not that you can claim it.
- Staging or internal subdomains outside the program's scope: a real takeover on an out-of-scope host is not reportable.
- Taking over a host and serving phishing content "to prove impact": out of scope and harmful. A static marker is enough.

## Chain opportunities

- `subdomain_takeover` — proven control of a trusted host; chains into `account_takeover` via parent-domain cookies, into `oauth` code interception, and into `csp_bypass`.
- `cookie_scope_exposure` — the parent sets `Domain=.example.com`; chains into session theft from any taken-over host.
- `oauth_redirect_trust` — the host is an accepted redirect URI; chains into authorization-code theft and full ATO.
- `csp_script_trust` — the host is in `script-src`; chains into script injection on the main application origin.
- `mx_takeover` — mail for the subdomain is claimable; chains into password reset and sender-identity abuse.

Record the primitive with the hostname, the provider, and the trust relationship. "Dangling CNAME" alone is not a primitive the chain engine can use.
