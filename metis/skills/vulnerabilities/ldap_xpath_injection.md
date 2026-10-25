---
name: ldap_xpath_injection
description: LDAP and XPath filter injection, authentication bypass, and blind boolean attribute extraction
---

# LDAP & XPath Injection

LDAP and XPath injections arise when user-controlled input is concatenated directly into directory search filters (`(&(uid=...)(userPassword=...))`) or XML document queries (`//users/user[username/text()='...']`) without escaping metacharacters.

## High-Probability Surfaces

- Enterprise login, SSO, Active Directory / OpenLDAP user lookup, and password reset forms
- Corporate directory search (`/api/directory/search`, `/employees`, `cn`, `mail`, `samAccountName`, `ou` parameters)
- Legacy SOAP/XML gateways and configuration query endpoints

## Systematic Verification Methodology

### 1. LDAP Filter Probing

Standard LDAP search filters have the structure `(&(attribute=value)(objectClass=person))`.

- **Syntax / Metacharacter Probe**:
  Compare responses for benign input vs filter metacharacters: `*`, `)(`, `\2a`, `\28`, `\29`, `\00`.
- **Boolean Differential Verification**:
  Use `verify_boolean_differential` with:
  - **True condition**: `valid_prefix*)(&(1=1` or `*)(uid=*))(|(uid=*` (preserves valid filter balance and matches records)
  - **False condition**: `valid_prefix*)(&(1=0` or `*)(!(uid=*` (valid syntax that evaluates to empty result set)
  - **Syntax error probe**: `valid_prefix*(()` (unbalanced parentheses; should differ from the true condition)
- **Blind Attribute Inference**:
  When a directory search only reveals match vs non-match, test character-by-character prefix matching on attributes (`(&(uid=admin)(description=a*))` vs `(&(uid=admin)(description=z*))`) and validate using `verify_boolean_differential`.

### 2. XPath 1.0 / 2.0 Filter Probing

XPath queries commonly locate nodes in XML backing stores (`//user[name/text()='$input' and password/text()='$pw']`).

- **Boolean Differential Verification**:
  Use `verify_boolean_differential` to compare:
  - **True condition**: `' or '1'='1` or `" or "1"="1`
  - **False condition**: `' and '1'='2` or `" and "1"="2`
- **Function / Structure Confirmation**:
  Confirm XPath evaluation rather than SQL by testing XPath-specific functions in boolean predicates:
  - True: `' and count(/*)>=1 and '1'='1` or `' and string-length(name(/*[1]))>0 and '1'='1`
  - False: `' and count(/*)<0 and '1'='1`

### 3. Autonomous Metis Tool Orchestration & Differential Normalization

In enterprise directory and XML query sinks, differential response evaluation and WAF handling are critical:

- **Semantic Noise Masking**: Enterprise directory search responses frequently include CSRF tokens or dynamic transaction IDs. Always run `normalize_dynamic_response` before differential comparison.
- **Deterministic 3-Way Differential**: Call `evaluate_boolean_differential(truthy_id=r_true_id, falsy_id=r_false_id, candidate_id=r_probe_id)` to prove that the LDAP/XPath filter evaluated injected boolean conditions.
- **Zonal Transmutation**: When edge firewalls inspect query strings or JSON bodies for LDAP parenthesis payloads `*)(&(`, use `repeat_request(request_id, modifications={"transmute_zone": "multipart"})`.
- **Blackboard Primitives**: Record discovered directory injection sinks via `record_primitive(primitive_type="ldap_injection", endpoint=path, details={...})` to enable chaining with credential extraction or authentication bypass.

## Remediation & Counterevidence Checks

- Check whether the application uses parameterized XPath variables (`XPathVariableResolver`) or RFC 4515 LDAP filter escaping (`ldap3.utils.conv.escape_filter_chars` / `ldap.filter.escape_filter_chars`).
- Always record the Caido `http_exchange_ids` from `verify_boolean_differential` when filing a finding.
