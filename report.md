---

## Executive Summary

Testing of ***REMOVED***'s external web attack surface identified **4 issues**, primarily
concerning **secrets embedded in client-side JavaScript** and **exposure of
development/staging assets**. No critical or high-severity issues were confirmed.

The most notable theme is that sensitive material — a live third-party API key and an
AES key used to protect user role/privilege data — is shipped inside publicly
downloadable JavaScript bundles, meaning the associated controls provide no real
protection. Additionally, source maps and an unconfigured dev host expose internal
implementation detail that lowers the cost of further attacks.
---
---
| # | Severity | Title | Endpoint |
|---|----------|-------|----------|
| 1 | Medium | Hardcoded live apilayer.net (numverify) API access_key in client JS | `GET https://estimator.***REMOVED***/main.js` |
| 2 | Medium | JavaScript source maps exposed on dev/staging apps | `GET /app/static/js/main.{hash}.js.map` |
| 3 | Medium | Hardcoded AES key in client JS (decrypts user role/privilege data) | `GET https://dms.***REMOVED***/app/static/js/main.3e3133d8.js` |
| 4 | Low | Default nginx welcome page on dev-sg-api-wrapper.***REMOVED*** | `GET /` |

---

## Finding 1 — Hardcoded live apilayer.net (numverify) API access_key in client JS

- **Severity:** Medium
- **CWE:** CWE-798 (Use of Hard-coded Credentials)
- **Endpoint:** `GET https://estimator.***REMOVED***/main.js`

### Description
The Angular SPA at `estimator.***REMOVED***` ships a hardcoded third-party API key in its
client-side JavaScript bundle (`main.js`). The `QuoteService.verifyPhone()` method builds
a request to apilayer.net (numverify phone validation) and embeds a static `access_key`:

```
this._apiService.composeUrlParams(['access_key','format','country_code','number'],
  ['4bf52d058f311e671bbd3e457b1f54a4','1','US', number])
```

The key `4bf52d058f311e671bbd3e457b1f54a4` is exposed to any anonymous visitor. It was
confirmed **LIVE** — a direct numverify call using the extracted key returned HTTP 200.

### Steps to Reproduce
1. Download `https://estimator.***REMOVED***/main.js`.
2. Search for `access_key` — find `4bf52d058f311e671bbd3e457b1f54a4`.
3. Call `http://apilayer.net/api/validate?access_key=4bf52d058f311e671bbd3e457b1f54a4&number=14158586273&country_code=US&format=1`.
4. Observe HTTP 200 with valid lookup data.

### Proof of Concept
```
GATE 1 - BASELINE (no key):
$ curl 'http://apilayer.net/api/validate?number=14158586273&country_code=US&format=1'
=> {"success":false,"error":{"code":101,"type":"missing_access_key"}}

GATE 2 - EXPLOIT (leaked key):
$ curl 'http://apilayer.net/api/validate?access_key=4bf52d058f311e671bbd3e457b1f54a4&number=14158586273&country_code=US&format=1'
=> HTTP 200 {"valid":true,"number":"14158586273","country_name":"United States of America",
   "location":"Novato","carrier":"AT&T Mobility LLC","line_type":"mobile"}

GATE 3 - DIFF:
Baseline (no key) => success:false / missing_access_key.
Exploit (leaked key) => HTTP 200 with full valid phone lookup — key is active & billed to ***REMOVED***
```

### Business Impact
The key is billed per request against ***REMOVED***'s numverify subscription. An attacker can
drain the paid quota (DoS / unexpected cost) and freely perform phone-number intelligence
lookups on ***REMOVED***'s account. Rotation requires a code redeploy.

### Recommendation
Do not embed third-party keys in client bundles. Proxy numverify calls through an ***REMOVED***
backend that holds the key server-side with rate limiting/auth. **Immediately rotate/revoke**
`4bf52d058f311e671bbd3e457b1f54a4`. Add secret scanning to CI.

---

## Finding 2 — JavaScript source maps exposed on dev/staging apps

- **Severity:** Medium
- **CWE:** CWE-540 (Inclusion of Sensitive Information in Source Code)
- **Endpoint:** `GET /app/static/js/main.{hash}.js.map`

### Description
SPA frontends served under `/app/` on multiple ***REMOVED*** dev/staging hosts publicly expose
their webpack source maps (`main.*.js.map`), reconstructing original un-minified source,
internal logic, developer comments, internal API endpoints, and potential secrets.

Affected hosts (all HTTP 200 with valid source map JSON):
`goals-dev`, `clm-dev`, `dms-dev`, `clm-staging`, `goals-staging` `.***REMOVED***`.

### Steps to Reproduce
1. `curl -sk https://goals-dev.***REMOVED***/app/` and extract main JS filename.
2. Append `.map`: `curl -sk https://goals-dev.***REMOVED***/app/static/js/main.d6b39558.js.map`.
3. Observe HTTP 200 returning valid webpack source map (v3 JSON).
4. Repeat for the other hosts.

### Proof of Concept
```
Gate 1 - Baseline: GET .../main.d6b39558.js => 200 (minified bundle)
Gate 2 - Exploit:  GET .../main.d6b39558.js.map => 200
  {"version":3,"file":"static/js/main.d6b39558.js","mappings":";mCAGAA,EAAOC,QAAUC,...
Gate 3 - Diff: .map returns 200 (full source map) instead of 404/403. Confirmed on:
  clm-dev, dms-dev, clm-staging, goals-staging.***REMOVED***
```

### Business Impact
Exposure of application source from dev/staging lets attackers understand internal logic,
discover hidden/internal API endpoints, and potentially harvest secrets — lowering the
effort for further exploitation.

### Recommendation
Disable source map generation for prod/staging builds (`GENERATE_SOURCEMAP=false`) or block
`*.map` at the CDN/proxy. If needed for debugging, restrict to VPN/internal IPs and ensure
no secrets are in client bundles.

---

## Finding 3 — Hardcoded AES key in client JS (decrypts user role/privilege data)

- **Severity:** Medium
- **CWE:** CWE-321 (Use of Hard-coded Cryptographic Key)
- **Endpoint:** `GET https://dms.***REMOVED***/app/static/js/main.3e3133d8.js`

### Description
The React apps for ***REMOVED*** document/contract management (`clm`, `dms`, and `clm-dev`,
`dms-dev`) contain a hardcoded AES symmetric key in client-side JS. In `src/API/users.ts`,
`getUserFromMail()`:

```
const userRes = await getUserRequest(`users/by-email?email=${emailId}`);
const encryptionKey = "3sNlQv7kp0JoGyW8zXtRi2c6mB";
const decryptedData = await decrypt(userRes?.response.encrypteddata, encryptionKey);
// decrypt() = crypto-js AES.decrypt(encryptedData, encryptionKey)
```

The backend returns the user record (id, name, role, mail, and privilege flags
`isAdmin/isClmAdmin/isDcoAdmin/isWarrantyAdmin/isTrapAdmin`) as an AES-encrypted blob, and
the browser decrypts it with this static key. Since the key is public, the encryption
provides no confidentiality and payloads can be forged.

### Steps to Reproduce
1. `GET https://dms.***REMOVED***/app/` → note bundle `main.3e3133d8.js`.
2. `GET` the JS and grep for `3sNlQv7kp0JoGyW8zXtRi2c6mB` — key present.
3. (Optional) `GET https://clm-dev.***REMOVED***/app/static/js/main.aa2b224d.js.map` → read `src/API/users.ts`.
4. With the key, AES-decrypt any captured `encrypteddata`, or encrypt forged role/admin data.

### Proof of Concept
```
GATE 1 - BASELINE (prod bundle ships key):
$ curl -s https://dms.***REMOVED***/app/static/js/main.3e3133d8.js | grep -o '3sNlQv7kp0JoGyW8zXtRi2c6mB'
3sNlQv7kp0JoGyW8zXtRi2c6mB   <-- present in PRODUCTION bundle

GATE 2 - EXPLOIT (source recovered from exposed clm-dev .map, src/API/users.ts):
  const encryptionKey = "3sNlQv7kp0JoGyW8zXtRi2c6mB";
  const decryptedData = await decrypt(userRes?.response.encrypteddata, encryptionKey);
  => Any holder of key + encrypteddata can AES.decrypt {isAdmin,isClmAdmin,...} and re-encrypt forged values.

GATE 3 - DIFF: A protected key would never appear in client code. Here it is retrievable via a
single unauthenticated GET (and in cleartext via the .map) — confidentiality/integrity control bypassed.
```

### Business Impact
The AES key protecting sensitive user role/privilege data (admin flags for CLM, DCO,
Warranty, TRAP modules) is public. An attacker can decrypt intercepted payloads to read
roles/PII and encrypt attacker-controlled payloads the client trusts — potentially spoofing
admin flags to unlock privileged UI/workflows on an internal enterprise system.

### Recommendation
Never encrypt server-to-client data with a client-embedded key. Rely on TLS for transit
confidentiality and enforce **all authorization server-side** (never trust client-decrypted
flags). Rotate this key and remove it from the codebase/bundles. If field-level encryption is
truly required, do it server-side with keys in a secrets manager. Disable prod source maps and
restrict dev/staging apps.

---

## Finding 4 — Default nginx welcome page on dev-sg-api-wrapper.***REMOVED***

- **Severity:** Low
- **CWE:** CWE-1188 (Insecure Default Initialization of Resource)
- **Endpoint:** `GET https://dev-sg-api-wrapper.***REMOVED***/`

### Description
`dev-sg-api-wrapper.***REMOVED***` (dev "SG API Wrapper", ALB `SG-Api-Wrapper-Dev-ALB`) responds
over HTTPS with the default nginx "Welcome to nginx!" page and discloses
`server: nginx/1.24.0 (Ubuntu)`. This indicates default/incomplete configuration and leaks the
exact server software and OS distribution.

### Steps to Reproduce
1. `curl -sk -D - https://dev-sg-api-wrapper.***REMOVED***/`.
2. Observe HTTP 200, "Welcome to nginx!" default page and `server: nginx/1.24.0 (Ubuntu)`.

### Proof of Concept
```
Gate 2 - Exploit: GET https://dev-sg-api-wrapper.***REMOVED***/
  HTTP/2 200; server: nginx/1.24.0 (Ubuntu); content-length: 615
  Body: "Welcome to nginx! ... Further configuration is required."
Gate 3 - Diff: /api, /v1, /health, /status, /swagger, /docs => 404, while / => default nginx page.
  Confirms host deployed but unconfigured for its intended API purpose; discloses version banner.
```

### Business Impact
Signals an unconfigured/abandoned dev service exposed to the internet and leaks server/OS
version info, assisting fingerprinting and version-specific targeting.

### Recommendation
Remove the default nginx site, suppress the version banner (`server_tokens off`), and either
properly configure the intended application or take the dev endpoint offline / behind VPN.

---

## Cross-Cutting Recommendations
1. **Purge secrets from client-side code** — the recurring root cause across Findings 1 & 3.
   Move all keys server-side; add CI secret scanning.
2. **Harden dev/staging exposure** — disable source maps, restrict dev/staging hosts behind
   VPN/allow-listing, and decommission unconfigured hosts (Findings 2 & 4).
3. **Enforce authorization server-side** — never trust client-decrypted role/privilege flags.
4. **Rotate exposed credentials immediately** — numverify key and the AES key.

---

*Report generated by Vexor. Scope limited to ***REMOVED*** and subdomains.*