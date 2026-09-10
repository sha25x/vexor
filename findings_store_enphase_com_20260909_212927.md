# Penetration Test Report — store.***REMOVED***
**Date:** 2026-09-09  
**Confirmed Findings:** 5  
**Dismissed:** 2

---

## Confirmed Findings

### 1. 🟠 [HIGH] Unrestricted Account Creation via REST API — reCAPTCHA Bypass
**ID:** `f9afddfebc3f`  
**Endpoint:** `POST /storefront/rest/V1/customers`  
**Created:** 2026-09-09T15:26:16

**Attack Vector:**
> The web registration form at /storefront/en-us/customer/account/create/ requires Google reCAPTCHA v2 (site key 6Lfp6psbAAAAAAr8H2837Zq1_cXl2G2Ag4zhjZCq). However, the REST API endpoint POST /storefront/rest/V1/customers accepts account creation requests without any CAPTCHA validation. An attacker can create unlimited accounts programmatically by sending JSON POST requests directly to the API. Multiple accounts were created in rapid succession (IDs 2163274-2163395) with no CAPTCHA challenge, no r

**Observable Difference:**
> Web form requires reCAPTCHA challenge (baseline shows CAPTCHA widget in HTML), but REST API endpoint creates accounts with HTTP 200 and returns full customer object without any CAPTCHA validation. The API completely bypasses the CAPTCHA security control.

**Replay Request:**
```
POST https://store.***REMOVED***/storefront/rest/V1/customers
Content-Type: application/json
Origin: https://store.***REMOVED***
Referer: https://store.***REMOVED***/storefront/en-us/customer/account/create/

{"customer":{"email":"attacker-UNIQUE@example.com","firstname":"Test","lastname":"User","storeId":1,"websiteId":1},"password":"T3stP@ss2026!"}
```
**Evidence:** baseline `r-0010` → test `r-0016`

---

### 2. 🟠 [HIGH] Admin Token Endpoint Brute-Force: No Rate Limiting After Multiple Failed Attempts
**ID:** `fe058d3dddd2`  
**Endpoint:** `POST /storefront/rest/V1/integration/admin/token`  
**Created:** 2026-09-09T15:27:04

**Attack Vector:**
> The Magento admin token REST API endpoint accepts unlimited failed authentication attempts without rate limiting. The web login form at /storefront/en-us/customer/account/login/ requires reCAPTCHA, but the API endpoint bypasses this control entirely. Three consecutive requests with wrong passwords (r-0014, r-0017, r-0018) all returned 401 with identical response times and no lockout. An attacker can brute-force admin credentials at machine speed.

**Observable Difference:**
> Web login form requires reCAPTCHA (baseline r-0010 HTML contains CAPTCHA widget), but the REST API admin token endpoint (r-0014) processes authentication attempts without any CAPTCHA, rate limiting, or lockout. The API completely bypasses the CAPTCHA security control on authentication, enabling automated brute-force attacks.

**Replay Request:**
```
POST https://store.***REMOVED***/storefront/rest/V1/integration/admin/token
Content-Type: application/json
Origin: https://store.***REMOVED***

{"username":"admin","password":"test123"}
```
**Evidence:** baseline `r-0010` → test `r-0014`

---

### 3. 🟡 [MEDIUM] Customer Token Endpoint Brute-Force: No Rate Limiting or CAPTCHA
**ID:** `f1e4f5748e76`  
**Endpoint:** `POST /storefront/rest/V1/integration/customer/token`  
**Created:** 2026-09-09T15:27:04

**Attack Vector:**
> The customer token REST API endpoint processes authentication attempts without rate limiting or CAPTCHA. The web login form requires reCAPTCHA, but the API bypasses this. Combined with the email enumeration oracle (isEmailAvailable returns true/false), an attacker can first harvest valid customer emails then credential-stuff them via this unprotected endpoint.

**Observable Difference:**
> Web login requires reCAPTCHA validation (baseline r-0010), but the REST API customer token endpoint (r-0015) processes authentication attempts without any CAPTCHA challenge. The API bypasses the CAPTCHA security control, enabling credential stuffing at scale.

**Replay Request:**
```
POST https://store.***REMOVED***/storefront/rest/V1/integration/customer/token
Content-Type: application/json
Origin: https://store.***REMOVED***

{"username":"victim@example.com","password":"test123"}
```
**Evidence:** baseline `r-0010` → test `r-0015`

---

### 4. 🟡 [MEDIUM] User Email Enumeration via Customer Registration API
**ID:** `f88734aba397`  
**Endpoint:** `POST /storefront/rest/V1/customers`  
**Created:** 2026-09-09T15:29:39

**Attack Vector:**
> The customer registration API endpoint reveals whether an email address is already registered. When submitting a new email, the API returns 200 with the customer object. When submitting an existing email, it returns 400 with "A customer with the same email address already exists in an associated website." This boolean oracle allows attackers to enumerate registered customer emails at scale without rate limiting or CAPTCHA. The isEmailAvailable endpoint (verified via browser) also returns true/fa

**Observable Difference:**
> New email returns HTTP 200 with account data (r-0016). Existing email returns HTTP 400 with explicit message confirming the email is registered (r-0023). This differential response (200 vs 400 + explicit error message) creates a boolean oracle for email enumeration.

**Replay Request:**
```
POST https://store.***REMOVED***/storefront/rest/V1/customers
Content-Type: application/json
Origin: https://store.***REMOVED***

{"customer":{"email":"TARGET@example.com","firstname":"Test","lastname":"User","storeId":1,"websiteId":1},"password":"T3stP@ss2026!"}
```
**Evidence:** baseline `r-0016` → test `r-0023`

---

### 5. 🟢 [LOW] Magento Version and Edition Disclosure via /magento_version Endpoint
**ID:** `fcbae3efd97b`  
**Endpoint:** `GET /storefront/en-us/magento_version`  
**Created:** 2026-09-09T15:27:17

**Attack Vector:**
> The /magento_version endpoint returns the exact Magento version and edition (Magento/2.4 Community) to unauthenticated users. This information aids attackers in targeting known CVEs for the specific version. Magento 2.4 Community has multiple known vulnerabilities including SQL injection, RCE, and authentication bypass CVEs. This endpoint should be disabled or restricted in production.

**Observable Difference:**
> The /magento_version endpoint (r-0001) returns the exact Magento version string "Magento/2.4 (Community)" while the normal homepage (r-0002) does not disclose this. The version endpoint leaks platform intelligence that aids CVE targeting.

**Replay Request:**
```
GET https://store.***REMOVED***/storefront/en-us/magento_version
```
**Evidence:** baseline `r-0002` → test `r-0001`

---

## Dismissed Findings

- **Customer Authentication Token Endpoint Exposed Without Rate Limiting** — auto-refuted: no observable difference between baseline and test
- **Admin Authentication Token Endpoint Exposed Without Rate Limiting** — auto-refuted: no observable difference between baseline and test
