# Vexor Security Report

**Session:** Interactive Session
**Date:** 2026-09-05 19:05
**Tool:** Vexor v2.0.0

## Summary

- Credentials: 0
- Objects Discovered: 1
- Functions Discovered: 2
- Vulnerabilities: 2
- SAST Findings: 0

## Vulnerabilities

### [MEDIUM] Unauthenticated sensitive device & network info disclosure on ***REMOVED*** Envoy (GET /info.xml, /info, /home.json)

- **Endpoint:** GET /info.xml
- **CWE:** CWE-200

**Description:** The internet-exposed ***REMOVED*** Envoy solar gateway (https://82.151.47.130, OpenResty 1.17.8.1, firmware D8.3.5286) serves several endpoints without any authentication that disclose sensitive device identifiers and internal network topology, while other operational endpoints correctly enforce authentication (HTTP 401).

Endpoints reachable WITHOUT authentication (HTTP 200):
- GET /info.xml and GET /info — discloses device serial number (sn=122122000384), EUAID (euaid=4c8675), part number, and a complete firmware/package inventory with build IDs and versions.
- GET /home.json — discloses internal LAN IP (192.168.1.150), Ethernet MAC (00:1D:C0:77:5A:96), Wi-Fi MAC (B0:B1:13:7C:F2:C3), timezone/geo (Europe/Amsterdam), Enlighten cloud reporting status, and connected device counts.

The disclosed serial number + EUAID are the exact fields ***REMOVED*** uses to derive installer/owner access tokens for the local device API and are used to correlate a unit with the Enlighten cloud account. Combined with the exposed firmware version (D8.3.5286), an attacker can fingerprint the exact model/firmware to target known vulnerabilities, and gains internal network reconnaissance (LAN subnet, MAC vendor, host IP) useful for pivoting if any other access is obtained.

Note: This host also exposes an Apache 2.2.4 (Win32)/PHP 5.2.1 service on port 80 and MySQL 5.0.27 on 3306. The port-80 app returns a constant 'Unable to connect to server' and the ancient banner combination is consistent with a honeypot/decoy; those services were therefore NOT reported to avoid false positives. This finding concerns only the genuine Envoy device on 443.

**Recommendation:** 1. Do not expose the Envoy local web interface directly to the Internet; place it behind the LAN/firewall or a VPN. 2. Require authentication (***REMOVED*** installer/owner token) on /info, /info.xml, and /home.json, or strip sensitive fields (sn, euaid, MAC, internal IP) from unauthenticated responses. 3. Rotate/regenerate device tokens if the serial+EUAID may already be compromised. 4. Restrict management ports at the network edge and monitor for unauthorized access.

### [MEDIUM] End-of-life MySQL 5.0.27 database exposed directly to the internet (TCP 3306) with root reachable from any host

- **Endpoint:** tcp://82.151.47.130:3306
- **CWE:** CWE-1104

**Description:** The host 82.151.47.130 exposes a live MySQL database server directly to the public internet on TCP/3306. Active protocol interrogation confirms it is a GENUINE MySQL server (not merely a static banner / honeypot):

- The server returns a valid MySQL protocol v10 greeting packet advertising version `5.0.27-community-nt`.
- The connection Thread ID increments across successive connections (177664 -> 177667 -> 177669), proving a live, stateful server handling real sessions.
- Each handshake presents a fresh, random 20-byte authentication salt (real crypto challenge, not a canned response).
- The server performs genuine host-based access control: authentication attempts return `1045 Access denied for user 'root'@'122.168.70.235'`, echoing the client's real public source IP — a static decoy cannot do host-based ACL evaluation.
- The server exhibits connection throttling (intermittent error 2003) under concurrency, consistent with a real engine under load.

MySQL 5.0.27 dates from 2006 and the entire MySQL 5.0 line has been END-OF-LIFE / unsupported since ~2011-2012. It receives no security patches and is affected by many published CVEs. Exposing an unsupported database engine directly to the internet is a significant hardening failure and materially increases attack surface for any credential compromise, brute force, protocol-level exploit, or denial of service.

The `root` account is reachable from arbitrary source hosts (the server evaluates the supplied password for `root@%` rather than rejecting the host), indicating a `root@'%'` grant. This is a classic MySQL hardening anti-pattern.

Tested and NOT exploitable at this time: default/blank credentials (root, admin, mysql, test with common passwords all rejected), and the MySQL authentication-bypass CVE-2012-2122 (300 attempts, no bypass — patched or non-vulnerable build). Severity is therefore MEDIUM rather than HIGH: the exposure and EOL status are confirmed and real, but no direct authenticated compromise was achieved during testing.

Note: This overturns the earlier working assumption (recorded in the Envoy info-disclosure finding) that 3306 was a static honeypot/decoy — active probing shows it behaves as a real, live MySQL server.

**Recommendation:** 1. Do not expose MySQL to the public internet. Bind it to localhost/private interfaces (bind-address=127.0.0.1 or the internal subnet) and/or firewall TCP/3306 to trusted hosts only; require a VPN/bastion for administrative access.
2. Decommission/upgrade the end-of-life engine: MySQL 5.0 is unsupported. Migrate to a currently supported MySQL 8.x / MariaDB release that receives security updates.
3. Remove `root@'%'` grants. Restrict administrative accounts to `root@'localhost'`; use least-privilege application accounts scoped to specific source hosts.
4. Enforce strong, unique passwords and enable connection rate limiting / fail2ban for 3306.
5. Audit for any weak or reused credentials and rotate them.
