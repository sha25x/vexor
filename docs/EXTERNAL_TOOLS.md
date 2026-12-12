# External Tools

Vexor works out of the box with zero external tools — it uses `vexor_http_request`
and `vexor_scan_endpoint` for most web testing. These optional tools add depth
for specialized engagements.

---

## Cross-platform (pip / go)

```bash
# Browser testing (SPAs, OAuth, DOM XSS)
pip install playwright
python -m playwright install chromium

# SQL injection and fuzzing
pip install sqlmap
pip install wfuzz

# TLS analysis
pip install sslyze

# JWT and auth testing
pip install jwt_tool

# Cloud security auditing
pip install awscli
pip install azure-cli
# GCP: https://cloud.google.com/sdk/docs/install
# kubectl: https://kubernetes.io/docs/tasks/tools/

# Web recon (requires Go)
go install github.com/ffuf/ffuf/v2@latest
go install github.com/OJ/gobuster/v3@latest
go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/owasp-amass/amass/v4/...@master
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest

# Secret scanning (requires Go)
go install github.com/trufflesecurity/trufflehog/v3@latest
go install github.com/gitleaks/gitleaks/v8@latest
```

---

## Linux

```bash
sudo apt install nmap
sudo apt install nikto
sudo apt install openssl            # usually pre-installed
sudo apt install sslscan
sudo apt install dnsutils           # dig, nslookup, host
git clone https://github.com/drwetter/testssl.sh.git ~/tools/testssl
```

---

## macOS

```bash
brew install nmap
brew install nikto
brew install openssl                # usually pre-installed
brew install sslscan
brew install bind                   # dig, nslookup, host
git clone https://github.com/drwetter/testssl.sh.git ~/tools/testssl
```

---

## Windows

```powershell
choco install nmap
choco install openssl
choco install sslscan
# nikto: choco install nikto (or run via WSL)
# dig: choco install bind-toolsonly (or use built-in nslookup)
# testssl.sh: requires Git Bash or WSL
```

---

## Active Directory and infrastructure

> **Linux / WSL required.** On Windows, use
> [WSL](https://learn.microsoft.com/windows/wsl/install) or Docker.

```bash
sudo apt install ldap-utils         # ldapsearch
sudo apt install smbclient
pip install bloodhound              # bloodhound-python
pip install crackmapexec
```
