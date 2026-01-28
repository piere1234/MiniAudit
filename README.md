# Security Vulnerability Scanner

Scans systems for security holes. Works on Windows, Linux, and macOS.

## What It Does

- Port scanning
- CVE detection
- DoS vulnerability tests
- SSL/TLS config checks
- PDF, text, and JSON output

## Important

**Only scan systems you own or have permission to test.**

Unauthorized scanning is illegal.

## Requirements

- Python 3.7+
- Nmap (auto-installs if missing)
- Root/admin for full scans

## Setup

```bash
pip install -r requirements.txt
python security_scanner.py
```

Script auto-installs Nmap if needed.

## Usage

```bash
# Scan localhost
python security_scanner.py

# Scan specific target
python security_scanner.py --target 192.168.1.100

# Scan specific ports
python security_scanner.py --ports 80,443,8080
```

## Tests

1. Port scan
2. CVE detection (nmap NSE)
3. SYN flood tests
4. Service fingerprinting
5. SSL/TLS (ciphers, versions)
6. Web vulns (SQLi, XSS, CSRF)
7. Config checks

## Output

Generates 3 files:

1. **PDF** - Opens automatically
2. **TXT** - Scan logs
3. **JSON** - Raw data

Timestamped filenames.

## Severity Levels

- **CRITICAL** - Fix immediately
- **HIGH** - Fix urgently
- **MEDIUM** - Fix soon
- **LOW** - Minor issue
- **INFO** - Informational

## Findings

Each vuln includes:
- Description
- Severity level
- Fix instructions
- Source references

## Example Output

```
[1] TLSv1 detected
    Severity: HIGH
    Fix: Disable TLS 1.0/1.1, use TLS 1.2+

[2] Port 22 open - SYN flood vuln
    Severity: MEDIUM
    Fix: Enable SYN cookies, configure fail2ban
```

## Hardening Tips

1. Update packages regularly
2. TLS 1.2+ only
3. Use MFA
4. Configure firewall rules
5. Monitor logs
6. Run scans regularly

## Troubleshooting

**Nmap not found**: Script installs it, or grab from nmap.org

**Permission denied**: Run as root/admin

**Slow scan**: Use `--ports 80,443` for fewer ports

**Timeout**: Check network/firewall

## Resources

- OWASP: https://owasp.org/www-project-top-ten/
- CVE Database: https://cve.mitre.org/
- Nmap Docs: https://nmap.org/docs.html

## License

Authorized testing only.

## Disclaimer

Use at your own risk. Only test systems you own/control.
