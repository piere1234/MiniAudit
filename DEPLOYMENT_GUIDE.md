# Deployment Guide - Using This Tool on Any Machine

## Overview

This security vulnerability scanner is designed to be **completely portable** and work on any testing machine without modification. It automatically adapts to the host operating system and opens the PDF report using the system's default viewer.

## Supported Platforms

- **Windows** (7, 8, 10, 11)
- **Linux** (Ubuntu, Debian, Fedora, RHEL, CentOS, Arch, etc.)
- **macOS** (Intel and Apple Silicon)

## Quick Deployment Process

### Step 1: Transfer Files
Copy the entire project directory to the target machine via:
- USB drive
- Network share
- Git clone
- SCP/SFTP
- Cloud storage

### Step 2: Install Dependencies
On the target machine, open a terminal and run:

```bash
cd path/to/security_scanner
python setup.py
```

This automatically:
- Verifies Python 3.7+ is installed
- Installs reportlab for PDF generation
- Checks for Nmap installation

### Step 3: Run Scanner
```bash
python security_scanner.py
```

The scanner will:
1. Auto-detect the operating system
2. Offer to install Nmap if missing (with OS-specific method)
3. Perform security scan
4. Generate PDF, TXT, and JSON reports
5. **Automatically open the PDF in the default viewer**

## No Manual Configuration Required

The tool is designed to be **zero-configuration**:
- No hardcoded paths
- No OS-specific code in main script
- Automatic PDF viewer detection
- Cross-platform file operations

## PDF Report Auto-Opening Logic

The scanner intelligently opens PDFs based on the platform:

**Windows:**
- Uses `os.startfile()` 
- Opens in default PDF viewer (Edge, Adobe Reader, etc.)

**macOS:**
- Uses `open` command
- Opens in Preview or default PDF app

**Linux:**
- Tries `xdg-open` (standard)
- Falls back to common viewers: evince, okular, atril, mupdf
- Ultimate fallback: web browser

## Files Generated

All reports are saved in the working directory:
```
security_audit_report_2026-01-27_15-52-23.pdf   # Professional report
security_audit_report_2026-01-27_15-52-23.txt   # Detailed logs
security_audit_report_2026-01-27_15-52-23.json  # Machine-readable
nmap_vuln_scan_2026-01-27_15-52-23.txt         # Nmap output
[additional scan result files]
```

## Sharing Reports

### Internal Team Sharing
- PDF reports are self-contained and professional
- Include all citations and references
- Can be emailed or shared via collaboration tools

### Compliance/Audit Purposes
- PDF format suitable for documentation
- Includes methodology and sources
- References industry standards (NIST, OWASP, CIS, PCI DSS)

### Automated Processing
- JSON reports for integration with other tools
- Structured data for scripting
- Machine-readable format

## Troubleshooting Cross-Platform Issues

### Issue: PDF doesn't open automatically
**Solution**: The PDF is still generated successfully. Manually open:
```
security_audit_report_[timestamp].pdf
```

### Issue: "reportlab not installed" warning
**Solution**: Install dependencies:
```bash
pip install -r requirements.txt
```

### Issue: Nmap installation fails
**Solution**: Install Nmap manually for your platform:
- Windows: Download from https://nmap.org/download.html
- Linux: `sudo apt-get install nmap` or `sudo dnf install nmap`
- macOS: `brew install nmap`

### Issue: Permission denied for some scans
**Solution**: Run with elevated privileges:
- Windows: Right-click → "Run as Administrator"
- Linux/macOS: `sudo python security_scanner.py`

## Best Practices for Testing Teams

1. **Standardize Setup**: Have all team members run `setup.py` first
2. **Document Target Systems**: Use `--target` flag to specify hosts
3. **Archive Reports**: Save PDFs with descriptive names for tracking
4. **Version Control**: Keep the tool in Git for easy updates
5. **Regular Updates**: Pull latest version for new security checks

## Example: Multi-Machine Deployment

Testing 5 different servers from one laptop:

```bash
# Scan server 1
python security_scanner.py --target 192.168.1.100

# Scan server 2
python security_scanner.py --target 192.168.1.101

# Scan server 3  
python security_scanner.py --target 192.168.1.102
```

Each scan generates separate reports with timestamps. PDFs open automatically after each scan completes.

## Enterprise Deployment

For scanning multiple systems in an enterprise environment:

1. Deploy tool to jump server/bastion host
2. Run `setup.py` once
3. Create scan script for multiple targets:

```bash
#!/bin/bash
for ip in 192.168.1.{100..110}; do
    python security_scanner.py --target $ip
done
```

4. Reports are generated for each target
5. Collect and review PDFs for compliance

## Requirements Summary

**Mandatory:**
- Python 3.7 or higher
- reportlab (auto-installed by setup.py)

**Recommended:**
- Nmap (auto-installed by scanner on first run)
- Administrator/root privileges (for complete scanning)

**Optional:**
- PDF viewer (uses system default)

## Support for Air-Gapped Systems

For systems without internet access:

1. Pre-install on a connected machine:
   ```bash
   pip download -r requirements.txt -d packages
   ```

2. Transfer entire directory (including `packages/`) to air-gapped system

3. Install dependencies offline:
   ```bash
   pip install --no-index --find-links=packages -r requirements.txt
   ```

4. Manually install Nmap from offline installer

## Conclusion

This tool is designed for **maximum portability**. Once you have Python installed, the scanner handles everything else:
- Dependency installation
- OS detection
- Tool installation
- Report generation
- Report viewing

Perfect for security consultants, penetration testers, and IT teams who need to assess multiple systems across different environments.
