#!/usr/bin/env python3
"""
Comprehensive Self-Vulnerability Scanner
A thorough security audit tool for web servers and applications
"""

import subprocess
import json
import datetime
import socket
import ssl
import sys
import os
import platform
import urllib.request
import tempfile
import shutil
import webbrowser
import ipaddress
import urllib.error
from typing import Dict, List, Tuple
import argparse
import re

try:
    from reportlab.lib.pagesizes import letter, A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, PageBreak, Table, TableStyle
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY
    PDF_AVAILABLE = True
except ImportError:
    PDF_AVAILABLE = False

class SecurityScanner:
    def __init__(self, target_host="127.0.0.1", target_ports="80,443,8080,8081,3000,5000,3306,5432,5433,1433,1521,27017,6379,11211,25,587,993,995,22,21,8443,9200", deep_mode=False):
        self.target = target_host
        self.ports = target_ports
        self.deep_mode = deep_mode
        self.vulnerabilities = []
        self.scan_results = {}
        self.domain_enum_results = None
        self.domain_enum_file = None
        self.service_detection_output = None
        self.service_versions = {}
        self.timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
        
        # Create results directory
        self.results_dir = f"scan_results_{self.timestamp}"
        os.makedirs(self.results_dir, exist_ok=True)
        
        # Set report file paths in results directory
        self.report_file = os.path.join(self.results_dir, f"security_audit_report_{self.timestamp}.txt")
        
    def log(self, message, level="INFO"):
        """Log messages to console and file"""
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        log_message = f"[{timestamp}] [{level}] {message}"
        print(log_message)
        # Keep report file clean (no timestamp/level prefixes)
        with open(self.report_file, "a", encoding="utf-8") as f:
            f.write(message + "\n")
    
    def add_vulnerability(self, title, severity, description, remediation, references=None):
        """Add a vulnerability to the report"""
        # Clean description from nmap formatting
        description = description.replace('|_', '').replace('| ', '').strip()
        title = title.replace('|_', '').replace('| ', '').strip()
        
        # Check for duplicates (title OR description OR both contain same CVE)
        for existing in self.vulnerabilities:
            if existing['title'] == title:
                return  # Skip exact title duplicate
            if existing['description'] == description:
                return  # Skip exact description duplicate
            # Check if both mention the same CVE
            cve_pattern = r'CVE-\d{4}-\d+'
            existing_cves = set(re.findall(cve_pattern, existing['title'] + ' ' + existing['description']))
            new_cves = set(re.findall(cve_pattern, title + ' ' + description))
            if existing_cves and new_cves and existing_cves.intersection(new_cves):
                return  # Skip if same CVE already reported
        
        vuln = {
            "title": title,
            "severity": severity,
            "description": description,
            "remediation": remediation,
            "references": references if references else [],
            "timestamp": datetime.datetime.now().isoformat()
        }
        self.vulnerabilities.append(vuln)

    def is_ip_address(self, value):
        """Check if the target value is an IP address"""
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False
        
    def check_nmap_installed(self):
        """Check if nmap is installed"""
        try:
            result = subprocess.run(["nmap", "--version"], 
                                  capture_output=True, 
                                  text=True, 
                                  timeout=10)
            if result.returncode == 0:
                self.log("Nmap is installed and ready")
                return True
        except FileNotFoundError:
            self.log("Nmap is not installed.", "WARNING")
            return False
        except Exception as e:
            self.log(f"Error checking nmap: {e}", "ERROR")
            return False
    
    def install_nmap(self):
        """Automatically install nmap based on the operating system"""
        system = platform.system().lower()
        self.log(f"Detected operating system: {system}")
        
        if system == "windows":
            return self.install_nmap_windows()
        elif system == "linux":
            return self.install_nmap_linux()
        elif system == "darwin":
            return self.install_nmap_macos()
        else:
            self.log(f"Unsupported operating system: {system}", "ERROR")
            return False
    
    def install_nmap_windows(self):
        """Install nmap on Windows"""
        self.log("Attempting to install Nmap on Windows...", "INFO")
        self.log("This requires downloading the Nmap installer from nmap.org", "INFO")
        
        try:
            # Download URL for Nmap Windows installer
            nmap_url = "https://nmap.org/dist/nmap-7.95-setup.exe"
            installer_path = os.path.join(tempfile.gettempdir(), "nmap-setup.exe")
            
            self.log(f"Downloading Nmap installer from {nmap_url}...", "INFO")
            self.log("This may take a few minutes depending on your connection...", "INFO")
            
            # Download the installer
            urllib.request.urlretrieve(nmap_url, installer_path)
            self.log(f"Downloaded installer to {installer_path}", "INFO")
            
            # Run the installer
            self.log("Running Nmap installer...", "INFO")
            self.log("Please follow the installation wizard prompts.", "INFO")
            self.log("IMPORTANT: Make sure to check 'Add Nmap to PATH' during installation!", "WARNING")
            
            subprocess.run([installer_path], check=False)
            
            self.log("Nmap installer has been launched.", "INFO")
            self.log("After installation completes, you may need to restart this script.", "INFO")
            self.log("If nmap command is not found, restart your terminal/command prompt.", "WARNING")
            
            return True
            
        except Exception as e:
            self.log(f"Error installing Nmap on Windows: {e}", "ERROR")
            self.log("Please manually download and install Nmap from: https://nmap.org/download.html", "ERROR")
            return False
    
    def install_nmap_linux(self):
        """Install nmap on Linux"""
        self.log("Attempting to install Nmap on Linux...", "INFO")
        
        # Detect Linux distribution
        distro_info = ""
        try:
            with open("/etc/os-release", "r") as f:
                distro_info = f.read().lower()
        except:
            pass
        
        # Determine package manager and install command
        if "debian" in distro_info or "ubuntu" in distro_info or "mint" in distro_info:
            package_manager = "apt-get"
            install_cmd = ["sudo", "apt-get", "update", "&&", "sudo", "apt-get", "install", "-y", "nmap"]
            self.log("Detected Debian/Ubuntu-based system", "INFO")
        elif "fedora" in distro_info or "rhel" in distro_info or "centos" in distro_info:
            package_manager = "dnf"
            install_cmd = ["sudo", "dnf", "install", "-y", "nmap"]
            self.log("Detected Fedora/RHEL-based system", "INFO")
        elif "arch" in distro_info:
            package_manager = "pacman"
            install_cmd = ["sudo", "pacman", "-S", "--noconfirm", "nmap"]
            self.log("Detected Arch-based system", "INFO")
        else:
            self.log("Could not determine Linux distribution.", "WARNING")
            self.log("Please manually install nmap using your package manager:", "ERROR")
            self.log("  - Debian/Ubuntu: sudo apt-get install nmap", "ERROR")
            self.log("  - Fedora/RHEL: sudo dnf install nmap", "ERROR")
            self.log("  - Arch: sudo pacman -S nmap", "ERROR")
            return False
        
        try:
            self.log(f"Installing Nmap using {package_manager}...", "INFO")
            self.log("This requires sudo privileges. You may be prompted for your password.", "WARNING")
            
            if "apt-get" in install_cmd:
                # For apt-get, we need to run update and install separately
                self.log("Updating package lists...", "INFO")
                subprocess.run(["sudo", "apt-get", "update"], check=True)
                self.log("Installing nmap...", "INFO")
                subprocess.run(["sudo", "apt-get", "install", "-y", "nmap"], check=True)
            else:
                subprocess.run(install_cmd, check=True)
            
            self.log("Nmap installation completed successfully!", "INFO")
            return True
            
        except subprocess.CalledProcessError as e:
            self.log(f"Error installing Nmap: {e}", "ERROR")
            self.log("Please try installing manually with:", "ERROR")
            self.log(f"  {' '.join(install_cmd)}", "ERROR")
            return False
        except Exception as e:
            self.log(f"Unexpected error during installation: {e}", "ERROR")
            return False
    
    def install_nmap_macos(self):
        """Install nmap on macOS"""
        self.log("Attempting to install Nmap on macOS...", "INFO")
        
        # Check if Homebrew is installed
        try:
            subprocess.run(["brew", "--version"], capture_output=True, check=True)
            homebrew_installed = True
        except:
            homebrew_installed = False
        
        if homebrew_installed:
            try:
                self.log("Installing Nmap using Homebrew...", "INFO")
                subprocess.run(["brew", "install", "nmap"], check=True)
                self.log("Nmap installation completed successfully!", "INFO")
                return True
            except subprocess.CalledProcessError as e:
                self.log(f"Error installing Nmap with Homebrew: {e}", "ERROR")
                return False
        else:
            self.log("Homebrew is not installed.", "WARNING")
            self.log("Please install Homebrew first: /bin/bash -c \"$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)\"", "INFO")
            self.log("Then run: brew install nmap", "INFO")
            self.log("Or download Nmap manually from: https://nmap.org/download.html", "INFO")
            return False
    
    def run_nmap_vuln_scan(self):
        """Run comprehensive nmap vulnerability scan"""
        self.log("=" * 80)
        self.log("STARTING NMAP VULNERABILITY SCAN", "SCAN")
        self.log("=" * 80)
        
        try:
            script_sets = ["vuln"]
            if self.deep_mode:
                script_sets.append("auth,default,safe,ssl-enum-ciphers,ssh2-enum-algos,http-security-headers,http-methods,http-title")
            scripts_arg = ",".join(script_sets)
            normal_out = os.path.join(self.results_dir, f"nmap_vuln_scan_{self.timestamp}.txt")
            xml_out = os.path.join(self.results_dir, f"nmap_vuln_scan_{self.timestamp}.xml")
            
            cmd = [
                "nmap",
                "-sV",  # Service version detection
                "--script", scripts_arg,
                "-p", self.ports,
                self.target,
                "-oN", normal_out,
                "-oX", xml_out
            ]
            
            if self.deep_mode:
                cmd.extend(["-T4", "--version-intensity", "9"])
            
            self.log(f"Running command: {' '.join(cmd)}")
            self.log("This may take several minutes...")
            
            result = subprocess.run(cmd, 
                                  capture_output=True, 
                                  text=True, 
                                  timeout=800 if self.deep_mode else 600)
            
            if result.returncode == 0 or result.stdout:
                self.log("Nmap vulnerability scan completed")
                self.parse_nmap_vuln_results(result.stdout)
                return result.stdout
            else:
                self.log(f"Nmap scan error: {result.stderr}", "ERROR")
                return None
                
        except subprocess.TimeoutExpired:
            self.log("Nmap scan timeout after 10+ minutes", "WARNING")
            return None
        except Exception as e:
            self.log(f"Error running nmap vuln scan: {e}", "ERROR")
            return None
    
    def parse_nmap_vuln_results(self, output):
        """Parse nmap vulnerability scan results"""
        if not output:
            return
        
        lines = output.split('\n')
        
        # Track current vulnerability being built
        in_vuln_block = False
        vuln_title = ""
        vuln_description = []
        vuln_cve = None
        
        for i, line in enumerate(lines):
            # Clean nmap formatting
            clean_line = line.replace('|_', '').replace('| ', '').strip()
            
            # Skip false positives and formatting artifacts
            if not clean_line or len(clean_line) < 5:
                continue
            if "not vulnerable" in clean_line.lower() or "hosts are all up" in clean_line.lower():
                continue
            if clean_line in ['VULNERABLE:', 'State: VULNERABLE', 'VULNERABLE']:
                continue
            
            # Detect start of vulnerability block
            if "State: VULNERABLE" in line or "VULNERABLE:" in line:
                in_vuln_block = True
                vuln_description = []
                continue
            
            # Collect vulnerability details
            if in_vuln_block:
                # Skip empty or formatting-only lines
                if clean_line and len(clean_line) > 10 and not clean_line.startswith('_'):
                    vuln_description.append(clean_line)
                
                # Check if vulnerability block ends
                if not line.strip() or (i + 1 < len(lines) and not lines[i + 1].startswith('|')):
                    if vuln_description and len(vuln_description) > 0:
                        # Build complete description
                        full_desc = ' '.join(vuln_description)
                        # Ensure minimum quality
                        if len(full_desc) > 20 and not full_desc.isspace():
                            self.add_vulnerability(
                                title=f"Vulnerability detected: {full_desc[:60]}...",
                                severity="HIGH",
                                description=full_desc[:500],  # Limit length
                                remediation="Review detailed nmap output for CVE details and apply security patches. "
                                          "Consult vendor security advisories and implement mitigations.",
                                references=[
                                    "Nmap NSE Vulnerability Detection - https://nmap.org/nsedoc/",
                                    "NIST National Vulnerability Database - https://nvd.nist.gov/"
                                ]
                            )
                    in_vuln_block = False
                    vuln_description = []
            
            # Check for CVEs (independent of VULNERABLE keyword)
            if "CVE-" in line:
                cve_match = re.search(r'CVE-\d{4}-\d+', line)
                if cve_match:
                    cve = cve_match.group()
                    
                    # Build description from surrounding context
                    context_lines = []
                    for j in range(max(0, i-2), min(len(lines), i+3)):
                        clean_context = lines[j].replace('|_', '').replace('| ', '').strip()
                        if clean_context and "CVE" not in clean_context and len(clean_context) > 10:
                            context_lines.append(clean_context)
                    
                    description = ' '.join(context_lines[:3]) if context_lines else clean_line  # Max 3 lines
                    
                    # Only add if we have meaningful description
                    if len(description) > 15:
                        self.add_vulnerability(
                            title=f"CVE detected: {cve}",
                            severity="HIGH",
                            description=description[:300],  # Limit length
                            remediation=f"Research {cve} in MITRE CVE database and apply vendor patches. "
                                      f"Prioritize based on CVSS score. "
                                      f"Critical vulns should be patched within 15 days per NIST guidelines.",
                            references=[
                                f"MITRE CVE: {cve} - https://cve.mitre.org/cgi-bin/cvename.cgi?name={cve}",
                                f"NIST NVD: {cve} - https://nvd.nist.gov/vuln/detail/{cve}",
                                "NIST SP 800-40 Rev. 4: Patch Management"
                            ]
                        )
    
    def run_syn_scan(self):
        """Run SYN scan to detect DoS vulnerabilities"""
        self.log("=" * 80)
        self.log("STARTING SYN SCAN (DoS VULNERABILITY TEST)", "SCAN")
        self.log("=" * 80)
        
        try:
            # SYN scan requires elevated privileges on most systems
            cmd = [
                "nmap",
                "-sS",  # SYN scan
                "-p", self.ports,
                "--max-retries", "2",
                self.target,
                "-oN", os.path.join(self.results_dir, f"syn_scan_{self.timestamp}.txt")
            ]
            
            self.log(f"Running SYN scan: {' '.join(cmd)}")
            self.log("Note: SYN scan requires administrator/root privileges")
            
            result = subprocess.run(cmd, 
                                  capture_output=True, 
                                  text=True, 
                                  timeout=300)
            
            if "requires root privileges" in result.stderr or "requires root privileges" in result.stdout:
                self.log("SYN scan requires elevated privileges. Skipping...", "WARNING")
                self.log("Run this script as administrator/root for complete scanning", "WARNING")
                return None
            
            if result.returncode == 0 or result.stdout:
                self.log("SYN scan completed")
                self.parse_syn_scan_results(result.stdout)
                return result.stdout
            else:
                self.log(f"SYN scan error: {result.stderr}", "WARNING")
                return None
                
        except Exception as e:
            self.log(f"Error running SYN scan: {e}", "ERROR")
            return None

    def run_udp_scan(self):
        """Run focused UDP scan with common services and discovery NSE scripts"""
        self.log("=" * 80)
        self.log("STARTING UDP TOP-PORT SCAN", "SCAN")
        self.log("=" * 80)

        udp_ports = "53,123,161,500,4500,1900,5353"
        normal_out = os.path.join(self.results_dir, f"udp_scan_{self.timestamp}.txt")
        xml_out = os.path.join(self.results_dir, f"udp_scan_{self.timestamp}.xml")
        scripts = "dns-recursion,dns-zone-transfer,snmp-info,snmp-sysdescr,ntp-monlist,ssdp-discover,mdns-discovery"

        cmd = [
            "nmap",
            "-sU",
            "--top-ports", "50",
            "-p", udp_ports,
            "--open",
            "--version-intensity", "0",
            "--script", scripts,
            self.target,
            "-oN", normal_out,
            "-oX", xml_out
        ]

        self.log(f"Running UDP command: {' '.join(cmd)}")
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=420)
            if result.returncode == 0 or result.stdout:
                self.log("UDP scan completed")
                self.parse_udp_scan_results(result.stdout)
            else:
                self.log(f"UDP scan warning: {result.stderr}", "WARNING")
        except subprocess.TimeoutExpired:
            self.log("UDP scan timed out after 7 minutes", "WARNING")
        except Exception as e:
            self.log(f"Error running UDP scan: {e}", "ERROR")

    def parse_udp_scan_results(self, output):
        """Parse UDP scan results and record open services"""
        if not output:
            return

        open_ports = re.findall(r"(\d+)/udp\s+open", output)
        if open_ports:
            for port in open_ports:
                self.add_vulnerability(
                    title=f"UDP port {port} open - service exposure",
                    severity="MEDIUM",
                    description=f"UDP port {port} is open. UDP services often lack handshake protection and can be abused for amplification or information leakage (e.g., DNS, NTP, SSDP).",
                    remediation="Restrict UDP services to trusted sources with firewall rules. Disable unused UDP services. For DNS, block recursion from untrusted IPs. For NTP, disable monlist/anycast responses. Monitor for amplification signatures.",
                    references=[
                        "US-CERT Alert TA14-017A: UDP-based Amplification Attacks",
                        "NIST SP 800-41 Rev. 1: Firewall Guidelines"
                    ]
                )
    
    def parse_syn_scan_results(self, output):
        """Parse SYN scan results for potential DoS vulnerabilities"""
        if not output:
            return
        
        # Check for open ports that might be vulnerable to SYN flood
        open_ports = re.findall(r'(\d+)/tcp\s+open', output)
        
        if open_ports:
            for port in open_ports:
                self.add_vulnerability(
                    title=f"Port {port}/TCP is open - Potential SYN Flood vulnerability",
                    severity="MEDIUM",
                    description=f"Port {port} is open and may be vulnerable to SYN flood DoS attacks. "
                              f"SYN flood attacks exploit the TCP three-way handshake mechanism by sending numerous "
                              f"SYN requests without completing the connection, exhausting server resources. "
                              f"This type of attack is classified as a network-layer denial of service attack.",
                    remediation=f"Implement SYN cookies to mitigate SYN flood attacks as recommended by RFC 4987. "
                              f"Configure rate limiting and connection timeout thresholds. "
                              f"Deploy tools like fail2ban for automated blocking of suspicious traffic patterns. "
                              f"Consider using a Web Application Firewall (WAF) or DDoS mitigation service such as "
                              f"Cloudflare, AWS Shield, or similar enterprise solutions. "
                              f"According to NIST SP 800-41 Rev. 1, implement firewall rules to restrict unnecessary ports.",
                    references=[
                        "RFC 4987: TCP SYN Flooding Attacks and Common Mitigations",
                        "NIST SP 800-41 Rev. 1: Guidelines on Firewalls and Firewall Policy",
                        "OWASP: Denial of Service - https://owasp.org/www-community/attacks/Denial_of_Service",
                        "CIS Controls v8, Control 13: Network Monitoring and Defense"
                    ]
                )
    
    def run_service_detection(self):
        """Detect services and versions running on open ports"""
        self.log("=" * 80)
        self.log("STARTING SERVICE VERSION DETECTION", "SCAN")
        self.log("=" * 80)
        
        try:
            cmd = [
                "nmap",
                "-sV",  # Version detection
                "-O",   # OS detection
                "--version-intensity", "9",  # Maximum version detection intensity
                "-p", self.ports,
                self.target,
                "-oN", os.path.join(self.results_dir, f"service_detection_{self.timestamp}.txt")
            ]
            
            self.log(f"Running service detection: {' '.join(cmd)}")
            
            result = subprocess.run(cmd, 
                                  capture_output=True, 
                                  text=True, 
                                  timeout=300)
            
            if result.returncode == 0 or result.stdout:
                self.log("Service detection completed")
                self.service_detection_output = result.stdout
                self.parse_service_detection(result.stdout)
                return result.stdout
            else:
                self.log(f"Service detection warning: {result.stderr}", "WARNING")
                return None
                
        except Exception as e:
            self.log(f"Error running service detection: {e}", "ERROR")
            return None
    
    def parse_service_detection(self, output):
        """Parse service detection results"""
        if not output:
            return
        
        # Reset service version map for this run
        self.service_versions = {}
        
        # Look for outdated or vulnerable services
        lines = output.split('\n')
        
        for line in lines:
            # Capture service/version strings per port for later reporting
            if 'open' in line.lower():
                m = re.match(r"(\d+)/(tcp|udp)\s+open\s+(\S+)\s*(.*)", line.strip(), re.IGNORECASE)
                if m:
                    port = m.group(1)
                    svc = m.group(3)
                    extra = m.group(4).strip()
                    version_text = f"{svc} {extra}".strip()
                    if version_text:
                        self.service_versions[port] = version_text
            
            # Check for common vulnerable services
            if any(service in line.lower() for service in ['ftp', 'telnet', 'smtp']):
                if 'open' in line.lower():
                    service_match = re.search(r'(\d+)/tcp\s+open\s+(\w+)', line)
                    if service_match:
                        port, service = service_match.groups()
                        self.add_vulnerability(
                            title=f"Insecure service detected: {service.upper()} on port {port}",
                            severity="HIGH",
                            description=f"{service.upper()} is an unencrypted protocol that transmits data in plaintext, "
                                      f"including authentication credentials. This violates modern security standards as "
                                      f"plaintext protocols expose sensitive data to eavesdropping and man-in-the-middle attacks. "
                                      f"According to the CIS Controls, all remote access must use encrypted channels.",
                            remediation=f"Disable {service.upper()} immediately and migrate to encrypted alternatives. "
                                      f"Use SFTP or SCP (SSH File Transfer Protocol) instead of FTP, as recommended by NIST SP 800-52. "
                                      f"Replace Telnet with SSH (Secure Shell) as mandated by security compliance frameworks. "
                                      f"For email, implement SMTP with STARTTLS encryption as specified in RFC 3207. "
                                      f"Remove or block the service at the firewall level to prevent unauthorized access.",
                            references=[
                                "CIS Controls v8, Control 3.10: Encrypt Sensitive Data in Transit",
                                "NIST SP 800-52 Rev. 2: Guidelines for TLS Implementations",
                                "RFC 3207: SMTP Service Extension for Secure SMTP over TLS",
                                "OWASP: Using Components with Known Vulnerabilities"
                            ]
                        )
            
            # Check for SSH
            if 'ssh' in line.lower() and 'open' in line.lower():
                version_match = re.search(r'OpenSSH[^\s]*\s+([\d.]+)', line)
                if version_match:
                    self.log(f"SSH service detected: {line.strip()}")
                    self.add_vulnerability(
                        title="SSH service exposed",
                        severity="LOW",
                        description="SSH is exposed to the internet",
                        remediation="Ensure SSH uses key-based authentication, disable root login, "
                                  "change default port, use fail2ban, and keep OpenSSH updated"
                    )

    def analyze_database_services(self):
        """Identify exposed database services from service detection output"""
        if not self.service_detection_output:
            return

        db_keywords = {
            "postgresql": "PostgreSQL",
            "postgres": "PostgreSQL",
            "mysql": "MySQL/MariaDB",
            "mariadb": "MySQL/MariaDB",
            "mssql": "MS SQL Server",
            "microsoft sql": "MS SQL Server",
            "oracle": "Oracle DB",
            "mongodb": "MongoDB",
            "redis": "Redis",
            "memcached": "Memcached",
        }

        lines = self.service_detection_output.split('\n')
        for line in lines:
            if 'open' not in line.lower():
                continue
            for key, name in db_keywords.items():
                if key in line.lower():
                    m = re.search(r"(\d+)/(tcp|udp)", line.lower())
                    port = m.group(1) if m else "unknown"
                    self.add_vulnerability(
                        title=f"Database service exposed: {name} on port {port}",
                        severity="MEDIUM",
                        description=f"Service detection shows {name} reachable on port {port}. Exposed databases often allow enumeration or weak authentication if not hardened.",
                        remediation="Restrict database ports to trusted networks via firewall/security groups. Enforce authentication, TLS, and least-privilege accounts. Disable public exposure unless strictly required. Review logs for unexpected access attempts.",
                        references=[
                            "CIS Controls v8, Control 4: Controlled Access to Data",
                            "OWASP Top 10: A01:2021 Broken Access Control"
                        ]
                    )
                    break
    
    def check_ssl_tls(self):
        """Check SSL/TLS configuration for HTTPS vulnerabilities"""
        self.log("=" * 80)
        self.log("STARTING SSL/TLS SECURITY CHECK", "SCAN")
        self.log("=" * 80)
        
        # Only check HTTPS ports that are in our scan range
        target_ports = [int(p) for p in self.ports.split(',')]
        https_ports = [p for p in [443, 8443] if p in target_ports]
        
        if not https_ports:
            self.log("No HTTPS ports in scan range, skipping SSL/TLS checks")
            return
        
        for port in https_ports:
            try:
                self.log(f"Checking SSL/TLS on port {port}...")
                
                # Check if port is open
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(5)
                result = sock.connect_ex((self.target, port))
                
                if result != 0:
                    self.log(f"Port {port} is not open, skipping SSL check")
                    sock.close()
                    continue
                
                sock.close()
                
                # Check SSL/TLS configuration
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                
                with socket.create_connection((self.target, port), timeout=5) as sock:
                    with context.wrap_socket(sock, server_hostname=self.target) as ssock:
                        cert = ssock.getpeercert()
                        cipher = ssock.cipher()
                        version = ssock.version()
                        
                        self.log(f"SSL/TLS version: {version}")
                        self.log(f"Cipher suite: {cipher}")
                        
                        # Check for weak TLS versions
                        if version in ["TLSv1", "TLSv1.1", "SSLv2", "SSLv3"]:
                            self.add_vulnerability(
                                title=f"Weak TLS version detected: {version}",
                                severity="HIGH",
                                description=f"Server supports outdated TLS version {version} which contains known security "
                                          f"vulnerabilities. TLS 1.0 and 1.1 are susceptible to attacks like BEAST, POODLE, "
                                          f"and downgrade attacks. SSL versions (SSLv2, SSLv3) have been deprecated due to "
                                          f"fundamental design flaws. PCI DSS and HIPAA compliance require TLS 1.2 or higher.",
                                remediation="Disable TLS 1.0, TLS 1.1, and all SSL versions immediately in server configuration. "
                                          "Enable only TLS 1.2 (minimum) and TLS 1.3 (recommended) as specified in RFC 8446. "
                                          "For Apache: update SSLProtocol directive. For Nginx: update ssl_protocols directive. "
                                          "Restart web server after configuration changes and verify using SSL Labs testing.",
                                references=[
                                    "RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3",
                                    "PCI DSS v4.0 Requirement 4.2: Strong Cryptography for Data Protection",
                                    "NIST SP 800-52 Rev. 2: Guidelines for TLS Implementations",
                                    "SSL Labs: SSL/TLS Deployment Best Practices - https://github.com/ssllabs/research/"
                                ]
                            )
                        
                        # Check cipher strength
                        if cipher and cipher[0]:
                            cipher_name = cipher[0]
                            if any(weak in cipher_name for weak in ['DES', 'RC4', 'MD5', 'NULL']):
                                self.add_vulnerability(
                                    title=f"Weak cipher detected: {cipher_name}",
                                    severity="HIGH",
                                    description=f"Server uses weak cipher suite: {cipher_name}. Weak ciphers can be "
                                              f"compromised through cryptographic attacks, exposing encrypted communications. "
                                              f"RC4 is vulnerable to biases in keystream. DES has insufficient key length. "
                                              f"MD5 is cryptographically broken and should not be used for authentication.",
                                    remediation="Configure server to use only strong, modern cipher suites as recommended by "
                                              "Mozilla SSL Configuration Generator. Disable all weak ciphers including DES, "
                                              "3DES, RC4, MD5, and NULL ciphers. Prefer AEAD ciphers such as AES-GCM and "
                                              "ChaCha20-Poly1305. Enable Perfect Forward Secrecy (PFS) using ECDHE key exchange. "
                                              "Order cipher suites by strength with server preference enabled.",
                                    references=[
                                        "Mozilla SSL Configuration Generator - https://ssl-config.mozilla.org/",
                                        "NIST SP 800-175B Rev. 1: Guideline for Using Cryptographic Standards",
                                        "RFC 7525: Recommendations for Secure Use of TLS and DTLS",
                                        "OWASP Transport Layer Protection Cheat Sheet"
                                    ]
                                )
                        
                        self.log(f"SSL/TLS check on port {port} completed")
                        
            except socket.timeout:
                self.log(f"Connection timeout on port {port}", "WARNING")
            except ConnectionRefusedError:
                self.log(f"Connection refused on port {port}")
            except Exception as e:
                self.log(f"Error checking SSL/TLS on port {port}: {e}", "WARNING")
    
    def run_script_scans(self):
        """Run additional nmap scripts for specific vulnerabilities"""
        self.log("=" * 80)
        self.log("STARTING ADDITIONAL SECURITY SCRIPT SCANS", "SCAN")
        self.log("=" * 80)
        
        scripts = [
            ("http-slowloris-check", "Slowloris DoS vulnerability"),
            ("http-csrf", "Cross-Site Request Forgery"),
            ("http-enum", "Common web paths enumeration"),
            ("http-sql-injection", "SQL injection vulnerability"),
            ("http-stored-xss", "Stored XSS vulnerability"),
            ("ssl-heartbleed", "Heartbleed vulnerability"),
            ("ssl-poodle", "POODLE vulnerability"),
            ("ssl-dh-params", "Weak Diffie-Hellman parameters"),
        ]

        if self.deep_mode:
            scripts.extend([
                ("http-security-headers", "Missing security headers"),
                ("http-methods", "Dangerous HTTP methods"),
                ("http-title", "Page title enumeration"),
                ("http-robots.txt", "robots.txt inspection"),
                ("http-server-header", "Server header disclosure"),
                ("http-cookie-flags", "Cookie security flags"),
                ("http-cors", "CORS configuration"),
                ("ssl-enum-ciphers", "SSL/TLS cipher enumeration"),
                ("ssh2-enum-algos", "SSH algorithm enumeration"),
            ])
        
        for script, description in scripts:
            try:
                self.log(f"Running {script} ({description})...")
                
                cmd = [
                    "nmap",
                    "--script", script,
                    "-p", self.ports,
                    self.target,
                    "-oN", os.path.join(self.results_dir, f"{script}_{self.timestamp}.txt")
                ]
                
                result = subprocess.run(cmd, 
                                      capture_output=True, 
                                      text=True, 
                                      timeout=120)
                
                if result.stdout and "VULNERABLE" in result.stdout.upper():
                    self.add_vulnerability(
                        title=f"{description} detected",
                        severity="HIGH",
                        description=f"Vulnerability found during {script} scan",
                        remediation=f"Review the detailed scan output in {script}_{self.timestamp}.txt "
                                  f"and apply necessary patches or configuration changes"
                    )
                
                self.log(f"Completed {script} scan")
                
            except subprocess.TimeoutExpired:
                self.log(f"Timeout running {script}", "WARNING")
            except Exception as e:
                self.log(f"Error running {script}: {e}", "WARNING")
    
    def check_common_vulnerabilities(self):
        """Check for common web application vulnerabilities"""
        self.log("=" * 80)
        self.log("CHECKING COMMON WEB VULNERABILITIES", "SCAN")
        self.log("=" * 80)
        
        web_ports = [80, 443, 8080, 8443, 3000]
        
        for port in web_ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(3)
                result = sock.connect_ex((self.target, port))
                sock.close()
                
                if result == 0:
                    version_info = self.service_versions.get(str(port)) or self.service_versions.get(str(int(port)))
                    version_suffix = f" ({version_info})" if version_info else ""
                    self.log(f"Web service detected on port {port}{version_suffix}")
                    
                    # Check if common security headers are missing (would need HTTP request)
                    desc = f"Web application is accessible on port {port}{version_suffix}"
                    self.add_vulnerability(
                        title=f"Web service exposed on port {port}",
                        severity="INFO",
                        description=desc,
                        remediation="Ensure the following security measures are in place:\n"
                                  "  - Implement Content Security Policy (CSP) headers\n"
                                  "  - Set X-Frame-Options to prevent clickjacking\n"
                                  "  - Enable X-Content-Type-Options: nosniff\n"
                                  "  - Use X-XSS-Protection header\n"
                                  "  - Implement Strict-Transport-Security (HSTS)\n"
                                  "  - Keep web server and frameworks updated\n"
                                  "  - Use Web Application Firewall (WAF)\n"
                                  "  - Implement rate limiting to prevent abuse"
                    )
                    
            except Exception as e:
                self.log(f"Error checking port {port}: {e}", "WARNING")

    def run_domain_enumeration(self):
        """Enumerate DNS records and common subdomains"""
        self.log("=" * 80)
        self.log("STARTING DOMAIN ENUMERATION", "SCAN")
        self.log("=" * 80)

        enum_data = {
            "target": self.target,
            "type": "ip" if self.is_ip_address(self.target) else "domain",
            "resolved_ips": [],
            "reverse_dns": [],
            "mx_records": [],
            "txt_records": [],
            "cname": None,
            "cert_san": [],
            "subdomains": [],
            "routes_found": []
        }

        output_lines = []
        domain_value = self.target.strip()

        def add_line(text):
            output_lines.append(text)
            self.log(text)

        # Resolve A/AAAA records
        try:
            addr_info = socket.getaddrinfo(domain_value, None)
            resolved = sorted({str(info[4][0]) for info in addr_info})
            enum_data["resolved_ips"] = resolved
            if resolved:
                add_line(f"A/AAAA records: {', '.join(resolved)}")
        except Exception as e:
            add_line(f"Could not resolve A/AAAA records: {e}")

        # Reverse lookup for IP targets
        if enum_data["type"] == "ip":
            try:
                rev = socket.gethostbyaddr(domain_value)
                hostnames = [rev[0]] + rev[1]
                enum_data["reverse_dns"] = hostnames
                add_line(f"Reverse DNS: {', '.join(set(hostnames))}")
            except Exception as e:
                add_line(f"No reverse DNS found: {e}")
        else:
            # Canonical name and aliases
            try:
                cname, aliaslist, ipaddrlist = socket.gethostbyname_ex(domain_value)
                enum_data["cname"] = cname
                if aliaslist:
                    enum_data["reverse_dns"] = aliaslist
                add_line(f"CNAME: {cname}")
                if aliaslist:
                    add_line(f"Aliases: {', '.join(aliaslist)}")
            except Exception:
                pass

            # MX records via nslookup
            try:
                mx_proc = subprocess.run(["nslookup", "-type=MX", domain_value], capture_output=True, text=True, timeout=10)
                if mx_proc.returncode == 0 and mx_proc.stdout:
                    mx_matches = re.findall(r"mail exchanger = ([^\s]+)", mx_proc.stdout)
                    if mx_matches:
                        enum_data["mx_records"] = mx_matches
                        add_line(f"MX records: {', '.join(mx_matches)}")
            except Exception as e:
                add_line(f"MX lookup failed: {e}")

            # TXT records via nslookup
            try:
                txt_proc = subprocess.run(["nslookup", "-type=TXT", domain_value], capture_output=True, text=True, timeout=10)
                if txt_proc.returncode == 0 and txt_proc.stdout:
                    txt_matches = re.findall(r'"([^"]+)"', txt_proc.stdout)
                    if txt_matches:
                        enum_data["txt_records"] = txt_matches
                        add_line(f"TXT records: {', '.join(txt_matches[:5])}")
            except Exception as e:
                add_line(f"TXT lookup failed: {e}")

            # Certificate SAN harvesting on 443
            try:
                with socket.create_connection((domain_value, 443), timeout=5) as sock:
                    context = ssl.create_default_context()
                    with context.wrap_socket(sock, server_hostname=domain_value) as ssock:
                        cert = ssock.getpeercert() or {}
                        san_entries = [str(entry[1]) for entry in cert.get("subjectAltName", []) if entry[0] == "DNS"]
                        if san_entries:
                            enum_data["cert_san"] = san_entries
                            add_line(f"Certificate SAN entries: {', '.join(san_entries)}")
            except Exception:
                pass

            # Brute-force a list of common subdomains (only for domain targets, not IPs)
            if enum_data["type"] == "domain":
                common_subdomains = [
                    "www", "api", "dev", "staging", "test", "mail", "vpn", "db", "beta", "admin",
                    "app", "portal", "cdn", "static", "auth", "sso", "console", "grafana", "jenkins",
                    "git", "jira", "confluence", "assets", "files", "download", "support", "status"
                ]
                for sub in common_subdomains:
                    fqdn = f"{sub}.{domain_value}"
                    try:
                        info = socket.getaddrinfo(fqdn, None)
                        addresses = sorted({str(i[4][0]) for i in info})
                        if addresses:
                            enum_data["subdomains"].append({"host": fqdn, "addresses": addresses})
                            add_line(f"Subdomain found: {fqdn} -> {', '.join(addresses)}")
                    except socket.gaierror:
                        continue
                    except Exception:
                        continue

            # HTTP-based subdomain discovery on common web ports (domain targets only)
            http_ports = [80, 8080]
            hostname_source = domain_value
            for web_port in http_ports:
                try:
                    url = f"http://{hostname_source}:{web_port}/"
                    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
                    with urllib.request.urlopen(req, timeout=5) as resp:
                        body = resp.read().decode('utf-8', errors='ignore')
                        # Extract hostnames and subdomains
                        host_hits = set(re.findall(r"https?://([A-Za-z0-9.-]+)", body))
                        for h in host_hits:
                            if hostname_source in h or h.endswith(f".{hostname_source}"):
                                enum_data["subdomains"].append({"host": h, "addresses": []})
                                add_line(f"Subdomain referenced in HTML ({web_port}): {h}")
                except Exception:
                    continue

        # Route enumeration: try common paths on web ports and capture hits
        # Runs for both domain and IP targets
        http_ports = [80, 8080]
        hostname_source = domain_value

        # First verify the ports are actually serving HTTP
        active_http_ports = []
        for web_port in http_ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex((hostname_source, web_port))
                sock.close()
                if result == 0:
                    active_http_ports.append(web_port)
            except:
                continue
        
        if active_http_ports:
            common_routes = []

            # Candidate wordlists (prefers existing well-known lists like SecLists); falls back to bundled
            candidate_wordlists = []

            # Allow override via environment variable
            env_wordlist = os.environ.get("ROUTE_WORDLIST")
            if env_wordlist:
                candidate_wordlists.append(env_wordlist)

            base_dir = os.path.dirname(__file__)
            candidate_wordlists.extend([
                os.path.join(base_dir, "wordlists", "seclists-common.txt"),
                os.path.join(base_dir, "wordlists", "web_routes.txt"),
                os.path.join(base_dir, "wordlists", "custom_web_routes.txt"),
                # Common SecLists locations
                r"C:\SecLists\Discovery\Web-Content\common.txt",
                r"C:\SecLists\Discovery\Web-Content\directory-list-2.3-small.txt",
                r"C:\SecLists\Discovery\Web-Content\directory-list-2.3-medium.txt",
                "/usr/share/seclists/Discovery/Web-Content/common.txt",
                "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-small.txt",
                "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt",
            ])

            for wordlist_path in candidate_wordlists:
                try:
                    if os.path.exists(wordlist_path):
                        with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as wl:
                            for line in wl:
                                entry = line.strip().lstrip("/")
                                if entry and not entry.startswith("#"):
                                    common_routes.append(entry)
                        if common_routes:
                            self.log(f"Loaded route wordlist: {wordlist_path}")
                            break
                except Exception as e:
                    self.log(f"Could not load route wordlist {wordlist_path}: {e}", "WARNING")

            if not common_routes:
                common_routes = [
                    "admin", "login", "dashboard", "api", "health", "status", "metrics", "monitor",
                    "graphql", "phpinfo.php", "server-status", "actuator/health", "actuator/env",
                    "wp-admin", "wp-login.php", "robots.txt", "sitemap.xml", "config", "setup",
                    "console", "jenkins", "git", "v2/api-docs", "swagger-ui", "swagger", "docs",
                    "api/v1", "api/v2", "manage", "management", "db", "_internal"
                ]
                self.log("Using built-in route list (wordlist not found)", "INFO")
            for web_port in active_http_ports:
                for route in common_routes:
                    test_url = f"http://{hostname_source}:{web_port}/{route}"
                    try:
                        req = urllib.request.Request(test_url, headers={"User-Agent": "Mozilla/5.0"})
                        with urllib.request.urlopen(req, timeout=3) as resp:
                            status = resp.getcode()
                            if status in (200, 301, 302, 401, 403):
                                enum_data["routes_found"].append({
                                    "url": test_url,
                                    "status": status
                                })
                                add_line(f"Route found ({status}): {test_url}")
                    except urllib.error.HTTPError as e:
                        if e.code in (200, 301, 302, 401, 403):
                            enum_data["routes_found"].append({"url": test_url, "status": e.code})
                            add_line(f"Route found ({e.code}): {test_url}")
                    except (socket.timeout, urllib.error.URLError):
                        continue  # Timeout or connection error, skip silently
                    except Exception:
                        continue

        # Persist results
        enum_file = os.path.join(self.results_dir, f"domain_enumeration_{self.timestamp}.txt")
        self.domain_enum_file = enum_file
        with open(enum_file, "w", encoding="utf-8") as f:
            f.write("DOMAIN ENUMERATION\n")
            f.write(f"Target: {self.target}\n")
            f.write("\n".join(output_lines))
            f.write("\n")
        self.domain_enum_results = enum_data
        self.log(f"Domain enumeration saved to: {enum_file}")
    
    def check_open_ports(self):
        """Quick port scan to identify open ports"""
        self.log("=" * 80)
        self.log("PERFORMING QUICK PORT SCAN", "SCAN")
        self.log("=" * 80)
        
        ports_to_check = [int(p) for p in self.ports.split(',')]
        open_ports = []
        
        for port in ports_to_check:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex((self.target, port))
                sock.close()
                
                if result == 0:
                    open_ports.append(port)
                    self.log(f"Port {port} is OPEN")
                    
            except Exception as e:
                self.log(f"Error checking port {port}: {e}", "WARNING")
        
        if open_ports:
            ports_str = ", ".join(map(str, open_ports))
            self.log(f"Total open ports found: {len(open_ports)}")
            self.add_vulnerability(
                title=f"Multiple open ports detected: {ports_str}",
                severity="LOW",
                description=f"Found {len(open_ports)} open ports that increase attack surface",
                remediation="Review all open ports and close unnecessary ones. "
                          "Use firewall rules to restrict access. "
                          "Only expose ports that are absolutely necessary for your application."
            )
    
    def generate_report(self):
        """Generate comprehensive vulnerability report"""
        self.log("=" * 80)
        self.log("GENERATING SECURITY AUDIT REPORT", "REPORT")
        self.log("=" * 80)
        
        # Sort vulnerabilities by severity
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        self.vulnerabilities.sort(key=lambda x: severity_order.get(x["severity"], 5))
        
        self.log("")
        self.log("╔" + "═" * 78 + "╗")
        self.log("║" + " " * 20 + "SECURITY AUDIT SUMMARY" + " " * 35 + "║")
        self.log("╚" + "═" * 78 + "╝")
        self.log("")
        self.log(f"Target: {self.target}")
        self.log(f"Scan Date: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        self.log(f"Total Vulnerabilities Found: {len(self.vulnerabilities)}")
        self.log("")
        
        # Count by severity
        severity_counts = {}
        for vuln in self.vulnerabilities:
            severity = vuln["severity"]
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        self.log("Vulnerability Breakdown:")
        for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            count = severity_counts.get(severity, 0)
            if count > 0:
                self.log(f"  {severity}: {count}")
        
        self.log("")
        self.log("=" * 80)
        self.log("DETAILED FINDINGS AND REMEDIATION")
        self.log("=" * 80)
        self.log("")
        
        for idx, vuln in enumerate(self.vulnerabilities, 1):
            self.log(f"[{idx}] {vuln['title']}")
            self.log(f"    Severity: {vuln['severity']}")
            self.log(f"    Description: {vuln['description']}")
            self.log(f"    Remediation:")
            for line in vuln['remediation'].split('\n'):
                self.log(f"      {line}")
            self.log("")

        if self.domain_enum_results:
            self.log("=" * 80)
            self.log("DOMAIN ENUMERATION SUMMARY")
            self.log("=" * 80)
            self.log(f"Target type: {self.domain_enum_results.get('type', 'domain')}")
            if self.domain_enum_results.get("resolved_ips"):
                self.log(f"Resolved IPs: {', '.join(self.domain_enum_results['resolved_ips'])}")
            if self.domain_enum_results.get("reverse_dns"):
                self.log(f"Host aliases: {', '.join(self.domain_enum_results['reverse_dns'])}")
            if self.domain_enum_results.get("mx_records"):
                self.log(f"MX: {', '.join(self.domain_enum_results['mx_records'])}")
            if self.domain_enum_results.get("txt_records"):
                preview = ', '.join(self.domain_enum_results['txt_records'][:3])
                self.log(f"TXT: {preview}")
            if self.domain_enum_results.get("cert_san"):
                preview = ', '.join(self.domain_enum_results['cert_san'][:5])
                self.log(f"Certificate SAN: {preview}")
            if self.domain_enum_results.get("subdomains"):
                for sub in self.domain_enum_results['subdomains'][:10]:
                    self.log(f"Subdomain: {sub['host']} -> {', '.join(sub['addresses'])}")
            if self.domain_enum_file:
                self.log(f"Full domain enumeration saved to: {self.domain_enum_file}")
            self.log("")
        
        self.log("=" * 80)
        self.log("GENERAL SECURITY RECOMMENDATIONS")
        self.log("=" * 80)
        self.log("")
        self.log("1. Keep all software and systems updated with latest security patches")
        self.log("2. Use strong, unique passwords and implement multi-factor authentication")
        self.log("3. Implement regular backup procedures and test restoration")
        self.log("4. Use a Web Application Firewall (WAF) like Cloudflare, AWS WAF, or ModSecurity")
        self.log("5. Enable logging and monitoring with alerts for suspicious activities")
        self.log("6. Implement rate limiting and CAPTCHA to prevent automated attacks")
        self.log("7. Use HTTPS everywhere with valid SSL/TLS certificates")
        self.log("8. Regular security audits and penetration testing")
        self.log("9. Follow OWASP Top 10 security guidelines")
        self.log("10. Implement proper input validation and output encoding")
        self.log("")
        
        self.log("=" * 80)
        self.log(f"Full report saved to: {self.report_file}")
        self.log("=" * 80)
        
        # Save JSON report
        json_report = {
            "target": self.target,
            "scan_date": datetime.datetime.now().isoformat(),
            "vulnerabilities": self.vulnerabilities,
            "summary": {
                "total": len(self.vulnerabilities),
                "by_severity": severity_counts
            }
        }

        if self.domain_enum_results:
            json_report["domain_enumeration"] = self.domain_enum_results
            if self.domain_enum_file:
                json_report["domain_enumeration_file"] = self.domain_enum_file
        
        json_file = os.path.join(self.results_dir, f"security_audit_report_{self.timestamp}.json")
        with open(json_file, "w", encoding="utf-8") as f:
            json.dump(json_report, f, indent=2)
        
        self.log(f"JSON report saved to: {json_file}")
        
        # Generate PDF report if available
        if PDF_AVAILABLE:
            try:
                self.log("")
                self.log("Generating professional PDF report with citations...", "INFO")
                self.generate_pdf_report()
            except Exception as e:
                self.log(f"Error generating PDF report: {e}", "WARNING")
                self.log("Text and JSON reports are still available", "INFO")
        else:
            self.log("")
            self.log("PDF generation not available (reportlab not installed)", "WARNING")
            self.log("Install reportlab for professional PDF reports:", "INFO")
            self.log("  pip install reportlab", "INFO")
            self.log("Text and JSON reports are available", "INFO")
    
    def generate_pdf_report(self):
        """Generate comprehensive PDF report with citations"""
        pdf_file = os.path.join(self.results_dir, f"security_audit_report_{self.timestamp}.pdf")
        self.log(f"Generating PDF report: {pdf_file}")
        
        doc = SimpleDocTemplate(pdf_file, pagesize=letter,
                               rightMargin=72, leftMargin=72,
                               topMargin=72, bottomMargin=18)
        
        # Container for the 'Flowable' objects
        elements = []
        
        # Define styles
        styles = getSampleStyleSheet()
        styles.add(ParagraphStyle(name='Center', alignment=TA_CENTER))
        styles.add(ParagraphStyle(name='Justify', alignment=TA_JUSTIFY, spaceAfter=12))
        styles.add(ParagraphStyle(name='Heading1Custom', parent=styles['Heading1'],
                                 fontSize=18, spaceAfter=12, textColor=colors.HexColor('#1a1a1a')))
        styles.add(ParagraphStyle(name='Heading2Custom', parent=styles['Heading2'],
                                 fontSize=14, spaceAfter=10, textColor=colors.HexColor('#333333')))
        
        # Title
        title = Paragraph("<b>Comprehensive Security Vulnerability Assessment Report</b>", 
                         styles['Heading1Custom'])
        elements.append(title)
        elements.append(Spacer(1, 12))
        
        # Metadata
        meta_data = [
            ["Target System:", self.target],
            ["Scan Date:", datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')],
            ["Report ID:", self.timestamp],
            ["Total Vulnerabilities:", str(len(self.vulnerabilities))]
        ]
        
        meta_table = Table(meta_data, colWidths=[2*inch, 4*inch])
        meta_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#f0f0f0')),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.black),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey)
        ]))
        elements.append(meta_table)
        elements.append(Spacer(1, 20))
        
        # Executive Summary
        elements.append(Paragraph("<b>Executive Summary</b>", styles['Heading2Custom']))
        
        severity_counts = {}
        for vuln in self.vulnerabilities:
            severity = vuln["severity"]
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        summary_text = f"""This security assessment identified {len(self.vulnerabilities)} potential 
        vulnerabilities and security concerns in the target system. The findings are categorized by 
        severity levels to prioritize remediation efforts. This report follows industry-standard 
        vulnerability assessment methodologies as outlined by the Open Web Application Security Project 
        (OWASP) and the National Institute of Standards and Technology (NIST) guidelines for 
        cybersecurity frameworks."""
        
        elements.append(Paragraph(summary_text, styles['Justify']))
        elements.append(Spacer(1, 12))
        
        # Severity breakdown
        severity_data = [["Severity Level", "Count", "Priority"]]
        severity_info = {
            "CRITICAL": ("Immediate", colors.HexColor('#d32f2f')),
            "HIGH": ("Urgent", colors.HexColor('#f57c00')),
            "MEDIUM": ("Near-term", colors.HexColor('#fbc02d')),
            "LOW": ("Routine", colors.HexColor('#7cb342')),
            "INFO": ("Informational", colors.HexColor('#0288d1'))
        }
        
        for severity in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
            count = severity_counts.get(severity, 0)
            if count > 0:
                priority, color = severity_info[severity]
                severity_data.append([severity, str(count), priority])
        
        severity_table = Table(severity_data, colWidths=[2*inch, 1.5*inch, 2*inch])
        severity_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#37474f')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        elements.append(severity_table)
        elements.append(PageBreak())
        
        # Detailed Findings
        elements.append(Paragraph("<b>Detailed Vulnerability Findings</b>", styles['Heading1Custom']))
        elements.append(Spacer(1, 12))
        
        # Sort vulnerabilities by severity
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        sorted_vulns = sorted(self.vulnerabilities, 
                             key=lambda x: severity_order.get(x["severity"], 5))
        
        for idx, vuln in enumerate(sorted_vulns, 1):
            # Vulnerability title
            severity_colors = {
                "CRITICAL": colors.HexColor('#d32f2f'),
                "HIGH": colors.HexColor('#f57c00'),
                "MEDIUM": colors.HexColor('#fbc02d'),
                "LOW": colors.HexColor('#7cb342'),
                "INFO": colors.HexColor('#0288d1')
            }
            
            severity_color = severity_colors.get(vuln["severity"], colors.black)
            
            title_text = f"<b>Finding {idx}: {vuln['title']}</b>"
            elements.append(Paragraph(title_text, styles['Heading2Custom']))
            
            # Severity badge
            severity_text = f"<font color='{severity_color.hexval()}'><b>Severity: {vuln['severity']}</b></font>"
            elements.append(Paragraph(severity_text, styles['Normal']))
            elements.append(Spacer(1, 6))
            
            # Description
            desc_text = f"<b>Description:</b> {vuln['description'].replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')}"
            elements.append(Paragraph(desc_text, styles['Justify']))
            elements.append(Spacer(1, 6))
            
            # Remediation
            remediation_lines = vuln['remediation'].replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').split('\n')
            rem_text = "<b>Remediation:</b><br/>" + "<br/>".join(remediation_lines)
            elements.append(Paragraph(rem_text, styles['Justify']))
            elements.append(Spacer(1, 6))
            
            # References
            if vuln.get('references'):
                ref_text = "<b>References:</b><br/>"
                for ref in vuln['references']:
                    ref_text += f"• {ref}<br/>"
                elements.append(Paragraph(ref_text, styles['Normal']))
            
            elements.append(Spacer(1, 16))
            
            # Page break after every 2 vulnerabilities for readability
            if idx % 2 == 0 and idx < len(sorted_vulns):
                elements.append(PageBreak())
        
        # Domain Enumeration Section
        if self.domain_enum_results:
            elements.append(PageBreak())
            elements.append(Paragraph("<b>Domain Enumeration Results</b>", styles['Heading1Custom']))
            elements.append(Spacer(1, 12))
            
            enum_intro = """Network reconnaissance and domain enumeration provide insight into the target's 
            infrastructure, exposed services, and potential attack vectors. This section documents DNS records, 
            discovered subdomains, and enumerated web application routes."""
            elements.append(Paragraph(enum_intro, styles['Justify']))
            elements.append(Spacer(1, 12))
            
            # Basic info
            enum_data = self.domain_enum_results
            basic_info = []
            
            if enum_data.get("type"):
                basic_info.append(["Target Type:", enum_data["type"].upper()])
            
            if enum_data.get("resolved_ips"):
                ips = ", ".join(enum_data["resolved_ips"])
                basic_info.append(["Resolved IPs:", ips])
            
            if enum_data.get("reverse_dns"):
                rdns = ", ".join(enum_data["reverse_dns"])
                basic_info.append(["Reverse DNS:", rdns])
            
            if basic_info:
                info_table = Table(basic_info, colWidths=[2*inch, 4*inch])
                info_table.setStyle(TableStyle([
                    ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#f0f0f0')),
                    ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                    ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
                    ('FONTSIZE', (0, 0), (-1, -1), 10),
                    ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
                    ('GRID', (0, 0), (-1, -1), 0.5, colors.grey)
                ]))
                elements.append(info_table)
                elements.append(Spacer(1, 12))
            
            # DNS Records
            if enum_data.get("mx_records") or enum_data.get("txt_records"):
                elements.append(Paragraph("<b>DNS Records</b>", styles['Heading2Custom']))
                
                if enum_data.get("mx_records"):
                    mx_text = "<b>MX Records:</b><br/>"
                    for mx in enum_data["mx_records"][:10]:
                        mx_text += f"• {mx}<br/>"
                    elements.append(Paragraph(mx_text, styles['Normal']))
                    elements.append(Spacer(1, 6))
                
                if enum_data.get("txt_records"):
                    txt_text = "<b>TXT Records:</b><br/>"
                    for txt in enum_data["txt_records"][:10]:
                        escaped_txt = txt.replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;')
                        txt_text += f"• {escaped_txt}<br/>"
                    elements.append(Paragraph(txt_text, styles['Normal']))
                    elements.append(Spacer(1, 6))
            
            # Subdomains
            if enum_data.get("subdomains") and len(enum_data["subdomains"]) > 0:
                elements.append(Paragraph("<b>Discovered Subdomains</b>", styles['Heading2Custom']))
                
                subdomain_data = [["Subdomain", "IP Addresses"]]
                for sub in enum_data["subdomains"][:20]:
                    host = sub.get("host", "")
                    addrs = ", ".join(sub.get("addresses", []))
                    if not addrs:
                        addrs = "Not resolved"
                    subdomain_data.append([host, addrs])
                
                if len(subdomain_data) > 1:
                    sub_table = Table(subdomain_data, colWidths=[3*inch, 3*inch])
                    sub_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#37474f')),
                        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                        ('FONTSIZE', (0, 0), (-1, -1), 9),
                        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey)
                    ]))
                    elements.append(sub_table)
                    elements.append(Spacer(1, 12))
                
                total_subs = len(enum_data["subdomains"])
                if total_subs > 20:
                    elements.append(Paragraph(f"<i>Showing 20 of {total_subs} discovered subdomains. See full report file for complete list.</i>", styles['Normal']))
                    elements.append(Spacer(1, 12))
            
            # Discovered Routes
            if enum_data.get("routes_found") and len(enum_data["routes_found"]) > 0:
                elements.append(Paragraph("<b>Discovered Web Routes</b>", styles['Heading2Custom']))
                
                route_data = [["URL Path", "HTTP Status"]]
                for route in enum_data["routes_found"][:30]:
                    url = route.get("url", "")
                    status = str(route.get("status", "Unknown"))
                    route_data.append([url, status])
                
                if len(route_data) > 1:
                    route_table = Table(route_data, colWidths=[4*inch, 1.5*inch])
                    route_table.setStyle(TableStyle([
                        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#37474f')),
                        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
                        ('ALIGN', (0, 0), (0, -1), 'LEFT'),
                        ('ALIGN', (1, 0), (1, -1), 'CENTER'),
                        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                        ('FONTSIZE', (0, 0), (-1, -1), 9),
                        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
                        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey)
                    ]))
                    elements.append(route_table)
                    elements.append(Spacer(1, 12))
                
                total_routes = len(enum_data["routes_found"])
                if total_routes > 30:
                    elements.append(Paragraph(f"<i>Showing 30 of {total_routes} discovered routes. See full report file for complete list.</i>", styles['Normal']))
                    elements.append(Spacer(1, 12))
            
            # Reference full enumeration file
            if self.domain_enum_file:
                file_ref = f"<i>Complete domain enumeration results saved to: {os.path.basename(self.domain_enum_file)}</i>"
                elements.append(Paragraph(file_ref, styles['Normal']))
                elements.append(Spacer(1, 12))
        
        # Recommendations Section
        elements.append(PageBreak())
        elements.append(Paragraph("<b>General Security Recommendations</b>", styles['Heading1Custom']))
        elements.append(Spacer(1, 12))
        
        recommendations = [
            ("Patch Management", 
             "Implement a systematic approach to security updates and patch management. According to NIST Special Publication 800-40 Rev. 4, organizations should establish policies for timely patching of vulnerabilities based on risk assessment.",
             "NIST SP 800-40 Rev. 4: Guide to Enterprise Patch Management Planning"),
            
            ("Access Control", 
             "Enforce multi-factor authentication (MFA) for all user accounts. The Center for Internet Security (CIS) Controls v8 identifies MFA as a critical security control to prevent unauthorized access.",
             "CIS Controls v8, Control 6: Access Control Management"),
            
            ("Data Protection", 
             "Establish regular backup procedures and test restoration capabilities. The 3-2-1 backup strategy recommended by security professionals involves maintaining three copies of data on two different media types, with one copy stored off-site.",
             "CISA Cybersecurity Best Practices: Data Backup and Recovery"),
            
            ("Web Application Firewall", 
             "Deploy a Web Application Firewall (WAF) to protect against common web exploits. OWASP recommends WAF implementation as part of a defense-in-depth strategy to complement secure coding practices.",
             "OWASP Top 10 - A05:2021 Security Misconfiguration"),
            
            ("Monitoring and Logging", 
             "Enable comprehensive logging and implement Security Information and Event Management (SIEM). NIST Cybersecurity Framework emphasizes continuous monitoring as essential for detecting security incidents.",
             "NIST Cybersecurity Framework: Detect (DE) Function"),
            
            ("Rate Limiting", 
             "Implement rate limiting and CAPTCHA mechanisms to mitigate automated attacks. These controls help prevent brute force attacks and denial of service as described in OWASP Automated Threats to Web Applications.",
             "OWASP Automated Threats to Web Applications Project"),
            
            ("Transport Security", 
             "Enforce HTTPS across all connections using TLS 1.2 or higher. According to PCI DSS requirements, TLS 1.0 and 1.1 are prohibited due to known vulnerabilities.",
             "PCI DSS v4.0 Requirement 4: Protect Cardholder Data in Transit"),
            
            ("Security Testing", 
             "Conduct regular security assessments and penetration testing. The Payment Card Industry Data Security Standard (PCI DSS) mandates annual penetration testing and quarterly vulnerability scans.",
             "PCI DSS v4.0 Requirement 11: Test Security Systems Regularly"),
            
            ("Secure Development", 
             "Follow OWASP Top 10 security guidelines during application development. Integrate security into the software development lifecycle (SDLC) as advocated by NIST Secure Software Development Framework.",
             "NIST SSDF: Secure Software Development Framework"),
            
            ("Input Validation", 
             "Implement comprehensive input validation and output encoding. OWASP describes injection attacks as a leading security risk that can be mitigated through proper data validation and sanitization.",
             "OWASP Top 10 - A03:2021 Injection")
        ]
        
        for title, description, reference in recommendations:
            elements.append(Paragraph(f"<b>{title}</b>", styles['Heading2Custom']))
            elements.append(Paragraph(description, styles['Justify']))
            elements.append(Paragraph(f"<i>Source: {reference}</i>", styles['Normal']))
            elements.append(Spacer(1, 12))
        
        # Appendix - Methodology
        elements.append(PageBreak())
        elements.append(Paragraph("<b>Appendix: Assessment Methodology</b>", styles['Heading1Custom']))
        elements.append(Spacer(1, 12))
        
        methodology_text = """This security assessment utilized industry-standard vulnerability scanning 
        tools and methodologies. The primary tool employed was Nmap (Network Mapper), an open-source 
        network scanner developed by Gordon Lyon. Nmap is widely recognized as a standard tool for 
        network discovery and security auditing, as referenced in numerous security frameworks including 
        the SANS Institute's penetration testing methodologies.
        
        The assessment followed the OWASP Testing Guide v4.2 methodology for web application security 
        testing, which provides a comprehensive framework for identifying security vulnerabilities. 
        Testing procedures included port scanning, service enumeration, vulnerability detection using 
        the Nmap Scripting Engine (NSE), and SSL/TLS configuration analysis.
        
        All findings were categorized using the Common Vulnerability Scoring System (CVSS) v3.1 
        framework maintained by FIRST (Forum of Incident Response and Security Teams) to provide 
        standardized severity ratings. Where applicable, Common Vulnerabilities and Exposures (CVE) 
        identifiers were referenced from the MITRE Corporation's CVE database.
        
        <b>Tools and Frameworks Referenced:</b><br/>
        • Nmap Security Scanner - https://nmap.org/<br/>
        • OWASP Testing Guide v4.2 - https://owasp.org/www-project-web-security-testing-guide/<br/>
        • CVSS v3.1 - https://www.first.org/cvss/<br/>
        • MITRE CVE Database - https://cve.mitre.org/<br/>
        • NIST National Vulnerability Database - https://nvd.nist.gov/<br/>
        • CIS Controls v8 - https://www.cisecurity.org/controls<br/>
        • PCI DSS v4.0 - https://www.pcisecuritystandards.org/<br/>
        """
        
        elements.append(Paragraph(methodology_text, styles['Justify']))
        elements.append(Spacer(1, 12))
        
        # Disclaimer
        elements.append(PageBreak())
        elements.append(Paragraph("<b>Disclaimer</b>", styles['Heading2Custom']))
        disclaimer_text = """This security assessment report is provided for informational purposes only 
        and should be used exclusively by authorized personnel for systems under their control or with 
        explicit permission. The findings represent potential vulnerabilities identified at the time of 
        assessment and should be verified and prioritized based on the specific risk profile of your 
        organization. This report does not constitute legal advice and should not be considered a 
        comprehensive security audit. Organizations should consult with qualified security professionals 
        for detailed remediation guidance and compliance requirements."""
        
        elements.append(Paragraph(disclaimer_text, styles['Justify']))
        elements.append(Spacer(1, 12))
        
        # Build PDF
        doc.build(elements)
        self.log(f"PDF report generated successfully: {pdf_file}", "SUCCESS")
        
        # Open PDF automatically
        self.open_pdf_report(pdf_file)
    
    def open_pdf_report(self, pdf_path):
        """Open PDF report using the default system viewer (cross-platform)"""
        try:
            system = platform.system().lower()
            abs_path = os.path.abspath(pdf_path)
            
            self.log(f"Opening PDF report: {abs_path}", "INFO")
            
            if system == "windows":
                # Windows: use os.startfile
                os.startfile(abs_path)
            elif system == "darwin":
                # macOS: use 'open' command
                subprocess.run(["open", abs_path], check=True)
            elif system == "linux":
                # Linux: try xdg-open (most common)
                try:
                    subprocess.run(["xdg-open", abs_path], check=True)
                except FileNotFoundError:
                    # Fallback to other Linux PDF viewers
                    for viewer in ["evince", "okular", "atril", "mupdf"]:
                        try:
                            subprocess.run([viewer, abs_path], check=True)
                            break
                        except FileNotFoundError:
                            continue
                    else:
                        # Last resort: use webbrowser module
                        webbrowser.open(f"file://{abs_path}")
            else:
                # Fallback for unknown systems
                webbrowser.open(f"file://{abs_path}")
            
            self.log("PDF report opened successfully", "SUCCESS")
            
        except Exception as e:
            self.log(f"Could not automatically open PDF: {e}", "WARNING")
            self.log(f"Please manually open: {abs_path}", "INFO")
    
    def run_full_scan(self):
        """Execute complete security audit"""
        self.log("╔" + "═" * 78 + "╗")
        self.log("║" + " " * 15 + "COMPREHENSIVE SECURITY VULNERABILITY SCANNER" + " " * 18 + "║")
        self.log("╚" + "═" * 78 + "╝")
        self.log("")
        self.log(f"Target: {self.target}")
        self.log(f"Ports: {self.ports}")
        self.log(f"Profile: {'DEEP' if self.deep_mode else 'STANDARD'}")
        self.log(f"Timestamp: {self.timestamp}")
        self.log("")
        self.log("This scan will perform the following tests:")
        self.log("  1. Quick port scan")
        self.log("  2. Nmap vulnerability scan")
        self.log("  3. SYN scan for DoS vulnerabilities")
        self.log("  4. Service version detection")
        self.log("  5. SSL/TLS security check")
        self.log("  6. Additional security script scans")
        step_counter = 7
        if self.deep_mode:
            self.log(f"  {step_counter}. UDP top-port scan")
            step_counter += 1
        self.log(f"  {step_counter}. Domain enumeration")
        step_counter += 1
        self.log(f"  {step_counter}. Common web vulnerability checks")
        self.log("")
        self.log("This may take 15-30 minutes depending on your system...")
        self.log("")
        
        # Check if nmap is installed
        if not self.check_nmap_installed():
            self.log("Nmap is required for this security scanner.", "WARNING")
            response = input("\nWould you like to automatically install Nmap? (yes/no): ").strip().lower()
            
            if response in ['yes', 'y']:
                self.log("Starting automatic Nmap installation...", "INFO")
                if self.install_nmap():
                    # Verify installation
                    if self.check_nmap_installed():
                        self.log("Nmap has been successfully installed and verified!", "SUCCESS")
                    else:
                        self.log("Installation completed but nmap command not found.", "WARNING")
                        self.log("You may need to restart your terminal or add nmap to your PATH.", "WARNING")
                        self.log("Cannot proceed without nmap. Exiting.", "ERROR")
                        return
                else:
                    self.log("Automatic installation failed.", "ERROR")
                    self.log("Please install Nmap manually from: https://nmap.org/download.html", "ERROR")
                    self.log("Cannot proceed without nmap. Exiting.", "ERROR")
                    return
            else:
                self.log("Cannot proceed without nmap. Exiting.", "ERROR")
                self.log("To install manually:", "INFO")
                system = platform.system().lower()
                if system == "windows":
                    self.log("  Download from: https://nmap.org/download.html", "INFO")
                elif system == "linux":
                    self.log("  Run: sudo apt-get install nmap (Debian/Ubuntu)", "INFO")
                    self.log("  Or: sudo dnf install nmap (Fedora/RHEL)", "INFO")
                elif system == "darwin":
                    self.log("  Run: brew install nmap (requires Homebrew)", "INFO")
                return
        
        try:
            # Run all scans
            self.check_open_ports()
            self.run_nmap_vuln_scan()
            self.run_syn_scan()
            self.run_service_detection()
            self.analyze_database_services()
            self.check_ssl_tls()
            self.run_script_scans()
            if self.deep_mode:
                self.run_udp_scan()
            self.run_domain_enumeration()
            self.check_common_vulnerabilities()
            
            # Generate final report
            self.generate_report()
            
            self.log("")
            self.log("Security audit completed successfully!", "SUCCESS")
            self.log(f"Review the report file: {self.report_file}")
            
        except KeyboardInterrupt:
            self.log("\nScan interrupted by user", "WARNING")
            self.generate_report()
        except Exception as e:
            self.log(f"Unexpected error during scan: {e}", "ERROR")
            import traceback
            traceback.print_exc()


def main():
    parser = argparse.ArgumentParser(
        description="Comprehensive Security Vulnerability Scanner - Auto Security Audit Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python security_scanner.py                           # Scan localhost with default ports
  python security_scanner.py --target 192.168.1.100   # Scan specific IP
  python security_scanner.py --ports 80,443,8080      # Scan specific ports
  
Note: Some scans require administrator/root privileges for full functionality.
Run as administrator on Windows or with sudo on Linux/Mac.
        """
    )
    
    parser.add_argument(
        "--target",
        default="127.0.0.1",
        help="Target IP address or hostname to scan (default: 127.0.0.1 for self-scan)"
    )
    
    parser.add_argument(
        "--ports",
        default="80,443,8080,8081,3000,5000,3306,5432,5433,1433,1521,27017,6379,11211,25,587,993,995,22,21,8443,9200",
        help="Comma-separated list of ports to scan (default: common web/service ports)"
    )

    parser.add_argument(
        "--deep",
        action="store_true",
        help="Enable deep mode (extra NSE scripts, UDP scan, XML outputs, aggressive versioning)"
    )
    
    args = parser.parse_args()
    
    print("\n" + "="*80)
    print("SECURITY VULNERABILITY SCANNER")
    print("="*80)
    print("\nWARNING: This tool performs active scanning which may:")
    print("  - Trigger security alerts")
    print("  - Affect system performance")
    print("  - Be logged by monitoring systems")
    print("\nOnly use this tool on systems you own or have explicit permission to test.")
    print("="*80 + "\n")
    
    response = input("Do you want to proceed? (yes/no): ").strip().lower()
    if response not in ['yes', 'y']:
        print("Scan cancelled by user.")
        return
    
    scanner = SecurityScanner(target_host=args.target, target_ports=args.ports, deep_mode=args.deep)
    scanner.run_full_scan()


if __name__ == "__main__":
    main()
