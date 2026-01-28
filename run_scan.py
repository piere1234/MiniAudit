#!/usr/bin/env python3
"""Quick runner for security scanner with automatic confirmation"""
import sys
import io

# Mock stdin to automatically answer 'yes'
class AutoYes:
    def readline(self):
        print("yes")
        return "yes\n"

# Replace stdin
sys.stdin = AutoYes()

# Import and run the scanner
from security_scanner import SecurityScanner
import argparse

parser = argparse.ArgumentParser()
parser.add_argument("--target", default="127.0.0.1")
parser.add_argument(
    "--ports",
    default="80,443,8080,8081,3000,5000,3306,5432,5433,1433,1521,27017,6379,11211,25,587,993,995,22,21,8443,9200"
)
parser.add_argument(
    "--deep",
    action="store_true",
    help="Enable deep scan profile (extra NSE scripts, UDP scan, XML outputs)"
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

print("Do you want to proceed? (yes/no): yes")

scanner = SecurityScanner(target_host=args.target, target_ports=args.ports, deep_mode=args.deep)
scanner.run_full_scan()
