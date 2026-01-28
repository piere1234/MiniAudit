#!/usr/bin/env python3
"""
Portable Setup Script for Security Vulnerability Scanner
Automatically configures the environment on any machine
"""

import subprocess
import sys
import platform
import os

def print_header(message):
    """Print a formatted header"""
    print("\n" + "="*70)
    print(f"  {message}")
    print("="*70)

def check_python_version():
    """Check if Python version is compatible"""
    print_header("Checking Python Version")
    version = sys.version_info
    print(f"Python {version.major}.{version.minor}.{version.micro} detected")
    
    if version.major < 3 or (version.major == 3 and version.minor < 7):
        print("ERROR: Python 3.7 or higher is required")
        print("Please upgrade Python: https://www.python.org/downloads/")
        return False
    
    print("✓ Python version is compatible")
    return True

def install_python_dependencies():
    """Install required Python packages"""
    print_header("Installing Python Dependencies")
    
    try:
        print("Installing reportlab for PDF generation...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"])
        print("✓ Python dependencies installed successfully")
        return True
    except subprocess.CalledProcessError as e:
        print(f"ERROR: Failed to install Python dependencies: {e}")
        print("Try manually: pip install -r requirements.txt")
        return False

def check_nmap():
    """Check if Nmap is installed"""
    print_header("Checking Nmap Installation")
    
    try:
        result = subprocess.run(["nmap", "--version"], 
                              capture_output=True, 
                              text=True, 
                              timeout=10)
        if result.returncode == 0:
            print("✓ Nmap is already installed")
            return True
    except FileNotFoundError:
        pass
    except Exception as e:
        print(f"Warning: {e}")
    
    print("Nmap not found - will be installed when you run the scanner")
    return False

def print_system_info():
    """Display system information"""
    print_header("System Information")
    print(f"Operating System: {platform.system()} {platform.release()}")
    print(f"Architecture: {platform.machine()}")
    print(f"Python Executable: {sys.executable}")
    print(f"Working Directory: {os.getcwd()}")

def print_next_steps():
    """Print instructions for running the scanner"""
    print_header("Setup Complete!")
    print("\nYou can now run the security scanner:")
    print(f"\n  python security_scanner.py")
    print("\nOr scan a specific target:")
    print(f"\n  python security_scanner.py --target YOUR_SERVER_IP")
    print("\nThe scanner will:")
    print("  • Detect your operating system")
    print("  • Offer to install Nmap if needed")
    print("  • Perform comprehensive security tests")
    print("  • Generate PDF, TXT, and JSON reports")
    print("  • Automatically open the PDF report")
    print("\n" + "="*70 + "\n")

def main():
    """Main setup function"""
    print("\n" + "="*70)
    print("  SECURITY VULNERABILITY SCANNER - PORTABLE SETUP")
    print("="*70)
    print("\nThis script will configure your system for security scanning.")
    print("Compatible with Windows, Linux, and macOS.\n")
    
    # Check Python version
    if not check_python_version():
        sys.exit(1)
    
    # Display system info
    print_system_info()
    
    # Install Python dependencies
    if not install_python_dependencies():
        print("\nWARNING: Setup incomplete - some features may not work")
        print("Please install dependencies manually: pip install -r requirements.txt")
    
    # Check Nmap
    check_nmap()
    
    # Print next steps
    print_next_steps()

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nSetup cancelled by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n\nERROR: Setup failed: {e}")
        sys.exit(1)
