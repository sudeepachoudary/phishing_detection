#!/usr/bin/env python3
"""
Phishing Domain Blocker Script

This script automatically blocks phishing domains detected by an AI model
by adding them to the system's hosts file, redirecting them to 127.0.0.1.

SECURITY WARNING:
- This script modifies system files that require administrative privileges.
- Modifying the hosts file can affect network connectivity.
- Only run this script with domains you are certain are malicious.
- This is for educational purposes in cybersecurity projects.
- Always backup your hosts file before running this script.

USAGE:
    python block_phishing_domains.py domain1.com domain2.com ...

REQUIRES:
    - Administrative privileges (sudo on Linux, run as Administrator on Windows)
    - Python 3.x

AUTHOR: Cybersecurity System Engineer
PROJECT: Educational AI-based Phishing Detection System
"""

import os
import sys
import platform
import socket
from typing import List, Set

# Security warning at import time
print("=" * 60)
print("SECURITY WARNING:")
print("This script modifies your system's hosts file.")
print("Ensure you have administrative privileges.")
print("Only block domains you are certain are malicious.")
print("Backup your hosts file before proceeding.")
print("=" * 60)

def is_admin() -> bool:
    """
    Check if the script is running with administrative privileges.

    Returns:
        bool: True if running as admin/root, False otherwise
    """
    try:
        if platform.system() == 'Windows':
            import ctypes
            return ctypes.windll.shell32.IsUserAnAdmin()
        else:  # Linux/Unix
            return os.geteuid() == 0
    except:
        return False

def get_hosts_file_path() -> str:
    """
    Get the path to the system's hosts file based on the operating system.

    Returns:
        str: Path to the hosts file
    """
    if platform.system() == 'Windows':
        return r'C:\Windows\System32\drivers\etc\hosts'
    else:  # Linux/Unix
        return '/etc/hosts'

def read_hosts_file(hosts_path: str) -> List[str]:
    """
    Read the current hosts file content.

    Args:
        hosts_path (str): Path to the hosts file

    Returns:
        List[str]: Lines from the hosts file
    """
    try:
        with open(hosts_path, 'r', encoding='utf-8') as f:
            return f.readlines()
    except FileNotFoundError:
        print(f"Error: Hosts file not found at {hosts_path}")
        return []
    except PermissionError:
        print(f"Error: Permission denied reading {hosts_path}")
        print("Please run this script with administrative privileges.")
        return []

def write_hosts_file(hosts_path: str, lines: List[str]) -> bool:
    """
    Write the updated content to the hosts file.

    Args:
        hosts_path (str): Path to the hosts file
        lines (List[str]): Lines to write to the file

    Returns:
        bool: True if successful, False otherwise
    """
    try:
        with open(hosts_path, 'w', encoding='utf-8') as f:
            f.writelines(lines)
        return True
    except PermissionError:
        print(f"Error: Permission denied writing to {hosts_path}")
        print("Please run this script with administrative privileges.")
        return False
    except Exception as e:
        print(f"Error writing to hosts file: {e}")
        return False

def extract_blocked_domains(lines: List[str]) -> Set[str]:
    """
    Extract already blocked domains from the hosts file.

    Args:
        lines (List[str]): Lines from the hosts file

    Returns:
        Set[str]: Set of blocked domain names
    """
    blocked = set()
    for line in lines:
        line = line.strip()
        if line and not line.startswith('#'):
            parts = line.split()
            if len(parts) >= 2 and parts[0] == '127.0.0.1':
                # Add all domains/IPs redirected to 127.0.0.1
                for domain in parts[1:]:
                    blocked.add(domain.lower())
    return blocked

def resolve_domain_to_ip(domain: str) -> str:
    """
    Resolve a domain name to its IP address.
    Falls back to the domain name if resolution fails.

    Args:
        domain (str): Domain name to resolve

    Returns:
        str: IP address or original domain
    """
    try:
        ip = socket.gethostbyname(domain)
        return ip
    except socket.gaierror:
        print(f"Warning: Could not resolve {domain}, using domain name")
        return domain

def add_phishing_block(hosts_path: str, domains: List[str]) -> bool:
    """
    Add phishing domains to the hosts file, redirecting them to 127.0.0.1.

    Args:
        hosts_path (str): Path to the hosts file
        domains (List[str]): List of domains to block

    Returns:
        bool: True if successful, False otherwise
    """
    # Read current hosts file
    lines = read_hosts_file(hosts_path)
    if not lines:
        return False

    # Get already blocked domains
    blocked_domains = extract_blocked_domains(lines)

    # Prepare new entries
    new_entries = []
    added_count = 0

    for domain in domains:
        domain = domain.strip().lower()
        if not domain:
            continue

        if domain in blocked_domains:
            print(f"Domain {domain} is already blocked, skipping")
            continue

        # Add entry: 127.0.0.1 domain
        entry = f"127.0.0.1 {domain}\n"
        new_entries.append(entry)
        blocked_domains.add(domain)
        added_count += 1
        print(f"Added block for: {domain}")

    if not new_entries:
        print("No new domains to block")
        return True

    # Add a comment header for our entries
    header = "\n# Phishing domains blocked by AI detection system\n"
    lines.append(header)
    lines.extend(new_entries)

    # Write back to file
    if write_hosts_file(hosts_path, lines):
        print(f"Successfully blocked {added_count} phishing domain(s)")
        print("Changes will take effect immediately.")
        return True
    else:
        return False

def main():
    """
    Main function to handle command line arguments and block domains.
    """
    if len(sys.argv) < 2:
        print("Usage: python block_phishing_domains.py domain1.com domain2.com ...")
        print("Example: python block_phishing_domains.py phishing-site.com malware-domain.net")
        sys.exit(1)

    # Check for admin privileges
    if not is_admin():
        print("ERROR: Administrative privileges required!")
        if platform.system() == 'Windows':
            print("Please run this script as Administrator:")
            print("1. Right-click on Command Prompt or PowerShell")
            print("2. Select 'Run as administrator'")
            print("3. Navigate to the script directory")
            print("4. Run: python block_phishing_domains.py domain1.com ...")
        else:
            print("Please run this script with sudo:")
            print("sudo python block_phishing_domains.py domain1.com ...")
        sys.exit(1)

    # Get domains from command line arguments
    domains = sys.argv[1:]

    # Get hosts file path
    hosts_path = get_hosts_file_path()
    print(f"Using hosts file: {hosts_path}")

    # Add blocks
    success = add_phishing_block(hosts_path, domains)

    if success:
        print("\n" + "=" * 60)
        print("BLOCKING COMPLETE")
        print("The specified domains are now blocked on this system.")
        print("Test by trying to access the domains in a web browser.")
        print("To unblock, edit the hosts file manually or use system tools.")
        print("=" * 60)
    else:
        print("Failed to block domains. Check error messages above.")
        sys.exit(1)

if __name__ == "__main__":
    main()
