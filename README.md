# macOS Enterprise Toolkit

Enterprise-grade macOS administration, diagnostics, and automation tools for Jamf-managed environments.

## Overview

The **macOS Enterprise Toolkit** is a collection of Bash and Python utilities designed to help IT administrators, Endpoint Engineers, and Mac Administrators troubleshoot, audit, and manage enterprise macOS devices.

The toolkit focuses on real-world enterprise scenarios such as:

- Jamf Pro administration
- MDM troubleshooting
- Configuration profile validation
- macOS upgrade readiness
- Endpoint diagnostics
- Security compliance
- Inventory collection
- System health monitoring

These tools were designed to reduce troubleshooting time while providing detailed logging, standardized exit codes, and automation-friendly output.

---

# Features

## Bash Tools

### Diagnostics

- DNS diagnostics
- Wi-Fi diagnostics
- Network diagnostics
- System health checks

### Inventory

- Installed applications
- System information
- Login items
- Jamf inventory collection

### Jamf

- Jamf binary validation
- Jamf enrollment verification
- Jamf health check
- Policy trigger utility

### Monitoring

- CPU usage
- Memory usage
- Disk usage
- Software update monitoring

### Security

- FileVault status
- Certificate validation
- Compliance scanning

---

## Python Tools

### configuration_profile_troubleshooter.py

Enterprise configuration profile troubleshooting utility.

Features include:

- MDM enrollment validation
- User Approved MDM verification
- Configuration profile analysis
- Profile scope detection
- Managed preference validation
- Preference key verification
- Expected value comparison
- Profile conflict detection
- PPPC/TCC inspection
- System Extension validation
- Kernel Extension validation
- Jamf log analysis
- Unified logging analysis
- Restart requirement detection
- Detailed troubleshooting recommendations

---

### upgrade_readiness.py

Enterprise macOS major upgrade readiness assessment.

Checks include:

- macOS version
- Approved OS version
- Available storage
- Installed memory
- Power source
- MDM enrollment
- Jamf health
- FileVault
- Bootstrap Token
- Secure Token
- SIP status
- Required applications
- Security software detection
- VPN detection
- System Extensions
- Kernel Extensions
- Upgrade-sensitive processes
- Configuration profile deferrals
- Available software updates
- Pending restart detection
- Time Machine backup validation
- Network connectivity
- Software Update log analysis

Outputs:

- Terminal report
- JSON report
- Jamf Extension Attribute

---

# Project Structure

```
macos-enterprise-toolkit/

bash/
    diagnostics/
    inventory/
    jamf/
    monitoring/
    security/

python/
    configuration_profile_troubleshooter.py
    upgrade_readiness.py

tests/

docs/

README.md
requirements-dev.txt
```

---

# Requirements

- macOS
- Python 3.8+
- Administrative privileges (sudo)
- Jamf Pro (optional for Jamf-specific functionality)

Install development dependencies:

```bash
python3 -m pip install -r requirements-dev.txt
```

---

# Running

Configuration Profile Troubleshooter

```bash
sudo python3 python/configuration_profile_troubleshooter.py
```

Example

```bash
sudo python3 python/configuration_profile_troubleshooter.py \
    --profile-id com.company.security.settings \
    --domain com.apple.screensaver \
    --key askForPassword \
    --expected 1
```

---

Upgrade Readiness

```bash
sudo python3 python/upgrade_readiness.py
```

Example

```bash
sudo python3 python/upgrade_readiness.py \
    --approved-major 16 \
    --minimum-free-gb 40 \
    --require-app "/Applications/Microsoft Outlook.app"
```

---

# Testing

This repository includes automated unit tests using **pytest**.

Run all tests:

```bash
python3 -m pytest
```

Verbose output:

```bash
python3 -m pytest -v
```

Current status:

- ✅ 56 automated tests
- ✅ 100% passing

---

# Design Goals

The toolkit was built with enterprise administration in mind.

Design principles include:

- Readable code
- Strong error handling
- Consistent exit codes
- Detailed logging
- Enterprise-friendly reporting
- Jamf compatibility
- Automation-ready architecture

---

# Intended Audience

- macOS Endpoint Engineers
- Jamf Administrators
- Enterprise Mac Administrators
- IT Support Engineers
- Systems Engineers
- Desktop Engineering Teams

---

# Future Enhancements

- GitHub Actions CI
- Code coverage reporting
- Additional Jamf Pro automation
- Swift utilities
- Extension Attributes
- Additional compliance checks
- Automated remediation
- Intune support
- Workspace ONE support

---

# License

This project is released under the MIT License.

---

# Author

**Thimothy Kurukulasuriya**

Enterprise Endpoint Engineer

Specializing in:

- macOS
- Jamf Pro
- Microsoft Intune
- Enterprise Endpoint Management
- Windows Administration
- PowerShell
- Python
- Bash