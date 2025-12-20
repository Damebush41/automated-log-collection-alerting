# Automated Log Collection & Alerting for Healthcare Endpoint Security

This project is a Python-based proof-of-concept that:
- Collects failed logon events (Event ID 4625) from the Windows Security log
- Parses and filters events for suspicious patterns
- Generates a simple text report (`alerts_report.txt`) summarizing findings

## Requirements

- Windows 10/11
- Python 3.10+ installed and on your PATH

No external Python packages are required (only the Python standard library).

## How to Run

1. Open PowerShell or Command Prompt **as Administrator**.
2. Navigate to the project folder, for example:

   ```bash
   cd C:\path\to\automated-log-alerts
