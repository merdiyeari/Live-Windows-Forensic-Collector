# Live Windows Forensic Collector

A zero-dependency Python live-response triage utility built for **Incident Response (IR)** and **Windows Digital Forensics**. Following the **Order of Volatility**, it collects volatile network connections, active processes, Windows Registry persistence (`Run` keys), and historical USB storage artifacts (`USBSTOR`) into a structured JSON report.

## Collected Artifacts
- **System Metadata:** Hostname, OS build, architecture, active user, and UTC collection timestamp.
- **Volatile Network State:** Active `ESTABLISHED` TCP connections mapped to Process IDs (PID).
- **Registry Persistence:** `HKCU` and `HKLM` `CurrentVersion\Run` autorun entries commonly abused for malware persistence.
- **USB Device History:** Connected external storage device records from `SYSTEM\CurrentControlSet\Enum\USBSTOR`.
- **Process Snapshot:** Active running processes and memory footprint.

## Usage
Run via PowerShell or Command Prompt on a Windows endpoint:
```text 
py live_collector.py
