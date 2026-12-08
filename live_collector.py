import os
import json
import socket
import platform
import subprocess
import winreg
from datetime import datetime

OUTPUT_REPORT = "live_forensic_triage_report.json"

def get_system_info():
    return {
        "hostname": socket.gethostname(),
        "os": platform.platform(),
        "architecture": platform.machine(),
        "collection_time_utc": datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC"),
        "current_user": os.environ.get("USERNAME", "Unknown")
    }

def get_active_connections():
    """Aktif dış ağ bağlantılarını (ESTABLISHED) toplar."""
    connections = []
    try:
        output = subprocess.check_output("netstat -ano", shell=True, text=True, stderr=subprocess.DEVNULL)
        for line in output.splitlines():
            if "ESTABLISHED" in line:
                parts = line.split()
                if len(parts) >= 5:
                    connections.append({
                        "protocol": parts[0],
                        "local_address": parts[1],
                        "foreign_address": parts[2],
                        "state": parts[3],
                        "pid": parts[4]
                    })
    except Exception as e:
        connections.append({"error": str(e)})
    return connections[:25]

def get_registry_persistence():
    """Windows Registry Run anahtarlarındaki kalıcılık (autorun) kayıtlarını inceler."""
    run_paths = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU\\...\\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM\\...\\Run")
    ]
    persistence_entries = []
    for hive, subkey, label in run_paths:
        try:
            with winreg.OpenKey(hive, subkey) as key:
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, i)
                        persistence_entries.append({
                            "hive": label,
                            "entry_name": name,
                            "executable_path": value
                        })
                        i += 1
                    except OSError:
                        break
        except PermissionError:
            persistence_entries.append({"hive": label, "note": "Access denied (Run as Admin for full view)"})
        except FileNotFoundError:
            continue
    return persistence_entries

def get_usb_history():
    """Sisteme daha önce bağlanmış USB depolama aygıtlarının geçmişini çeker."""
    usb_devices = []
    subkey = r"SYSTEM\CurrentControlSet\Enum\USBSTOR"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey) as key:
            i = 0
            while True:
                try:
                    device_class = winreg.EnumKey(key, i)
                    usb_devices.append(device_class)
                    i += 1
                except OSError:
                    break
    except Exception:
        pass
    return usb_devices

def get_running_processes():
    """Çalışan işlemlerin özet listesini toplar."""
    processes = []
    try:
        output = subprocess.check_output("tasklist /FO CSV /NH", shell=True, text=True, stderr=subprocess.DEVNULL)
        for line in output.splitlines()[:30]:
            parts = [p.strip('"') for p in line.split('","')]
            if len(parts) >= 5:
                processes.append({
                    "image_name": parts[0],
                    "pid": parts[1],
                    "session": parts[2],
                    "mem_usage": parts[4]
                })
    except Exception as e:
        processes.append({"error": str(e)})
    return processes

def run_live_collection():
    print("\n--- WINDOWS LIVE FORENSICS & INCIDENT RESPONSE COLLECTOR ---")
    print("[*] Collecting volatile and persistent system artifacts...")

    evidence = {
        "system_metadata": get_system_info(),
        "active_network_connections": get_active_connections(),
        "registry_persistence_autoruns": get_registry_persistence(),
        "usb_device_history": get_usb_history(),
        "running_processes_sample": get_running_processes()
    }

    with open(OUTPUT_REPORT, "w", encoding="utf-8") as f:
        json.dump(evidence, f, indent=4, ensure_ascii=False)

    print(f"[+] Active connections captured : {len(evidence['active_network_connections'])}")
    print(f"[+] Autorun persistence entries   : {len(evidence['registry_persistence_autoruns'])}")
    print(f"[+] USB history records found     : {len(evidence['usb_device_history'])}")
    print(f"[+] Forensic JSON report saved to : {OUTPUT_REPORT}")

if __name__ == "__main__":
    run_live_collection()