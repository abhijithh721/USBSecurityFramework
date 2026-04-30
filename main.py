import sys
import wmi
import json
import os
import re
import subprocess
import datetime

# 1. ENHANCED LOGGING MODULE
def log_event(status, serial, caption):
    log_path = os.path.join('logs', 'audit_report.txt')
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Professional log formatting
    log_entry = (
        f"--- SECURITY EVENT ---\n"
        f"Timestamp: {timestamp}\n"
        f"Status:    {status}\n"
        f"Device:    {caption}\n"
        f"Serial:    {serial}\n"
        f"----------------------\n\n"
    )
    
    with open(log_path, 'a') as f:
        f.write(log_entry)

# 2. ENFORCEMENT MODULE (The Blocker)
def block_device(serial):
    print(f"[!] INITIATING BLOCK for Serial: {serial}")
    # Finds the specific PnP instance and disables it
    cmd = f'Get-PnpDevice | Where-Object {{ $_.InstanceId -match "{serial}" }} | Disable-PnpDevice -Confirm:$false'
    
    try:
        subprocess.run(["powershell", "-Command", cmd], capture_output=True)
        print(f"[SUCCESS] Unauthorized hardware administratively disabled.")
    except Exception as e:
        print(f"[ERROR] Blocking failed: {e}")

# 3. CORE ENGINE
def monitor_usb():
    c = wmi.WMI()
    watcher = c.watch_for(notification_type="Creation", wmi_class="Win32_USBControllerDevice")
    
    base_dir = os.path.dirname(os.path.abspath(__file__))
    config_path = os.path.join(base_dir, "config", "allowlist.json")
    
    try:
        with open(config_path, "r") as f:
            data = json.load(f)
            # Ensure all serials in allowlist are strings and stripped of whitespace
            allowlist = [str(s).strip().upper() for s in data.get("authorized_devices", [])]
    except Exception as e:
        print(f"[!] Error loading allowlist: {e}")
        sys.exit(1)

    print("--- USB Security Framework Active [Monitoring F: Drive] ---")
    print("Waiting for USB device insertion...")
    
    try:
        event = watcher(timeout_ms=60000) 
        match = re.search(r'DeviceID="(.*?)"', str(event.Dependent))
        
        if match:
            device_id = match.group(1).replace("\\\\", "\\")
            devices = c.query(f"SELECT * FROM Win32_PnPEntity WHERE DeviceID = '{device_id}'")
            
            if devices:
                device = devices[0]
                device_name = device.Name or "Unknown Device"
                # Clean the detected serial for comparison
                serial = device_id.split('\\')[-1].strip().upper()
                
                print(f"[!] New Device Detected: {device_name}")
                
                # Check status with cleaned serial
                if serial in allowlist:
                    status = "ACCESS GRANTED"
                    print(f"[+] {status}: Device {serial} is authorized.")
                else:
                    status = "ACCESS BLOCKED"
                    print(f"[!] {status}: Unauthorized USB ({serial}) detected!")

                timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                
                # Format status to match your previous record style
                display_status = "AUTHORIZED ACCESS" if status == "ACCESS GRANTED" else "VIOLATION - BLOCKED"
                
                # Create the multi-line report block
                log_entry = (
                    f"\n--- SECURITY EVENT ---\n"
                    f"Timestamp: {timestamp}\n"
                    f"Status:    {display_status}\n"
                    f"Device:    {device_name}\n"
                    f"Serial:    {serial}\n"
                    f"----------------------\n"
                )
                
                log_folder = os.path.join(base_dir, "logs")
                if not os.path.exists(log_folder):
                    os.makedirs(log_folder)

                report_path = os.path.join(log_folder, "audit_report.txt")
                
                try:
                    with open(report_path, "a", encoding="utf-8") as report_file:
                        report_file.write(log_entry)
                        report_file.flush()
                        os.fsync(report_file.fileno())
                    print(f"[+] Status recorded in {report_path}")
                except Exception as log_error:
                    print(f"[!] Failed to write to log file: {log_error}")

                # Create the folder if it doesn't exist yet (safety first!)
                if not os.path.exists(log_folder):
                     os.makedirs(log_folder)

                report_path = os.path.join(log_folder, "audit_report.txt")                
                
                with open(report_path, "a", encoding="utf-8") as report_file:
                    report_file.write(log_entry)
                    report_file.flush() # Force Windows to write the data NOW
                    os.fsync(report_file.fileno()) # Deep flush to ensure file save
                
                print(f"[+] Status recorded in {report_path}")
            else:
                print("[-] Could not retrieve specific device details.")
        
        print("[*] Task complete. Shutting down...")
        sys.exit(0)

    except wmi.x_wmi_timed_out:
        print("[-] No device detected within timeout. Exiting.")
        sys.exit(0)
    except Exception as e:
        print(f"[!] An error occurred: {e}")
        sys.exit(1)
if __name__ == "__main__":
    monitor_usb()