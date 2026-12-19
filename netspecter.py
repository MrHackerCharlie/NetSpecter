try:
    import psutil
except ImportError:
    print("[!] psutil is not installed.")
    print("[+] Install it with: python -m pip install psutil")
    exit(1)

import os
import time
import psutil
import socket
import urllib.request
import ipaddress
import random
from datetime import datetime


# -----------------------------
# Update Module (assets/netspecter_updates.py)
# -----------------------------

import sys

try:
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "assets"))
    import netspecter_updates
except Exception as e:
    netspecter_updates = None
    updates_error = str(e)


# -----------------------------
# Finding Classification Logic
# -----------------------------

def classify_finding(fid: str) -> str:
    fid = fid.upper()

    if "ROOT" in fid or "PRIVILEGE" in fid or "PERMISSION" in fid:
        return "ACCESS_CONTROL"

    if "PORT" in fid or "LISTEN" in fid or "EXPOSED" in fid:
        return "NETWORK_EXPOSURE"

    if "CONFIG" in fid or "DEFAULT" in fid or "WEAK" in fid:
        return "CONFIGURATION_HYGIENE"

    if "PROCESS" in fid or "CONNECTION" in fid or "SPAWN" in fid:
        return "PROCESS_BEHAVIOR"

    return "ANOMALOUS_ACTIVITY"

#_____________________________

def analyze_process_risk(proc_name, remote_ip, remote_port, is_root):
    score = 0
    reasons = []

    if is_root:
        score += 30
        reasons.append("Process is running as root")

    if remote_port not in (80, 443):
        score += 20
        reasons.append(f"Unusual remote port: {remote_port}")

    try:
        ip_obj = ipaddress.ip_address(remote_ip)
        if not ip_obj.is_private:
            score += 20
            reasons.append("Connection to public IP")
    except ValueError:
        pass

    return min(score, 100), reasons
#_____________________________

CATEGORY_RISK = {
    "ACCESS_CONTROL": "CRITICAL",
    "NETWORK_EXPOSURE": "HIGH",
    "CONFIGURATION_HYGIENE": "MEDIUM",
    "PROCESS_BEHAVIOR": "MEDIUM",
    "ANOMALOUS_ACTIVITY": "LOW"
}
#_____________________________

CATEGORY_SUGGESTION = {
    "ACCESS_CONTROL":
        "Restrict privileges, avoid running services as root, and review permission policies.",

    "NETWORK_EXPOSURE":
        "Limit exposed services, bind to localhost when possible, and apply firewall rules.",

    "CONFIGURATION_HYGIENE":
        "Review default settings, disable unnecessary features, and enforce secure configurations.",

    "PROCESS_BEHAVIOR":
        "Inspect running processes, verify outbound connections, and monitor for anomalies.",

    "ANOMALOUS_ACTIVITY":
        "Log the activity and monitor for repetition or escalation."
}
#_____________________________

CATEGORY_SCORE = {
    "ACCESS_CONTROL": 50,
    "NETWORK_EXPOSURE": 40,
    "CONFIGURATION_HYGIENE": 20,
    "PROCESS_BEHAVIOR": 10,
    "ANOMALOUS_ACTIVITY": 5
}

#_____________________________
def risk_level(score):
    if score >= 80:
        return "CRITICAL"
    elif score >= 60:
        return "HIGH"
    elif score >= 30:
        return "MEDIUM"
    else:
        return "LOW"
#_____________________________

IGNORE_PREFIXES = {
    "kworker",
    "rcu_",
    "migration",
    "ksoftirqd",
    "watchdog",
    "systemd",
    "dbus",
    "udev",
    "bwrap",
    "glycin",
    "tracker",
    "gvfs",
}

#_____________________________

def is_ignored_process(proc_name: str) -> bool:
    if not proc_name:
        return True

    proc_name = proc_name.lower()

    for prefix in IGNORE_PREFIXES:
        if proc_name.startswith(prefix):
            return True

    return False

#_____________________________

def monitor_mode_risk(proc_name):
    if not proc_name:
        return "LOW"

    proc_name = proc_name.lower()

    if proc_name in ("nmap", "netcat", "nc", "python", "bash"):
        return "HIGH"
    elif proc_name.startswith("ssh"):
        return "HIGH"
    elif "scan" in proc_name:
        return "HIGH"
    elif proc_name in ("chrome", "firefox", "code"):
        return "LOW"
    else:
        return "MEDIUM"

#_____________________________


# -----------------------------
# Core Security Functions
# -----------------------------

#_____________________________

def scan_open_ports(show=True):
    print("\n[+] Scanning open ports...")
    findings = []
    connections = psutil.net_connections(kind="inet")

    for conn in connections:
        if conn.status == "LISTEN":
            ip, port = conn.laddr
            fid = f"PORT_{port}_LISTENING"
            findings.append({"fid": fid, "bind_ip": ip, "port": port})
    if not findings:
        print("No listening ports found.")
        print("You are safe now!")
    else:
        for f in findings:
            fid = f["fid"]
            category = classify_finding(f["fid"])
            risk = CATEGORY_RISK[category]
            suggestion = CATEGORY_SUGGESTION[category]
            if show:
                print(f"[{fid}]")
                print(f"RISK        : {risk}")
                print(f"CATEGORY    : {category}")
                print(f"SUGGESTION  : {suggestion}")
                print("-" * 40)

    if show:
        input("Press Enter to go back...")
        return findings
    else:
        time.sleep(2)
        return findings

#_____________________________


def analyze_network_position(show=True):
    print("\n[+] Analyzing network position...")
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
    except OSError:
        local_ip = "Unavailable"
    finally:
        s.close()

    try:
       with urllib.request.urlopen("https://api.ipify.org", timeout=5) as response:
           public_ip = response.read().decode().strip()
    except Exception:
           public_ip = None

    if public_ip:
        if local_ip == public_ip:
            exposure = "DIRECT EXPOSURE"
            fid = "EXPOSED_PUBLIC_IP"
        else:
            exposure = "BEHIND NAT"
            fid = "PRIVATE_NETWORK"
    else:
        exposure = "OFFLINE/RESTRICTED"
        fid = "OFFLINE"

    category = classify_finding(fid)
    risk = CATEGORY_RISK[category]
    suggestion = CATEGORY_SUGGESTION[category]

    if show:
        print(f"Local IP    : {local_ip}")
        print(f"Public IP   : {public_ip}")
        print(f"Exposure    : {exposure}")
        print(f"RISK        : {risk}")
        print(f"CATEGORY    : {category}")
        print(f"SUGGESTION  : {suggestion}")
        print("-" * 40)

    if show:
        input("Press ENTER to go back...")
        return {
            "local_ip": local_ip,
            "public_ip": public_ip
        }
    else:
        time.sleep(2)
        return {
            "local_ip": local_ip,
            "public_ip": public_ip
        }

#_____________________________


def map_process_network_activity():
    print("\n[+] Mapping process network activity...\n")

    connections = psutil.net_connections(kind="inet")
    seen = set()

    for conn in connections:
        if not conn.raddr or not conn.pid:
            continue

        try:
            proc = psutil.Process(conn.pid)
            proc_name = proc.name()
            user = proc.username()
            is_root = user in ("root", "administrator")

            remote_ip, remote_port = conn.raddr
            key = (conn.pid, remote_ip, remote_port)

            if key in seen:
                continue
            seen.add(key)

            score, reasons = analyze_process_risk(
                proc_name.lower(),
                remote_ip,
                remote_port,
                is_root
            )

            if score < 20:
                continue

            print(f"PROCESS      : {proc_name} (PID {conn.pid})")
            print(f"REMOTE       : {remote_ip}:{remote_port}")
            print(f"USER         : {user}")
            print(f"RISK SCORE   : {score}/100")
            print(f"RISK LEVEL   : {risk_level(score)}")
            print("REASONS      :")
            for r in reasons:
                print(f"  - {r}")

            print("SUGGESTION   : Inspect this process and verify its legitimacy.")
            print("-" * 40)

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    input("Press ENTER to go back...")
    pass


#_____________________________

def full_exposure_check():
    print("\n[+] Running full exposure analysis...")

    ports = scan_open_ports(show=False)           # Option 1 logic
    net = analyze_network_position(show=False)    # Option 2 logic

    # -----------------------------
    # Calculate exposure score
    # -----------------------------
    score = calculate_exposure_score(
        net["local_ip"],
        net["public_ip"],
        [(p["bind_ip"], p["port"]) for p in ports]
    )

    severity = risk_level(score)

    reasons = []
    suggestions = set()

    if net["local_ip"] == net["public_ip"]:
        reasons.append("Device has a public-facing IP address")
        suggestions.add("Use NAT or a firewall to hide internal services")

    if ports:
        reasons.append(f"{len(ports)} open listening ports detected")
        suggestions.add("Close unused ports and services")

    for p in ports:
        if p["bind_ip"] == "0.0.0.0":
            reasons.append(f"Port {p['port']} is exposed on all interfaces")
            suggestions.add("Bind services to localhost when possible")

        if p["port"] < 1024:
            reasons.append(f"Privileged port {p['port']} is open")
            suggestions.add("Restrict access to privileged ports")

    if not reasons:
        reasons.append("No significant exposure detected")

    print("========== FULL EXPOSURE REPORT ==========")
    print(f"Local IP        : {net['local_ip']}")
    print(f"Public IP       : {net['public_ip']}")
    print(f"Exposure Score  : {score}/100")
    print(f"Risk Level      : {severity}")
    print("\nWhy this score:")
    for r in reasons:
        print(f" - {r}")

    print("\nRecommended actions:")
    for s in suggestions:
        print(f" {s}")

    print("==========================================")

    input("\nPress ENTER to go back...")


#_____________________________


def monitor_mode():
    print("\n[+] Monitor mode started (Ctrl+C to stop)")

    try:
        baseline_ports = set()
        baseline_processes = set()

        connections = psutil.net_connections(kind="inet")
        for conn in connections:
            if conn.status == "LISTEN":
                baseline_ports.add(conn.laddr.port)

        for proc in psutil.process_iter(['name']):
            name = proc.info['name']

            if is_ignored_process(name):
                continue

            baseline_processes.add((proc.pid, name))

        print("[+] Baseline captured. Monitoring for changes...\n")

        while True:
            time.sleep(10)

            current_ports = set()
            current_processes = set()

            # Get current ports
            connections = psutil.net_connections(kind="inet")
            for conn in connections:
                if conn.status == "LISTEN":
                    current_ports.add(conn.laddr.port)

            # Get current processes
            for proc in psutil.process_iter(['name']):
                name = proc.info['name']

                if is_ignored_process(name):
                    continue

                current_processes.add((proc.pid, name))

            # -----------------------------
            # STEP 3: Detect changes
            # -----------------------------

            new_ports = current_ports - baseline_ports
            closed_ports = baseline_ports - current_ports

            new_processes = current_processes - baseline_processes
            stopped_processes = baseline_processes - current_processes

            # -----------------------------
            # STEP 4: Alerts
            # -----------------------------

            print(f"[{datetime.now().strftime('%H:%M:%S')}] ALERT ...")

            if not new_ports and not new_processes and not closed_ports and not stopped_processes:
                print("[✓] No suspicious changes detected")
            else:
                current_time = datetime.now().strftime('%H:%M:%S')
                print(f"[{current_time}] ALERT ...")

                for port in new_ports:
                    print(f"\n[ALERT] New port opened: {port}")
                    print("RISK        : HIGH")
                    print("SUGGESTION  : Check which service opened this port")
                    print("-" * 40)

                for port in closed_ports:
                    print(f"\n[INFO] Port closed: {port}")
                    print("-" * 40)

                for pid, proc in new_processes:
                    RISK = monitor_mode_risk(proc)

                    print(f"\n[ALERT] New process started: {proc} (PID {pid})")
                    print(f"RISK        : {RISK}")

                    try:
                        p = psutil.Process(pid)
                        cmd = " ".join(p.cmdline())

                        print(f"COMMAND     : {cmd}")

                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        print("COMMAND     : Unable to fetch")

                    print("SUGGESTION  : Verify if this process is legitimate")
                    print("-" * 40)

                # Stopped processes
                for pid, proc in stopped_processes:
                    print(f"\n[INFO] Process stopped: {proc}")
                    print("-" * 40)

            # -----------------------------
            # STEP 5: Update baseline
            # -----------------------------
            baseline_ports = current_ports
            baseline_processes = current_processes

    except KeyboardInterrupt:
        print("\n[!] Monitor mode stopped")


#_____________________________

def calculate_exposure_score(local_ip, public_ip, open_ports):
    print("\n[+] Calculating exposure score...")
    risk = 0

    if local_ip and public_ip and local_ip == public_ip:
        risk += 40

    risk += len(open_ports) * 5

    for bind_ip, port in open_ports:
        if bind_ip == "0.0.0.0":
            risk += 10
        if port < 1024:
            risk += 10

    if len(open_ports) > 5:
        risk += 15

    return min(risk, 100)
#_____________________________

# -----------------------------
# Menu & Control Logic
# -----------------------------

#_____________________________

BANNERS = [

r"""
  _   _      _    _____                 _            
 | \ | |    | |  / ____|               | |           
 |  \| | ___| |_| (___  _ __   ___  ___| |_ ___ _ __ 
 | . ` |/ _ \ __|\___ \| '_ \ / _ \/ __| __/ _ \ '__|
 | |\  |  __/ |_ ____) | |_) |  __/ (__| ||  __/ |   
 |_| \_|\___|\__|_____/| .__/ \___|\___|\__\___|_|   
                       | |                           
                       |_|                           

               >>>NetSpecter<<<
        Stay anonymous, stay secured!
        By HCL (Hacker Charlie's Lab)
""",

r"""
 ███▄    █ ▓█████▄▄▄█████▓  ██████  ██▓███  ▓█████  ▄████▄  ▄▄▄█████▓▓█████  ██▀███  
 ██ ▀█   █ ▓█   ▀▓  ██▒ ▓▒▒██    ▒ ▓██░  ██▒▓█   ▀ ▒██▀ ▀█  ▓  ██▒ ▓▒▓█   ▀ ▓██ ▒ ██▒
▓██  ▀█ ██▒▒███  ▒ ▓██░ ▒░░ ▓██▄   ▓██░ ██▓▒▒███   ▒▓█    ▄ ▒ ▓██░ ▒░▒███   ▓██ ░▄█ ▒
▓██▒  ▐▌██▒▒▓█  ▄░ ▓██▓ ░   ▒   ██▒▒██▄█▓▒ ▒▒▓█  ▄ ▒▓▓▄ ▄██▒░ ▓██▓ ░ ▒▓█  ▄ ▒██▀▀█▄  
▒██░   ▓██░░▒████▒ ▒██▒ ░ ▒██████▒▒▒██▒ ░  ░░▒████▒▒ ▓███▀ ░  ▒██▒ ░ ░▒████▒░██▓ ▒██▒
░ ▒░   ▒ ▒ ░░ ▒░ ░ ▒ ░░   ▒ ▒▓▒ ▒ ░▒▓▒░ ░  ░░░ ▒░ ░░ ░▒ ▒  ░  ▒ ░░   ░░ ▒░ ░░ ▒▓ ░▒▓░
░ ░░   ░ ▒░ ░ ░  ░   ░    ░ ░▒  ░ ░░▒ ░      ░ ░  ░  ░  ▒       ░     ░ ░  ░  ░▒ ░ ▒░
   ░   ░ ░    ░    ░      ░  ░  ░  ░░          ░   ░          ░         ░     ░░   ░ 
         ░    ░  ░              ░              ░  ░░ ░                  ░  ░   ░     
                                                   ░                                 

                                    >>>NetSpecter<<<
                             Stay anonymous, stay secured!
                             By HCL (Hacker Charlie's Lab)
""",

r"""
_____   __    _____________                  _____             
___  | / /______  /__  ___/____________________  /_____________
__   |/ /_  _ \  __/____ \___  __ \  _ \  ___/  __/  _ \_  ___/
_  /|  / /  __/ /_ ____/ /__  /_/ /  __/ /__ / /_ /  __/  /    
/_/ |_/  \___/\__/ /____/ _  .___/\___/\___/ \__/ \___//_/     
                          /_/                                  

                     >>>NetSpecter<<<
              Stay anonymous, stay secured!
              By HCL (Hacker Charlie's Lab)
""",

r"""

 :::= === :::===== :::==== :::===  :::====  :::===== :::===== :::==== :::===== :::==== 
 :::===== :::      :::==== :::     :::  === :::      :::      :::==== :::      :::  ===
 ======== ======     ===    =====  =======  ======   ===        ===   ======   ======= 
 === ==== ===        ===       === ===      ===      ===        ===   ===      === === 
 ===  === ========   ===   ======  ===      ========  =======   ===   ======== ===  ===


                                  >>>NetSpecter<<<
                           Stay anonymous, stay secured!
                           By HCL (Hacker Charlie's Lab)
""",

r"""

 __  __          __    ____                           __                   
/\ \/\ \        /\ \__/\  _`\                        /\ \__                
\ \ `\\ \     __\ \ ,_\ \,\L\_\  _____      __    ___\ \ ,_\    __   _ __  
 \ \ , ` \  /'__`\ \ \/\/_\__ \ /\ '__`\  /'__`\ /'___\ \ \/  /'__`\/\`'__\
  \ \ \`\ \/\  __/\ \ \_ /\ \L\ \ \ \L\ \/\  __//\ \__/\ \ \_/\  __/\ \ \/ 
   \ \_\ \_\ \____\\ \__\\ `\____\ \ ,__/\ \____\ \____\\ \__\ \____\\ \_\ 
    \/_/\/_/\/____/ \/__/ \/_____/\ \ \/  \/____/\/____/ \/__/\/____/ \/_/ 
                                   \ \_\                                   
                                    \/_/                                   


                             >>>NetSpecter<<<
                      Stay anonymous, stay secured!
                      By HCL (Hacker Charlie's Lab)
"""

]

def banner():
    selected = random.choice(BANNERS)

    for line in selected.split("\n"):
        print(line)
        time.sleep(0.02)

#_____________________________


def check_environment():
        if os.path.exists("/data/data/com.termux"):
           env = "TERMUX"
        else:
            env = "LINUX"
        if env == "TERMUX":
            print("[!] Limited environment detected")
            print("[+] Try some other option.")
            exit()
        else:
            pass
#_____________________________

def clear_screen():
    # \033[H moves the cursor to the top-left                    |
    # \033[2J clears the entire screen                           | ---> This is really confusing, I can't remember them!
    # \033[3J clears the scrollback buffer (optional but cleaner)|
    print("\033[H\033[2J\033[3J", end="")
#_____________________________

def show_menu():
    print("\n====== CYBER EXPOSURE ANALYZER ======")
    print("1. Check open services (ports)")
    print("2. Check network exposure")
    print("3. Check process network activity")
    print("4. Full exposure check")
    print("5. Monitor mode (continuous)")
    if netspecter_updates:
        print(f"6. Background monitor ({netspecter_updates.status_summary()})")
    else:
        print(f"6. Background monitor (unavailable: {updates_error})")
    print("0. Exit")
    print("====================================")
#_____________________________

def main():
    while True:
        clear_screen()
        banner()
        show_menu()
        choice = input("\nSelect an option: ").strip()
        #check_environment()
        if choice == "1":
            check_environment()
            scan_open_ports()

        elif choice == "2":
            analyze_network_position()

        elif choice == "3":
            check_environment()
            map_process_network_activity()

        elif choice == "4":
            check_environment()
            full_exposure_check()

        elif choice == "5":
            monitor_mode()

        elif choice == "6":
            if netspecter_updates:
                netspecter_updates.monitor_menu()
            else:
                print(f"\n[!] Update module not loaded: {updates_error}")
                time.sleep(2)

        elif choice == "0":
            print("\nExiting... Stay anonymous, stay secured!")
            break

        else:
            print("\n[!] Invalid choice. Try again.")
            time.sleep(2)
            return main()
#_____________________________

# -----------------------------
# Program Entry Point
# -----------------------------

#_____________________________
if __name__ == "__main__":
    if netspecter_updates:
        netspecter_updates.start_background_monitor()
    main()
    if netspecter_updates:
        netspecter_updates.stop_background_monitor()
#_____________________________
