# NetSpecter

![Demo](screenshots/demo15.png)
![Demo](screenshots/demo13.png)

### Real-Time Cyber Exposure & System Monitoring Tool

**NetSpecter** is a lightweight, real-time cybersecurity monitoring system designed to help users understand their system’s exposure surface, detect unusual activity, and build security awareness through transparent analysis.

Built with a focus on **defensive security**, NetSpecter bridges the gap between system visibility and practical risk understanding.

---

## 🧠 Motivation

Modern systems run dozens of background processes and network services that most users are unaware of.
This lack of visibility creates a gap between **system activity** and **user awareness**.

NetSpecter was built to answer a simple question:

> *“What is my system doing right now, and is it safe?”*

---

## 🚀 Core Features

* 🔍 **Open Port Analysis**
  Detects listening services and identifies exposed interfaces

* 🌐 **Network Exposure Detection**
  Determines whether the system is behind NAT or directly exposed

* ⚙️ **Process Activity Monitoring**
  Tracks real-time process creation and termination

* 📊 **Risk Classification Engine**
  Categorizes findings into meaningful security domains:

  * Access Control
  * Network Exposure
  * Configuration Hygiene
  * Process Behavior
  * Anomalous Activity

* 🧠 **Smart Alert System**
  Highlights changes from baseline behavior instead of overwhelming logs

* 🔄 **Continuous Monitoring Mode**
  Detects:

  * New processes
  * Stopped processes
  * Opened/closed ports

---

## 🏗️ System Design

NetSpecter follows a **baseline-delta monitoring model**:

1. Capture baseline system state
2. Continuously monitor runtime changes
3. Detect deviations
4. Assign contextual risk
5. Provide human-readable insights

This design ensures:

* Low noise
* High relevance
* Real-time awareness

---

## 🧪 Example Output

```
[10:49:34] ALERT ...

[ALERT] New process started: bwrap (PID 13618)
RISK        : MEDIUM
COMMAND     : bwrap --unshare-all ...
SUGGESTION  : Verify if this process is legitimate
----------------------------------------
```

---

## ⚠️ Ethical Use & Disclaimer

NetSpecter is strictly a **defensive cybersecurity tool**.

* ❌ Does NOT exploit vulnerabilities
* ❌ Does NOT perform offensive actions
* ✅ Designed for monitoring, awareness, and education

This project aligns with ethical security practices and responsible use.

---

## 🛠️ Installation

```bash
git clone https://github.com/MrHackerCharlie/netspecter.git
cd netspecter
pip install -r requirements.txt
python netspecter.py
```

---

## 🧩 Requirements

* Python 3.x
* Linux-based system (recommended: Kali Linux / Ubuntu)

---

## Update Module (`assets/netspecter_updates.py`)

`netspecter.py` is unchanged in how it works. A separate, self-contained module adds background monitoring and more detailed reports. It appears as **option 6 – Background monitor** in the menu. If the file is missing or fails to load, NetSpecter starts normally and option 6 says why it is unavailable.

**What it adds**

* **Background process monitor** that keeps running while you use the menu and stops when you exit. It uses Linux Audit (`auditd`) when that is set up and working, and `psutil` polling everywhere else. The status screen always shows which one is active.
* **Severity levels** (`LOW` / `MEDIUM` / `HIGH` / `CRITICAL`) with the reasons behind them, a minimum level for terminal alerts (default `MEDIUM`), and folding of identical repeated events.
* **JSON Lines event log** with size-based rotation, a status/health screen, and Markdown report export.
* **Port-to-process attribution** for listening TCP and bound UDP sockets, IPv4 and IPv6, with an explanation of how exposed each one is.
* **Network position** check including a global IPv6 address.
* **Baseline change watch**: like Monitor mode, but processes are matched by PID *and* creation time (a recycled PID is a new process), and a port that moves from `127.0.0.1` to `0.0.0.0` is reported as an exposure change.

Option 6 menu: status, recent events, listening services and exposure, network position, baseline change watch, settings, Linux Audit setup (Linux only), restart, export report.

It can also be run on its own:

```bash
python assets/netspecter_updates.py --status
python assets/netspecter_updates.py --run
python assets/netspecter_updates.py --exposure
python assets/netspecter_updates.py --network
python assets/netspecter_updates.py --audit-diagnose
```

### Platform status

"Tested" means actually run.

| Platform | Status |
|---|---|
| Linux (Ubuntu-based environment, Python 3.12) | Tested, as root and as an unprivileged user |
| Kali Linux | Not tested separately |
| Linux Audit against a real `auditd` | **Tested and working.** Parsing and rule handling are tested with synthetic log data and a fake `auditctl` |
| Windows 10 / 11 | **Implemented, Tested and functional Windows** |
| Termux (Android) | **Not fully functional yet.** |

### Installation per platform

```bash
# Linux
python3 -m pip install psutil            # or: sudo apt install python3-psutil
python3 netspecter.py

# Windows (Terminal, PowerShell or CMD)
python -m pip install psutil
python netspecter.py

# Termux
pkg install python
python -m pip install psutil
python netspecter.py
```

You can start `netspecter.py` from any directory; it finds `assets/` relative to its own location. Stop with option `0` (or `Ctrl+C`).

### How monitoring works

* **Linux Audit backend.** The kernel reports every program start, so even a process that lives a few milliseconds is captured with its command line. It is used only if `auditd` is installed and running, the log is readable, and a harmless self-test (it runs `true` once) shows that NetSpecter's rule is loaded. The self-test repeats every five minutes. If auditd stops, NetSpecter falls back to polling and says so.
* **Polling backend.** Every few seconds (default 2 s, 5 s on Termux) the process list is compared with the previous one, using PID plus creation time. Polling **can miss** a process that starts and exits between two snapshots, and exit times are only accurate to one interval. Linux kernel threads (`kworker`, …) are skipped.
* Nothing is claimed to be captured on every platform. On Windows and Termux the Audit line reads `NOT APPLICABLE`.

### Setting up Linux Audit (optional)

NetSpecter never runs `sudo`, never changes audit settings by itself, and never runs a privileged command without you choosing it and typing `yes`.

```bash
sudo apt install auditd
sudo systemctl enable --now auditd
sudo auditctl -a always,exit -F arch=b64 -S execve -k netspecter_exec
sudo auditctl -a always,exit -F arch=b32 -S execve -k netspecter_exec   # skip if rejected
```

These rules last until reboot. For permanent rules put the same lines in `/etc/audit/rules.d/netspecter.rules` and run `sudo augenrules --load` (this reloads **all** rule files, so review your other rules first). NetSpecter must be able to read `/var/log/audit/audit.log`: run it as root or grant your user read access (`log_group` in `/etc/audit/auditd.conf`).

NetSpecter only ever adds or deletes rules with its own key `netspecter_exec` (`auditctl -a` / `-d`). It never deletes other rules, never uses `-D`, and a lookalike rule with a different key is never touched. To remove its rules: option 6 → Linux Audit setup, or

```bash
sudo auditctl -d always,exit -F arch=b64 -S execve -k netspecter_exec
sudo auditctl -d always,exit -F arch=b32 -S execve -k netspecter_exec
```

### Severity, logging and settings

* A process starting is not suspicious by itself. Severity comes from concrete indicators (for example running from `/tmp`, a deleted executable, a reverse-shell-style command line, a system-process name running from the wrong folder), and every alert lists the reasons. These are heuristics, not proof of compromise, and renamed programs can evade name-based indicators.
* Events are logged to `~/.local/state/netspecter/logs/events.jsonl` (Linux and Termux) or `%LOCALAPPDATA%\NetSpecter\logs\events.jsonl` (Windows). The log rotates at 5 MB and keeps 3 older files. Passwords and tokens in command lines are masked on a best-effort basis; treat the log as sensitive. Set `NETSPECTER_HOME` to use another folder.
* Settings (minimum severity, polling interval, suppression window, log size) are in option 6 and are stored in `config.json` in the same folder.

### Platform notes and limitations

* **Termux / Android:** Android normally lets Termux see only its own processes, and may block network information; NetSpecter reports what is inaccessible instead of crashing. No root is assumed. The original options 1, 3 and 4 keep their original behaviour on Termux (they report a limited environment and exit); the equivalent screens in option 6 are the ones designed to run within Android's restrictions.
* **Windows:** uses `psutil` only (no `ss`, `lsof` or `auditd`). Administrator rights are not required for ordinary use but reveal more about protected processes.
* While you are in the original Monitor mode (option 5), the background monitor may print its own alerts for notable events at the same time.
* Alerts printed while you are typing can appear in the middle of your input line; your input is not lost.

### Running the tests

```bash
python -m unittest -v test_netspecter_updates
```

The tests use only the standard library. Windows and Termux are only simulated in them, and Linux Audit is tested with synthetic data.

---

## 📈 Future Work

* 🔬 Machine learning-based anomaly detection
* 🖥️ GUI interface
* 📁 Logging & reporting system
* 🌍 Cross-platform support (Windows/macOS)
* 🔐 Advanced threat intelligence integration

---

## 📚 Educational Value

NetSpecter is not just a tool, but a **learning platform** for:

* System internals
* Process lifecycle monitoring
* Network exposure analysis
* Defensive cybersecurity practices

---

## 👨‍💻 Author

**Munish Manohar**
(*Mr. Hacker Charlie*)

Cybersecurity enthusiast focused on ethical hacking, system security, and practical learning tools.

---

## 📄 License

This project is licensed under the MIT License.

---

## ⭐ Contributing

Contributions are welcome.
If you'd like to improve detection logic, performance, or usability, feel free to open an issue or submit a pull request.

---

## 🌍 Vision

NetSpecter aims to evolve into a **comprehensive open-source security monitoring platform** that empowers individuals to understand and secure their systems without requiring deep technical expertise.

> *“Stay anonymous, Stay secured!”*
