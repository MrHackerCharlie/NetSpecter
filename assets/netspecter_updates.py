#!/usr/bin/env python3
"""NetSpecter update module (assets/netspecter_updates.py).

Self-contained implementation of everything added on top of netspecter.py:
background process monitoring (Linux Audit where available, psutil polling
everywhere else), severity classification with explanations, duplicate
suppression, structured JSONL logging with rotation, monitor status and health
checks, port-to-process attribution, IPv4/IPv6 exposure analysis, baseline
change detection, configuration handling and the "Background monitor" menu.

Interface used by netspecter.py (nothing else is needed):

    start_background_monitor()   start the single background worker (never raises)
    stop_background_monitor()    stop it and release resources (idempotent)
    status_summary()             one short status string for the main menu
    monitor_menu()               the interactive "Background monitor" menu

It can also be run on its own:

    python assets/netspecter_updates.py --status
    python assets/netspecter_updates.py --run
"""
from __future__ import annotations

import argparse
import atexit
import collections
import contextlib
import dataclasses
import hashlib
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

try:
    import psutil
except ImportError:
    psutil = None

try:
    import pwd
except ImportError:
    pwd = None

__version__ = "2.0.0"

SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}
DEFAULT_MIN_SEVERITY = "MEDIUM"

BACKEND_AUDIT = "linux-audit"
BACKEND_POLLING = "psutil-polling"
BACKEND_LABELS = {
    BACKEND_AUDIT: "Linux Audit (auditd)",
    BACKEND_POLLING: "psutil polling",
}

LOG_SCHEMA_VERSION = 1
LOG_FILE_NAME = "events.jsonl"
MAX_CMDLINE_STORED = 1024
MAX_CMDLINE_ANALYSED = 4096

DEFAULT_AUDIT_LOG = "/var/log/audit/audit.log"
AUDIT_KEY_PREFIX = "netspecter_"
AUDIT_EXEC_KEY = "netspecter_exec"
AUDIT_RULE_SPECS = (
    ("always,exit", "-F", "arch=b64", "-S", "execve", "-k", AUDIT_EXEC_KEY),
    ("always,exit", "-F", "arch=b32", "-S", "execve", "-k", AUDIT_EXEC_KEY),
)
AUDIT_TICK_SECONDS = 0.25
AUDIT_HEARTBEAT_SECONDS = 300.0
AUDIT_SELFTEST_TIMEOUT = 4.0

_WINDOWS_VT_FLAG = 0x0004
_PF_KTHREAD = 0x00200000


# -----------------------------
# Platform detection
# -----------------------------

def _is_termux() -> bool:
    if sys.platform == "android":
        return True
    if os.environ.get("TERMUX_VERSION"):
        return True
    if os.environ.get("PREFIX", "").startswith("/data/data/com.termux"):
        return True
    return os.path.isdir("/data/data/com.termux")


def detect_platform() -> str:
    """Return 'windows', 'termux', 'linux' or 'other'."""
    if sys.platform.startswith("win") or platform.system() == "Windows":
        return "windows"
    if _is_termux():
        return "termux"
    if sys.platform.startswith("linux"):
        return "linux"
    return "other"


def platform_display_name(platform_name: Optional[str] = None) -> str:
    platform_name = platform_name or detect_platform()
    return {
        "windows": "Windows",
        "termux": "Termux (Android)",
        "linux": "Linux",
    }.get(platform_name, platform.system() or "Unknown")


def is_elevated() -> bool:
    """True when running as root (POSIX) or as an elevated Administrator (Windows)."""
    try:
        if hasattr(os, "geteuid"):
            return os.geteuid() == 0
    except OSError:
        return False
    if os.name == "nt":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return False


def _enable_windows_ansi() -> None:
    """Let classic Windows consoles interpret the ANSI codes netspecter.py prints."""
    if os.name != "nt":
        return
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        kernel32.GetStdHandle.restype = ctypes.c_void_p
        kernel32.GetConsoleMode.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]
        kernel32.SetConsoleMode.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        for handle_id in (-11, -12):
            handle = kernel32.GetStdHandle(handle_id)
            mode = ctypes.c_uint32()
            if handle and kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | _WINDOWS_VT_FLAG)
    except Exception:
        pass


def configure_console() -> None:
    """Make console output tolerant of characters the terminal cannot encode."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError, OSError):
            pass
    _enable_windows_ansi()


# -----------------------------
# Time and path helpers
# -----------------------------

def utc_iso(ts: Optional[float]) -> Optional[str]:
    if ts is None:
        return None
    try:
        stamp = datetime.fromtimestamp(ts, timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None
    return stamp.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (stamp.microsecond // 1000)


def parse_severity(value: Any, default: str = DEFAULT_MIN_SEVERITY) -> str:
    text = str(value or "").strip().upper()
    return text if text in SEVERITY_RANK else default


def severity_at_least(severity: str, threshold: str) -> bool:
    return SEVERITY_RANK.get(severity, 0) >= SEVERITY_RANK.get(threshold, 0)


def default_data_dir(platform_name: Optional[str] = None) -> str:
    override = os.environ.get("NETSPECTER_HOME")
    if override:
        return override
    platform_name = platform_name or detect_platform()
    if platform_name == "windows":
        base = os.environ.get("LOCALAPPDATA") or os.path.join(
            os.path.expanduser("~"), "AppData", "Local")
        return os.path.join(base, "NetSpecter")
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(
        os.path.expanduser("~"), ".local", "state")
    return os.path.join(base, "netspecter")


def ensure_private_dir(path: str) -> None:
    """Create a directory (and parents); new directories are made owner-only on POSIX."""
    existed = os.path.isdir(path)
    os.makedirs(path, exist_ok=True)
    if not existed and os.name == "posix":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass


# -----------------------------
# Configuration
# -----------------------------

@dataclasses.dataclass
class MonitorConfig:
    min_severity: str = DEFAULT_MIN_SEVERITY
    poll_interval: float = 2.0
    log_max_bytes: int = 5 * 1024 * 1024
    log_backups: int = 3
    suppress_seconds: float = 30.0
    backend: str = "auto"
    audit_log_path: str = DEFAULT_AUDIT_LOG
    console_alerts: bool = True
    event_logging: bool = True
    data_dir: str = ""
    warning: str = ""

    _PERSISTED = ("min_severity", "poll_interval", "log_max_bytes", "log_backups",
                  "suppress_seconds", "backend", "audit_log_path",
                  "console_alerts", "event_logging")

    def normalise(self) -> "MonitorConfig":
        self.min_severity = parse_severity(self.min_severity)
        self.poll_interval = _clamp_number(self.poll_interval, 0.2, 3600.0, 2.0)
        self.log_max_bytes = int(_clamp_number(self.log_max_bytes, 1024, 1 << 30, 5 * 1024 * 1024))
        self.log_backups = int(_clamp_number(self.log_backups, 0, 20, 3))
        self.suppress_seconds = _clamp_number(self.suppress_seconds, 0.0, 86400.0, 30.0)
        if self.backend not in ("auto", "polling"):
            self.backend = "auto"
        self.audit_log_path = str(self.audit_log_path or DEFAULT_AUDIT_LOG)
        self.console_alerts = bool(self.console_alerts)
        self.event_logging = bool(self.event_logging)
        return self

    @property
    def log_dir(self) -> str:
        return os.path.join(self.data_dir, "logs")

    @property
    def log_path(self) -> str:
        return os.path.join(self.log_dir, LOG_FILE_NAME)

    @property
    def report_dir(self) -> str:
        return os.path.join(self.data_dir, "reports")

    @property
    def config_path(self) -> str:
        return os.path.join(self.data_dir, "config.json")

    @property
    def audit_state_path(self) -> str:
        return os.path.join(self.data_dir, "audit_rules.json")

    @classmethod
    def load(cls, data_dir: Optional[str] = None,
             platform_name: Optional[str] = None) -> "MonitorConfig":
        platform_name = platform_name or detect_platform()
        cfg = cls(data_dir=data_dir or default_data_dir(platform_name))
        if platform_name == "termux":
            cfg.poll_interval = 5.0
        try:
            with open(cfg.config_path, "r", encoding="utf-8") as handle:
                stored = json.load(handle)
            if not isinstance(stored, dict):
                raise ValueError("config.json must contain a JSON object")
            for key in cls._PERSISTED:
                if key in stored:
                    setattr(cfg, key, stored[key])
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as exc:
            cfg.warning = "Ignoring unreadable config file (%s); using defaults." % exc
        return cfg.normalise()

    def save(self) -> Optional[str]:
        """Write user-tunable settings; return an error message or None."""
        try:
            ensure_private_dir(self.data_dir)
            payload = {key: getattr(self, key) for key in self._PERSISTED}
            tmp_path = self.config_path + ".tmp"
            with open(tmp_path, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2)
            os.replace(tmp_path, self.config_path)
            return None
        except OSError as exc:
            return "Could not save settings: %s" % exc


def _clamp_number(value: Any, low: float, high: float, default: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if number != number:
        return default
    return max(low, min(high, number))


# -----------------------------
# Command-line redaction
# -----------------------------

_SECRET_WORDS = (r"(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[-_]?key|apikey|"
                 r"auth(?:orization)?|credential|access[-_]?key|private[-_]?key)")
_RE_SECRET_ASSIGN = re.compile(
    r"(?i)(\b[\w.-]*" + _SECRET_WORDS + r"[\w.-]*)(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|\S+)")
_RE_SECRET_FLAG = re.compile(
    r"(?i)(\s--?[\w-]*" + _SECRET_WORDS + r"[\w-]*)(\s+)(?!-)(\"[^\"]*\"|'[^']*'|\S+)")
_RE_URL_CREDENTIALS = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://[^/\s:@]+):([^@\s/]+)@")
_RE_AUTH_HEADER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")


def redact_cmdline(text: str) -> str:
    """Best-effort removal of passwords, tokens and URL credentials from a command line."""
    text = _RE_URL_CREDENTIALS.sub(r"\1:***@", text)
    text = _RE_AUTH_HEADER.sub(r"\1 ***", text)
    text = _RE_SECRET_ASSIGN.sub(r"\1\2***", text)
    text = _RE_SECRET_FLAG.sub(r"\1\2***", text)
    return text


def prepare_cmdline(argv: Any) -> Optional[str]:
    if not argv:
        return None
    if isinstance(argv, (list, tuple)):
        text = " ".join(str(part) for part in argv)
    else:
        text = str(argv)
    return redact_cmdline(text)[:MAX_CMDLINE_ANALYSED]


# -----------------------------
# Process information
# -----------------------------

@dataclasses.dataclass
class ProcessInfo:
    pid: int
    name: Optional[str] = None
    ppid: Optional[int] = None
    parent_name: Optional[str] = None
    exe: Optional[str] = None
    cmdline: Optional[str] = None
    username: Optional[str] = None
    uid: Optional[int] = None
    create_time: Optional[float] = None
    auid: Optional[int] = None
    missing: List[str] = dataclasses.field(default_factory=list)
    gone: bool = False
    pid_reused: bool = False


class _ProcessGone(Exception):
    pass


def _safe_call(func: Callable[[], Any], missing: List[str], field: str) -> Any:
    try:
        return func()
    except psutil.ZombieProcess:
        missing.append(field)
    except psutil.NoSuchProcess:
        raise _ProcessGone()
    except (psutil.AccessDenied, OSError, NotImplementedError, AttributeError, ValueError):
        missing.append(field)
    return None


def is_kernel_thread(pid: int) -> bool:
    """True for Linux kernel threads (kworker, rcu_*, ...), judged by the kernel's own flag.

    Names are not used, so a user-space process cannot hide by choosing a kernel-like name.
    """
    if not sys.platform.startswith("linux"):
        return False
    try:
        with open("/proc/%d/stat" % pid, "rb") as handle:
            data = handle.read().decode("ascii", "replace")
        return bool(int(data.rsplit(")", 1)[1].split()[6]) & _PF_KTHREAD)
    except (OSError, IndexError, ValueError):
        return False


def lookup_parent_name(ppid: Optional[int], child_create_time: Optional[float]) -> Optional[str]:
    """Name of the parent process, or None if it is gone or its PID was reused."""
    if psutil is None or not ppid:
        return None
    try:
        parent = psutil.Process(ppid)
        parent_start = parent.create_time()
        if child_create_time is not None and parent_start > child_create_time + 1.0:
            return None
        return parent.name()
    except (psutil.Error, OSError):
        return None


def collect_process_info(pid: int, expected_create_time: Optional[float] = None) -> ProcessInfo:
    """Gather what is reliably available about a process.

    If expected_create_time is given and the live process with this PID started
    at a different time, the PID has been reused and the result is marked gone.
    """
    info = ProcessInfo(pid=pid)
    if psutil is None:
        info.missing.append("all")
        return info
    try:
        proc = psutil.Process(pid)
    except psutil.NoSuchProcess:
        info.gone = True
        return info
    except (psutil.Error, OSError):
        info.missing.append("all")
        return info

    missing = info.missing
    windows = os.name == "nt"
    try:
        with proc.oneshot():
            info.create_time = _safe_call(proc.create_time, missing, "process_start")
            if (expected_create_time is not None and info.create_time is not None
                    and abs(info.create_time - expected_create_time) > 0.5):
                info.gone = True
                info.pid_reused = True
                info.create_time = None
                return info
            info.name = _safe_call(proc.name, missing, "name")
            info.ppid = _safe_call(proc.ppid, missing, "ppid")
            exe = _safe_call(proc.exe, missing, "exe")
            info.exe = exe or None
            info.cmdline = prepare_cmdline(_safe_call(proc.cmdline, missing, "cmdline"))
            info.username = _safe_call(proc.username, missing, "user")
            if not windows:
                uids = _safe_call(proc.uids, missing, "uid")
                info.uid = uids.effective if uids else None
    except _ProcessGone:
        info.gone = True
        return info
    info.parent_name = lookup_parent_name(info.ppid, info.create_time)
    return info


def username_for_uid(uid: Optional[int]) -> Optional[str]:
    if uid is None or pwd is None:
        return None
    try:
        return pwd.getpwuid(uid).pw_name
    except (KeyError, OverflowError, ValueError):
        return None


def is_privileged_user(username: Optional[str], uid: Optional[int] = None) -> bool:
    if uid is not None and uid == 0:
        return True
    if not username:
        return False
    short = username.lower().split("\\")[-1]
    return short in ("root", "administrator", "system")


# -----------------------------
# Severity classification
# -----------------------------

@dataclasses.dataclass(frozen=True)
class Indicator:
    code: str
    severity: str
    reason: str


@dataclasses.dataclass
class Classification:
    severity: str
    indicators: List[Indicator]
    basis: str

    @property
    def reasons(self) -> List[str]:
        return [item.reason for item in self.indicators]

    @property
    def codes(self) -> List[str]:
        return [item.code for item in self.indicators]


_NO_INDICATOR_BASIS = ("No suspicious indicators matched. A process starting is normal "
                       "system activity; this is an informational record.")

_DUAL_USE_TOOLS = {
    "nmap", "masscan", "zmap", "nc", "ncat", "netcat", "nc.traditional", "nc.openbsd",
    "socat", "hydra", "medusa", "john", "hashcat", "mimikatz", "responder", "ettercap",
    "bettercap", "chisel", "ngrok", "psexec", "psexec64", "sqlmap", "msfconsole",
}
_WINDOWS_CORE = {"svchost.exe", "lsass.exe", "csrss.exe", "services.exe", "smss.exe",
                 "wininit.exe", "winlogon.exe", "spoolsv.exe"}
_LINUX_SYSTEM_NAMES = {"systemd", "sshd", "cron", "crond", "dbus-daemon", "init",
                       "rsyslogd", "systemd-journald", "agetty"}
_LINUX_SYSTEM_DIRS = ("/usr/", "/lib/", "/lib64/", "/bin/", "/sbin/", "/snap/", "/nix/")
_OFFICE_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe"}
_WINDOWS_INTERPRETERS = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe",
                         "cscript.exe", "mshta.exe"}
_SERVER_PARENT_PREFIXES = ("nginx", "apache2", "httpd", "php-fpm", "mysqld", "mariadbd",
                           "postgres", "lighttpd")
_SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh"}

_RE_DEV_TCP = re.compile(r"/dev/(?:tcp|udp)/[^\s/]+/\d+")
_RE_SHELL_REDIRECT = re.compile(r"(?:\s-i\b|>&|<&|\bexec\s+\d?<>)")
_RE_NC_EXEC = re.compile(
    r"\b(?:nc|ncat|netcat)(?:\.\w+)?\b.*?\s(?:-e|-c|--exec|--sh-exec)\s+\S*(?:sh|bash|cmd(?:\.exe)?|powershell)\b")
_RE_SOCAT_EXEC = re.compile(r"(?i)\bsocat\b.*\b(?:exec|system):")
_RE_SCRIPT_REVSHELL = re.compile(
    r"\b(?:python[\d.]*|perl|ruby|php)\b.*\bsocket\b.*(?:pty\.spawn|/bin/(?:ba|da)?sh|dup2|subprocess|exec\s*\()")
_RE_PS_ENCODED = re.compile(
    r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b.*\s-(?:e|ec|enc\w*)\s+[A-Za-z0-9+/=]{16,}")
_RE_PS_CRADLE = re.compile(
    r"(?i)(?:\biex\b|invoke-expression).*(?:downloadstring|invoke-webrequest|\biwr\b|net\.webclient|downloadfile)"
    r"|(?:downloadstring|net\.webclient).*(?:\biex\b|invoke-expression)")
_RE_B64_SHELL = re.compile(r"\bbase64\s+(?:-d|--decode)\b.*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b")
_RE_PIPE_SHELL = re.compile(r"\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b")


def _path_for_matching(path: str, windows: bool) -> str:
    return path.replace("\\", "/").lower() if windows else path


def _basename(path_or_name: Optional[str]) -> str:
    if not path_or_name:
        return ""
    text = path_or_name
    if text.endswith(" (deleted)"):
        text = text[:-len(" (deleted)")]
    return re.split(r"[\\/]", text)[-1].lower()


def _strip_exe_suffix(name: str) -> str:
    return name[:-4] if name.endswith(".exe") else name


def _temp_markers(platform_name: str) -> Tuple[str, ...]:
    if platform_name == "windows":
        return ("/appdata/local/temp/", "/windows/temp/", "/users/public/")
    markers = ["/tmp/", "/var/tmp/", "/dev/shm/"]
    if platform_name == "termux":
        prefix = os.environ.get("PREFIX", "/data/data/com.termux/files/usr").rstrip("/")
        markers += [prefix + "/tmp/", "/data/local/tmp/"]
    return tuple(markers)


def _user_dir_markers(platform_name: str) -> Tuple[str, ...]:
    if platform_name == "windows":
        return ("/users/",)
    if platform_name == "termux":
        return ("/data/data/com.termux/files/home/", "/sdcard/", "/storage/")
    return ("/home/",)


def _in_dirs(path: str, markers: Tuple[str, ...], windows: bool) -> bool:
    if windows:
        return any(marker in path for marker in markers)
    return any(path.startswith(marker) for marker in markers)


def collect_indicators(info: ProcessInfo, platform_name: Optional[str] = None) -> List[Indicator]:
    platform_name = platform_name or detect_platform()
    windows = platform_name == "windows"
    found: List[Indicator] = []
    exe = info.exe or ""
    cmd = info.cmdline or ""
    exe_deleted = exe.endswith(" (deleted)")
    exe_path = _path_for_matching(exe[:-len(" (deleted)")] if exe_deleted else exe, windows)
    exe_base = _strip_exe_suffix(_basename(exe)) or _strip_exe_suffix(_basename(info.name))
    name_lower = (info.name or _basename(exe)).lower()
    privileged = is_privileged_user(info.username, info.uid)

    in_temp = bool(exe_path) and _in_dirs(exe_path, _temp_markers(platform_name), windows)
    if in_temp:
        found.append(Indicator(
            "TEMP_EXEC", "MEDIUM",
            "Executable runs from a temporary or world-writable directory (%s)%s. Installers and "
            "build tools do this legitimately, but so does some unwanted software." % (
                exe, " under a privileged account" if privileged else "")))

    if exe_deleted:
        found.append(Indicator(
            "EXE_DELETED", "MEDIUM",
            "The executable file no longer exists on disk. This also happens after a software "
            "update replaces a running program, so check whether an update just ran."))

    if exe.startswith(("/memfd:", "memfd:", "/proc/self/fd/", "/dev/fd/")):
        found.append(Indicator(
            "MEMFD_EXEC", "MEDIUM",
            "Executed from anonymous memory instead of a file. Container runtimes do this "
            "legitimately; some fileless malware does too."))

    if privileged and exe_path and not in_temp and _in_dirs(
            exe_path, _user_dir_markers(platform_name), windows):
        found.append(Indicator(
            "PRIVILEGED_FROM_USER_DIR", "MEDIUM",
            "A privileged account is running a program from a user-writable location (%s). "
            "Normal for 'sudo ./tool', but worth confirming you launched it." % exe))

    if windows and name_lower in _WINDOWS_CORE and exe_path:
        if "/windows/system32/" not in exe_path and "/windows/syswow64/" not in exe_path:
            found.append(Indicator(
                "SYSTEM_NAME_WRONG_PATH", "HIGH",
                "A process named %s is running from %s, not from the Windows system folder. "
                "Core Windows processes do not normally run from other locations." % (
                    info.name, exe)))
    elif not windows and name_lower in _LINUX_SYSTEM_NAMES and exe_path:
        prefix = os.environ.get("PREFIX", "").rstrip("/") + "/" if platform_name == "termux" else ""
        allowed = _LINUX_SYSTEM_DIRS + ((prefix,) if prefix.strip("/") else ())
        if not exe_path.startswith(allowed):
            found.append(Indicator(
                "SYSTEM_NAME_WRONG_PATH", "MEDIUM",
                "A process named %s runs from %s, outside the usual system directories. "
                "Custom builds exist, but system names are also commonly imitated." % (
                    info.name, exe)))

    if exe_base in _DUAL_USE_TOOLS:
        found.append(Indicator(
            "DUAL_USE_TOOL", "MEDIUM",
            "%s is a dual-use network/security tool. Expected if you started it; worth "
            "investigating if you did not." % exe_base))

    if cmd:
        if _RE_DEV_TCP.search(cmd) and _RE_SHELL_REDIRECT.search(cmd):
            found.append(Indicator(
                "REVERSE_SHELL_PATTERN", "HIGH",
                "The command line redirects a shell through /dev/tcp or /dev/udp, a pattern "
                "commonly used to open a remote shell. Security testing and some admin "
                "scripts use it too; verify who launched it."))
        elif _RE_NC_EXEC.search(cmd) or _RE_SOCAT_EXEC.search(cmd) or _RE_SCRIPT_REVSHELL.search(cmd):
            found.append(Indicator(
                "REVERSE_SHELL_PATTERN", "HIGH",
                "The command line matches a pattern commonly used to attach a shell to a "
                "network connection. It does not prove malicious intent; verify who launched it."))
        if _RE_PS_ENCODED.search(cmd) or _RE_B64_SHELL.search(cmd):
            found.append(Indicator(
                "ENCODED_COMMAND", "MEDIUM",
                "The command line carries an encoded or obfuscated payload. Management and "
                "deployment tools do this legitimately; malware does too."))
        if _RE_PIPE_SHELL.search(cmd) or _RE_PS_CRADLE.search(cmd):
            found.append(Indicator(
                "DOWNLOAD_AND_EXECUTE", "MEDIUM",
                "The command line downloads content and runs it immediately. Many installers "
                "work this way; verify the source."))

    parent = (info.parent_name or "").lower()
    if windows and parent in _OFFICE_PARENTS and name_lower in _WINDOWS_INTERPRETERS:
        found.append(Indicator(
            "UNUSUAL_PARENT_CHILD", "HIGH",
            "%s started %s. Document applications rarely launch command interpreters; macros "
            "and exploits are one cause, some add-ins are another." % (info.parent_name, info.name)))
    elif not windows and parent.startswith(_SERVER_PARENT_PREFIXES) and name_lower in _SHELLS:
        found.append(Indicator(
            "UNUSUAL_PARENT_CHILD", "MEDIUM",
            "%s started a shell (%s). CGI scripts and maintenance hooks can do this; so can "
            "code execution through a web application." % (info.parent_name, info.name)))
    return found


def classify_process(info: ProcessInfo, platform_name: Optional[str] = None) -> Classification:
    """Severity from concrete indicators only, with the reasoning attached.

    Highest indicator wins. Two independent MEDIUM indicators raise MEDIUM to HIGH.
    A HIGH indicator on a privileged account, or two HIGH indicators, gives CRITICAL.
    """
    indicators = collect_indicators(info, platform_name)
    if not indicators:
        return Classification("LOW", [], _NO_INDICATOR_BASIS)

    severity = max((item.severity for item in indicators), key=SEVERITY_RANK.get)
    mediums = sum(1 for item in indicators if item.severity == "MEDIUM")
    highs = sum(1 for item in indicators if item.severity == "HIGH")
    privileged = is_privileged_user(info.username, info.uid)
    notes = []
    if severity == "MEDIUM" and mediums >= 2:
        severity = "HIGH"
        notes.append("raised from MEDIUM because %d separate indicators matched" % mediums)
    if highs >= 2 or (highs >= 1 and privileged):
        severity = "CRITICAL"
        notes.append("raised to CRITICAL because %s" % (
            "multiple strong indicators matched" if highs >= 2
            else "a strong indicator matched on a privileged account"))
    basis = "%s: %d indicator(s) matched%s. Indicators are heuristics, not proof of compromise." % (
        severity, len(indicators), " (" + "; ".join(notes) + ")" if notes else "")
    return Classification(severity, indicators, basis)


# -----------------------------
# Events
# -----------------------------

@dataclasses.dataclass
class RawEvent:
    """What a backend reports before classification and filtering."""
    kind: str
    timestamp: float
    info: ProcessInfo
    exec_id: str
    detail: str = ""
    backend: str = BACKEND_POLLING


@dataclasses.dataclass
class MonitorEvent:
    event_type: str
    timestamp: float
    backend: str
    severity: str
    info: Optional[ProcessInfo] = None
    exec_id: str = ""
    indicators: List[str] = dataclasses.field(default_factory=list)
    reasons: List[str] = dataclasses.field(default_factory=list)
    detail: str = ""
    repeat_count: int = 0
    first_seen: Optional[float] = None
    last_seen: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        info = self.info
        record: Dict[str, Any] = {
            "schema": LOG_SCHEMA_VERSION,
            "ts": utc_iso(self.timestamp),
            "event": self.event_type,
            "severity": self.severity,
            "backend": self.backend,
            "pid": info.pid if info else None,
            "ppid": info.ppid if info else None,
            "name": info.name if info else None,
            "parent_name": info.parent_name if info else None,
            "exe": info.exe if info else None,
            "cmdline": info.cmdline[:MAX_CMDLINE_STORED] if info and info.cmdline else None,
            "user": info.username if info else None,
            "uid": info.uid if info else None,
            "process_start": utc_iso(info.create_time) if info else None,
            "indicators": list(self.indicators),
            "reasons": list(self.reasons),
            "missing": list(info.missing) if info else [],
            "exec_id": self.exec_id or None,
            "detail": self.detail or None,
        }
        if info and info.auid is not None:
            record["login_uid"] = info.auid
        if self.event_type == "repeat_summary":
            record["repeat_count"] = self.repeat_count
            record["first_seen"] = utc_iso(self.first_seen)
            record["last_seen"] = utc_iso(self.last_seen)
        return record


def _event_signature(event: MonitorEvent) -> Tuple[Any, ...]:
    info = event.info
    if info is None:
        return (event.event_type, event.detail)
    return (event.event_type, info.name, info.exe, info.cmdline,
            info.uid if info.uid is not None else info.username, info.parent_name)


# -----------------------------
# Structured logging (JSON Lines with size-based rotation)
# -----------------------------

class EventLogger:
    """Append-only JSONL writer. Total disk use is bounded by max_bytes * (backups + 1)."""

    RETRY_SECONDS = 30.0

    def __init__(self, path: str, max_bytes: int, backups: int):
        self.path = path
        self.max_bytes = max(1024, int(max_bytes))
        self.backups = max(0, int(backups))
        self.active = False
        self.error = ""
        self.written = 0
        self.dropped = 0
        self.rotations = 0
        self._handle = None
        self._size = 0
        self._lock = threading.Lock()
        self._next_retry = 0.0

    def open(self) -> bool:
        with self._lock:
            return self._open_locked()

    def _open_locked(self) -> bool:
        try:
            ensure_private_dir(os.path.dirname(self.path))
            flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
            fd = os.open(self.path, flags, 0o600)
            self._size = os.fstat(fd).st_size
            self._handle = os.fdopen(fd, "a", encoding="utf-8", newline="\n")
            self.active = True
            self.error = ""
            return True
        except OSError as exc:
            self._fail(exc)
            return False

    def _fail(self, exc: BaseException) -> None:
        self.active = False
        self.error = "%s: %s" % (type(exc).__name__, getattr(exc, "strerror", None) or exc)
        self._next_retry = time.monotonic() + self.RETRY_SECONDS
        if self._handle is not None:
            try:
                self._handle.close()
            except OSError:
                pass
            self._handle = None

    def write(self, record: Dict[str, Any]) -> bool:
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        size = len(line.encode("utf-8"))
        with self._lock:
            if self._handle is None:
                if time.monotonic() < self._next_retry or not self._open_locked():
                    self.dropped += 1
                    return False
            try:
                if self._size > 0 and self._size + size > self.max_bytes:
                    self._rotate_locked()
                self._handle.write(line)
                self._handle.flush()
                self._size += size
                self.written += 1
                return True
            except OSError as exc:
                self._fail(exc)
                self.dropped += 1
                return False

    def _rotate_locked(self) -> None:
        self._handle.close()
        self._handle = None
        if self.backups > 0:
            for index in range(self.backups - 1, 0, -1):
                older = "%s.%d" % (self.path, index)
                if os.path.exists(older):
                    os.replace(older, "%s.%d" % (self.path, index + 1))
            os.replace(self.path, self.path + ".1")
        else:
            os.remove(self.path)
        self.rotations += 1
        if not self._open_locked():
            raise OSError(self.error or "could not reopen log after rotation")

    def close(self) -> None:
        with self._lock:
            if self._handle is not None:
                try:
                    self._handle.close()
                except OSError:
                    pass
                self._handle = None
            self.active = False


# -----------------------------
# Console notifications
# -----------------------------

class ConsoleNotifier:
    """Thread-safe printing that can be paused while another screen owns the terminal."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._paused = 0

    def pause(self) -> None:
        with self._lock:
            self._paused += 1

    def resume(self) -> None:
        with self._lock:
            self._paused = max(0, self._paused - 1)

    @property
    def paused(self) -> bool:
        return self._paused > 0

    def emit(self, text: str) -> None:
        with self._lock:
            if self._paused:
                return
            data = text + "\n"
            try:
                sys.stdout.write(data)
                sys.stdout.flush()
            except UnicodeEncodeError:
                encoding = getattr(sys.stdout, "encoding", None) or "ascii"
                try:
                    sys.stdout.write(data.encode(encoding, "replace").decode(encoding))
                    sys.stdout.flush()
                except (OSError, ValueError):
                    pass
            except (OSError, ValueError):
                pass


_LEVEL_TAGS = {"LOW": "INFO", "MEDIUM": "WARNING", "HIGH": "ALERT", "CRITICAL": "CRITICAL"}


def format_event_for_console(event: MonitorEvent) -> str:
    stamp = datetime.fromtimestamp(event.timestamp).strftime("%H:%M:%S")
    info = event.info
    tag = _LEVEL_TAGS.get(event.severity, "INFO")
    backend = BACKEND_LABELS.get(event.backend, event.backend)
    if info is None:
        return "[%s] [%s] %s" % (stamp, tag, event.detail)

    label = {
        "process_start": "Process started",
        "process_exit": "Process exited",
        "repeat_summary": "Repeated process activity folded",
    }.get(event.event_type, event.event_type)
    lines = ["[%s] [%s] %s: %s (PID %s)" % (stamp, tag, label, info.name or "unknown", info.pid)]
    if event.event_type == "repeat_summary":
        lines.append("REPEATS     : %d more identical executions in %.0fs" % (
            event.repeat_count, (event.last_seen or 0) - (event.first_seen or 0)))
    if event.event_type != "process_exit" or event.severity != "LOW":
        lines.append("RISK        : %s" % event.severity)
    if info.ppid is not None or info.parent_name:
        lines.append("PARENT      : %s (PID %s)" % (info.parent_name or "unknown", info.ppid))
    lines.append("EXECUTABLE  : %s" % (info.exe or "unavailable"))
    user = info.username or (("uid %s" % info.uid) if info.uid is not None else "unavailable")
    lines.append("USER        : %s" % user)
    lines.append("COMMAND     : %s" % (info.cmdline or "unavailable"))
    if info.create_time:
        lines.append("STARTED     : %s" % utc_iso(info.create_time))
    for reason in event.reasons:
        lines.append("WHY         : %s" % reason)
    if event.detail:
        lines.append("NOTE        : %s" % event.detail)
    if info.missing:
        lines.append("UNAVAILABLE : %s" % ", ".join(sorted(set(info.missing))))
    lines.append("BACKEND     : %s" % backend)
    lines.append("-" * 40)
    return "\n".join(lines)


# -----------------------------
# Event pipeline: classify, deduplicate, suppress, log, display
# -----------------------------

class _BoundedMap(collections.OrderedDict):
    def __init__(self, limit: int):
        super().__init__()
        self.limit = limit

    def put(self, key: Any, value: Any) -> None:
        self[key] = value
        self.move_to_end(key)
        while len(self) > self.limit:
            self.popitem(last=False)


class EventPipeline:
    """Turns backend events into logged and displayed events. No threads of its own."""

    RECENT_LIMIT = 500

    def __init__(self, config: MonitorConfig, logger: Optional[EventLogger],
                 notifier: ConsoleNotifier, platform_name: Optional[str] = None,
                 clock: Callable[[], float] = time.time):
        self.config = config
        self.logger = logger
        self.notifier = notifier
        self.platform_name = platform_name or detect_platform()
        self.clock = clock
        self._lock = threading.RLock()
        self._recent: "collections.deque[MonitorEvent]" = collections.deque(maxlen=self.RECENT_LIMIT)
        self._seen = _BoundedMap(20000)
        self._start_severity = _BoundedMap(20000)
        self._windows: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
        self.counts = {name: 0 for name in SEVERITIES}
        self.total = 0
        self.duplicates_dropped = 0
        self.folded = 0
        self.displayed = 0

    def handle(self, raw: RawEvent) -> None:
        with self._lock:
            event = self._to_event(raw)
            if event is None:
                return
            dedupe_key = (event.event_type, event.exec_id)
            if event.exec_id and dedupe_key in self._seen:
                self.duplicates_dropped += 1
                return
            if event.exec_id:
                self._seen.put(dedupe_key, True)
            self._apply_suppression(event)

    def _to_event(self, raw: RawEvent) -> Optional[MonitorEvent]:
        backend = raw.backend
        if raw.kind == "start":
            result = classify_process(raw.info, self.platform_name)
            self._start_severity.put(raw.exec_id, (result.severity, result.codes, result.reasons))
            reasons = result.reasons + [result.basis]
            return MonitorEvent("process_start", raw.timestamp, backend, result.severity,
                                raw.info, raw.exec_id, result.codes, reasons, raw.detail)
        if raw.kind == "exit":
            previous = self._start_severity.pop(raw.exec_id, None)
            if previous and severity_at_least(previous[0], "MEDIUM"):
                severity, codes, why = previous
                reasons = ["This process was flagged when it started:"] + list(why)
            else:
                severity, codes, reasons = "LOW", [], []
            return MonitorEvent("process_exit", raw.timestamp, backend, severity,
                                raw.info, raw.exec_id, list(codes), reasons, raw.detail)
        return None

    def _apply_suppression(self, event: MonitorEvent) -> None:
        window = self.config.suppress_seconds
        now = self.clock()
        self._flush_expired_locked(now)
        if window <= 0 or severity_at_least(event.severity, "HIGH"):
            self._emit_locked(event)
            return
        signature = _event_signature(event)
        state = self._windows.get(signature)
        if state is not None and now - state["opened"] < window:
            state["count"] += 1
            state["last"] = event.timestamp
            state["last_pid"] = event.info.pid if event.info else None
            self.folded += 1
            return
        self._windows[signature] = {
            "opened": now, "count": 0, "first": event.timestamp, "last": event.timestamp,
            "event": event, "last_pid": None,
        }
        self._emit_locked(event)

    def _flush_expired_locked(self, now: float) -> None:
        window = self.config.suppress_seconds
        for signature in list(self._windows):
            state = self._windows[signature]
            if window <= 0 or now - state["opened"] >= window:
                if state["count"] > 0:
                    self._emit_locked(self._summary_for(state))
                del self._windows[signature]

    def _summary_for(self, state: Dict[str, Any]) -> MonitorEvent:
        original: MonitorEvent = state["event"]
        summary = MonitorEvent(
            "repeat_summary", state["last"], original.backend, original.severity, original.info,
            "", list(original.indicators), [],
            "Folded %d identical %s event(s); the last had PID %s." % (
                state["count"], original.event_type, state["last_pid"]),
            state["count"], state["first"], state["last"])
        summary.reasons = ["Identical executions within the suppression window are folded "
                           "into one record. Set the suppression interval to 0 to record each one."]
        return summary

    def tick(self) -> None:
        with self._lock:
            self._flush_expired_locked(self.clock())

    def flush(self) -> None:
        with self._lock:
            for state in self._windows.values():
                if state["count"] > 0:
                    self._emit_locked(self._summary_for(state))
            self._windows.clear()

    def _emit_locked(self, event: MonitorEvent) -> None:
        self.total += 1
        self.counts[event.severity] = self.counts.get(event.severity, 0) + 1
        self._recent.append(event)
        if self.logger is not None and self.config.event_logging:
            self.logger.write(event.to_dict())
        if self.config.console_alerts and severity_at_least(event.severity, self.config.min_severity):
            self.displayed += 1
            self.notifier.emit(format_event_for_console(event))

    def record_status(self, detail: str, severity: str = "LOW", show: bool = False,
                      backend: str = "") -> None:
        """Log a monitor lifecycle message (start, stop, fallback, error)."""
        with self._lock:
            event = MonitorEvent("monitor_status", self.clock(), backend, severity, None, "", [],
                                 [], detail)
            self._recent.append(event)
            if self.logger is not None and self.config.event_logging:
                self.logger.write(event.to_dict())
        if show and self.config.console_alerts:
            self.notifier.emit("[%s] [NOTICE] NetSpecter monitor: %s" % (
                datetime.now().strftime("%H:%M:%S"), detail))

    def recent(self, count: int = 20, minimum: str = "LOW") -> List[MonitorEvent]:
        with self._lock:
            items = [ev for ev in self._recent if severity_at_least(ev.severity, minimum)
                     or ev.event_type == "monitor_status"]
        return items[-count:]

    def snapshot_counts(self) -> Dict[str, Any]:
        with self._lock:
            return {"total": self.total, "by_severity": dict(self.counts),
                    "duplicates_dropped": self.duplicates_dropped, "folded": self.folded,
                    "displayed": self.displayed}


# -----------------------------
# Backend: psutil polling (Windows, Termux, Linux fallback)
# -----------------------------

class BackendError(Exception):
    """A backend failed in a way the monitor should react to."""


class PollingBackend:
    """Snapshot comparison keyed by (PID, process creation time).

    Kernel threads (Linux) are skipped: they are not program executions and would flood the log.

    Limitation: a process that starts and exits between two snapshots is never seen.
    """

    name = BACKEND_POLLING

    def __init__(self, config: MonitorConfig, platform_name: Optional[str] = None):
        self.config = config
        self.platform_name = platform_name or detect_platform()
        self.visible_processes = 0
        self._known: Dict[Tuple[int, Optional[float]], Dict[str, Any]] = {}
        self._details: Dict[Tuple[int, Optional[float]], ProcessInfo] = {}
        self._ids: Dict[Tuple[int, Optional[float]], str] = {}
        self._kthreads: Dict[Tuple[int, Optional[float]], bool] = {}

    def start(self) -> Tuple[bool, str]:
        if psutil is None:
            return False, "psutil is not installed (python -m pip install psutil)"
        try:
            self._known = self._snapshot()
        except Exception as exc:
            return False, "could not list processes: %s" % exc
        self.visible_processes = len(self._known)
        return True, "baseline of %d visible processes captured" % self.visible_processes

    def _snapshot(self) -> Dict[Tuple[int, Optional[float]], Dict[str, Any]]:
        snapshot = {}
        check_kthreads = self.platform_name == "linux"
        kthread_cache: Dict[Tuple[int, Optional[float]], bool] = {}
        for proc in psutil.process_iter(["pid", "ppid", "name", "create_time"]):
            data = proc.info
            ctime = data.get("create_time")
            key = (data["pid"], round(ctime, 3) if ctime is not None else None)
            if check_kthreads:
                if key not in self._kthreads:
                    self._kthreads[key] = is_kernel_thread(data["pid"])
                kthread_cache[key] = self._kthreads[key]
                if kthread_cache[key]:
                    continue
            snapshot[key] = data
        if check_kthreads:
            self._kthreads = kthread_cache
        return snapshot

    def _exec_id(self, key: Tuple[int, Optional[float]], now: float) -> str:
        existing = self._ids.get(key)
        if existing:
            return existing
        pid, ctime = key
        stamp = int(ctime * 1000) if ctime is not None else "n%d" % int(now * 1000)
        value = "%d:p%s" % (pid, stamp)
        self._ids[key] = value
        return value

    def poll(self, stop_event: threading.Event) -> List[RawEvent]:
        if stop_event.wait(self.config.poll_interval):
            return []
        try:
            current = self._snapshot()
        except Exception as exc:
            raise BackendError("process listing failed: %s" % exc)
        now = time.time()
        self.visible_processes = len(current)
        events: List[RawEvent] = []

        for key in sorted((k for k in current if k not in self._known), key=lambda k: (k[1] or 0, k[0])):
            pid, ctime = key
            info = collect_process_info(pid, expected_create_time=ctime)
            if info.gone:
                mini = current[key]
                info = ProcessInfo(pid=pid, name=mini.get("name"), ppid=mini.get("ppid"),
                                   create_time=ctime)
                info.parent_name = lookup_parent_name(info.ppid, ctime)
                info.missing += ["exe", "cmdline", "user"]
            self._details[key] = info
            events.append(RawEvent("start", now, info, self._exec_id(key, now), "", self.name))

        for key in sorted((k for k in self._known if k not in current), key=lambda k: (k[1] or 0, k[0])):
            info = self._details.pop(key, None)
            if info is None:
                mini = self._known[key]
                info = ProcessInfo(pid=key[0], name=mini.get("name"), ppid=mini.get("ppid"),
                                   create_time=key[1])
                info.missing += ["exe", "cmdline", "user"]
            exec_id = self._exec_id(key, now)
            self._ids.pop(key, None)
            events.append(RawEvent(
                "exit", now, info, exec_id,
                "Exit detected by snapshot comparison; the exact exit time is unknown "
                "(it happened within the last %.1fs)." % self.config.poll_interval, self.name))
        self._known = current
        return events

    def close(self) -> None:
        self._known = {}
        self._details = {}
        self._ids = {}

    def limitations(self) -> List[str]:
        notes = ["Polling compares process snapshots every %.1fs. A process that starts and "
                 "exits between two snapshots is never seen, so short-lived processes can be "
                 "missed." % self.config.poll_interval,
                 "Exit times are only known to within one polling interval."]
        if self.platform_name == "termux":
            notes.append("Android limits which processes Termux can see (normally only Termux's "
                         "own); this monitor does not have device-wide visibility.")
        if self.platform_name == "windows":
            notes.append("Some details of protected or other-user processes need an elevated "
                         "(Administrator) terminal.")
        return notes


# -----------------------------
# Backend: Linux Audit (auditd)
# -----------------------------

def find_auditctl() -> Optional[str]:
    found = shutil.which("auditctl")
    if found:
        return found
    for candidate in ("/sbin/auditctl", "/usr/sbin/auditctl"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def is_auditd_running() -> bool:
    if psutil is None:
        return False
    try:
        for proc in psutil.process_iter(["name"]):
            if proc.info.get("name") == "auditd":
                return True
    except psutil.Error:
        return False
    return False


def _audit_log_from_conf() -> Optional[str]:
    try:
        with open("/etc/audit/auditd.conf", "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                match = re.match(r"\s*log_file\s*=\s*(\S+)", line)
                if match:
                    return match.group(1)
    except OSError:
        pass
    return None


@dataclasses.dataclass
class AuditDiagnosis:
    applicable: bool
    auditctl_path: Optional[str] = None
    auditd_running: bool = False
    log_path: str = DEFAULT_AUDIT_LOG
    log_exists: bool = False
    log_readable: bool = False
    elevated: bool = False
    problems: List[str] = dataclasses.field(default_factory=list)

    @property
    def installed(self) -> bool:
        return self.auditctl_path is not None

    @property
    def usable(self) -> bool:
        return (self.applicable and self.auditd_running and self.log_exists
                and self.log_readable)

    @property
    def summary(self) -> str:
        return self.problems[0] if self.problems else "ready"


def diagnose_audit(config: MonitorConfig, platform_name: Optional[str] = None) -> AuditDiagnosis:
    """Read-only checks. Never runs auditctl, sudo or any command that needs privileges."""
    platform_name = platform_name or detect_platform()
    if platform_name != "linux":
        return AuditDiagnosis(False, problems=["Linux Audit is only used on Linux."])

    diag = AuditDiagnosis(True, elevated=is_elevated())
    diag.auditctl_path = find_auditctl()
    diag.auditd_running = is_auditd_running()
    path = config.audit_log_path
    if path == DEFAULT_AUDIT_LOG and not os.path.exists(path):
        path = _audit_log_from_conf() or path
    diag.log_path = path
    diag.log_exists = os.path.exists(path)
    diag.log_readable = diag.log_exists and os.access(path, os.R_OK)

    if not diag.installed and not diag.auditd_running:
        diag.problems.append("auditd is not installed.")
    elif not diag.auditd_running:
        diag.problems.append("The auditd service is not running.")
    if diag.auditd_running or diag.installed:
        if not diag.log_exists:
            diag.problems.append("Audit log not found at %s." % path)
        elif not diag.log_readable:
            diag.problems.append(
                "Permission denied reading %s. Run NetSpecter as root, or read access must be "
                "granted (see log_group in /etc/audit/auditd.conf)." % path)
    return diag


def persistent_rules_text() -> str:
    lines = ["# NetSpecter process-execution rules"]
    lines += ["-a " + " ".join(spec) for spec in AUDIT_RULE_SPECS]
    return "\n".join(lines)


def audit_manual_instructions(diag: Optional[AuditDiagnosis] = None) -> str:
    out = [
        "Manual Linux Audit setup (NetSpecter never runs sudo or changes audit settings by itself):",
        "",
        "1. Install auditd (Debian/Ubuntu/Kali):",
        "     sudo apt install auditd",
        "2. Start it and enable it at boot:",
        "     sudo systemctl enable --now auditd",
        "3. Load NetSpecter's rules for this boot only:",
    ]
    out += ["     sudo auditctl -a " + " ".join(spec) for spec in AUDIT_RULE_SPECS]
    out += [
        "   (If the arch=b32 line is rejected, your system has no 32-bit support; skip it.)",
        "   To keep them across reboots instead, put these lines in",
        "   /etc/audit/rules.d/netspecter.rules and run 'sudo augenrules --load'.",
        "   Note: augenrules --load reloads ALL rule files, so review your other rules first.",
        "4. Let NetSpecter read the log: run it with sudo, or grant your user read access to",
        "   /var/log/audit/audit.log (the log_group setting in /etc/audit/auditd.conf).",
        "5. To remove NetSpecter's rules later (leaves all other rules alone):",
    ]
    out += ["     sudo auditctl -d " + " ".join(spec) for spec in AUDIT_RULE_SPECS]
    if diag and diag.problems:
        out += ["", "Detected on this system:"] + ["  - " + problem for problem in diag.problems]
    return "\n".join(out)


# --- audit log parsing -------------------------------------------------

_AUDIT_LINE = re.compile(r"^type=(\w+)\s+msg=audit\((\d+(?:\.\d+)?):(\d+)\):\s?(.*)$")
_AUDIT_FIELD = re.compile(r'(\w+(?:\[\d+\])?)=("(?:[^"\\]|\\.)*"|\'[^\']*\'|[^\s\x1d]+)')
_HEX_ONLY = re.compile(r"^[0-9A-Fa-f]+$")
_AUDIT_UNSET_UID = 4294967295


def parse_audit_fields(text: str) -> Dict[str, str]:
    fields: Dict[str, str] = {}
    for match in _AUDIT_FIELD.finditer(text):
        fields.setdefault(match.group(1), match.group(2))
    return fields


def audit_decode(value: Optional[str]) -> Optional[str]:
    """Audit prints strings quoted, or hex-encoded when they contain special characters."""
    if value is None or value == "(null)":
        return None
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1]
    if len(value) % 2 == 0 and _HEX_ONLY.match(value):
        try:
            return bytes.fromhex(value).decode("utf-8", "replace")
        except ValueError:
            return value
    return value


def _audit_int(value: Optional[str]) -> Optional[int]:
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def _audit_keys(fields: Dict[str, str]) -> List[str]:
    raw = audit_decode(fields.get("key"))
    if not raw:
        return []
    return [part for part in re.split(r"[\x1d,]", raw) if part]


def _argv_from_records(execve_records: List[Dict[str, str]],
                       proctitle: Optional[str]) -> List[str]:
    merged: Dict[str, str] = {}
    argc: Optional[int] = None
    for record in execve_records:
        if argc is None:
            argc = _audit_int(record.get("argc"))
        merged.update(record)
    args: List[str] = []
    for index in range(argc if argc is not None else 256):
        whole = merged.get("a%d" % index)
        if whole is not None:
            args.append(audit_decode(whole) or "")
            continue
        pieces = []
        part = 0
        while "a%d[%d]" % (index, part) in merged:
            pieces.append(audit_decode(merged["a%d[%d]" % (index, part)]) or "")
            part += 1
        if pieces:
            args.append("".join(pieces))
        elif argc is None:
            break
        else:
            args.append("?")
    if not args and proctitle:
        decoded = audit_decode(proctitle) or ""
        args = [piece for piece in decoded.split("\x00") if piece]
    return args


@dataclasses.dataclass
class AuditExec:
    timestamp: float
    serial: str
    pid: int
    ppid: Optional[int]
    uid: Optional[int]
    auid: Optional[int]
    comm: Optional[str]
    exe: Optional[str]
    argv: List[str]
    success: bool


class AuditEventAssembler:
    """Groups audit records that share one event serial and extracts execve events."""

    def __init__(self, stale_seconds: float = 2.0):
        self.stale_seconds = stale_seconds
        self._groups: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def feed(self, line: str, now: float) -> List[AuditExec]:
        match = _AUDIT_LINE.match(line.rstrip("\r\n"))
        if not match:
            return []
        rtype, ts, serial, rest = match.groups()
        group_key = (ts, serial)
        group = self._groups.get(group_key)
        if group is None:
            group = {"seen": now, "records": collections.defaultdict(list)}
            self._groups[group_key] = group
        if rtype == "PROCTITLE":
            group["records"][rtype].append({"proctitle": parse_audit_fields(rest).get("proctitle", "")})
        else:
            group["records"][rtype].append(parse_audit_fields(rest))
        if rtype == "EOE":
            return self._finish(group_key)
        return []

    def flush_stale(self, now: float) -> List[AuditExec]:
        done: List[AuditExec] = []
        for group_key in [k for k, g in self._groups.items() if now - g["seen"] >= self.stale_seconds]:
            done += self._finish(group_key)
        return done

    def _finish(self, group_key: Tuple[str, str]) -> List[AuditExec]:
        group = self._groups.pop(group_key, None)
        if group is None:
            return []
        records = group["records"]
        syscall_records = records.get("SYSCALL")
        if not syscall_records:
            return []
        sysrec = syscall_records[0]
        if not any(key.startswith(AUDIT_KEY_PREFIX) for key in _audit_keys(sysrec)):
            return []
        pid = _audit_int(sysrec.get("pid"))
        if pid is None:
            return []
        proctitle = records["PROCTITLE"][0]["proctitle"] if records.get("PROCTITLE") else None
        argv = _argv_from_records(records.get("EXECVE", []), proctitle)
        auid = _audit_int(sysrec.get("auid"))
        euid = _audit_int(sysrec.get("euid"))
        return [AuditExec(
            timestamp=float(group_key[0]), serial=group_key[1], pid=pid,
            ppid=_audit_int(sysrec.get("ppid")),
            uid=euid if euid is not None else _audit_int(sysrec.get("uid")),
            auid=None if auid in (None, _AUDIT_UNSET_UID) else auid,
            comm=audit_decode(sysrec.get("comm")), exe=audit_decode(sysrec.get("exe")),
            argv=argv, success=sysrec.get("success", "yes") == "yes")]


class AuditBackend:
    """Tails the auditd log for execve events tagged with NetSpecter's rule key.

    Exit events come from a liveness check of the PIDs seen starting, because auditing
    every exit_group syscall would be very expensive and is not enabled.
    """

    name = BACKEND_AUDIT
    PID_REUSE_TOLERANCE = 2.0
    MAX_TRACKED = 20000

    def __init__(self, config: MonitorConfig, platform_name: Optional[str] = None):
        self.config = config
        self.platform_name = platform_name or detect_platform()
        self.diagnosis: Optional[AuditDiagnosis] = None
        self.visible_processes = 0
        self.last_verified: Optional[float] = None
        self._path = config.audit_log_path
        self._fh = None
        self._inode: Optional[int] = None
        self._buffer = b""
        self._assembler = AuditEventAssembler()
        self._tracked: "collections.OrderedDict[int, Tuple[str, float, ProcessInfo]]" = collections.OrderedDict()
        self._names = _BoundedMap(2048)
        self._pending: List[RawEvent] = []
        self._token: Optional[str] = None
        self._token_deadline: Optional[float] = None
        self._token_seen = False
        self._next_heartbeat = 0.0
        self._next_health = 0.0
        self._next_exit_check = 0.0

    # -- lifecycle --------------------------------------------------------
    def start(self) -> Tuple[bool, str]:
        diag = diagnose_audit(self.config, self.platform_name)
        self.diagnosis = diag
        if not diag.usable:
            return False, diag.summary
        self._path = diag.log_path
        try:
            self._open(seek_end=True)
        except OSError as exc:
            return False, "Cannot open %s: %s" % (self._path, exc)
        if not self._run_selftest():
            self.close()
            return False, ("The audit log is readable, but NetSpecter's execve rule did not "
                           "produce an event within %.0fs. The rules are probably not loaded "
                           "(or audit is locked/disabled)." % AUDIT_SELFTEST_TIMEOUT)
        self._next_heartbeat = time.monotonic() + AUDIT_HEARTBEAT_SECONDS
        self._next_health = time.monotonic() + 30.0
        return True, "audit events verified end-to-end with a self-test"

    def close(self) -> None:
        if self._fh is not None:
            try:
                self._fh.close()
            except OSError:
                pass
            self._fh = None
        self._tracked.clear()

    def _open(self, seek_end: bool) -> None:
        handle = open(self._path, "rb")
        self._fh = handle
        self._inode = os.fstat(handle.fileno()).st_ino
        self._buffer = b""
        if seek_end:
            handle.seek(0, os.SEEK_END)

    # -- self-test --------------------------------------------------------
    def _spawn_selftest(self) -> bool:
        self._token = "netspecter-selftest-" + os.urandom(6).hex()
        self._token_seen = False
        exe = shutil.which("true") or "/bin/true"
        try:
            subprocess.run([exe, self._token], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=5, check=False)
        except (OSError, subprocess.SubprocessError):
            self._token = None
            return False
        self._token_deadline = time.monotonic() + AUDIT_SELFTEST_TIMEOUT
        return True

    def _run_selftest(self) -> bool:
        if not self._spawn_selftest():
            return False
        while time.monotonic() < (self._token_deadline or 0):
            self._pending += self._collect()
            if self._token_seen:
                self._token_deadline = None
                self.last_verified = time.time()
                return True
            time.sleep(0.1)
        return False

    # -- reading ----------------------------------------------------------
    def _read_lines(self) -> List[str]:
        if self._fh is None:
            raise BackendError("audit log is not open")
        chunks = []
        while True:
            data = self._fh.read(1 << 20)
            if not data:
                break
            chunks.append(data)
        try:
            stat = os.stat(self._path)
        except OSError as exc:
            raise BackendError("audit log is no longer accessible: %s" % exc)
        rotated = stat.st_ino != self._inode or stat.st_size < self._fh.tell()
        raw = self._buffer + b"".join(chunks)
        pieces = raw.split(b"\n")
        self._buffer = pieces.pop()
        lines = [piece.decode("utf-8", "replace") for piece in pieces]
        if rotated:
            self._fh.close()
            try:
                self._open(seek_end=False)
            except OSError as exc:
                raise BackendError("cannot reopen rotated audit log: %s" % exc)
        return lines

    def _collect(self) -> List[RawEvent]:
        monotonic_now = time.monotonic()
        execs: List[AuditExec] = []
        for line in self._read_lines():
            execs += self._assembler.feed(line, monotonic_now)
        execs += self._assembler.flush_stale(monotonic_now)
        events: List[RawEvent] = []
        for item in execs:
            if self._token and any(self._token in arg for arg in item.argv):
                self._token_seen = True
                continue
            if not item.success:
                continue
            events.append(self._to_raw(item))
        return events

    def _to_raw(self, item: AuditExec) -> RawEvent:
        info = ProcessInfo(
            pid=item.pid, name=item.comm, ppid=item.ppid, exe=item.exe,
            cmdline=prepare_cmdline(item.argv), uid=item.uid, auid=item.auid,
            username=username_for_uid(item.uid))
        if info.username is None:
            info.missing.append("user")
        if not item.argv:
            info.missing.append("cmdline")
        info.create_time = self._start_time(item.pid, item.timestamp)
        if info.create_time is None:
            info.missing.append("process_start")
        info.parent_name = self._parent_name(item.ppid, item.timestamp)
        if info.parent_name is None and item.ppid:
            info.missing.append("parent_name")
        if item.comm:
            self._names.put(item.pid, item.comm)
        exec_id = "%d:a%s" % (item.pid, item.serial)
        self._tracked[item.pid] = (exec_id, item.timestamp, info)
        self._tracked.move_to_end(item.pid)
        while len(self._tracked) > self.MAX_TRACKED:
            self._tracked.popitem(last=False)
        return RawEvent("start", item.timestamp, info, exec_id, "", self.name)

    def _start_time(self, pid: int, event_ts: float) -> Optional[float]:
        if psutil is None:
            return None
        try:
            created = psutil.Process(pid).create_time()
        except (psutil.Error, OSError):
            return None
        return created if created <= event_ts + self.PID_REUSE_TOLERANCE else None

    def _parent_name(self, ppid: Optional[int], event_ts: float) -> Optional[str]:
        if not ppid:
            return None
        if psutil is not None:
            try:
                parent = psutil.Process(ppid)
                if parent.create_time() <= event_ts + self.PID_REUSE_TOLERANCE:
                    return parent.name()
            except (psutil.Error, OSError):
                pass
        return self._names.get(ppid)

    # -- polling entry point ----------------------------------------------
    def poll(self, stop_event: threading.Event) -> List[RawEvent]:
        if stop_event.wait(AUDIT_TICK_SECONDS):
            return []
        events = self._pending
        self._pending = []
        events += self._collect()
        now = time.time()
        mono = time.monotonic()

        if self._token_deadline is not None:
            if self._token_seen:
                self._token_deadline = None
                self.last_verified = now
            elif mono > self._token_deadline:
                raise BackendError("the periodic audit self-test event was not observed; "
                                   "audit rules may have been removed or audit disabled")
        elif mono >= self._next_heartbeat:
            self._next_heartbeat = mono + AUDIT_HEARTBEAT_SECONDS
            self._spawn_selftest()

        if mono >= self._next_health:
            self._next_health = mono + 30.0
            if not is_auditd_running():
                raise BackendError("the auditd service is no longer running")

        if mono >= self._next_exit_check:
            self._next_exit_check = mono + self.config.poll_interval
            events += self._check_exits(now)
        return events

    def _process_gone(self, pid: int, exec_ts: float) -> bool:
        try:
            proc = psutil.Process(pid)
            if proc.create_time() > exec_ts + self.PID_REUSE_TOLERANCE:
                return True
            return proc.status() == psutil.STATUS_ZOMBIE
        except psutil.NoSuchProcess:
            return True
        except (psutil.Error, OSError):
            return False

    def _check_exits(self, now: float) -> List[RawEvent]:
        if psutil is None:
            return []
        events = []
        for pid, (exec_id, exec_ts, info) in list(self._tracked.items()):
            if self._process_gone(pid, exec_ts):
                del self._tracked[pid]
                events.append(RawEvent(
                    "exit", now, info, exec_id,
                    "Exit detected by a liveness check of this PID; the exact exit time is "
                    "unknown (within about %.1fs)." % self.config.poll_interval, self.name))
        return events

    def limitations(self) -> List[str]:
        return [
            "Execution events come from the kernel audit subsystem, so short-lived processes "
            "are captured as long as auditd is running and NetSpecter's rules are loaded.",
            "Exit events are found by checking whether tracked PIDs still exist, so exit times "
            "are only accurate to about %.1fs." % self.config.poll_interval,
            "Processes started before monitoring began are not reported. Events are read from "
            "the audit log, which auditd may write with a small delay.",
        ]


# --- audit rule management ----------------------------------------------

def normalise_audit_rule(rule: str) -> Tuple[Any, ...]:
    """Canonical form so 'auditctl -l' output (-F key=x or -k x) compares equal to our specs."""
    tokens = rule.split()
    action: Tuple[str, ...] = ()
    syscalls: set = set()
    fields: List[str] = []
    key = None
    index = 0
    while index < len(tokens):
        token = tokens[index]
        nxt = tokens[index + 1] if index + 1 < len(tokens) else ""
        if token in ("-a", "-A"):
            action = tuple(sorted(nxt.split(",")))
            index += 2
        elif token == "-S":
            syscalls.update(nxt.split(","))
            index += 2
        elif token == "-F":
            if nxt.startswith("key="):
                key = nxt[4:]
            else:
                fields.append(nxt)
            index += 2
        elif token == "-k":
            key = nxt
            index += 2
        else:
            index += 1
    return (action, tuple(sorted(syscalls)), tuple(sorted(fields)), key)


def _our_rule_forms() -> Dict[Tuple[Any, ...], Tuple[str, ...]]:
    return {normalise_audit_rule("-a " + " ".join(spec)): spec for spec in AUDIT_RULE_SPECS}


@dataclasses.dataclass
class RuleActionResult:
    ok: bool
    messages: List[str] = dataclasses.field(default_factory=list)
    commands: List[List[str]] = dataclasses.field(default_factory=list)


class AuditRuleManager:
    """Installs and removes only NetSpecter's own audit rules (key prefix 'netspecter_').

    Never calls sudo, never uses -D (delete all), -e, -R or any command that edits other
    rules, and refuses to change anything without explicit confirmation and root.
    """

    ALLOWED_FLAGS = ("-a", "-d", "-l", "-s")

    def __init__(self, config: MonitorConfig, runner: Optional[Callable[..., Any]] = None,
                 elevated: Optional[bool] = None, auditctl_path: Optional[str] = None):
        self.config = config
        self._runner = runner or subprocess.run
        self._elevated = elevated
        self._auditctl = auditctl_path

    @property
    def elevated(self) -> bool:
        return is_elevated() if self._elevated is None else self._elevated

    def _run(self, args: List[str]) -> Tuple[int, str, str]:
        if not args or args[0] not in self.ALLOWED_FLAGS:
            raise ValueError("refusing to run auditctl with %r" % (args[:1],))
        path = self._auditctl or find_auditctl()
        if path is None:
            return 127, "", "auditctl not found"
        try:
            done = self._runner([path] + args, capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.SubprocessError) as exc:
            return 127, "", str(exc)
        return done.returncode, done.stdout or "", done.stderr or ""

    def list_rules(self) -> Tuple[bool, List[str], str]:
        if not self.elevated:
            return False, [], "Listing audit rules needs root. Run: sudo auditctl -l"
        code, out, err = self._run(["-l"])
        if code != 0:
            return False, [], (err or out).strip() or "auditctl -l failed (exit %d)" % code
        lines = [line.strip() for line in out.splitlines() if line.strip().startswith("-")]
        return True, lines, ""

    def summarise(self) -> Dict[str, Any]:
        ok, lines, error = self.list_rules()
        if not ok:
            return {"ok": False, "error": error}
        ours = _our_rule_forms()
        owned = [line for line in lines if normalise_audit_rule(line) in ours]
        return {"ok": True, "total": len(lines), "owned": len(owned),
                "other": len(lines) - len(owned), "error": ""}

    def _locked(self) -> bool:
        code, out, _ = self._run(["-s"])
        return code == 0 and re.search(r"\benabled\s+2\b", out) is not None

    def _gate(self, confirmed: bool, verb: str) -> Optional[RuleActionResult]:
        if not confirmed:
            return RuleActionResult(False, ["%s needs explicit confirmation; nothing was changed." % verb])
        if (self._auditctl or find_auditctl()) is None:
            return RuleActionResult(False, ["auditctl was not found, so auditd does not appear "
                                            "to be installed.", audit_manual_instructions()])
        if not self.elevated:
            return RuleActionResult(False, [
                "Changing audit rules needs root and NetSpecter does not use sudo on its own. "
                "Nothing was changed.", audit_manual_instructions()])
        return None

    def install(self, confirmed: bool = False) -> RuleActionResult:
        refusal = self._gate(confirmed, "Installing audit rules")
        if refusal:
            return refusal
        result = RuleActionResult(True)
        ok, lines, error = self.list_rules()
        if not ok:
            return RuleActionResult(False, ["Could not read the current rules first: " + error])
        if self._locked():
            return RuleActionResult(False, [
                "Audit configuration is locked (enabled 2); rules cannot be added until reboot."])
        loaded = {normalise_audit_rule(line) for line in lines}
        installed_now = []
        for spec in AUDIT_RULE_SPECS:
            if normalise_audit_rule("-a " + " ".join(spec)) in loaded:
                result.messages.append("Already loaded: -a " + " ".join(spec))
                continue
            command = ["-a"] + list(spec)
            result.commands.append(command)
            code, out, err = self._run(command)
            if code == 0:
                installed_now.append(spec)
                result.messages.append("Added: -a " + " ".join(spec))
            elif "arch=b32" in spec:
                result.messages.append("Skipped 32-bit rule (%s)" % ((err or out).strip() or code))
            else:
                result.ok = False
                result.messages.append("Failed: -a %s (%s)" % (" ".join(spec), (err or out).strip() or code))
                break
        if installed_now:
            self._record(installed_now, add=True)
        return result

    def remove(self, confirmed: bool = False) -> RuleActionResult:
        refusal = self._gate(confirmed, "Removing audit rules")
        if refusal:
            return refusal
        ok, lines, error = self.list_rules()
        if not ok:
            return RuleActionResult(False, ["Could not read the current rules first: " + error])
        ours = _our_rule_forms()
        result = RuleActionResult(True)
        removed = []
        for line in lines:
            spec = ours.get(normalise_audit_rule(line))
            if spec is None:
                continue
            command = ["-d"] + list(spec)
            result.commands.append(command)
            code, out, err = self._run(command)
            if code == 0:
                removed.append(spec)
                result.messages.append("Removed: -a " + " ".join(spec))
            else:
                result.ok = False
                result.messages.append("Failed to remove -a %s (%s)" % (" ".join(spec), (err or out).strip() or code))
        if not result.commands:
            result.messages.append("No NetSpecter-managed audit rules are loaded. Other rules were not touched.")
        else:
            result.messages.append("%d other audit rule(s) were left untouched." % (len(lines) - len(removed)))
        if removed:
            self._record(removed, add=False)
        return result

    def _record(self, specs: List[Tuple[str, ...]], add: bool) -> None:
        path = self.config.audit_state_path
        try:
            with open(path, "r", encoding="utf-8") as handle:
                state = json.load(handle)
        except (OSError, ValueError):
            state = {}
        recorded = {tuple(item["spec"]): item for item in state.get("rules", [])}
        for spec in specs:
            if add:
                recorded[tuple(spec)] = {"spec": list(spec), "installed_at": utc_iso(time.time()),
                                         "method": "auditctl (runtime)"}
            else:
                recorded.pop(tuple(spec), None)
        try:
            ensure_private_dir(self.config.data_dir)
            with open(path, "w", encoding="utf-8") as handle:
                json.dump({"rules": list(recorded.values())}, handle, indent=2)
        except OSError:
            pass


# -----------------------------
# Port-to-process attribution and exposure analysis
# -----------------------------

_SCOPE_EXPOSURE_ORDER = {"loopback": 0, "link-local": 1, "multicast": 1, "unknown": 2,
                         "private": 2, "public": 3, "all": 4}

_SERVICE_NOTES = {
    21: ("FTP", "FTP sends credentials and data unencrypted unless FTPS is configured.", 1),
    22: ("SSH", "SSH is a remote login service; expected if you use it, best with key-based login.", 0),
    23: ("Telnet", "Telnet sends passwords and data unencrypted and is rarely needed today.", 2),
    53: ("DNS", "DNS servers are only needed here if this machine answers DNS queries for others.", 0),
    80: ("HTTP", "A web server; exposure is expected if you intentionally host a site.", 0),
    135: ("Windows RPC", "The Windows RPC endpoint mapper is normally present on Windows.", 0),
    139: ("NetBIOS", "NetBIOS/SMB file sharing should normally be reachable only from trusted networks.", 1),
    443: ("HTTPS", "A web server; exposure is expected if you intentionally host a site.", 0),
    445: ("SMB", "SMB file sharing should normally be reachable only from trusted networks.", 1),
    631: ("CUPS", "Printer sharing is usually only needed on the local network.", 1),
    1433: ("SQL Server", "Database servers are usually meant for specific clients, not every network.", 1),
    2375: ("Docker API", "The unencrypted Docker API gives root-equivalent control to anyone who can reach it.", 2),
    3306: ("MySQL", "Database servers are usually meant for specific clients, not every network.", 1),
    3389: ("RDP", "Remote Desktop is a common remote-access target and should be limited to trusted networks.", 1),
    5432: ("PostgreSQL", "Database servers are usually meant for specific clients, not every network.", 1),
    5900: ("VNC", "VNC remote desktop is often weakly protected; limit it to trusted networks.", 1),
    5985: ("WinRM", "WinRM allows remote administration and should be limited to trusted networks.", 1),
    6379: ("Redis", "Redis has historically been run without authentication, which makes exposure risky.", 2),
    9200: ("Elasticsearch", "Elasticsearch has historically been run without authentication.", 2),
    11211: ("Memcached", "Memcached normally has no authentication and should not be network-facing.", 2),
    27017: ("MongoDB", "MongoDB has historically been run without authentication.", 2),
}

_SCOPE_TEXT = {
    "loopback": "Bound to localhost only, so it is reachable from this machine but not from the network.",
    "link-local": "Bound to a link-local address, so it is reachable only from the directly attached network segment.",
    "multicast": "Bound to a multicast group address, which is how discovery protocols receive announcements.",
    "private": "Bound to a specific private/LAN address, so it is reachable from that network only.",
    "public": "Bound to a specific publicly routable address, so it may be reachable from the internet if no firewall blocks it.",
    "all": "Not restricted to localhost: it listens on every network interface and may be reachable from any network this machine is attached to. Whether it is actually reachable from outside depends on your firewall and router.",
    "unknown": "The bind address could not be interpreted.",
}


def classify_bind_address(ip: str) -> Tuple[str, str]:
    text = (ip or "").split("%")[0]
    if text == "":
        return "all", "all interfaces"
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return "unknown", "unrecognised address"
    if addr.version == 6 and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.is_unspecified:
        return "all", "all interfaces"
    if addr.is_loopback:
        return "loopback", "localhost only"
    if addr.is_link_local:
        return "link-local", "link-local only"
    if addr.is_multicast:
        return "multicast", "multicast group"
    if addr.is_global:
        return "public", "specific public address"
    return "private", "specific interface (LAN)"


def is_all_interfaces(ip: str) -> bool:
    return classify_bind_address(ip)[0] == "all"


def format_endpoint(ip: str, port: int) -> str:
    return "[%s]:%s" % (ip, port) if ":" in (ip or "") else "%s:%s" % (ip, port)


def assess_listener(entry: Dict[str, Any]) -> Dict[str, str]:
    """Risk level for one listening socket, with the reasoning behind it."""
    scope = entry["scope"]
    label, note, level = _SERVICE_NOTES.get(entry["port"], (None, None, 0))
    rank = 1 if scope in ("all", "public", "unknown") else 0
    if scope not in ("loopback", "link-local", "multicast"):
        if level >= 1:
            rank = max(rank, 1)
        if level >= 2 and scope in ("all", "public"):
            rank = 2
    risk = SEVERITIES[rank]

    parts = [_SCOPE_TEXT[scope]]
    if entry["ip"].startswith("::") and scope == "all":
        parts.append("On most systems an IPv6 wildcard socket also accepts IPv4 connections.")
    if entry["proto"] == "UDP":
        parts.append("UDP has no listening state; this socket is bound and can receive datagrams.")
    if note and scope not in ("loopback",):
        parts.append("Port %d is commonly %s. %s" % (entry["port"], label, note))
    if not entry["pids"]:
        parts.append("The owning process could not be determined (insufficient permissions, "
                     "or it exited).")
    suggestion = ("No action needed unless you do not recognise this service."
                  if rank == 0 else
                  "Confirm you need this service. If only local use is needed, bind it to "
                  "127.0.0.1 (or ::1); otherwise restrict it with a firewall.")
    return {"risk": risk, "reason": " ".join(parts), "suggestion": suggestion,
            "service": label or ""}


def _network_error_text(exc: BaseException, platform_name: str) -> str:
    base = "Could not read network connections (%s)." % (str(exc) or type(exc).__name__)
    if platform_name == "termux":
        return base + (" Android restricts network information for apps such as Termux unless "
                       "the device is rooted, so listening ports may be unavailable.")
    if platform_name == "windows":
        return base + " Try an Administrator terminal for protected processes."
    return base + " Try running as root for full visibility."


def get_listening_sockets(include_udp: bool = True,
                          platform_name: Optional[str] = None) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    """Listening TCP sockets and bound UDP sockets (IPv4 and IPv6) with their owning process.

    Returns (entries, error). On failure entries is empty and error explains why.
    """
    platform_name = platform_name or detect_platform()
    if psutil is None:
        return [], "psutil is not installed (python -m pip install psutil)."
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.Error, OSError, NotImplementedError) as exc:
        return [], _network_error_text(exc, platform_name)

    merged: Dict[Tuple[str, str, int], Dict[str, Any]] = {}
    for conn in connections:
        if not conn.laddr:
            continue
        if conn.type == socket.SOCK_STREAM:
            if conn.status != psutil.CONN_LISTEN:
                continue
            proto, state = "TCP", "LISTEN"
        elif conn.type == socket.SOCK_DGRAM:
            if not include_udp or conn.raddr:
                continue
            proto, state = "UDP", "BOUND"
        else:
            continue
        ip, port = conn.laddr[0], conn.laddr[1]
        entry = merged.get((proto, ip, port))
        if entry is None:
            scope, scope_label = classify_bind_address(ip)
            entry = {"proto": proto, "family": "IPv6" if conn.family == socket.AF_INET6 else "IPv4",
                     "ip": ip, "port": port, "state": state, "pids": [],
                     "scope": scope, "scope_label": scope_label}
            merged[(proto, ip, port)] = entry
        if conn.pid and conn.pid not in entry["pids"]:
            entry["pids"].append(conn.pid)

    names: Dict[int, Optional[str]] = {}
    entries = []
    for key in sorted(merged, key=lambda k: (k[2], k[0], k[1])):
        entry = merged[key]
        entry["pids"].sort()
        procs = []
        for pid in entry["pids"]:
            if pid not in names:
                try:
                    names[pid] = psutil.Process(pid).name()
                except (psutil.Error, OSError):
                    names[pid] = None
            procs.append({"pid": pid, "name": names[pid] or "unknown"})
        entry["processes"] = procs
        entry.update(assess_listener(entry))
        entries.append(entry)
    return entries, None


def format_exposure_report(listeners: List[Dict[str, Any]]) -> str:
    """Readable summary of listening services: who, where, how exposed, and why it matters."""
    if not listeners:
        return "No listening services were found."
    groups: "collections.OrderedDict[str, List[Dict[str, Any]]]" = collections.OrderedDict()
    for entry in listeners:
        owners = ["%s (PID %d)" % (p["name"], p["pid"]) for p in entry["processes"]] or [
            "Unknown process (owner not visible)"]
        for owner in owners:
            groups.setdefault(owner, []).append(entry)

    lines = ["Listening services (%d socket%s):" % (len(listeners), "" if len(listeners) == 1 else "s")]
    for owner, items in groups.items():
        lines.append("  %s" % owner)
        reasons_seen = set()
        for entry in items:
            lines.append("    %-3s %-30s %-4s %-26s %s" % (
                entry["proto"], format_endpoint(entry["ip"], entry["port"]),
                "v6" if entry["family"] == "IPv6" else "v4", entry["scope_label"], entry["risk"]))
            if entry["reason"] not in reasons_seen:
                reasons_seen.add(entry["reason"])
                lines.append("        Why: %s" % entry["reason"])
    by_scope: Dict[str, int] = {}
    for entry in listeners:
        by_scope[entry["scope_label"]] = by_scope.get(entry["scope_label"], 0) + 1
    lines.append("  Summary: " + ", ".join("%d %s" % (n, s) for s, n in sorted(by_scope.items())))
    unknown = sum(1 for entry in listeners if not entry["pids"])
    if unknown:
        lines.append("  Note: %d socket(s) could not be matched to a process (permissions or "
                     "the owner exited)." % unknown)
    return "\n".join(lines)


def local_address_for(family: int) -> Optional[str]:
    target = "8.8.8.8" if family == socket.AF_INET else "2001:4860:4860::8888"
    sock = None
    try:
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.settimeout(2)
        sock.connect((target, 80))
        return sock.getsockname()[0]
    except OSError:
        return None
    finally:
        if sock is not None:
            sock.close()


def ipv6_network_info(fetch_public: bool = True) -> Dict[str, Any]:
    local = local_address_for(socket.AF_INET6) if socket.has_ipv6 else None
    is_global = False
    if local:
        try:
            is_global = ipaddress.ip_address(local.split("%")[0]).is_global
        except ValueError:
            is_global = False
    public = None
    if is_global and fetch_public:
        try:
            with urllib.request.urlopen("https://api6.ipify.org", timeout=5) as response:
                public = response.read().decode().strip()
        except Exception:
            public = None
    return {"local_ip6": local, "global": is_global, "public_ip6": public}


# -----------------------------
# Baseline snapshots and deltas (used by monitor mode)
# -----------------------------

def _process_key(data: Dict[str, Any]) -> Tuple[int, Optional[float]]:
    ctime = data.get("create_time")
    return (data["pid"], round(ctime, 3) if ctime is not None else None)


def snapshot_processes(skip: Optional[Callable[[Optional[str]], bool]] = None,
                       skip_kernel_threads: bool = True
                       ) -> Dict[Tuple[int, Optional[float]], Dict[str, Any]]:
    """Processes keyed by (PID, creation time) so a reused PID is a new process."""
    snapshot = {}
    for proc in psutil.process_iter(["pid", "ppid", "name", "create_time"]):
        data = proc.info
        if skip is not None and skip(data.get("name")):
            continue
        if skip_kernel_threads and is_kernel_thread(data["pid"]):
            continue
        snapshot[_process_key(data)] = data
    return snapshot


def diff_processes(old: Dict[Any, Dict[str, Any]], new: Dict[Any, Dict[str, Any]]
                   ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    order = lambda key: (key[1] or 0, key[0])
    started = [new[key] for key in sorted(new.keys() - old.keys(), key=order)]
    stopped = [old[key] for key in sorted(old.keys() - new.keys(), key=order)]
    return started, stopped


def snapshot_listeners() -> Tuple[Dict[Tuple[str, str, int], Dict[str, Any]], Optional[str]]:
    entries, error = get_listening_sockets()
    return {(e["proto"], e["ip"], e["port"]): e for e in entries}, error


def _owner_names(entry: Dict[str, Any]) -> frozenset:
    return frozenset(p["name"] for p in entry["processes"])


def diff_listeners(old: Dict[Any, Dict[str, Any]], new: Dict[Any, Dict[str, Any]]
                   ) -> List[Dict[str, Any]]:
    """Changes between two listener snapshots, each with a risk level and a reason.

    A socket that moved between bind addresses (for example 127.0.0.1 to 0.0.0.0) is reported
    as one exposure change instead of a closed port plus an opened port.
    """
    opened = [new[k] for k in sorted(new.keys() - old.keys(), key=lambda k: (k[2], k[0], k[1]))]
    closed = [old[k] for k in sorted(old.keys() - new.keys(), key=lambda k: (k[2], k[0], k[1]))]
    changes: List[Dict[str, Any]] = []

    for before in list(closed):
        for after in list(opened):
            same_socket = (before["proto"], before["family"], before["port"]) == (
                after["proto"], after["family"], after["port"])
            same_owner = bool(set(before["pids"]) & set(after["pids"])) or (
                _owner_names(before) and _owner_names(before) == _owner_names(after)) or (
                not before["pids"] and not after["pids"])
            if same_socket and same_owner:
                closed.remove(before)
                opened.remove(after)
                widened = (_SCOPE_EXPOSURE_ORDER[after["scope"]] > _SCOPE_EXPOSURE_ORDER[before["scope"]])
                if widened:
                    risk = max(after["risk"], "MEDIUM", key=SEVERITY_RANK.get)
                    reason = ("Port %d/%s was %s and is now %s. %s" % (
                        after["port"], after["proto"].lower(), before["scope_label"],
                        after["scope_label"], after["reason"]))
                else:
                    risk = "LOW"
                    reason = ("Port %d/%s was %s and is now %s; exposure did not increase." % (
                        after["port"], after["proto"].lower(), before["scope_label"],
                        after["scope_label"]))
                changes.append({"kind": "exposure_changed", "entry": after, "before": before,
                                "risk": risk, "reason": reason})
                break

    for entry in opened:
        changes.append({"kind": "opened", "entry": entry, "risk": entry["risk"],
                        "reason": "A new listening socket appeared since the baseline; this is "
                                  "normal when you start a service. " + entry["reason"]})
    for entry in closed:
        changes.append({"kind": "closed", "entry": entry, "risk": "LOW",
                        "reason": "The socket is no longer listening."})

    for key in sorted(old.keys() & new.keys(), key=lambda k: (k[2], k[0], k[1])):
        before, after = old[key], new[key]
        if before["processes"] and after["processes"] and _owner_names(before) != _owner_names(after):
            changes.append({
                "kind": "owner_changed", "entry": after, "before": before, "risk": "MEDIUM",
                "reason": "A different program now owns port %d/%s (was %s, now %s). This is "
                          "normal after you replace a service, but worth confirming." % (
                              after["port"], after["proto"].lower(),
                              ", ".join(sorted(_owner_names(before))),
                              ", ".join(sorted(_owner_names(after))))})
    return changes


def inspect_new_process(data: Dict[str, Any], platform_name: Optional[str] = None) -> Dict[str, Any]:
    """Details and an explained severity for a process found by snapshot comparison."""
    key = _process_key(data)
    info = collect_process_info(key[0], expected_create_time=key[1])
    if info.gone:
        info = ProcessInfo(pid=key[0], name=data.get("name"), ppid=data.get("ppid"),
                           create_time=key[1])
        info.missing += ["exe", "cmdline", "user"]
    result = classify_process(info, platform_name)
    return {"info": info, "severity": result.severity,
            "reasons": result.reasons + [result.basis], "indicators": result.codes}


# -----------------------------
# Monitor lifecycle
# -----------------------------

def probe_process_visibility() -> Dict[str, Any]:
    """How much per-process detail the current permissions allow."""
    total = no_exe = no_cmd = 0
    if psutil is None:
        return {"total": 0, "no_exe": 0, "no_cmdline": 0}
    try:
        for proc in psutil.process_iter(["exe", "cmdline"]):
            total += 1
            no_exe += proc.info.get("exe") is None
            no_cmd += proc.info.get("cmdline") is None
    except psutil.Error:
        pass
    return {"total": total, "no_exe": no_exe, "no_cmdline": no_cmd}


class NetSpecterMonitor:
    """Owns exactly one worker thread running exactly one backend."""

    MAX_FAILURES = 5

    def __init__(self, config: Optional[MonitorConfig] = None,
                 platform_name: Optional[str] = None,
                 notifier: Optional[ConsoleNotifier] = None):
        self.platform_name = platform_name or detect_platform()
        self.config = config or MonitorConfig.load(platform_name=self.platform_name)
        self.notifier = notifier or ConsoleNotifier()
        self.state = "STOPPED"
        self.failure_reason = ""
        self.backend_note = ""
        self.last_error = ""
        self.started_at: Optional[float] = None
        self.audit_diagnosis: Optional[AuditDiagnosis] = None
        self.visibility: Dict[str, Any] = {}
        self.pipeline: Optional[EventPipeline] = None
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._backend: Any = None
        self._logger: Optional[EventLogger] = None
        self._failures = 0

    # -- start / stop -----------------------------------------------------
    def start(self) -> bool:
        """Start monitoring unless a worker is already running. Never raises."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return self.state == "ACTIVE"
            try:
                return self._start_locked()
            except Exception as exc:
                self._teardown_locked()
                self.state = "FAILED"
                self.failure_reason = "unexpected error while starting: %s" % exc
                return False

    def _start_locked(self) -> bool:
        self.failure_reason = ""
        self.backend_note = ""
        self.last_error = ""
        self._failures = 0
        self._stop = threading.Event()
        self.state = "STARTING"

        self._logger = None
        if self.config.event_logging:
            self._logger = EventLogger(self.config.log_path, self.config.log_max_bytes,
                                       self.config.log_backups)
            self._logger.open()
        self.pipeline = EventPipeline(self.config, self._logger, self.notifier, self.platform_name)

        if self.platform_name == "linux":
            self.audit_diagnosis = diagnose_audit(self.config, self.platform_name)
        backend = self._select_backend()
        if backend is None:
            self.state = "FAILED"
            self.pipeline.record_status("Monitoring could not start: " + self.failure_reason,
                                        "MEDIUM")
            self._teardown_locked(keep_state=True)
            return False

        self._backend = backend
        self.visibility = probe_process_visibility()
        self.started_at = time.time()
        self._thread = threading.Thread(target=self._run, name="netspecter-monitor", daemon=True)
        self.state = "ACTIVE"
        self._thread.start()
        self.pipeline.record_status(
            "Monitoring started using %s." % BACKEND_LABELS[backend.name], "LOW",
            backend=backend.name)
        return True

    def _select_backend(self) -> Any:
        if self.platform_name == "linux":
            if self.config.backend == "auto":
                audit = AuditBackend(self.config, self.platform_name)
                ok, message = audit.start()
                if ok:
                    self.audit_diagnosis = audit.diagnosis or self.audit_diagnosis
                    return audit
                audit.close()
                self.backend_note = "Linux Audit not used: %s" % message
            else:
                self.backend_note = "Linux Audit not used: polling was selected in the settings."
        polling = PollingBackend(self.config, self.platform_name)
        ok, message = polling.start()
        if ok:
            return polling
        self.failure_reason = "psutil polling could not start: %s" % message
        return None

    def stop(self, timeout: float = 5.0) -> None:
        with self._lock:
            thread = self._thread
            self._stop.set()
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout)
        with self._lock:
            if self.pipeline is not None and self.state in ("ACTIVE", "STARTING"):
                self.pipeline.flush()
                self.pipeline.record_status(
                    "Monitoring stopped.", "LOW",
                    backend=self._backend.name if self._backend is not None else "")
            self._teardown_locked()
            if self.state != "FAILED":
                self.state = "STOPPED"

    def _teardown_locked(self, keep_state: bool = False) -> None:
        if self._backend is not None:
            try:
                self._backend.close()
            except Exception:
                pass
            self._backend = None
        if self._logger is not None:
            self._logger.close()
        if not keep_state:
            self._thread = None

    def restart(self) -> bool:
        self.stop()
        with self._lock:
            self.state = "STOPPED"
        return self.start()

    @property
    def thread_alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    # -- worker -----------------------------------------------------------
    def _run(self) -> None:
        while not self._stop.is_set():
            backend = self._backend
            if backend is None or self.pipeline is None:
                break
            try:
                events = backend.poll(self._stop)
            except Exception as exc:
                if not self._handle_backend_failure(exc):
                    break
                continue
            for raw in events:
                try:
                    self.pipeline.handle(raw)
                except Exception as exc:
                    self.last_error = "event handling failed: %s" % exc
            try:
                self.pipeline.tick()
            except Exception as exc:
                self.last_error = "suppression flush failed: %s" % exc
            self._failures = 0

    def _handle_backend_failure(self, exc: BaseException) -> bool:
        """Return True to keep the worker running."""
        reason = str(exc) or type(exc).__name__
        self.last_error = reason
        if self._backend is not None and self._backend.name == BACKEND_AUDIT:
            return self._fall_back_to_polling(reason)
        self._failures += 1
        if self.pipeline is not None:
            self.pipeline.record_status("Polling error: %s" % reason, "MEDIUM",
                                        show=self._failures == 1, backend=BACKEND_POLLING)
        if self._failures >= self.MAX_FAILURES:
            with self._lock:
                self.state = "FAILED"
                self.failure_reason = "polling failed %d times in a row: %s" % (self._failures, reason)
            return False
        self._stop.wait(1.0)
        return True

    def _fall_back_to_polling(self, reason: str) -> bool:
        with self._lock:
            try:
                self._backend.close()
            except Exception:
                pass
            polling = PollingBackend(self.config, self.platform_name)
            ok, message = polling.start()
            if not ok:
                self.state = "FAILED"
                self.failure_reason = "Linux Audit stopped (%s) and polling could not start: %s" % (
                    reason, message)
                self._backend = None
                return False
            self._backend = polling
            self.backend_note = "Linux Audit stopped working (%s); fell back to polling." % reason
        if self.pipeline is not None:
            self.pipeline.record_status(
                "Linux Audit stopped working (%s). Switched to psutil polling; short-lived "
                "processes can now be missed." % reason, "MEDIUM", show=True, backend=BACKEND_POLLING)
        return True

    # -- settings ---------------------------------------------------------
    def set_min_severity(self, value: str) -> str:
        severity = parse_severity(value, self.config.min_severity)
        with self._lock:
            self.config.min_severity = severity
        return severity

    # -- reporting --------------------------------------------------------
    def recent_events(self, count: int = 20, minimum: str = "LOW") -> List[MonitorEvent]:
        return self.pipeline.recent(count, minimum) if self.pipeline else []

    def status(self) -> Dict[str, Any]:
        with self._lock:
            backend = self._backend
            monitoring = "ACTIVE" if (self.state == "ACTIVE" and self.thread_alive
                                      and backend is not None) else (
                "FAILED" if self.state == "FAILED" else "INACTIVE")
            logger = self._logger
            if not self.config.event_logging:
                logging_state, logging_detail = "DISABLED", "turned off in settings"
            elif logger is not None and logger.active:
                logging_state, logging_detail = "ACTIVE", self.config.log_path
            else:
                logging_state = "INACTIVE"
                logging_detail = logger.error if logger is not None and logger.error else "not started"
            counts = self.pipeline.snapshot_counts() if self.pipeline else {}
            return {
                "monitoring": monitoring,
                "state": self.state,
                "backend": backend.name if backend is not None else None,
                "failure_reason": self.failure_reason,
                "backend_note": self.backend_note,
                "logging": logging_state,
                "logging_detail": logging_detail,
                "log_stats": ({"written": logger.written, "dropped": logger.dropped,
                               "rotations": logger.rotations} if logger else {}),
                "min_severity": self.config.min_severity,
                "poll_interval": self.config.poll_interval,
                "suppress_seconds": self.config.suppress_seconds,
                "platform": self.platform_name,
                "counts": counts,
                "last_error": self.last_error,
                "visible_processes": getattr(backend, "visible_processes", 0) if backend else 0,
            }

    def health(self) -> Tuple[str, List[str]]:
        """Overall health: OK, DEGRADED (running, with a problem), FAILED or INACTIVE."""
        with self._lock:
            if self.state == "FAILED":
                return "FAILED", [self.failure_reason or "the monitor failed"]
            if self.state == "ACTIVE" and not self.thread_alive:
                return "FAILED", ["the worker thread stopped unexpectedly"]
            if self.state != "ACTIVE":
                return "INACTIVE", []
            problems: List[str] = []
            logger = self._logger
            if self.config.event_logging and (logger is None or not logger.active):
                problems.append("event logging is inactive (%s)" % (
                    logger.error if logger is not None and logger.error else "not started"))
            if self.backend_note.startswith("Linux Audit stopped working"):
                problems.append(self.backend_note)
            if self.last_error:
                problems.append("last error: %s" % self.last_error)
            if self.config.warning:
                problems.append(self.config.warning)
            return ("DEGRADED" if problems else "OK"), problems

    def _audit_line(self, backend_name: Optional[str]) -> str:
        if self.platform_name != "linux":
            return "NOT APPLICABLE (Linux Audit is Linux-only)"
        diag = diagnose_audit(self.config, self.platform_name)
        if diag.auditd_running:
            if backend_name == BACKEND_AUDIT:
                return "RUNNING (NetSpecter rules verified by a self-test)"
            return "RUNNING (but not used: %s)" % (self.backend_note or "see notes")
        return "UNAVAILABLE (%s)" % diag.summary

    def _permissions_line(self, backend_name: Optional[str]) -> str:
        if backend_name is None:
            return "UNKNOWN (monitor is not running)"
        if backend_name == BACKEND_AUDIT:
            return "SUFFICIENT (audit log is readable)"
        diag = self.audit_diagnosis
        if (self.platform_name == "linux" and diag is not None and diag.auditd_running
                and diag.log_exists and not diag.log_readable):
            return "INSUFFICIENT for Linux Audit (cannot read %s); polling works with reduced detail" % (
                diag.log_path)
        total = self.visibility.get("total", 0)
        if total and self.visibility.get("no_exe", 0) > total * 0.1:
            return ("INSUFFICIENT for full detail (executable path hidden for %d of %d processes; "
                    "run elevated to see more)" % (self.visibility["no_exe"], total))
        return "SUFFICIENT"

    def render_status(self) -> str:
        st = self.status()
        backend_name = st["backend"]
        if backend_name == BACKEND_POLLING:
            backend_text = "psutil polling (interval %.1fs)" % st["poll_interval"]
        elif backend_name == BACKEND_AUDIT:
            backend_text = "Linux Audit (auditd)"
        else:
            backend_text = "none"
        monitoring = st["monitoring"]
        if monitoring != "ACTIVE" and st["failure_reason"]:
            monitoring += " (%s)" % st["failure_reason"]
        logging_text = st["logging"]
        if st["logging_detail"]:
            logging_text += " (%s)" % st["logging_detail"]
        counts = st["counts"]
        by_sev = counts.get("by_severity", {})
        health_state, health_problems = self.health()
        health_text = health_state + (" (%s)" % "; ".join(health_problems) if health_problems else "")
        lines = [
            "NETSPECTER MONITOR STATUS",
            "",
            "Process monitoring : %s" % monitoring,
            "Backend            : %s" % backend_text,
            "Event logging      : %s" % logging_text,
            "Severity threshold : %s" % st["min_severity"],
            "Audit service      : %s" % self._audit_line(backend_name),
            "Permissions        : %s" % self._permissions_line(backend_name),
            "Health             : %s" % health_text,
            "Platform           : %s" % platform_display_name(self.platform_name),
        ]
        if counts:
            lines += [
                "",
                "Events recorded    : %d (%s)" % (counts["total"], ", ".join(
                    "%s %d" % (name, by_sev.get(name, 0)) for name in SEVERITIES)),
                "Shown on console   : %d" % counts["displayed"],
                "Duplicates dropped : %d   Repeats folded: %d" % (
                    counts["duplicates_dropped"], counts["folded"]),
            ]
        if st["log_stats"]:
            stats = st["log_stats"]
            lines.append("Log lines          : %d written, %d dropped, %d rotation(s)" % (
                stats["written"], stats["dropped"], stats["rotations"]))
        notes = []
        if self._backend is not None:
            notes += self._backend.limitations()
        if st["backend_note"]:
            notes.append(st["backend_note"])
        if st["last_error"]:
            notes.append("Last error: %s" % st["last_error"])
        if self.config.warning:
            notes.append(self.config.warning)
        if (self.platform_name == "linux" and backend_name == BACKEND_POLLING):
            notes.append("To capture short-lived processes, set up Linux Audit: "
                         "Background monitor menu > Linux Audit setup.")
        if notes:
            lines += ["", "Notes:"] + ["  - " + note for note in notes]
        return "\n".join(lines)


# -----------------------------
# Shared monitor instance used by netspecter.py
# -----------------------------

_monitor: Optional[NetSpecterMonitor] = None
_monitor_lock = threading.Lock()
_atexit_registered = False
_start_error = ""


def get_monitor() -> Optional[NetSpecterMonitor]:
    return _monitor


def start_background_monitor(config: Optional[MonitorConfig] = None) -> Optional[NetSpecterMonitor]:
    """Start the shared monitor once. Failures are recorded, never raised."""
    global _monitor, _atexit_registered, _start_error
    with _monitor_lock:
        if _monitor is not None:
            return _monitor
        try:
            configure_console()
            monitor = NetSpecterMonitor(config)
            monitor.start()
            _monitor = monitor
            if not _atexit_registered:
                atexit.register(stop_background_monitor)
                _atexit_registered = True
            return monitor
        except Exception as exc:
            _start_error = "%s: %s" % (type(exc).__name__, exc)
            return None


def stop_background_monitor() -> None:
    monitor = _monitor
    if monitor is not None:
        try:
            monitor.stop()
        except Exception:
            pass


def status_summary() -> str:
    """Short status for the main menu. Never raises."""
    try:
        monitor = _monitor
        if monitor is None:
            return "inactive: %s" % (_start_error or "not started")
        st = monitor.status()
        if st["monitoring"] == "ACTIVE":
            return "ACTIVE: %s, alerts at %s+" % (BACKEND_LABELS[st["backend"]], st["min_severity"])
        if st["monitoring"] == "FAILED":
            return "FAILED: %s" % st["failure_reason"]
        return st["state"].lower()
    except Exception:
        return "status unavailable"


def status_line() -> str:
    monitor = _monitor
    if monitor is None:
        return "Background monitor: INACTIVE (%s)" % (_start_error or "not started")
    st = monitor.status()
    if st["monitoring"] == "ACTIVE":
        return "Background monitor: ACTIVE - %s, alerts at %s or higher" % (
            BACKEND_LABELS[st["backend"]], st["min_severity"])
    if st["monitoring"] == "FAILED":
        return "Background monitor: FAILED (%s)" % st["failure_reason"]
    return "Background monitor: %s" % st["state"]


@contextlib.contextmanager
def console_alerts_paused():
    """Silence background console alerts while another screen (monitor mode) owns the terminal."""
    notifier = _monitor.notifier if _monitor is not None else None
    if notifier is not None:
        notifier.pause()
    try:
        yield
    finally:
        if notifier is not None:
            notifier.resume()


# -----------------------------
# Network position (IPv4 and IPv6)
# -----------------------------

_POSITION_TEXT = {
    "DIRECT EXPOSURE": (
        "MEDIUM",
        "The local IPv4 address equals the public one, so no NAT sits in between and the device "
        "is directly addressable from the internet. Actual exposure then depends on the firewall "
        "and on which services are listening."),
    "BEHIND NAT": (
        "LOW",
        "The local IPv4 address differs from the public one, which usually means a router "
        "performs NAT and inbound connections are not forwarded unless configured."),
    "OFFLINE/RESTRICTED": (
        "LOW",
        "The public IP lookup failed (offline, blocked, or the lookup service was unreachable), "
        "so exposure could not be determined. This is not a finding about risk."),
    "NOT CHECKED": ("LOW", "The public address lookup was skipped."),
}


def network_position(fetch_public: bool = True) -> Dict[str, Any]:
    """Local and public addresses and what they imply. Never raises when offline."""
    local_ip = local_address_for(socket.AF_INET)
    public_ip = None
    if fetch_public:
        try:
            with urllib.request.urlopen("https://api.ipify.org", timeout=5) as response:
                public_ip = response.read().decode().strip()
        except Exception:
            public_ip = None
    ipv6 = ipv6_network_info(fetch_public)

    if not fetch_public:
        exposure = "NOT CHECKED"
    elif public_ip:
        exposure = "DIRECT EXPOSURE" if local_ip == public_ip else "BEHIND NAT"
    else:
        exposure = "OFFLINE/RESTRICTED"
    risk, reason = _POSITION_TEXT[exposure]
    if ipv6["global"]:
        reason += (" A global IPv6 address is also present. IPv6 normally does not use NAT, so "
                   "whether the device is reachable over IPv6 depends on the router/firewall "
                   "inbound rules.")
    elif ipv6["local_ip6"]:
        reason += " An IPv6 address is present but it is not globally routable."
    return {"local_ip": local_ip, "public_ip": public_ip, "local_ip6": ipv6["local_ip6"],
            "public_ip6": ipv6["public_ip6"], "ipv6_global": ipv6["global"],
            "exposure": exposure, "risk": risk, "reason": reason}


def network_position_screen() -> None:
    print("\n[+] Analyzing network position (IPv4 and IPv6)...")
    info = network_position()
    print("Local IP    : %s" % (info["local_ip"] or "unavailable (no route to the internet)"))
    print("Public IP   : %s" % info["public_ip"])
    print("Local IPv6  : %s" % (info["local_ip6"] or "none"))
    print("Public IPv6 : %s" % (info["public_ip6"] or "none"))
    print("Exposure    : %s" % info["exposure"])
    print("RISK        : %s" % info["risk"])
    print("REASON      : %s" % info["reason"])
    print("-" * 40)
    _ask("Press ENTER to go back...")


def exposure_screen() -> None:
    print("\n[+] Scanning listening services (TCP and UDP, IPv4 and IPv6)...")
    listeners, error = get_listening_sockets()
    print(("[!] " + error) if error else format_exposure_report(listeners))
    print("-" * 40)
    _ask("Press ENTER to go back...")


# -----------------------------
# Baseline change watch (continuous)
# -----------------------------

def _print_port_change(change: Dict[str, Any]) -> None:
    entry, kind, risk = change["entry"], change["kind"], change["risk"]
    tag = "ALERT" if severity_at_least(risk, "MEDIUM") else "INFO"
    endpoint = format_endpoint(entry["ip"], entry["port"])
    label = "%d/%s" % (entry["port"], entry["proto"].lower())
    headings = {
        "opened": "New port opened: %s on %s" % (label, endpoint),
        "closed": "Port closed: %s on %s" % (label, endpoint),
        "exposure_changed": "Port exposure changed: %s" % label,
        "owner_changed": "Port owner changed: %s" % label,
    }
    print("\n[%s] %s" % (tag, headings[kind]))
    if kind != "closed":
        owners = ", ".join("%s (PID %d)" % (p["name"], p["pid"]) for p in entry["processes"])
        print("PROCESS     : %s" % (owners or "unknown (owner not visible)"))
        print("BIND        : %s (%s)" % (endpoint, entry["scope_label"]))
    print("RISK        : %s" % risk)
    print("REASON      : %s" % change["reason"])
    if kind != "closed":
        print("SUGGESTION  : Check which service opened this port")
    print("-" * 40)


def _print_new_process(data: Dict[str, Any], platform_name: str) -> None:
    details = inspect_new_process(data, platform_name)
    info = details["info"]
    tag = "ALERT" if details["severity"] != "LOW" else "INFO"
    print("\n[%s] New process started: %s (PID %s)" % (tag, info.name or data.get("name"), info.pid))
    print("RISK        : %s" % details["severity"])
    print("COMMAND     : %s" % (info.cmdline or "Unable to fetch"))
    if info.parent_name or info.ppid:
        print("PARENT      : %s (PID %s)" % (info.parent_name or "unknown", info.ppid))
    if info.exe:
        print("EXECUTABLE  : %s" % info.exe)
    for reason in details["reasons"]:
        print("REASON      : %s" % reason)
    print("SUGGESTION  : Verify if this process is legitimate")
    print("-" * 40)


def baseline_watch(interval: float = 10.0, max_cycles: Optional[int] = None,
                   sleeper: Callable[[float], None] = time.sleep) -> None:
    """Compare the system against a baseline every `interval` seconds until Ctrl+C.

    Processes are matched by PID and creation time, listening sockets by protocol, address
    and port, so recycled PIDs, IPv4/IPv6 twins and exposure changes are reported correctly.
    """
    platform_name = detect_platform()
    print("\n[+] Baseline watch started (Ctrl+C to stop)")
    if psutil is None:
        print("[!] psutil is not installed (python -m pip install psutil).")
        return
    try:
        with console_alerts_paused():
            baseline_ports, port_error = snapshot_listeners()
            baseline_processes = snapshot_processes()
            if port_error:
                print("[!] " + port_error)
                print("[!] Port changes cannot be watched here; process changes still can.")
            print("[+] Baseline captured. Monitoring for changes...\n")

            cycles = 0
            while max_cycles is None or cycles < max_cycles:
                sleeper(interval)
                cycles += 1
                try:
                    current_processes = snapshot_processes()
                    current_ports, current_error = snapshot_listeners()
                    if port_error or current_error:
                        current_ports = baseline_ports
                    port_changes = diff_listeners(baseline_ports, current_ports)
                    started, stopped = diff_processes(baseline_processes, current_processes)
                    if not port_changes and not started and not stopped:
                        print("[\u2713] No suspicious changes detected")
                    else:
                        print("[%s] ALERT ..." % datetime.now().strftime("%H:%M:%S"))
                        for change in port_changes:
                            _print_port_change(change)
                        for data in started:
                            _print_new_process(data, platform_name)
                        for data in stopped:
                            print("\n[INFO] Process stopped: %s" % data.get("name"))
                            print("-" * 40)
                    baseline_ports, baseline_processes = current_ports, current_processes
                except Exception as exc:
                    print("[!] Check failed: %s" % exc)
    except KeyboardInterrupt:
        print("\n[!] Baseline watch stopped")


# -----------------------------
# Report export
# -----------------------------

def export_report(monitor: Optional[NetSpecterMonitor] = None,
                  path: Optional[str] = None) -> Tuple[Optional[str], Optional[str]]:
    """Write a readable Markdown report. Returns (path, error)."""
    monitor = monitor or _monitor
    config = monitor.config if monitor else MonitorConfig.load()
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = path or os.path.join(config.report_dir, "netspecter_report_%s.md" % stamp)

    lines = ["# NetSpecter report", "",
             "- Generated: %s" % datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
             "- NetSpecter updates module: %s" % __version__,
             "- Platform: %s" % platform_display_name(monitor.platform_name if monitor else None),
             "- Elevated privileges: %s" % ("yes" if is_elevated() else "no"), ""]
    if monitor is not None:
        lines += ["## Monitor status", "", "```", monitor.render_status(), "```", ""]
        events = monitor.recent_events(200, config.min_severity)
        counts = monitor.pipeline.snapshot_counts() if monitor.pipeline else {}
        lines += ["## Event summary", ""]
        if counts:
            for name in reversed(SEVERITIES):
                lines.append("- %s: %d" % (name, counts["by_severity"].get(name, 0)))
            lines.append("- Identical repeats folded: %d" % counts["folded"])
        shown = [ev for ev in events if ev.info is not None]
        lines += ["", "## Events at %s or higher (most recent %d this session)" % (
            config.min_severity, len(shown)), ""]
        if not shown:
            lines.append("No events at this level were recorded in this session.")
        for ev in reversed(shown):
            info = ev.info
            lines += ["### [%s] %s: %s (PID %s)" % (ev.severity, ev.event_type, info.name or "unknown", info.pid),
                      "- Time: %s" % utc_iso(ev.timestamp),
                      "- Parent: %s (PID %s)" % (info.parent_name or "unknown", info.ppid),
                      "- Executable: %s" % (info.exe or "unavailable"),
                      "- User: %s" % (info.username or info.uid or "unavailable"),
                      "- Command: %s" % (info.cmdline or "unavailable"),
                      "- Backend: %s" % BACKEND_LABELS.get(ev.backend, ev.backend)]
            lines += ["- Why: %s" % reason for reason in ev.reasons]
            lines.append("")
        if config.event_logging:
            lines += ["Full history, including informational events, is in `%s`." % config.log_path, ""]

    listeners, error = get_listening_sockets(platform_name=monitor.platform_name if monitor else None)
    lines += ["## Listening services", "", "```", error or format_exposure_report(listeners), "```", "",
              "## Limitations", "",
              "- Severity levels come from heuristics. They point at things worth checking and do "
              "not prove compromise.",
              "- Process and port visibility depends on the operating system and your permissions.",
              ""]
    try:
        ensure_private_dir(os.path.dirname(path))
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines))
        return path, None
    except OSError as exc:
        return None, "Could not write the report: %s" % exc


# -----------------------------
# Interactive menu (called from netspecter.py, option 6)
# -----------------------------

def _ask(prompt: str) -> str:
    try:
        return input(prompt).strip()
    except EOFError:
        return ""


def _print_events(monitor: NetSpecterMonitor) -> None:
    events = monitor.recent_events(20)
    if not events:
        print("\nNo events recorded yet in this session.")
        return
    print("\nLast %d events (oldest first). Informational events are tagged INFO.\n" % len(events))
    for event in events:
        print(format_event_for_console(event))


def _change_settings(monitor: NetSpecterMonitor) -> None:
    cfg = monitor.config
    print("\nCurrent settings")
    print("  1. Minimum alert severity : %s" % cfg.min_severity)
    print("  2. Polling interval (s)   : %s   (used by psutil polling)" % cfg.poll_interval)
    print("  3. Suppression window (s) : %s   (0 = record every execution)" % cfg.suppress_seconds)
    print("  4. Max log file size (MB) : %.1f   (%d rotated backups kept)" % (
        cfg.log_max_bytes / 1048576.0, cfg.log_backups))
    print("  0. Back")
    choice = _ask("Change which setting? ")
    if choice == "1":
        value = _ask("New minimum severity (%s): " % "/".join(SEVERITIES)).upper()
        if value not in SEVERITY_RANK:
            print("[!] Not a valid severity; nothing changed.")
            return
        cfg.min_severity = value
    elif choice == "2":
        cfg.poll_interval = _ask("New polling interval in seconds (0.2 - 3600): ") or cfg.poll_interval
    elif choice == "3":
        cfg.suppress_seconds = _ask("New suppression window in seconds (0 disables): ") or cfg.suppress_seconds
    elif choice == "4":
        value = _ask("New max log size in MB: ")
        try:
            cfg.log_max_bytes = int(float(value) * 1048576)
        except ValueError:
            print("[!] Not a number; nothing changed.")
            return
    else:
        return
    cfg.normalise()
    error = cfg.save()
    print("[+] Setting applied." + (" " + error if error else " Saved for next time."))
    if choice == "4":
        print("[i] The new log size limit takes effect after the monitor restarts.")


def _audit_menu(monitor: NetSpecterMonitor) -> None:
    manager = AuditRuleManager(monitor.config)
    while True:
        diag = diagnose_audit(monitor.config, monitor.platform_name)
        print("\n--- Linux Audit setup ---")
        print("auditd installed : %s" % ("yes" if diag.installed else "no"))
        print("auditd running   : %s" % ("yes" if diag.auditd_running else "no"))
        print("audit log        : %s (%s)" % (diag.log_path, "readable" if diag.log_readable else (
            "exists but not readable" if diag.log_exists else "not found")))
        print("running as root  : %s" % ("yes" if diag.elevated else "no"))
        print("\n1. Show manual setup instructions")
        print("2. List current audit rules (runs: auditctl -l, needs root)")
        print("3. Install NetSpecter's rules (runs auditctl -a, needs root)")
        print("4. Remove NetSpecter's rules only (runs auditctl -d, needs root)")
        print("0. Back")
        choice = _ask("\nSelect an option: ")
        if choice == "1":
            print("\n" + audit_manual_instructions(diag))
        elif choice == "2":
            if _ask("This runs 'auditctl -l' (read-only). Continue? [y/N] ").lower() != "y":
                continue
            ok, lines, error = manager.list_rules()
            if not ok:
                print("[!] " + error)
                continue
            summary = manager.summarise()
            print("\n%d rule(s) loaded: %d NetSpecter, %d belonging to others (never touched)." % (
                summary["total"], summary["owned"], summary["other"]))
            for line in lines:
                print("  " + line)
        elif choice in ("3", "4"):
            specs = AUDIT_RULE_SPECS
            verb = "add" if choice == "3" else "delete"
            flag = "-a" if choice == "3" else "-d"
            print("\nThe following commands would run:")
            for spec in specs:
                print("  auditctl %s %s" % (flag, " ".join(spec)))
            print("Only rules with the key '%s' are affected; no other rule is changed." % AUDIT_EXEC_KEY)
            if choice == "3":
                print("Rules added this way last until reboot. For permanent rules see option 1.")
            if _ask("Type 'yes' to %s these rules: " % verb).lower() != "yes":
                print("[+] Cancelled. Nothing was changed.")
                continue
            result = manager.install(True) if choice == "3" else manager.remove(True)
            for message in result.messages:
                print(message)
            print("[+] Done." if result.ok else "[!] Finished with problems.")
            if result.ok and choice == "3" and _ask("Restart the monitor now to use Linux Audit? [y/N] ").lower() == "y":
                monitor.restart()
                print(status_line())
        else:
            return


def monitor_menu() -> None:
    monitor = _monitor
    if monitor is None:
        print("\n[!] The background monitor is not running (%s)." % (_start_error or "not started"))
        _ask("Press ENTER to go back...")
        return
    while True:
        print("\n====== BACKGROUND MONITOR ======")
        print(status_line())
        print("1. Show monitor status")
        print("2. Show recent events")
        print("3. Listening services and exposure (IPv4/IPv6)")
        print("4. Network position (IPv4/IPv6)")
        print("5. Baseline change watch (continuous)")
        print("6. Change settings (severity, intervals, log size)")
        if monitor.platform_name == "linux":
            print("7. Linux Audit setup")
        print("8. Restart monitor / re-detect backend")
        print("9. Export report")
        print("0. Back")
        choice = _ask("\nSelect an option: ")
        if choice == "1":
            print("\n" + monitor.render_status())
            _ask("\nPress ENTER to continue...")
        elif choice == "2":
            _print_events(monitor)
            _ask("\nPress ENTER to continue...")
        elif choice == "3":
            exposure_screen()
        elif choice == "4":
            network_position_screen()
        elif choice == "5":
            baseline_watch()
        elif choice == "6":
            _change_settings(monitor)
        elif choice == "7" and monitor.platform_name == "linux":
            _audit_menu(monitor)
        elif choice == "8":
            monitor.restart()
            print("\n" + monitor.render_status())
            _ask("\nPress ENTER to continue...")
        elif choice == "9":
            path, error = export_report(monitor)
            print("[+] Report written to %s" % path if path else "[!] %s" % error)
            _ask("\nPress ENTER to continue...")
        elif choice == "0":
            return
        else:
            print("[!] Invalid choice.")


# -----------------------------
# Standalone command line
# -----------------------------

def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="assets/netspecter_updates.py",
        description="NetSpecter v2 monitoring module (runs standalone or inside netspecter.py).")
    parser.add_argument("--status", action="store_true",
                        help="start monitoring briefly, print the status report and exit")
    parser.add_argument("--run", action="store_true",
                        help="monitor in the foreground and print alerts (Ctrl+C to stop)")
    parser.add_argument("--duration", type=float, help="with --run: stop after this many seconds")
    parser.add_argument("--min-severity", type=str.upper, choices=SEVERITIES,
                        help="minimum severity shown on the console")
    parser.add_argument("--poll-interval", type=float, help="polling interval in seconds")
    parser.add_argument("--suppress-seconds", type=float,
                        help="fold identical repeated executions within this window (0 disables)")
    parser.add_argument("--backend", choices=("auto", "polling"),
                        help="auto uses Linux Audit when it works; polling forces psutil polling")
    parser.add_argument("--data-dir", help="directory for logs, reports and settings")
    parser.add_argument("--report", action="store_true", help="write a Markdown report")
    parser.add_argument("--exposure", action="store_true", help="print listening services")
    parser.add_argument("--network", action="store_true",
                        help="print local/public IPv4 and IPv6 addresses and what they imply")
    parser.add_argument("--audit-diagnose", action="store_true",
                        help="check auditd readiness and print manual setup steps (read-only)")
    parser.add_argument("--audit-rules", choices=("list", "install", "remove"),
                        help="list, install or remove NetSpecter's audit rules (needs root and confirmation)")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    configure_console()
    args = _build_parser().parse_args(argv)
    config = MonitorConfig.load(data_dir=args.data_dir)
    if args.min_severity:
        config.min_severity = args.min_severity
    if args.poll_interval is not None:
        config.poll_interval = args.poll_interval
    if args.suppress_seconds is not None:
        config.suppress_seconds = args.suppress_seconds
    if args.backend:
        config.backend = args.backend
    config.normalise()

    if args.audit_diagnose:
        diag = diagnose_audit(config)
        print(audit_manual_instructions(diag))
        return 0
    if args.exposure:
        listeners, error = get_listening_sockets()
        print(error or format_exposure_report(listeners))
        return 0
    if args.network:
        info = network_position()
        for label, key in (("Local IP", "local_ip"), ("Public IP", "public_ip"),
                           ("Local IPv6", "local_ip6"), ("Public IPv6", "public_ip6"),
                           ("Exposure", "exposure"), ("RISK", "risk"), ("REASON", "reason")):
            print("%-11s : %s" % (label, info[key]))
        return 0
    if args.audit_rules:
        manager = AuditRuleManager(config)
        if args.audit_rules == "list":
            ok, lines, error = manager.list_rules()
            print("\n".join(lines) if ok else "[!] " + error)
            return 0 if ok else 1
        print("Commands that would run:")
        for spec in AUDIT_RULE_SPECS:
            print("  auditctl %s %s" % ("-a" if args.audit_rules == "install" else "-d", " ".join(spec)))
        if _ask("Type 'yes' to continue: ").lower() != "yes":
            print("Cancelled. Nothing was changed.")
            return 0
        result = manager.install(True) if args.audit_rules == "install" else manager.remove(True)
        print("\n".join(result.messages))
        return 0 if result.ok else 1

    if not (args.status or args.run or args.report):
        _build_parser().print_help()
        return 0

    monitor = NetSpecterMonitor(config)
    started = monitor.start()
    exit_code = 0
    try:
        if args.run:
            print(monitor.render_status() + "\n")
            if not started:
                print("[!] Monitoring could not start.")
                return 1
            print("[+] Monitoring (Ctrl+C to stop)...")
            deadline = time.monotonic() + args.duration if args.duration else None
            try:
                while monitor.thread_alive and (deadline is None or time.monotonic() < deadline):
                    time.sleep(0.2)
            except KeyboardInterrupt:
                print("\n[!] Stopping...")
            if not monitor.thread_alive and monitor.state == "FAILED":
                exit_code = 1
        elif args.status:
            time.sleep(0.5)
            print(monitor.render_status())
            exit_code = 0 if started else 1
        if args.report:
            path, error = export_report(monitor)
            print("[+] Report written to %s" % path if path else "[!] %s" % error)
            exit_code = exit_code or (0 if path else 1)
    finally:
        monitor.stop()
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
