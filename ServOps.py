#!/usr/bin/env python
import curses
import os
import platform
import shlex
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Tuple


def run_cmd(cmd: str, timeout: float = 3.0) -> str:
    try:
        out = subprocess.check_output(cmd, shell=True, stderr=subprocess.STDOUT, text=True, timeout=timeout)
        return out.strip()
    except subprocess.CalledProcessError as exc:
        return (exc.output or "").strip() or "unavailable"
    except subprocess.TimeoutExpired:
        return "timeout"


def has_cmd(name: str) -> bool:
    return run_cmd(f"command -v {shlex.quote(name)} >/dev/null 2>&1; echo $?") == "0"


def service_state(name: str) -> str:
    if has_cmd("systemctl"):
        return run_cmd(f"systemctl is-active {shlex.quote(name)}")
    return run_cmd(f"service {shlex.quote(name)} status | head -n1")


def parse_os_release() -> Dict[str, str]:
    data: Dict[str, str] = {}
    path = Path("/etc/os-release")
    if not path.exists():
        return data
    for line in path.read_text().splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        data[k] = v.strip().strip('"')
    return data


def ip_lines(family: str) -> List[Tuple[str, str]]:
    cmd = "ip -o -4 addr show" if family == "4" else "ip -o -6 addr show"
    out = run_cmd(cmd)
    rows: List[Tuple[str, str]] = []
    if out in ("", "unavailable"):
        return rows
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        iface = parts[1]
        addr = parts[3].split("/")[0]
        rows.append((iface, addr))
    return rows


def profile_for_os(os_id: str) -> Dict[str, object]:
    common = {"extra_statuses": [], "actions": []}
    ubuntu = {
        "extra_statuses": [("ufw", "ufw status | head -n1"), ("iptables", "iptables -S | wc -l | awk '{print \"rules:\"$1}'")],
        "actions": [
            ("Show UFW rules", "ufw status numbered"),
            ("Show iptables rules", "iptables -S"),
            ("Open netplan", "open:/etc/netplan"),
        ],
    }
    cent = {
        "extra_statuses": [("firewalld", "systemctl is-active firewalld"), ("selinux", "getenforce")],
        "actions": [
            ("Show firewalld rules", "firewall-cmd --list-all"),
            ("Open SELinux config", "open:/etc/selinux/config"),
        ],
    }
    debian = {
        "extra_statuses": [("iptables", "iptables -S | wc -l | awk '{print \"rules:\"$1}'")],
        "actions": [("Show iptables rules", "iptables -S"), ("Open interfaces", "open:/etc/network/interfaces")],
    }
    rocky = {
        "extra_statuses": [("firewalld", "systemctl is-active firewalld")],
        "actions": [("Show firewalld rules", "firewall-cmd --list-all")],
    }

    mapping = {
        "ubuntu": ubuntu,
        "debian": debian,
        "centos": cent,
        "rhel": cent,
        "rocky": rocky,
        "almalinux": rocky,
    }
    merged = dict(common)
    merged.update(mapping.get(os_id, {}))
    return merged


@dataclass
class Snapshot:
    os_name: str
    os_version: str
    os_id: str
    kernel: str
    nginx: str
    apache: str
    ipv4: List[Tuple[str, str]]
    ipv6: List[Tuple[str, str]]
    extras: List[Tuple[str, str]]
    load_avg: Tuple[float, float, float]
    mem_total_mb: int
    mem_used_mb: int
    mem_free_mb: int
    cpu_usage_pct: float
    uptime: str
    docker_running: List[Tuple[str, str, str]]
    docker_inactive: List[Tuple[str, str, str]]
    log_preview: List[str]
    has_ispm: bool
    has_fastpanel: bool
    free_output: List[str]
    mysql_status: str
    mariadb_status: str
    db_version: str
    nginx_version: str
    nginx_worker_cfg: str
    nginx_worker_running: int
    nginx_handlers: str
    apache_version: str
    apache_workers: int
    apache_handlers: str
    apache_mpm: str
    inode_root_usage: str
    swap_missing: bool
    df_h_root: str
    df_hi_root: str


def read_meminfo() -> Tuple[int, int, int]:
    info: Dict[str, int] = {}
    path = Path("/proc/meminfo")
    if not path.exists():
        return (0, 0, 0)
    for line in path.read_text().splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].endswith(":"):
            try:
                info[parts[0][:-1]] = int(parts[1])
            except ValueError:
                continue
    total = info.get("MemTotal", 0) // 1024
    free = info.get("MemAvailable", info.get("MemFree", 0)) // 1024
    used = max(0, total - free)
    return (total, used, free)


def read_cpu_usage_pct() -> float:
    path = Path("/proc/stat")
    if not path.exists():
        return 0.0

    def sample() -> Tuple[int, int]:
        for line in path.read_text().splitlines():
            if line.startswith("cpu "):
                vals = [int(v) for v in line.split()[1:8]]
                idle = vals[3] + vals[4]
                total = sum(vals)
                return (idle, total)
        return (0, 0)

    idle1, total1 = sample()
    time.sleep(0.1)
    idle2, total2 = sample()
    d_total = total2 - total1
    d_idle = idle2 - idle1
    if d_total <= 0:
        return 0.0
    return round((1 - (d_idle / d_total)) * 100, 1)


def uptime_human() -> str:
    path = Path("/proc/uptime")
    if not path.exists():
        return "unknown"
    try:
        sec = int(float(path.read_text().split()[0]))
    except (ValueError, IndexError):
        return "unknown"
    days = sec // 86400
    hours = (sec % 86400) // 3600
    mins = (sec % 3600) // 60
    if days > 0:
        return f"{days}d {hours}h {mins}m"
    return f"{hours}h {mins}m"


def docker_containers() -> Tuple[List[Tuple[str, str, str]], List[Tuple[str, str, str]]]:
    if not has_cmd("docker"):
        return ([], [])
    if run_cmd("docker info >/dev/null 2>&1; echo $?") != "0":
        return ([], [])
    out = run_cmd("docker ps -a --format '{{.ID}}|{{.Names}}|{{.Status}}'")
    running: List[Tuple[str, str, str]] = []
    inactive: List[Tuple[str, str, str]] = []
    if not out or out == "unavailable":
        return (running, inactive)
    for line in out.splitlines():
        parts = line.split("|", 2)
        if len(parts) != 3:
            continue
        cid, name, status = parts
        row = (cid, name, status)
        if status.lower().startswith("up"):
            running.append(row)
        else:
            inactive.append(row)
    return (running, inactive)


def tail_preview(paths: List[str], n: int = 1) -> List[str]:
    rows: List[str] = []
    for p in paths:
        if not Path(p).exists():
            continue
        tail = run_cmd(f"tail -n {n} {shlex.quote(p)}")
        if tail and tail != "unavailable":
            first = tail.splitlines()[-1] if tail.splitlines() else ""
            rows.append(f"{p}: {first}")
    return rows[:5]


def collect_snapshot() -> Snapshot:
    osr = parse_os_release()
    os_id = osr.get("ID", "").lower()
    profile = profile_for_os(os_id)
    extras: List[Tuple[str, str]] = []
    for label, cmd in profile.get("extra_statuses", []):
        extras.append((label, run_cmd(cmd)))
    mem_total, mem_used, mem_free = read_meminfo()
    try:
        load_avg = os.getloadavg()
    except OSError:
        load_avg = (0.0, 0.0, 0.0)
    docker_run, docker_stop = docker_containers()
    ispm_installed = Path("/usr/local/mgr5/sbin/mgrctl").exists()
    fastpanel_installed = Path("/usr/local/fastpanel2").exists() or has_cmd("fastpanel")
    free_out = run_cmd("free -h")
    free_lines = free_out.splitlines()[:4] if free_out and free_out != "unavailable" else []
    swap_missing = False
    for line in free_lines:
        if line.lower().startswith("swap:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1] in ("0", "0b", "0.0b"):
                swap_missing = True
            break
    mysql_state = service_state("mysql")
    mariadb_state = service_state("mariadb")
    db_ver = "not installed"
    if has_cmd("mysql"):
        db_ver = run_cmd("mysql --version")
    elif has_cmd("mariadb"):
        db_ver = run_cmd("mariadb --version")

    nginx_ver = run_cmd("nginx -v 2>&1")
    ncfg = "unknown"
    if Path("/etc/nginx/nginx.conf").exists():
        line = run_cmd("grep -E '^[[:space:]]*worker_processes' /etc/nginx/nginx.conf | head -n1")
        ncfg = line if line else "auto"
    nworkers = 0
    if has_cmd("pgrep"):
        out = run_cmd("pgrep -fc 'nginx: worker process'")
        try:
            nworkers = int(out.splitlines()[-1]) if out and out != "unavailable" else 0
        except ValueError:
            nworkers = 0
    nhandlers = run_cmd("nginx -V 2>&1 | tr ' ' '\\n' | grep -c '^--with-http_'")
    if not nhandlers or nhandlers == "unavailable":
        nhandlers = "unknown"

    apache_bin = "apache2" if os_id in ("ubuntu", "debian") else "httpd"
    apachectl_bin = "apache2ctl" if os_id in ("ubuntu", "debian") else "apachectl"
    aver = run_cmd(f"{apache_bin} -v | head -n1") if has_cmd(apache_bin) else "not installed"
    aworkers = 0
    if has_cmd("pgrep"):
        out = run_cmd("pgrep -fc 'apache2|httpd'")
        try:
            aworkers = int(out.splitlines()[-1]) if out and out != "unavailable" else 0
        except ValueError:
            aworkers = 0
    ampm = run_cmd(f"{apachectl_bin} -V 2>/dev/null | grep -i 'Server MPM' | head -n1") if has_cmd(apachectl_bin) else "unknown"
    ahandlers = run_cmd(f"{apachectl_bin} -M 2>/dev/null | wc -l") if has_cmd(apachectl_bin) else "unknown"
    inode_root = run_cmd("df -iP / 2>/dev/null | awk 'NR==2{print $5}'")
    if not inode_root or inode_root == "unavailable":
        inode_root = run_cmd("df -i / 2>/dev/null | tail -n1 | awk '{print $5}'")
    if not inode_root or inode_root == "unavailable":
        inode_root = "unknown"
    df_h_root = run_cmd("df -hP / 2>/dev/null | awk 'NR==2{print $2\" size, \"$3\" used, \"$4\" avail, \"$5\" use\"}'")
    if not df_h_root or df_h_root == "unavailable":
        df_h_root = "unknown"
    df_hi_root = run_cmd("df -hiP / 2>/dev/null | awk 'NR==2{print $2\" iused=\" $3\" ifree=\" $4\" iuse=\" $5}'")
    if not df_hi_root or df_hi_root == "unavailable":
        df_hi_root = "unknown"

    preview = tail_preview(
        [
            "/var/log/nginx/error.log",
            "/var/log/nginx/access.log",
            "/var/log/apache2/error.log",
            "/var/log/httpd/error_log",
            "/var/log/syslog",
            "/var/log/messages",
        ]
    )
    return Snapshot(
        os_name=osr.get("PRETTY_NAME", platform.system()),
        os_version=osr.get("VERSION_ID", platform.release()),
        os_id=os_id,
        kernel=platform.release(),
        nginx=service_state("nginx"),
        apache=service_state("apache2") if os_id in ("ubuntu", "debian") else service_state("httpd"),
        ipv4=ip_lines("4"),
        ipv6=ip_lines("6"),
        extras=extras,
        load_avg=(round(load_avg[0], 2), round(load_avg[1], 2), round(load_avg[2], 2)),
        mem_total_mb=mem_total,
        mem_used_mb=mem_used,
        mem_free_mb=mem_free,
        cpu_usage_pct=read_cpu_usage_pct(),
        uptime=uptime_human(),
        docker_running=docker_run,
        docker_inactive=docker_stop,
        log_preview=preview,
        has_ispm=ispm_installed,
        has_fastpanel=fastpanel_installed,
        free_output=free_lines,
        mysql_status=mysql_state,
        mariadb_status=mariadb_state,
        db_version=db_ver,
        nginx_version=nginx_ver,
        nginx_worker_cfg=ncfg,
        nginx_worker_running=nworkers,
        nginx_handlers=nhandlers,
        apache_version=aver,
        apache_workers=aworkers,
        apache_handlers=ahandlers,
        apache_mpm=ampm,
        inode_root_usage=inode_root,
        swap_missing=swap_missing,
        df_h_root=df_h_root,
        df_hi_root=df_hi_root,
    )


def open_path(path: str) -> str:
    p = Path(path)
    if not p.exists():
        return f"Missing: {path}"
    if p.is_dir():
        return f"cd:{path}"
    return f"vim:{path}"


def generate_isp_key() -> str:
    cmd = (
        "generatedKey=\"$(< /dev/urandom tr -dc a-z0-9 | head -c16)\"; "
        "/usr/local/mgr5/sbin/mgrctl -m ispmgr session.newkey username=root key=\"$generatedKey\"; "
        "getip=\"$(wget -qO- eth0.me)\"; "
        "echo \"https://$getip:1500/ispmgr?func=auth&key=$generatedKey\""
    )
    return run_cmd(cmd, timeout=10.0)


def run_menu_action(action: str, snap: Snapshot) -> str:
    if action == "open_nginx_cfg":
        return open_path("/etc/nginx/nginx.conf")
    if action == "open_apache_cfg":
        path = "/etc/apache2/apache2.conf" if snap.os_id in ("ubuntu", "debian") else "/etc/httpd/conf/httpd.conf"
        return open_path(path)
    if action == "gen_isp":
        return generate_isp_key()
    if action == "gen_fast":
        return "FastPanel command not configured yet."
    if action == "show_syslog":
        if Path("/var/log/syslog").exists():
            return run_cmd("tail -n 40 /var/log/syslog")
        if Path("/var/log/messages").exists():
            return run_cmd("tail -n 40 /var/log/messages")
        return "No syslog/messages file found."
    if action == "docker_running":
        if not snap.docker_running:
            return "No active Docker containers."
        return "\n".join([f"{cid} {name} {status}" for cid, name, status in snap.docker_running[:20]])
    if action == "docker_inactive":
        if not snap.docker_inactive:
            return "No inactive Docker containers."
        return "\n".join([f"{cid} {name} {status}" for cid, name, status in snap.docker_inactive[:20]])
    if action == "show_ufw_rules":
        return run_cmd("ufw status numbered")
    if action == "show_iptables_rules":
        return run_cmd("iptables -S")
    if action.startswith("shell:"):
        return run_cmd(action.replace("shell:", "", 1))
    if action.startswith("open:"):
        return open_path(action.replace("open:", "", 1))
    return f"Unknown action: {action}"


def safe_add(stdscr: "curses._CursesWindow", y: int, x: int, text: str, attr: int = 0) -> None:
    h, w = stdscr.getmaxyx()
    if y < 0 or y >= h or x >= w:
        return
    stdscr.addnstr(y, x, text, max(0, w - x - 1), attr)


def service_attr(state: str) -> int:
    s = state.lower()
    if s in ("active", "running") or s.startswith("up"):
        return curses.color_pair(5) | curses.A_BOLD
    if any(bad in s for bad in ("inactive", "failed", "dead", "unavailable", "not found")):
        return curses.color_pair(6) | curses.A_BOLD
    return curses.color_pair(2) | curses.A_BOLD


def metric_attr(value: float, warn: float, bad: float) -> int:
    if value >= bad:
        return curses.color_pair(6) | curses.A_BOLD
    if value >= warn:
        return curses.color_pair(7) | curses.A_BOLD
    return curses.color_pair(5) | curses.A_BOLD


def draw_box(stdscr: "curses._CursesWindow", y: int, x: int, h: int, w: int, title: str, color: int = 0) -> None:
    if h < 3 or w < 4:
        return
    stdscr.attron(color)
    safe_add(stdscr, y, x, "+" + "-" * (w - 2) + "+")
    for row in range(y + 1, y + h - 1):
        safe_add(stdscr, row, x, "|")
        safe_add(stdscr, row, x + w - 1, "|")
    safe_add(stdscr, y + h - 1, x, "+" + "-" * (w - 2) + "+")
    safe_add(stdscr, y, x + 2, f"[ {title} ]")
    stdscr.attroff(color)


def os_specific_actions(os_id: str) -> List[Tuple[str, str]]:
    mapped: List[Tuple[str, str]] = []
    profile = profile_for_os(os_id)
    for label, action in profile.get("actions", []):
        if "ufw status" in action:
            mapped.append((label, "show_ufw_rules"))
        elif "iptables -S" in action:
            mapped.append((label, "show_iptables_rules"))
        elif action.startswith("open:"):
            mapped.append((label, action))
        else:
            mapped.append((label, f"shell:{action}"))
    return mapped


def docker_rows_fit(content_h: int) -> int:
    return max(1, content_h - 4)


def actions_for_tab(tab: str, snap: Snapshot, content_h: int) -> List[Tuple[str, str]]:
    common: List[Tuple[str, str]] = []
    if tab == "System":
        items = common + [
            ("Open Nginx Config", "open_nginx_cfg"),
            ("Open Apache Config", "open_apache_cfg"),
            ("Open /var/www", "open:/var/www"),
            ("Show top snapshot", "shell:top -bn1 | head -n 20"),
        ]
        if snap.has_ispm:
            items.append(("Generate ISPmanager Key", "gen_isp"))
        if snap.has_fastpanel:
            items.append(("Generate FastPanel Key", "gen_fast"))
        return items
    if tab == "Sites":
        items = common + [("Open /var/www", "open:/var/www")]
        if snap.has_ispm:
            items.append(("Generate ISPmanager Key", "gen_isp"))
        if snap.has_fastpanel:
            items.append(("Generate FastPanel Key", "gen_fast"))
        return items
    if tab == "Network":
        return common + os_specific_actions(snap.os_id)
    if tab == "Logs":
        apache_log_dir = "/var/log/apache2" if snap.os_id in ("ubuntu", "debian") else "/var/log/httpd"
        return common + [
            ("Open /var/log", "open:/var/log"),
            ("Open /var/log/nginx", "open:/var/log/nginx"),
            ("Open Apache Logs Folder", f"open:{apache_log_dir}"),
        ]
    if tab == "Docker":
        items = common + [("Enter Container Shell", "docker_enter")]
        rows = docker_rows_fit(content_h)
        if len(snap.docker_running) > rows:
            items.append(("List Active Containers", "docker_running"))
        if len(snap.docker_inactive) > rows:
            items.append(("List Inactive Containers", "docker_inactive"))
        return items
    if tab == "Nginx":
        return common + [
            ("Open Nginx Config", "open_nginx_cfg"),
            ("Open Nginx Folder", "open:/etc/nginx"),
            ("Open Nginx Logs Folder", "open:/var/log/nginx"),
        ]
    if tab == "Apache":
        return common + [
            ("Open Apache Config", "open_apache_cfg"),
            ("Open Apache Folder", "open:/etc/apache2" if snap.os_id in ("ubuntu", "debian") else "open:/etc/httpd"),
            ("Open Apache Logs Folder", "open:/var/log/apache2" if snap.os_id in ("ubuntu", "debian") else "open:/var/log/httpd"),
        ]
    return common


TAB_ITEMS: List[Tuple[str, str]] = [
    ("System", "y"),
    ("Sites", "s"),
    ("Network", "n"),
    ("Nginx", "g"),
    ("Apache", "a"),
    ("Logs", "l"),
    ("Docker", "d"),
]


def draw_tabs(stdscr: "curses._CursesWindow", tabs: List[Tuple[str, str]], current: int, y: int, x: int) -> None:
    pos = x
    for idx, (name, hotkey) in enumerate(tabs):
        selected = idx == current
        base_attr = curses.color_pair(3) | curses.A_BOLD if selected else curses.color_pair(1) | curses.A_BOLD
        hi_attr = curses.color_pair(4) | curses.A_BOLD if selected else curses.color_pair(2) | curses.A_BOLD
        label = f" {name} "
        safe_add(stdscr, y, pos, label, base_attr)
        hk_idx = name.lower().find(hotkey.lower())
        if hk_idx >= 0:
            safe_add(stdscr, y, pos + 1 + hk_idx, name[hk_idx], hi_attr)
        pos += len(label) + 1


def draw_main_content(stdscr: "curses._CursesWindow", snap: Snapshot, y: int, w: int, content_h: int) -> None:
    left_w = (w // 2) - 2
    right_x = left_w + 3
    top_h = max(8, content_h // 2)
    if top_h > content_h - 5:
        top_h = max(5, content_h - 5)
    bot_y = y + top_h + 1
    bot_h = max(4, content_h - top_h - 1)
    draw_box(stdscr, y, 1, top_h, left_w, "System", curses.color_pair(1))
    draw_box(stdscr, y, right_x, top_h, w - right_x - 1, "Services", curses.color_pair(2))
    draw_box(stdscr, bot_y, 1, bot_h, left_w, "Network", curses.color_pair(1))
    draw_box(stdscr, bot_y, right_x, bot_h, w - right_x - 1, "Load", curses.color_pair(2))
    safe_add(stdscr, y + 2, 3, f"OS: {snap.os_name}")
    safe_add(stdscr, y + 3, 3, f"Version: {snap.os_version}")
    safe_add(stdscr, y + 2, right_x + 2, f"Nginx:  {snap.nginx}", service_attr(snap.nginx))
    safe_add(stdscr, y + 3, right_x + 2, f"Apache: {snap.apache}", service_attr(snap.apache))
    safe_add(stdscr, y + 4, right_x + 2, f"Docker active: {len(snap.docker_running)}")
    safe_add(stdscr, y + 5, right_x + 2, f"MySQL: {snap.mysql_status}", service_attr(snap.mysql_status))
    safe_add(stdscr, y + 6, right_x + 2, f"MariaDB: {snap.mariadb_status}", service_attr(snap.mariadb_status))
    safe_add(stdscr, bot_y + 2, 3, f"IPv4: {len(snap.ipv4)} interfaces")
    safe_add(stdscr, bot_y + 3, 3, f"IPv6: {len(snap.ipv6)} interfaces")
    safe_add(stdscr, bot_y + 2, right_x + 2, f"Load: {snap.load_avg[0]} {snap.load_avg[1]} {snap.load_avg[2]}", metric_attr(snap.load_avg[0], 1.5, 3.0))
    mem_pct = (snap.mem_used_mb * 100.0 / snap.mem_total_mb) if snap.mem_total_mb else 0.0
    safe_add(stdscr, bot_y + 3, right_x + 2, f"CPU: {snap.cpu_usage_pct}%", metric_attr(snap.cpu_usage_pct, 70, 90))
    safe_add(stdscr, bot_y + 4, right_x + 2, f"RAM: {snap.mem_used_mb}/{snap.mem_total_mb}MB ({mem_pct:.0f}%)", metric_attr(mem_pct, 75, 90))
    safe_add(stdscr, bot_y + 5, right_x + 2, f"Uptime: {snap.uptime}")
    safe_add(stdscr, bot_y + 6, right_x + 2, f"Disk usage: {snap.df_h_root}")
    safe_add(stdscr, bot_y + 7, right_x + 2, f"Inode usage: {snap.df_hi_root}")
    free_row = bot_y + 8
    for line in snap.free_output[:3]:
        attr = curses.color_pair(2)
        if line.lower().startswith("swap:"):
            attr = curses.color_pair(6) | curses.A_BOLD if snap.swap_missing else curses.color_pair(5) | curses.A_BOLD
        safe_add(stdscr, free_row, right_x + 2, line, attr)
        free_row += 1


def draw_network_content(stdscr: "curses._CursesWindow", snap: Snapshot, y: int, w: int, content_h: int) -> None:
    left_w = (w // 2) - 2
    right_x = left_w + 3
    draw_box(stdscr, y, 1, content_h, left_w, "IPv4", curses.color_pair(1))
    draw_box(stdscr, y, right_x, content_h, w - right_x - 1, "IPv6", curses.color_pair(2))
    row = y + 2
    for iface, ip in snap.ipv4[:8]:
        safe_add(stdscr, row, 3, f"{iface:<10} {ip}")
        row += 1
    if not snap.ipv4:
        safe_add(stdscr, y + 2, 3, "No IPv4 addresses found.")
    row = y + 2
    for iface, ip in snap.ipv6[:8]:
        safe_add(stdscr, row, right_x + 2, f"{iface:<10} {ip}")
        row += 1
    if not snap.ipv6:
        safe_add(stdscr, y + 2, right_x + 2, "No IPv6 addresses found.")


def draw_panels_content(stdscr: "curses._CursesWindow", snap: Snapshot, y: int, w: int, content_h: int) -> None:
    draw_box(stdscr, y, 1, content_h, w - 2, "Sites", curses.color_pair(1))
    safe_add(stdscr, y + 2, 3, f"ISPmanager: {'installed' if snap.has_ispm else 'not installed'}", curses.color_pair(5) if snap.has_ispm else curses.color_pair(6))
    safe_add(stdscr, y + 3, 3, f"FastPanel: {'installed' if snap.has_fastpanel else 'not installed'}", curses.color_pair(5) if snap.has_fastpanel else curses.color_pair(6))
    safe_add(stdscr, y + 6, 5, "/var/www")
    safe_add(stdscr, y + 8, 3, "Key actions appear only for installed panels.")


def draw_logs_content(stdscr: "curses._CursesWindow", snap: Snapshot, y: int, w: int, content_h: int) -> None:
    draw_box(stdscr, y, 1, content_h, w - 2, "Logs", curses.color_pair(2))
    safe_add(stdscr, y + 2, 3, "Preview of last known log lines:")
    row = y + 3
    if snap.log_preview:
        for line in snap.log_preview[:8]:
            safe_add(stdscr, row, 5, line)
            row += 1
    else:
        safe_add(stdscr, y + 4, 5, "No log preview available (missing files or permission).")


def draw_docker_content(stdscr: "curses._CursesWindow", snap: Snapshot, y: int, w: int, content_h: int) -> None:
    left_w = (w // 2) - 2
    right_x = left_w + 3
    draw_box(stdscr, y, 1, content_h, left_w, "Docker Active", curses.color_pair(1))
    draw_box(stdscr, y, right_x, content_h, w - right_x - 1, "Docker Inactive", curses.color_pair(2))
    if not has_cmd("docker"):
        safe_add(stdscr, y + 2, 3, "Docker CLI not installed.")
        return
    if not snap.docker_running and not snap.docker_inactive:
        safe_add(stdscr, y + 2, 3, "Docker unavailable or no containers found.")
        return
    row_limit = docker_rows_fit(content_h)
    row = y + 2
    for cid, name, status in snap.docker_running[:row_limit]:
        safe_add(stdscr, row, 3, f"{cid[:12]} {name} {status}")
        row += 1
    row = y + 2
    for cid, name, status in snap.docker_inactive[:row_limit]:
        safe_add(stdscr, row, right_x + 2, f"{cid[:12]} {name} {status}")
        row += 1


def draw_system_content(stdscr: "curses._CursesWindow", snap: Snapshot, y: int, w: int, content_h: int) -> None:
    draw_box(stdscr, y, 1, content_h, w - 2, "System Metrics + free -h", curses.color_pair(1))
    safe_add(stdscr, y + 2, 3, f"Load Average (1/5/15): {snap.load_avg[0]} / {snap.load_avg[1]} / {snap.load_avg[2]}")
    safe_add(stdscr, y + 3, 3, f"CPU Usage (instant): {snap.cpu_usage_pct}%", metric_attr(snap.cpu_usage_pct, 70, 90))
    mem_pct = (snap.mem_used_mb * 100.0 / snap.mem_total_mb) if snap.mem_total_mb else 0.0
    safe_add(stdscr, y + 4, 3, f"RAM Used: {snap.mem_used_mb}MB / {snap.mem_total_mb}MB ({mem_pct:.0f}%)", metric_attr(mem_pct, 75, 90))
    safe_add(stdscr, y + 5, 3, f"RAM Free: {snap.mem_free_mb}MB")
    safe_add(stdscr, y + 6, 3, f"Uptime: {snap.uptime}")
    safe_add(stdscr, y + 7, 3, f"Kernel: {snap.kernel}")
    safe_add(stdscr, y + 8, 3, f"Root inode usage: {snap.inode_root_usage}")
    if snap.free_output:
        row = y + 9
        for line in snap.free_output[:3]:
            attr = curses.color_pair(2)
            if line.lower().startswith("swap:"):
                attr = curses.color_pair(6) | curses.A_BOLD if snap.swap_missing else curses.color_pair(5) | curses.A_BOLD
            safe_add(stdscr, row, 3, line, attr)
            row += 1


def draw_nginx_content(stdscr: "curses._CursesWindow", snap: Snapshot, y: int, w: int, content_h: int) -> None:
    draw_box(stdscr, y, 1, content_h, w - 2, "Nginx Dashboard", curses.color_pair(1))
    safe_add(stdscr, y + 2, 3, f"Service status: {snap.nginx}", service_attr(snap.nginx))
    safe_add(stdscr, y + 3, 3, f"Version: {snap.nginx_version}")
    safe_add(stdscr, y + 4, 3, f"Configured workers: {snap.nginx_worker_cfg}")
    safe_add(stdscr, y + 5, 3, f"Running workers: {snap.nginx_worker_running}")
    safe_add(stdscr, y + 6, 3, f"HTTP handlers/modules: {snap.nginx_handlers}")
    safe_add(stdscr, y + 8, 3, "Use actions to open config/folders.")


def draw_apache_content(stdscr: "curses._CursesWindow", snap: Snapshot, y: int, w: int, content_h: int) -> None:
    draw_box(stdscr, y, 1, content_h, w - 2, "Apache Dashboard", curses.color_pair(1))
    safe_add(stdscr, y + 2, 3, f"Service status: {snap.apache}", service_attr(snap.apache))
    safe_add(stdscr, y + 3, 3, f"Version: {snap.apache_version}")
    safe_add(stdscr, y + 4, 3, f"Server MPM: {snap.apache_mpm}")
    safe_add(stdscr, y + 5, 3, f"Running workers/processes: {snap.apache_workers}")
    safe_add(stdscr, y + 6, 3, f"Loaded handlers/modules: {snap.apache_handlers}")
    safe_add(stdscr, y + 8, 3, "Use actions to open config/folders.")


def draw_actions(
    stdscr: "curses._CursesWindow", entries: List[Tuple[str, str]], selected: int, y: int, h: int, w: int
) -> None:
    draw_box(stdscr, y, 1, h, w - 2, "Actions", curses.color_pair(4))
    col_split = w // 2
    row_a = y + 2
    row_b = y + 2
    half = max(1, (len(entries) + 1) // 2)
    for idx, (label, _) in enumerate(entries):
        item = f"{idx + 1:02d}) {label}"
        attr = curses.A_REVERSE if idx == selected else 0
        if idx < half:
            safe_add(stdscr, row_a, 3, item, attr)
            row_a += 1
        else:
            safe_add(stdscr, row_b, col_split, item, attr)
            row_b += 1


def tab_status_line(tab: str, snap: Snapshot, content_h: int) -> str:
    if tab == "Docker":
        rows = docker_rows_fit(content_h)
        return f"Docker dashboard capacity/column: {rows} | Active {len(snap.docker_running)} | Inactive {len(snap.docker_inactive)}"
    if tab == "System":
        return f"Load {snap.load_avg[0]}/{snap.load_avg[1]}/{snap.load_avg[2]} | CPU {snap.cpu_usage_pct}% | RAM {snap.mem_used_mb}/{snap.mem_total_mb}MB | Inodes /: {snap.inode_root_usage}"
    if tab == "System":
        return (
            f"System: load {snap.load_avg[0]} cpu {snap.cpu_usage_pct}% ram {snap.mem_used_mb}/{snap.mem_total_mb}MB "
            f"| Sites ISP={('yes' if snap.has_ispm else 'no')} FastPanel={('yes' if snap.has_fastpanel else 'no')}"
        )
    if tab == "Sites":
        return f"Sites: ISPmanager={'yes' if snap.has_ispm else 'no'} | FastPanel={'yes' if snap.has_fastpanel else 'no'}"
    if tab == "Network":
        return f"Interfaces: IPv4 {len(snap.ipv4)} | IPv6 {len(snap.ipv6)}"
    if tab == "Nginx":
        return f"Nginx={snap.nginx} | workers={snap.nginx_worker_running} | handlers={snap.nginx_handlers}"
    if tab == "Apache":
        return f"Apache={snap.apache} | workers={snap.apache_workers} | handlers={snap.apache_handlers}"
    if tab == "Logs":
        return f"Log preview lines: {len(snap.log_preview)}"
    return f"DB version: {snap.db_version}"


def run_interactive_terminal(stdscr: "curses._CursesWindow", cmd: str) -> int:
    curses.def_prog_mode()
    curses.endwin()
    rc = subprocess.call(cmd, shell=True)
    curses.reset_prog_mode()
    stdscr.refresh()
    curses.curs_set(0)
    return rc


def open_in_less(stdscr: "curses._CursesWindow", text: str) -> int:
    with tempfile.NamedTemporaryFile("w", delete=False) as tmp:
        tmp.write(text if text else "(empty output)\n")
        tmp_path = tmp.name
    try:
        return run_interactive_terminal(stdscr, f"less -R {shlex.quote(tmp_path)}")
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def choose_container(stdscr: "curses._CursesWindow", running: List[Tuple[str, str, str]]) -> str:
    if not running:
        return ""
    idx = 0
    while True:
        stdscr.erase()
        h, w = stdscr.getmaxyx()
        box_h = min(h - 4, len(running) + 6)
        box_w = min(w - 4, 90)
        y = max(1, (h - box_h) // 2)
        x = max(2, (w - box_w) // 2)
        draw_box(stdscr, y, x, box_h, box_w, "Select Container (Enter=Open, q=Cancel)", curses.color_pair(1))
        top = max(0, min(idx - (box_h - 6), max(0, len(running) - (box_h - 4))))
        row = y + 2
        for i in range(top, min(len(running), top + box_h - 4)):
            cid, name, status = running[i]
            text = f"{i + 1:02d}) {name:<25} {cid[:12]} {status}"
            attr = curses.A_REVERSE if i == idx else 0
            safe_add(stdscr, row, x + 2, text, attr)
            row += 1
        stdscr.refresh()
        key = stdscr.getch()
        if key in (ord("q"), ord("Q"), 27):
            return ""
        if key == curses.KEY_UP:
            idx = max(0, idx - 1)
            continue
        if key == curses.KEY_DOWN:
            idx = min(len(running) - 1, idx + 1)
            continue
        if key in (10, 13, curses.KEY_ENTER):
            return running[idx][1]


def docker_enter_shell(stdscr: "curses._CursesWindow", snap: Snapshot) -> str:
    if not has_cmd("docker"):
        return "Docker CLI not installed."
    if not snap.docker_running:
        return "No running containers to enter."
    name = choose_container(stdscr, snap.docker_running)
    if not name:
        return "Cancelled."
    cmd = f"docker exec -it {shlex.quote(name)} /bin/bash || docker exec -it {shlex.quote(name)} /bin/sh"
    rc = run_interactive_terminal(stdscr, cmd)
    return f"Container session ended ({name}), rc={rc}"


def execute_action(stdscr: "curses._CursesWindow", action: str, snap: Snapshot) -> Tuple[str, bool]:
    if action == "docker_enter":
        return (docker_enter_shell(stdscr, snap), False)

    out = run_menu_action(action, snap)
    if out.startswith("vim:"):
        path = out.split(":", 1)[1]
        rc = run_interactive_terminal(stdscr, f"vim {shlex.quote(path)}")
        return (f"Closed vim ({path}), rc={rc}", False)
    if out.startswith("cd:"):
        path = out.split(":", 1)[1]
        shell = os.environ.get("SHELL", "/bin/bash")
        run_interactive_terminal(stdscr, f"cd {shlex.quote(path)} && exec {shlex.quote(shell)} -l")
        return (f"Moved to {path}", True)

    multiline = "\n" in out.strip()
    if action in ("show_ufw_rules", "show_iptables_rules", "show_syslog") or multiline:
        rc = open_in_less(stdscr, out)
        return (f"Closed less, rc={rc}", False)
    return (out, False)


def app(stdscr: "curses._CursesWindow") -> None:
    curses.curs_set(0)
    curses.start_color()
    curses.use_default_colors()
    curses.init_pair(1, curses.COLOR_BLUE, -1)    # primary
    curses.init_pair(2, curses.COLOR_WHITE, -1)   # secondary
    curses.init_pair(3, curses.COLOR_WHITE, curses.COLOR_BLUE)
    curses.init_pair(4, curses.COLOR_BLUE, curses.COLOR_WHITE)
    curses.init_pair(5, curses.COLOR_GREEN, -1)
    curses.init_pair(6, curses.COLOR_RED, -1)
    curses.init_pair(7, curses.COLOR_YELLOW, -1)
    stdscr.timeout(200)

    status = "Tabs: Tab or Y/S/N/G/A/L/D | Actions: arrows+Enter | auto-refresh 1s | q quit"
    snap = collect_snapshot()
    tabs = [name for name, _ in TAB_ITEMS]
    hotkeys = {key: idx for idx, (_, key) in enumerate(TAB_ITEMS)}
    tab_idx = 0
    selected_by_tab = {name: 0 for name in tabs}
    last_refresh = time.monotonic()

    while True:
        now = time.monotonic()
        if now - last_refresh >= 1.0:
            snap = collect_snapshot()
            last_refresh = now

        stdscr.erase()
        h, w = stdscr.getmaxyx()
        if h < 30 or w < 96:
            safe_add(stdscr, 0, 0, f"Terminal too small ({w}x{h}). Need at least 96x30.", curses.color_pair(2))
            safe_add(stdscr, 2, 0, "Resize terminal. q to quit.")
            stdscr.refresh()
            key = stdscr.getch()
            if key in (ord("q"), ord("Q")):
                break
            continue

        safe_add(stdscr, 0, 2, "SERVER OPS PANEL", curses.color_pair(1) | curses.A_BOLD)
        safe_add(stdscr, 0, 28, status, curses.color_pair(2))
        safe_add(stdscr, 1, 2, time.strftime("%Y-%m-%d %H:%M:%S"), curses.color_pair(2))
        draw_tabs(stdscr, TAB_ITEMS, tab_idx, 1, 28)

        active_tab = tabs[tab_idx]
        content_top = 3
        content_h = max(8, h - content_top - 8)
        entries = actions_for_tab(active_tab, snap, content_h)
        rows_per_col = max(1, (len(entries) + 1) // 2)
        action_h = max(5, rows_per_col + 3)
        action_y = h - action_h - 2
        content_h = max(8, action_y - content_top)
        entries = actions_for_tab(active_tab, snap, content_h)
        rows_per_col = max(1, (len(entries) + 1) // 2)
        action_h = max(5, rows_per_col + 3)
        action_y = h - action_h - 2
        content_h = max(8, action_y - content_top)
        selected = selected_by_tab[active_tab]
        if selected >= len(entries):
            selected = len(entries) - 1
            selected_by_tab[active_tab] = max(0, selected)

        safe_add(stdscr, 2, 2, tab_status_line(active_tab, snap, content_h), curses.color_pair(4) | curses.A_BOLD)
        if active_tab == "System":
            draw_main_content(stdscr, snap, content_top, w, content_h)
        elif active_tab == "Sites":
            draw_panels_content(stdscr, snap, content_top, w, content_h)
        elif active_tab == "Network":
            draw_network_content(stdscr, snap, content_top, w, content_h)
        elif active_tab == "Nginx":
            draw_nginx_content(stdscr, snap, content_top, w, content_h)
        elif active_tab == "Apache":
            draw_apache_content(stdscr, snap, content_top, w, content_h)
        elif active_tab == "Logs":
            draw_logs_content(stdscr, snap, content_top, w, content_h)
        else:
            draw_docker_content(stdscr, snap, content_top, w, content_h)

        draw_actions(stdscr, entries, selected_by_tab[active_tab], action_y, action_h, w)
        safe_add(stdscr, h - 1, 2, "Enter run | q quit | arrows navigate actions", curses.A_BOLD | curses.color_pair(1))
        stdscr.refresh()

        key = stdscr.getch()
        if key == -1:
            continue
        if key in (ord("q"), ord("Q")):
            break
        if key in (ord("r"), ord("R")):
            snap = collect_snapshot()
            last_refresh = time.monotonic()
            status = "Manual refresh."
            continue
        if key in (ord("\t"),):
            tab_idx = (tab_idx + 1) % len(tabs)
            continue
        if key == curses.KEY_BTAB:
            tab_idx = (tab_idx - 1) % len(tabs)
            continue
        try:
            ch = chr(key).lower()
        except ValueError:
            ch = ""
        if ch in hotkeys:
            tab_idx = hotkeys[ch]
            continue

        active_tab = tabs[tab_idx]
        entries = actions_for_tab(active_tab, snap, content_h)
        if not entries:
            status = "No actions in this tab."
            continue
        half = max(1, (len(entries) + 1) // 2)
        if key == curses.KEY_UP:
            selected_by_tab[active_tab] = max(0, selected_by_tab[active_tab] - 1)
            continue
        if key == curses.KEY_DOWN:
            selected_by_tab[active_tab] = min(len(entries) - 1, selected_by_tab[active_tab] + 1)
            continue
        if key == curses.KEY_RIGHT:
            idx = selected_by_tab[active_tab]
            if idx < half and idx + half < len(entries):
                selected_by_tab[active_tab] = idx + half
            continue
        if key == curses.KEY_LEFT:
            idx = selected_by_tab[active_tab]
            if idx >= half:
                selected_by_tab[active_tab] = idx - half
            continue
        if key in (10, 13, curses.KEY_ENTER):
            _, action = entries[selected_by_tab[active_tab]]
            status, should_quit = execute_action(stdscr, action, snap)
            if should_quit:
                break
            snap = collect_snapshot()
            last_refresh = time.monotonic()
            continue
        if ord("1") <= key <= ord("9"):
            selected_by_tab[active_tab] = int(chr(key)) - 1
            if selected_by_tab[active_tab] < len(entries):
                _, action = entries[selected_by_tab[active_tab]]
                status, should_quit = execute_action(stdscr, action, snap)
                if should_quit:
                    break
                snap = collect_snapshot()
                last_refresh = time.monotonic()
            else:
                status = f"No action #{chr(key)} on {active_tab} tab."


def main() -> None:
    if not sys.stdin.isatty():
        try:
            tty_fd = os.open("/dev/tty", os.O_RDWR)
            os.dup2(tty_fd, 0)
            os.close(tty_fd)
            sys.stdin = open("/dev/tty")
        except OSError:
            print("This app requires an interactive TTY terminal.")
            raise SystemExit(1)
    if not sys.stdout.isatty():
        print("This app requires an interactive TTY terminal.")
        raise SystemExit(1)
    curses.wrapper(app)


if __name__ == "__main__":
    main()
