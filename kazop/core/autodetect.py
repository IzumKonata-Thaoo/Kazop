"""
Kazop - Network Auto-Detection
Tự xác định IP server, storage, router, gateway, client
mà KHÔNG cần config thủ công.

Logic:
  1. Lấy IP + gateway + subnet hiện tại
  2. ARP scan toàn subnet → danh sách máy online
  3. Port scan nhanh → phân loại theo port đặc trưng:
     - vDisk 9980/9981 + iSCSI 3260  → Storage server
     - VNC 16900 + SMB 445 + BarRemote 4899 → Main server (quản lý)
     - HTTP 80 + router fingerprint    → Router
     - Chỉ có 445 / 3389              → Client
  4. Tự fill config → sẵn sàng chạy
"""
import os
import re
import socket
import struct
from core.banner import status, header, subheader
from core.utils import run_ps, run_cmd, check_port, grab_banner


def auto_detect(scanner, config):
    """
    Tự xác định toàn bộ topology phòng NET.
    Returns dict: {gateway, my_ip, subnet, server, storage, routers, clients, cashier}
    """
    from colorama import Fore, Style

    header("AUTO-DETECT NETWORK")

    result = {
        "my_ip": None,
        "gateway": None,
        "subnet": None,
        "server": None,
        "storage": None,
        "routers": [],
        "clients": [],
        "cashier": None,
        "all_hosts": [],
    }

    # ═══════════════════════════════════════
    # STEP 1: Xác định IP & gateway hiện tại
    # ═══════════════════════════════════════
    subheader("Step 1: Xác định IP & Gateway")

    # Lấy default gateway
    stdout, _, _ = run_ps(
        '(Get-NetRoute -DestinationPrefix "0.0.0.0/0" '
        '-ErrorAction SilentlyContinue | '
        'Sort-Object RouteMetric | '
        'Select-Object -First 1).NextHop'
    )
    if stdout and stdout.strip():
        result["gateway"] = stdout.strip()
        status(f"Gateway: {result['gateway']}", "ok")

    # Lấy IP hiện tại (cùng subnet với gateway)
    stdout, _, _ = run_ps(
        'Get-NetIPAddress -AddressFamily IPv4 | '
        'Where-Object { $_.IPAddress -ne "127.0.0.1" -and '
        '$_.PrefixOrigin -ne "WellKnown" } | '
        'Select-Object IPAddress, PrefixLength, InterfaceAlias | '
        'Format-Table -AutoSize | Out-String'
    )
    if stdout:
        status("Network interfaces:", "info")
        for line in stdout.strip().split("\n"):
            line = line.strip()
            if line and not line.startswith("-") and "IPAddress" not in line:
                parts = line.split()
                if parts:
                    ip = parts[0]
                    # Chọn IP cùng subnet với gateway
                    if result["gateway"]:
                        gw_prefix = result["gateway"].rsplit(".", 1)[0]
                        if ip.startswith(gw_prefix):
                            result["my_ip"] = ip
                    elif not result["my_ip"] and _is_private(ip):
                        result["my_ip"] = ip
                    status(f"  {line}", "info")

    # Nếu chưa tìm được, dùng socket
    if not result["my_ip"]:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            result["my_ip"] = s.getsockname()[0]
            s.close()
        except Exception:
            pass

    if result["my_ip"]:
        prefix = result["my_ip"].rsplit(".", 1)[0]
        result["subnet"] = f"{prefix}.0/24"
        status(f"My IP: {result['my_ip']}", "ok")
        status(f"Subnet: {result['subnet']}", "ok")
    else:
        status("Could not detect IP!", "error")
        return result

    # ═══════════════════════════════════════
    # STEP 2: Tìm tất cả máy online
    # ═══════════════════════════════════════
    subheader("Step 2: ARP scan — tìm máy online")

    hosts = []
    prefix = result["my_ip"].rsplit(".", 1)[0]

    # Dùng nmap nếu có
    if config.get("nmap_path") and scanner:
        status(f"Scanning {result['subnet']}...", "run")
        found, raw = scanner.host_discovery(result["subnet"], config["nmap_timing"])
        for h in found:
            hosts.append({
                "ip": h["ip"],
                "mac": h.get("mac"),
                "hostname": h.get("hostname"),
            })
    else:
        # Fallback: ARP table + ping sweep
        status("Nmap not found — using ARP + ping sweep (slower)...", "warn")

        # Đọc ARP table trước
        stdout, _, _ = run_cmd("arp -a", timeout=10, shell=True)
        if stdout:
            for line in stdout.split("\n"):
                m = re.search(r"(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f-]+)", line, re.I)
                if m:
                    ip = m.group(1)
                    mac = m.group(2)
                    if ip.startswith(prefix) and mac != "ff-ff-ff-ff-ff-ff":
                        hosts.append({"ip": ip, "mac": mac, "hostname": None})

        # Ping sweep bổ sung
        status("Ping sweep...", "run")
        stdout, _, _ = run_ps(
            f'1..254 | ForEach-Object -Parallel {{ '
            f'  $ip = "{prefix}.$_"; '
            f'  if (Test-Connection -ComputerName $ip -Count 1 -Quiet -TimeoutSeconds 1) '
            f'  {{ $ip }} '
            f'}} -ThrottleLimit 50',
        )
        if stdout:
            known_ips = {h["ip"] for h in hosts}
            for line in stdout.strip().split("\n"):
                ip = line.strip()
                if ip and ip not in known_ips:
                    hosts.append({"ip": ip, "mac": None, "hostname": None})

    result["all_hosts"] = hosts
    status(f"Tổng máy online: {len(hosts)}", "ok")

    if not hosts:
        status("Không tìm thấy máy nào!", "error")
        return result

    # ═══════════════════════════════════════
    # STEP 3: Phân loại từng máy
    # ═══════════════════════════════════════
    subheader("Step 3: Port fingerprint — phân loại máy")

    # Các port đặc trưng để phân loại
    classify_ports = [80, 443, 445, 3260, 3389, 4899, 5900, 9980, 9981, 16800, 16900]

    for h in hosts:
        ip = h["ip"]
        h["open_ports"] = []
        h["role"] = "client"  # default

        # Quick port check
        for port in classify_ports:
            if check_port(ip, port, timeout=1):
                h["open_ports"].append(port)

    # Phân loại theo logic
    from colorama import Fore, Style

    for h in hosts:
        ip = h["ip"]
        ports = set(h["open_ports"])

        # Gateway = router
        if ip == result["gateway"]:
            h["role"] = "router"
            result["routers"].append(ip)
            continue

        # vDisk + iSCSI → Storage
        if ports & {9980, 9981, 3260}:
            h["role"] = "storage"
            result["storage"] = ip
            status(f"  {ip} → {Fore.MAGENTA}STORAGE{Style.RESET_ALL} (vDisk/iSCSI)", "ok")
            continue

        # VNC management + SMB + BarRemote → Main server
        server_score = 0
        if ports & {16900, 5900}:
            server_score += 2
        if 445 in ports:
            server_score += 1
        if 4899 in ports:
            server_score += 2
        if ports & {16800, 5800}:
            server_score += 1

        # Also check: is this machine the one with the most open ports?
        # Servers typically have more services
        if len(ports) >= 4:
            server_score += 1

        if server_score >= 3 and not result["server"]:
            h["role"] = "server"
            result["server"] = ip
            status(f"  {ip} → {Fore.RED}SERVER{Style.RESET_ALL} (VNC+SMB+BarRemote)", "ok")
            continue

        # HTTP only (not VNC/SMB heavy) → Router
        if 80 in ports and len(ports) <= 2:
            # Check if it's a router admin page
            banner = grab_banner(ip, 80)
            if banner and any(kw in banner.lower() for kw in
                              ["ikuai", "router", "mikrotik", "openwrt", "gateway",
                               "login", "tp-link", "huawei", "netgear", "ubnt"]):
                h["role"] = "router"
                result["routers"].append(ip)
                status(f"  {ip} → {Fore.YELLOW}ROUTER{Style.RESET_ALL} (HTTP admin)", "ok")
                continue

        # Everything else = client
        result["clients"].append(ip)

    # Nếu chưa tìm được server, dùng heuristic: nhiều port nhất
    if not result["server"]:
        candidates = [h for h in hosts if h["role"] == "client" and len(h["open_ports"]) >= 3]
        if candidates:
            best = max(candidates, key=lambda h: len(h["open_ports"]))
            best["role"] = "server"
            result["server"] = best["ip"]
            result["clients"].remove(best["ip"])
            status(f"  {best['ip']} → {Fore.RED}SERVER{Style.RESET_ALL} (most services)", "ok")

    # Nếu IP hiện tại là server
    if result["my_ip"] and not result["server"]:
        result["server"] = result["my_ip"]

    # ═══════════════════════════════════════
    # STEP 4: Output kết quả
    # ═══════════════════════════════════════
    subheader("Step 4: Network Topology")

    print(f"""
  {Fore.YELLOW}╔══════════════════════════════════════════════════════╗{Style.RESET_ALL}
  {Fore.YELLOW}║{Style.RESET_ALL}  {Fore.CYAN}NETWORK TOPOLOGY — AUTO-DETECTED{Style.RESET_ALL}                   {Fore.YELLOW}║{Style.RESET_ALL}
  {Fore.YELLOW}╠══════════════════════════════════════════════════════╣{Style.RESET_ALL}
  {Fore.YELLOW}║{Style.RESET_ALL}  My IP:      {Fore.GREEN}{str(result['my_ip'] or '?'):<38}{Style.RESET_ALL} {Fore.YELLOW}║{Style.RESET_ALL}
  {Fore.YELLOW}║{Style.RESET_ALL}  Gateway:    {Fore.GREEN}{str(result['gateway'] or '?'):<38}{Style.RESET_ALL} {Fore.YELLOW}║{Style.RESET_ALL}
  {Fore.YELLOW}║{Style.RESET_ALL}  Subnet:     {Fore.GREEN}{str(result['subnet'] or '?'):<38}{Style.RESET_ALL} {Fore.YELLOW}║{Style.RESET_ALL}
  {Fore.YELLOW}╠══════════════════════════════════════════════════════╣{Style.RESET_ALL}
  {Fore.YELLOW}║{Style.RESET_ALL}  Server:     {Fore.RED}{str(result['server'] or 'NOT FOUND'):<38}{Style.RESET_ALL} {Fore.YELLOW}║{Style.RESET_ALL}
  {Fore.YELLOW}║{Style.RESET_ALL}  Storage:    {Fore.MAGENTA}{str(result['storage'] or 'NOT FOUND'):<38}{Style.RESET_ALL} {Fore.YELLOW}║{Style.RESET_ALL}
  {Fore.YELLOW}║{Style.RESET_ALL}  Routers:    {Fore.YELLOW}{str(', '.join(result['routers']) or 'NOT FOUND'):<38}{Style.RESET_ALL} {Fore.YELLOW}║{Style.RESET_ALL}
  {Fore.YELLOW}║{Style.RESET_ALL}  Clients:    {Fore.CYAN}{str(len(result['clients'])):<3} machines{' '*27}{Style.RESET_ALL} {Fore.YELLOW}║{Style.RESET_ALL}
  {Fore.YELLOW}║{Style.RESET_ALL}  Total:      {Fore.WHITE}{str(len(hosts)):<3} devices online{' '*22}{Style.RESET_ALL} {Fore.YELLOW}║{Style.RESET_ALL}
  {Fore.YELLOW}╚══════════════════════════════════════════════════════╝{Style.RESET_ALL}
""")

    # Bảng chi tiết
    print(f"  {'IP':<18} {'MAC':<20} {'Ports':<25} {'Role'}")
    print(f"  {'─'*18} {'─'*20} {'─'*25} {'─'*10}")

    role_colors = {
        "server": Fore.RED, "storage": Fore.MAGENTA,
        "router": Fore.YELLOW, "client": Fore.CYAN,
    }

    for h in sorted(hosts, key=lambda x: _ip_sort_key(x["ip"])):
        ports_str = ",".join(str(p) for p in h["open_ports"][:6])
        if len(h["open_ports"]) > 6:
            ports_str += f"+{len(h['open_ports'])-6}"
        mac = str(h.get("mac") or "")[:19]
        color = role_colors.get(h["role"], "")
        print(f"  {h['ip']:<18} {mac:<20} {ports_str:<25} "
              f"{color}{h['role'].upper()}{Style.RESET_ALL}")

    return result


def auto_config(scanner, config_obj):
    """Auto-detect rồi tự fill config — 1 lệnh, không hỏi gì cả."""
    result = auto_detect(scanner, config_obj)

    if result["server"]:
        config_obj.set_target(result["server"])
        config_obj["server_ip"] = result["server"]
        status(f"Target auto-set: {result['server']}", "ok")

    if result["storage"]:
        config_obj["storage_ip"] = result["storage"]

    if result["routers"]:
        config_obj["router_ips"] = result["routers"]

    if result["clients"]:
        config_obj["client_range"] = f"{len(result['clients'])} clients"

    if result["subnet"]:
        config_obj["target_range"] = result["subnet"]

    status("Config auto-filled!", "ok")
    print(config_obj.summary())

    return result


def _is_private(ip):
    """Check if IP is in private range."""
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    a, b = int(parts[0]), int(parts[1])
    return (a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168))


def _ip_sort_key(ip):
    """Sort key for IP addresses."""
    try:
        return tuple(int(p) for p in ip.split("."))
    except (ValueError, AttributeError):
        return (999, 999, 999, 999)
