"""
Kazop - Module 1: Reconnaissance
Flows F01 - F05
"""
from core.banner import status, header, subheader, table_row, separator, confirm
from core.config import config
from core.utils import format_host_table, format_port_table, timestamp, check_port, grab_banner


def f01_network_discovery(scanner):
    """F01: Network Discovery — ARP/ICMP host scan."""
    header("F01 — Network Discovery")

    target = config["target_range"] or config["target"]
    if not target:
        status("No target set! Use [T] to set target first.", "error")
        return None

    status(f"Target range: {target}", "info")
    status("Scanning for live hosts (ARP/ICMP)...", "run")

    hosts, raw = scanner.host_discovery(target, config["nmap_timing"])

    if hosts:
        status(f"Found {len(hosts)} live hosts!", "ok")
        print()
        print(format_host_table(hosts))

        # Store results for later flows
        config.store_result("F01", {
            "hosts": [h["ip"] for h in hosts if h.get("ip")],
            "details": hosts,
            "timestamp": timestamp(),
        })

        # Auto-identify key hosts
        print()
        subheader("Auto-identification")
        for h in hosts:
            ip = h.get("ip", "")
            ports = h.get("ports", [])
            port_nums = [p["port"] for p in ports]

            if 9980 in port_nums or 9981 in port_nums:
                status(f"{ip} → Possible vDisk/Storage server", "warn")
                config["storage_ip"] = ip
            if 16800 in port_nums or 16900 in port_nums:
                status(f"{ip} → Possible BarRemote/VNC server", "warn")
            if 9926 in port_nums:
                status(f"{ip} → BarMonitor management detected", "warn")
    else:
        status("No live hosts found. Check target range.", "warn")

    return hosts


def f02_quick_scan(scanner):
    """F02: Quick Port Scan — Top 1000 ports with service detection."""
    header("F02 — Quick Port Scan")

    target = config["target"]
    if not target:
        status("No target set!", "error")
        return None

    status(f"Target: {target}", "info")
    status("Scanning top 1000 ports with service detection...", "run")

    hosts, raw = scanner.quick_scan(target, config["nmap_timing"])

    if hosts:
        for h in hosts:
            if h.get("ip") == target or len(hosts) == 1:
                subheader(f"Host: {h['ip']}")
                if h.get("os"):
                    table_row("OS", h["os"])
                if h.get("hostname"):
                    table_row("Hostname", h["hostname"])
                print()
                print(format_port_table(h.get("ports", [])))

                # Flag interesting ports
                print()
                _flag_ports(h.get("ports", []))

                config.store_result("F02", {
                    "host": h,
                    "open_ports": [p["port"] for p in h.get("ports", [])],
                    "timestamp": timestamp(),
                })
    else:
        status("No results. Host may be down or filtered.", "warn")

    return hosts


def f03_full_scan(scanner):
    """F03: Full Port Scan — All 65535 ports."""
    header("F03 — Full Port Scan (All Ports)")

    target = config["target"]
    if not target:
        status("No target set!", "error")
        return None

    status(f"Target: {target}", "info")
    status("Scanning ALL 65535 ports — this may take 5-10 minutes...", "warn")

    if not confirm("Proceed with full port scan?"):
        status("Skipped.", "info")
        return None

    hosts, raw = scanner.full_scan(target, config["nmap_timing"])

    if hosts:
        for h in hosts:
            subheader(f"Host: {h['ip']}")
            if h.get("os"):
                table_row("OS", h["os"])
            print()
            ports = h.get("ports", [])
            print(format_port_table(ports))
            status(f"Total open ports: {len(ports)}", "ok")

            print()
            _flag_ports(ports)

            config.store_result("F03", {
                "host": h,
                "open_ports": [p["port"] for p in ports],
                "timestamp": timestamp(),
            })

    return hosts


def f04_os_fingerprint(scanner):
    """F04: OS Fingerprinting."""
    header("F04 — OS Fingerprinting")

    target = config["target"]
    if not target:
        status("No target set!", "error")
        return None

    status(f"Target: {target}", "info")
    status("Running OS detection (requires root/admin for TCP SYN)...", "run")

    hosts, raw = scanner.os_detect(target, config["nmap_timing"])

    if hosts:
        for h in hosts:
            subheader(f"Host: {h['ip']}")
            os_name = h.get("os", "Unknown")
            table_row("OS Detected", os_name)
            if h.get("hostname"):
                table_row("Hostname", h["hostname"])
            if h.get("mac"):
                table_row("MAC", h["mac"])
                if h.get("mac_vendor"):
                    table_row("Vendor", h["mac_vendor"])

            # Flag Windows 10 on server
            if os_name and "windows 10" in os_name.lower():
                print()
                status("⚠ Windows 10 detected — NOT a server OS!", "critical")
                status("Internet café servers should run Windows Server.", "warn")

            config.store_result("F04", {
                "os": os_name,
                "timestamp": timestamp(),
            })

    return hosts


def f05_banner_grab(scanner):
    """F05: Banner Grabbing — Grab service banners."""
    header("F05 — Banner Grabbing")

    target = config["target"]
    if not target:
        status("No target set!", "error")
        return None

    # Get previously discovered ports
    prev = config.get_result("F02") or config.get_result("F03")
    if prev and prev.get("open_ports"):
        port_list = ",".join(str(p) for p in prev["open_ports"])
        status(f"Using previously discovered ports: {port_list}", "info")
    else:
        # Scan known café ports
        port_list = "80,135,139,443,445,3260,5800,5900,8080,9900,9916,9926,9980,16800,16900"
        status(f"No previous scan data. Scanning common café ports.", "info")

    status("Grabbing service banners...", "run")
    hosts, raw = scanner.banner_grab(target, port_list, config["nmap_timing"])

    banners = []
    if hosts:
        for h in hosts:
            for p in h.get("ports", []):
                banner_text = p.get("scripts", {}).get("banner", "")
                version = p.get("version", "")
                display = banner_text or version or "[no banner]"

                from colorama import Fore, Style
                port_str = f"{p['port']}/{p.get('protocol', 'tcp')}"
                svc = p.get("service", "?")
                print(f"  {Fore.CYAN}{port_str:<10}{Style.RESET_ALL} "
                      f"{Fore.GREEN}{svc:<15}{Style.RESET_ALL} "
                      f"{display}")

                banners.append({
                    "port": p["port"],
                    "service": svc,
                    "banner": display,
                })

                # Flag VNC
                if "RFB" in display or "vnc" in svc.lower():
                    status(f"  → VNC protocol detected on port {p['port']}!", "vuln")
                # Flag SMB
                if "smb" in svc.lower() or "microsoft-ds" in svc.lower():
                    status(f"  → SMB service on port {p['port']} — check signing!", "warn")

    config.store_result("F05", {"banners": banners, "timestamp": timestamp()})
    return banners


def run_all(scanner):
    """Run all recon flows."""
    header("PHASE 1: RUNNING ALL RECONNAISSANCE FLOWS")

    results = {}
    flows = [
        ("F01", f01_network_discovery),
        ("F02", f02_quick_scan),
        ("F04", f04_os_fingerprint),
        ("F05", f05_banner_grab),
    ]

    for flow_id, flow_func in flows:
        try:
            results[flow_id] = flow_func(scanner)
        except Exception as e:
            status(f"{flow_id} failed: {e}", "error")

    status("All recon flows completed!", "ok")
    return results


# ═══════════════════════════════════════
# Helper
# ═══════════════════════════════════════

def _flag_ports(ports):
    """Flag interesting/dangerous ports."""
    from colorama import Fore, Style
    port_flags = {
        445: ("SMB", "critical", "SMB open — check signing & EternalBlue!"),
        139: ("NetBIOS", "warn", "NetBIOS open — legacy protocol"),
        135: ("MSRPC", "warn", "RPC open — potential attack surface"),
        5800: ("VNC-HTTP", "critical", "TightVNC HTTP viewer — remote access!"),
        5900: ("VNC", "critical", "VNC open — remote desktop access!"),
        16800: ("BarRemote-HTTP", "critical", "BarRemote web VNC — café management!"),
        16900: ("BarRemote-VNC", "critical", "BarRemote VNC — full remote control!"),
        9926: ("BarMonitor", "warn", "BarMonitor management port"),
        9980: ("vDisk-TCP", "critical", "Virtual disk protocol — master image access!"),
        9981: ("vDisk-UDP", "critical", "Virtual disk UDP — master image access!"),
        3260: ("iSCSI", "critical", "iSCSI target — disk image access!"),
        3389: ("RDP", "warn", "Remote Desktop — check credentials"),
        69: ("TFTP", "warn", "TFTP — no auth, PXE boot files"),
        80: ("HTTP", "info", "Web server — check for admin panels"),
        443: ("HTTPS", "info", "HTTPS — check for admin panels"),
    }

    for p in ports:
        pnum = p["port"]
        if pnum in port_flags:
            name, level, msg = port_flags[pnum]
            status(f"Port {pnum} ({name}): {msg}", level)
