"""
Kazop - Module 2: Vulnerability Assessment
Flows F06 - F12
"""
import socket
import struct
from core.banner import status, header, subheader, table_row, separator, confirm
from core.config import config
from core.utils import (
    format_port_table, timestamp, check_port, grab_banner, run_ps, run_cmd
)


def f06_smb_audit(scanner):
    """F06: SMB Security Audit — signing, shares, EternalBlue."""
    header("F06 — SMB Security Audit")

    target = config["target"]
    if not target:
        status("No target set!", "error")
        return None

    status(f"Target: {target}", "info")

    # Quick port check
    if not check_port(target, 445):
        status("Port 445 not open — SMB not available.", "warn")
        return None

    status("Running SMB security scripts...", "run")
    hosts, raw = scanner.smb_audit(target, config["nmap_timing"])

    results = {"vulns": [], "timestamp": timestamp()}

    if hosts:
        for h in hosts:
            # Check scripts
            scripts = h.get("scripts", {})
            for p in h.get("ports", []):
                scripts.update(p.get("scripts", {}))

            # SMB Security Mode
            sec_mode = scripts.get("smb-security-mode", "")
            if sec_mode:
                subheader("SMB Security Mode")
                print(f"  {sec_mode}")
                if "not required" in sec_mode.lower() or "disabled" in sec_mode.lower():
                    status("SMB Signing NOT REQUIRED — Relay attack possible!", "critical")
                    results["vulns"].append({
                        "id": "SMB-SIGNING-OFF",
                        "severity": "CRITICAL",
                        "title": "SMB Signing Not Required",
                        "detail": "SMB message signing is not enforced. NTLM relay attacks possible.",
                        "remediation": "Set RequireSecuritySignature=1 in LanmanServer\\Parameters",
                    })
                elif "required" in sec_mode.lower():
                    status("SMB Signing is required — Good!", "ok")

            # EternalBlue
            eb = scripts.get("smb-vuln-ms17-010", "")
            if eb:
                subheader("EternalBlue (MS17-010)")
                print(f"  {eb}")
                if "VULNERABLE" in eb.upper():
                    status("VULNERABLE to EternalBlue (MS17-010)!", "critical")
                    results["vulns"].append({
                        "id": "MS17-010",
                        "severity": "CRITICAL",
                        "title": "EternalBlue (MS17-010)",
                        "detail": "Remote code execution via SMBv1.",
                        "remediation": "Install KB4013389 or disable SMBv1.",
                    })
                else:
                    status("Not vulnerable to EternalBlue.", "ok")

            # Shares
            shares = scripts.get("smb-enum-shares", "")
            if shares:
                subheader("SMB Shares")
                print(f"  {shares}")
                if "$" in shares:
                    status("Admin shares detected (C$, etc.) — lateral movement possible", "warn")

            # OS Discovery
            os_disc = scripts.get("smb-os-discovery", "")
            if os_disc:
                subheader("OS Discovery via SMB")
                print(f"  {os_disc}")

    config.store_result("F06", results)
    return results


def f07_vnc_discovery(scanner):
    """F07: VNC Discovery — Find VNC servers and extract config."""
    header("F07 — VNC Discovery & Config Extract")

    target = config["target"]
    if not target:
        status("No target set!", "error")
        return None

    status(f"Target: {target}", "info")
    results = {"vnc_ports": [], "password": None, "timestamp": timestamp()}

    # Check known VNC ports
    vnc_ports = [5800, 5900, 5901, 16800, 16900]
    subheader("Port Check")
    for port in vnc_ports:
        if check_port(target, port):
            status(f"Port {port} OPEN", "vuln")
            results["vnc_ports"].append(port)

            banner = grab_banner(target, port)
            if banner:
                # Check for RFB protocol
                if banner.startswith("RFB"):
                    status(f"  VNC Protocol: {banner.split(chr(10))[0]}", "info")
                elif "HTTP" in banner:
                    status(f"  HTTP VNC Viewer detected", "info")
        else:
            status(f"Port {port} closed", "info")

    if not results["vnc_ports"]:
        status("No VNC ports found.", "ok")
        config.store_result("F07", results)
        return results

    # Run nmap VNC scripts
    status("Running VNC nmap scripts...", "run")
    hosts, raw = scanner.vnc_scan(target, config["nmap_timing"])

    if hosts:
        for h in hosts:
            for p in h.get("ports", []):
                for script_id, output in p.get("scripts", {}).items():
                    subheader(f"Port {p['port']} — {script_id}")
                    print(f"  {output}")

    # Assess risk
    print()
    subheader("Risk Assessment")
    if 16800 in results["vnc_ports"] or 16900 in results["vnc_ports"]:
        status("BarRemote VNC exposed to LAN — CRITICAL", "critical")
        status("Any client can open http://{target}:16800 for full remote access", "critical")
        results["risk"] = "CRITICAL"
    elif 5800 in results["vnc_ports"] or 5900 in results["vnc_ports"]:
        status("TightVNC/UltraVNC exposed to LAN — HIGH", "vuln")
        results["risk"] = "HIGH"

    config.store_result("F07", results)
    return results


def f08_router_scan(scanner):
    """F08: Router Admin Panel Discovery."""
    header("F08 — Router Admin Panel Scan")

    # Use configured router IPs or scan common gateways
    router_ips = config["router_ips"]
    if not router_ips:
        # Try to find routers from previous scan
        prev = config.get_result("F01")
        if prev:
            router_ips = [ip for ip in prev.get("hosts", [])
                         if ip.endswith(".1") or ip.endswith(".5") or ip.endswith(".6") or ip.endswith(".8")]
        if not router_ips:
            # Default to common gateway IPs
            base = config["target"]
            if base:
                prefix = base.rsplit(".", 1)[0]
                router_ips = [f"{prefix}.1", f"{prefix}.5", f"{prefix}.6", f"{prefix}.8"]

    if not router_ips:
        status("No router IPs found or configured!", "error")
        return None

    status(f"Scanning routers: {', '.join(router_ips)}", "info")

    results = {"routers": [], "timestamp": timestamp()}

    for ip in router_ips:
        subheader(f"Router: {ip}")

        for port in [80, 443, 8080, 8443]:
            if check_port(ip, port, timeout=3):
                status(f"Port {port} OPEN", "ok")
                banner = grab_banner(ip, port)
                if banner:
                    # Look for router indicators
                    title_match = None
                    if "<title>" in banner.lower():
                        import re
                        m = re.search(r"<title>(.*?)</title>", banner, re.IGNORECASE)
                        if m:
                            title_match = m.group(1)
                            status(f"  Title: {title_match}", "info")

                    if "ikuai" in banner.lower() or "ikuaios" in banner.lower():
                        status(f"  iKuai router admin panel detected!", "warn")
                    elif "mikrotik" in banner.lower():
                        status(f"  MikroTik router detected!", "warn")
                    elif "login" in banner.lower():
                        status(f"  Login page detected — admin panel accessible!", "warn")

                    results["routers"].append({
                        "ip": ip, "port": port,
                        "title": title_match,
                        "banner_snippet": banner[:200],
                    })

    if results["routers"]:
        print()
        status("Router admin panels accessible from LAN!", "vuln")
        status("Clients should NOT be able to reach router admin.", "warn")

    config.store_result("F08", results)
    return results


def f09_vdisk_audit(scanner):
    """F09: Virtual Disk Protocol Audit — Port 9980/9981."""
    header("F09 — Virtual Disk Protocol Audit")

    # Check both server and storage
    targets = []
    if config["target"]:
        targets.append(config["target"])
    if config["storage_ip"] and config["storage_ip"] != config["target"]:
        targets.append(config["storage_ip"])

    if not targets:
        status("No target set!", "error")
        return None

    results = {"vdisk_found": False, "timestamp": timestamp()}

    for target in targets:
        subheader(f"Target: {target}")

        # TCP 9980
        if check_port(target, 9980):
            status("Port 9980/tcp OPEN — Virtual disk protocol!", "critical")
            results["vdisk_found"] = True

            banner = grab_banner(target, 9980)
            if banner:
                status(f"  Banner: {banner[:100]}", "info")
        else:
            status("Port 9980/tcp closed", "info")

        # UDP 9981 (harder to check)
        status("Port 9981/udp — checking via nmap...", "run")

        # Other related ports
        for port, name in [(9926, "BarMonitor"), (9900, "Unknown-9900"), (9916, "Unknown-9916")]:
            if check_port(target, port):
                status(f"Port {port}/tcp OPEN — {name}", "warn")

    # Run nmap scan
    if targets:
        hosts, raw = scanner.vdisk_scan(targets[0], config["nmap_timing"])
        if hosts:
            for h in hosts:
                for p in h.get("ports", []):
                    for sid, output in p.get("scripts", {}).items():
                        status(f"Port {p['port']} script {sid}: {output}", "info")

    if results["vdisk_found"]:
        print()
        subheader("Risk Assessment")
        status("Virtual disk protocol detected!", "critical")
        status("Protocol uses MAC+IP auth only — NO password/CHAP!", "critical")
        status("Any LAN device can spoof MAC/IP to access master image.", "vuln")
        status("Impact: Read/write ~90 client boot images.", "vuln")

    config.store_result("F09", results)
    return results


def f10_iscsi_scan(scanner):
    """F10: iSCSI Target Discovery — Port 3260."""
    header("F10 — iSCSI Target Discovery")

    target = config["target"]
    storage = config.get("storage_ip")
    targets = [t for t in [target, storage] if t]

    if not targets:
        status("No target set!", "error")
        return None

    results = {"iscsi_found": False, "targets": [], "timestamp": timestamp()}

    for t in targets:
        subheader(f"Target: {t}")

        if check_port(t, 3260):
            status("Port 3260/tcp OPEN — iSCSI target!", "critical")
            results["iscsi_found"] = True

            # Run nmap iSCSI scripts
            status("Running iSCSI enumeration scripts...", "run")
            hosts, raw = scanner.iscsi_scan(t, config["nmap_timing"])

            if hosts:
                for h in hosts:
                    for p in h.get("ports", []):
                        for sid, output in p.get("scripts", {}).items():
                            subheader(f"{sid}")
                            print(f"  {output}")
                            if "target" in output.lower():
                                results["targets"].append(output)

            if not results["targets"]:
                status("iSCSI port open but no targets enumerated (may need auth).", "warn")
        else:
            status(f"Port 3260 closed on {t}", "info")

    if results["iscsi_found"]:
        print()
        status("iSCSI target found — check for CHAP authentication!", "vuln")
        status("Without CHAP, any host can mount the disk image.", "warn")

    config.store_result("F10", results)
    return results


def f11_pxe_dhcp_audit(scanner):
    """F11: PXE/DHCP/TFTP Audit."""
    header("F11 — PXE/DHCP/TFTP Boot Audit")

    target = config["target_range"] or config["target"]
    if not target:
        status("No target set!", "error")
        return None

    status(f"Target: {target}", "info")
    status("Scanning for DHCP/TFTP/PXE services (UDP scan)...", "run")
    status("Note: UDP scans may take longer and require admin/root.", "warn")

    results = {"services": [], "timestamp": timestamp()}

    # Check TFTP on known targets
    targets_to_check = [config["target"]]
    if config.get("storage_ip"):
        targets_to_check.append(config["storage_ip"])

    for t in targets_to_check:
        if t and check_port(t, 69):
            status(f"TFTP (port 69) OPEN on {t}!", "critical")
            status("TFTP has NO authentication — boot files can be replaced!", "vuln")
            results["services"].append({"ip": t, "port": 69, "service": "TFTP"})

    # Run nmap UDP scan for DHCP
    hosts, raw = scanner.pxe_scan(target, config["nmap_timing"])

    if hosts:
        for h in hosts:
            for p in h.get("ports", []):
                status(f"{h['ip']}:{p['port']} — {p.get('service', '?')} {p.get('state', '?')}", "info")
                for sid, output in p.get("scripts", {}).items():
                    status(f"  {sid}: {output[:200]}", "info")
                    results["services"].append({
                        "ip": h["ip"], "port": p["port"],
                        "service": p.get("service", "?"), "script": output,
                    })

    print()
    subheader("PXE Boot Risk")
    status("Internet café clients use PXE/network boot.", "info")
    status("Risk: Rogue DHCP server can redirect PXE to malicious image.", "warn")
    status("Mitigation: Enable DHCP snooping on switches.", "info")

    config.store_result("F11", results)
    return results


def f12_weak_creds(scanner):
    """F12: Weak Credential Scan — Default passwords on café services."""
    header("F12 — Weak Credential Scan")

    target = config["target"]
    if not target:
        status("No target set!", "error")
        return None

    results = {"weak_creds": [], "timestamp": timestamp()}

    # Check common default credentials for café software
    subheader("Default Credential Check")

    checks = [
        ("VNC (BarRemote)", target, 16900, "vnc"),
        ("VNC (TightVNC)", target, 5900, "vnc"),
        ("SMB Admin", target, 445, "smb"),
    ]

    # Add routers
    for rip in config.get("router_ips", []):
        checks.append((f"iKuai Router ({rip})", rip, 80, "http"))

    # VNC default passwords
    vnc_defaults = ["", "password", "1234", "admin", "fnet", "vnc", "test",
                     "qwerty", "123456", "111111", "000000"]

    for name, host, port, proto in checks:
        if not check_port(host, port, timeout=3):
            status(f"{name} ({host}:{port}) — port closed, skipping", "info")
            continue

        status(f"{name} ({host}:{port}) — port open, checking...", "run")

        if proto == "vnc":
            status(f"  VNC port open — try password decrypt (F13) or brute force (F14)", "warn")
            results["weak_creds"].append({
                "service": name, "host": host, "port": port,
                "note": "VNC open — use F13/F14 for password attack",
            })
        elif proto == "http":
            # Check for default iKuai login
            banner = grab_banner(host, port)
            if banner and ("ikuai" in banner.lower() or "login" in banner.lower()):
                status(f"  Login page found — test admin/admin, admin/123456", "warn")
                results["weak_creds"].append({
                    "service": name, "host": host, "port": port,
                    "note": "Login page accessible — test default credentials",
                    "defaults": ["admin/admin", "admin/123456", "admin/password"],
                })
        elif proto == "smb":
            # Check if null session works
            status(f"  SMB open — check for null session / guest access", "warn")
            results["weak_creds"].append({
                "service": name, "host": host, "port": port,
                "note": "SMB open — test null session and admin shares",
            })

    config.store_result("F12", results)
    return results


def run_all(scanner):
    """Run all vulnerability assessment flows."""
    header("PHASE 2: RUNNING ALL VULNERABILITY ASSESSMENT FLOWS")

    results = {}
    flows = [
        ("F06", f06_smb_audit),
        ("F07", f07_vnc_discovery),
        ("F08", f08_router_scan),
        ("F09", f09_vdisk_audit),
        ("F10", f10_iscsi_scan),
        ("F11", f11_pxe_dhcp_audit),
        ("F12", f12_weak_creds),
    ]

    for flow_id, flow_func in flows:
        try:
            results[flow_id] = flow_func(scanner)
        except Exception as e:
            status(f"{flow_id} failed: {e}", "error")

    status("All vulnerability assessment flows completed!", "ok")
    return results
