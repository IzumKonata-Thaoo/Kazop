#!/usr/bin/env python3
"""
╔═══════════════════════════════════════════════════════════╗
║  KAZOP — Internet Cafe Pentest Framework                  ║
║  Version 2.0                                              ║
║  51 Attack Flows | Mass Exploit | Café Management         ║
║  ⚠ Authorized testing only                                ║
╚═══════════════════════════════════════════════════════════╝

Usage:
    python kazop.py                     Interactive mode
    python kazop.py -t 192.168.5.131    Set target and start
    python kazop.py -t 192.168.5.131 --auto   Full auto scan
    python kazop.py -f F01              Run specific flow
    python kazop.py --intrude           Active intrusion mode
"""
import sys
import os
import argparse

# ═══════════════════════════════════════════════════════
# AUTO-INSTALL DEPENDENCIES
# ═══════════════════════════════════════════════════════
def bootstrap():
    """Auto-install Python dependencies before importing anything else."""
    required = {
        "colorama": "colorama",
        "rich": "rich",
        "nmap": "python-nmap",
        "requests": "requests",
    }
    missing = []
    for module, package in required.items():
        try:
            __import__(module)
        except ImportError:
            missing.append(package)

    if missing:
        import subprocess
        print(f"\n  [*] First run — installing: {', '.join(missing)}")
        for pkg in missing:
            try:
                subprocess.check_call(
                    [sys.executable, "-m", "pip", "install", pkg, "-q"],
                    stdout=subprocess.DEVNULL if pkg != missing[-1] else None,
                    stderr=subprocess.DEVNULL,
                )
                print(f"  [+] Installed: {pkg}")
            except Exception:
                print(f"  [-] Failed: {pkg} — run: pip install {pkg}")

    # Try pycryptodome separately (may fail on some systems)
    try:
        from Crypto.Cipher import DES
    except ImportError:
        import subprocess
        try:
            subprocess.check_call(
                [sys.executable, "-m", "pip", "install", "pycryptodome", "-q"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            print("  [+] Installed: pycryptodome")
        except Exception:
            print("  [!] pycryptodome not installed — VNC decrypt (F13) will be limited")


bootstrap()

# Now import everything
from colorama import Fore, Style, init
init(autoreset=True)

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.banner import (
    show_banner, show_main_menu, show_recon_menu, show_vuln_menu,
    show_exploit_menu, show_post_menu, show_audit_menu,
    show_targets, status, header, subheader, prompt, confirm
)
from core.config import config
from core.scanner import NmapScanner
from core.installer import find_nmap
from modules import recon, vuln, exploit, post, audit, mass, bootmgr, postintrude, cafemgr
from modules.intrusion import active_intrusion_full
from modules.mass import f38_mass_intrusion_auto
from core.autodetect import auto_detect, auto_config


# ═══════════════════════════════════════════════════════
# FLOW DISPATCH TABLE
# ═══════════════════════════════════════════════════════
FLOWS = {
    # Recon
    "F01": ("Network Discovery",        recon.f01_network_discovery),
    "F02": ("Quick Port Scan",           recon.f02_quick_scan),
    "F03": ("Full Port Scan",            recon.f03_full_scan),
    "F04": ("OS Fingerprinting",         recon.f04_os_fingerprint),
    "F05": ("Banner Grabbing",           recon.f05_banner_grab),
    # Vuln Assessment
    "F06": ("SMB Security Audit",        vuln.f06_smb_audit),
    "F07": ("VNC Discovery",             vuln.f07_vnc_discovery),
    "F08": ("Router Admin Scan",         vuln.f08_router_scan),
    "F09": ("vDisk Protocol Audit",      vuln.f09_vdisk_audit),
    "F10": ("iSCSI Discovery",           vuln.f10_iscsi_scan),
    "F11": ("PXE/DHCP Audit",            vuln.f11_pxe_dhcp_audit),
    "F12": ("Weak Credential Scan",      vuln.f12_weak_creds),
    # Exploitation
    "F13": ("VNC Password Decrypt",      exploit.f13_vnc_decrypt),
    "F14": ("VNC Brute Force",           exploit.f14_vnc_brute),
    "F15": ("SMB Relay Setup",           exploit.f15_smb_relay),
    "F16": ("EternalBlue Check",         exploit.f16_eternalblue),
    "F17": ("Router Default Creds",      exploit.f17_router_creds),
    "F18": ("iSCSI Unauth Access",       exploit.f18_iscsi_unauth),
    # Post-Exploitation
    "F19": ("Master Image Perms",        post.f19_master_image_perms),
    "F20": ("DLL Sideload Discovery",    post.f20_dll_sideload),
    "F21": ("Startup Chain Check",       post.f21_startup_chain),
    "F22": ("WMI Persistence Scan",      post.f22_wmi_persistence),
    "F23": ("Scheduled Task Audit",      post.f23_scheduled_tasks),
    "F24": ("Service Anomaly Detect",    post.f24_service_anomaly),
    "F25": ("Registry Autorun Audit",    post.f25_registry_autorun),
    # Audit
    "F26": ("Crypto Miner Detection",    audit.f26_miner_detect),
    "F27": ("Defense Posture Check",     audit.f27_defense_posture),
    "F28": ("Rogue Account Detection",   audit.f28_rogue_accounts),
    "F29": ("PowerShell Security Audit", audit.f29_powershell_audit),
    "F30": ("Generate Full Report",      audit.f30_generate_report),
    # Mass Network Exploitation
    "F31": ("Mass Network Discovery",   mass.f31_mass_discovery),
    "F32": ("Mass Port Scan",           mass.f32_mass_portscan),
    "F33": ("Mass VNC Exploitation",    mass.f33_mass_vnc_exploit),
    "F34": ("Mass SMB Exploitation",    mass.f34_mass_smb_exploit),
    "F35": ("Mass Remote Exec",         mass.f35_mass_remote_exec),
    "F36": ("Mass System Info",         mass.f36_mass_sysinfo),
    "F37": ("Mass Service Audit",       mass.f37_mass_service_audit),
    "F38": ("Mass Intrusion AUTO",      mass.f38_mass_intrusion_auto),
    # Boot Chain Management
    "F39": ("Boot Chain Analysis",      bootmgr.f39_boot_chain_analysis),
    "F40": ("Startup Inject Test",      bootmgr.f40_startup_inject_test),
    "F41": ("Deploy Boot Script",       bootmgr.f41_deploy_boot_script),
    "F42": ("Mass Boot Deploy",         bootmgr.f42_mass_boot_deploy),
    "F43": ("Remote PS Console",        bootmgr.f43_remote_console),
    # Post-Intrusion Tools
    "F44": ("SQL Database Dump",        postintrude.f44_sql_dump),
    "F45": ("Credential Harvesting",    postintrude.f45_credential_harvest),
    "F46": ("Network Tool Hub",         postintrude.f46_tool_hub),
    "F47": ("File Extraction",          postintrude.f47_file_extract),
    "F48": ("Lateral Movement",         postintrude.f48_lateral_movement),
    # Café Management
    "F49": ("Café Software Discovery",  cafemgr.f49_cafe_discovery),
    "F50": ("Dump Customer Database",   cafemgr.f50_dump_customer_db),
    "F51": ("Player Time Management",   cafemgr.f51_player_time_mgmt),
}


def set_target_interactive(scanner=None):
    """Interactive target configuration."""
    header("Target Configuration")

    print(f"  {Fore.CYAN}Current:{Style.RESET_ALL}")
    print(config.summary())
    print()

    print(f"  {Fore.RED}[D]{Style.RESET_ALL} AUTO-DETECT — Tự xác định tất cả (recommended)")
    print(f"  {Fore.YELLOW}[1]{Style.RESET_ALL} Quick setup: Internet Café preset")
    print(f"  {Fore.YELLOW}[2]{Style.RESET_ALL} Custom target IP")
    print(f"  {Fore.YELLOW}[3]{Style.RESET_ALL} Full café configuration")

    choice = prompt("config")

    if choice.upper() == "D":
        auto_config(scanner, config)
        return

    elif choice == "1":
        # Preset
        ip = input(f"  Server IP [{Fore.GREEN}192.168.5.131{Style.RESET_ALL}]: ").strip()
        if not ip:
            ip = "192.168.5.131"

        storage = input(f"  Storage IP [{Fore.GREEN}192.168.5.253{Style.RESET_ALL}]: ").strip()
        if not storage:
            storage = "192.168.5.253"

        prefix = ip.rsplit(".", 1)[0]
        config.set_cafe_preset(
            server_ip=ip,
            storage_ip=storage,
            router_ips=[f"{prefix}.5", f"{prefix}.6", f"{prefix}.8"],
            client_range=f"{prefix}.67-{prefix}.243",
            cashier_ip=f"{prefix}.23",
        )
        status(f"Café preset configured!", "ok")

    elif choice == "2":
        ip = input(f"  Target IP: ").strip()
        if ip:
            config.set_target(ip)
            status(f"Target set: {ip}", "ok")

    elif choice == "3":
        ip = input("  Server IP: ").strip()
        if ip:
            config.set_target(ip)

        storage = input("  Storage server IP (optional): ").strip()
        if storage:
            config["storage_ip"] = storage

        routers = input("  Router IPs (comma-separated, optional): ").strip()
        if routers:
            config["router_ips"] = [r.strip() for r in routers.split(",")]

        cashier = input("  Cashier IP (optional): ").strip()
        if cashier:
            config["cashier_ip"] = cashier

        client_range = input("  Client range (optional, e.g. 192.168.5.67-243): ").strip()
        if client_range:
            config["client_range"] = client_range

        status("Configuration complete!", "ok")

    print()
    print(config.summary())


def show_settings():
    """Show and modify settings."""
    header("Settings")
    print(config.summary())
    print()
    print(f"  {Fore.YELLOW}[1]{Style.RESET_ALL} Change nmap timing ({config['nmap_timing']})")
    print(f"  {Fore.YELLOW}[2]{Style.RESET_ALL} Toggle verbose ({config['verbose']})")
    print(f"  {Fore.YELLOW}[3]{Style.RESET_ALL} Set timeout ({config['timeout']}s)")
    print(f"  {Fore.YELLOW}[4]{Style.RESET_ALL} Save config to disk")
    print(f"  {Fore.YELLOW}[5]{Style.RESET_ALL} Load config from disk")

    choice = prompt("settings")
    if choice == "1":
        timing = input(f"  Timing template (-T0 to -T5) [{config['nmap_timing']}]: ").strip()
        if timing:
            config["nmap_timing"] = timing
    elif choice == "2":
        config["verbose"] = not config["verbose"]
        status(f"Verbose: {config['verbose']}", "ok")
    elif choice == "3":
        t = input(f"  Timeout in seconds [{config['timeout']}]: ").strip()
        if t.isdigit():
            config["timeout"] = int(t)
    elif choice == "4":
        config.save()
        status("Config saved!", "ok")
    elif choice == "5":
        if config.load():
            status("Config loaded!", "ok")
        else:
            status("No saved config found.", "warn")


def show_help():
    """Show help."""
    header("Kazop Help")
    from colorama import Fore, Style
    print(f"""
  {Fore.YELLOW}═══ WHAT IS KAZOP? ═══{Style.RESET_ALL}
  Automated pentest framework for Internet Cafés (phòng NET).
  Designed for authorized security testing of diskless boot
  environments running SuperPC, CCBoot, GCafe, NBMS, etc.

  {Fore.YELLOW}═══ TARGET APPLICATIONS ═══{Style.RESET_ALL}
  SuperPC, NBMS/BarRemote, FNetClient, UltraVNC, GCP Menu,
  iKuai Routers, Windows SMB, vDisk Protocol, PXE/DHCP, WMI

  {Fore.YELLOW}═══ 51 ATTACK FLOWS ═══{Style.RESET_ALL}
  F01-F05: Reconnaissance (nmap scanning)
  F06-F12: Vulnerability Assessment
  F13-F18: Exploitation
  F19-F25: Post-Exploitation
  F26-F30: Audit & Report
  {Fore.RED}F31-F38: Mass Network Exploitation{Style.RESET_ALL}
  {Fore.RED}F39-F43: Boot Chain Management{Style.RESET_ALL}
  {Fore.RED}F44-F48: Post-Intrusion Tools{Style.RESET_ALL}
  {Fore.RED}F49-F51: Cafe Management{Style.RESET_ALL}

  {Fore.YELLOW}═══ USAGE ═══{Style.RESET_ALL}
  1. Set target:  Press [T] in main menu
  2. Run phase:   Press [1]-[9] to select phase
  3. Run flow:    Type flow ID (e.g., F01, F38, F51)
  4. Full auto:   Press [0] to run all 51 flows
  5. Intrusion:   Type 'intrude' for active exploitation
  6. Mass attack: Type 'mass' — exploit ALL machines
  7. Console:     Type 'console' — remote PowerShell
  8. Cafe mgr:    Type 'cafe' — time mgmt, restart, etc
  9. Tool hub:    Type 'tools' — Responder, sqlmap, etc

  {Fore.YELLOW}═══ CLI ARGUMENTS ═══{Style.RESET_ALL}
  python kazop.py -t <IP>              Set target
  python kazop.py -t <IP> --auto       Full auto scan
  python kazop.py -t <IP> --intrude    Active intrusion
  python kazop.py -f F01               Run specific flow
  python kazop.py -f F01,F06,F13       Run multiple flows

  {Fore.RED}═══ LEGAL ═══{Style.RESET_ALL}
  Only use on systems you are authorized to test!
  Unauthorized access is a criminal offense.
""")


def _show_mass_menu():
    header("Phase 6 — Mass Network Exploitation")
    from colorama import Fore, Style
    print(f"""
  {Fore.CYAN}[F31]{Style.RESET_ALL} Mass Network Discovery     — Tìm TẤT CẢ máy trong mạng
  {Fore.CYAN}[F32]{Style.RESET_ALL} Mass Port Scan             — Scan port toàn bộ máy
  {Fore.CYAN}[F33]{Style.RESET_ALL} Mass VNC Exploitation      — Khai thác VNC hàng loạt
  {Fore.CYAN}[F34]{Style.RESET_ALL} Mass SMB Exploitation      — Khai thác SMB hàng loạt
  {Fore.CYAN}[F35]{Style.RESET_ALL} Mass Remote Exec           — Test WMI/WinRM/RDP toàn bộ
  {Fore.CYAN}[F36]{Style.RESET_ALL} Mass System Info           — Thu thập info tất cả máy
  {Fore.CYAN}[F37]{Style.RESET_ALL} Mass Service Audit         — Audit service/miner toàn bộ
  {Fore.RED}[F38]{Style.RESET_ALL} Mass Intrusion AUTO        — ⚡ TỰ ĐỘNG khai thác toàn bộ

  {Fore.YELLOW}[A]{Style.RESET_ALL} Run all   {Fore.YELLOW}[B]{Style.RESET_ALL} Back
""")


def _show_boot_menu():
    header("Phase 7 — Boot Chain Management")
    from colorama import Fore, Style
    print(f"""
  {Fore.CYAN}[F39]{Style.RESET_ALL} Boot Chain Analysis        — Phân tích chuỗi boot
  {Fore.CYAN}[F40]{Style.RESET_ALL} Startup Inject Test        — Test inject vào boot
  {Fore.CYAN}[F41]{Style.RESET_ALL} Deploy Boot Script         — Thêm script chạy khi boot
  {Fore.CYAN}[F42]{Style.RESET_ALL} Mass Boot Deploy           — Deploy script lên TẤT CẢ máy
  {Fore.CYAN}[F43]{Style.RESET_ALL} Remote PS Console          — Console PowerShell từ xa

  {Fore.YELLOW}[A]{Style.RESET_ALL} Run all   {Fore.YELLOW}[B]{Style.RESET_ALL} Back
""")


def _show_postintrude_menu():
    header("Phase 8 — Post-Intrusion Tools")
    from colorama import Fore, Style
    print(f"""
  {Fore.CYAN}[F44]{Style.RESET_ALL} SQL Database Dump          — Tìm & dump database
  {Fore.CYAN}[F45]{Style.RESET_ALL} Credential Harvesting      — Thu thập mật khẩu
  {Fore.CYAN}[F46]{Style.RESET_ALL} Network Tool Hub           — Tích hợp Responder/NetExec/sqlmap
  {Fore.CYAN}[F47]{Style.RESET_ALL} File Extraction            — Tìm & rút file quan trọng
  {Fore.CYAN}[F48]{Style.RESET_ALL} Lateral Movement           — Di chuyển ngang trong mạng

  {Fore.YELLOW}[A]{Style.RESET_ALL} Run all   {Fore.YELLOW}[B]{Style.RESET_ALL} Back
""")


def _show_cafe_menu():
    header("Phase 9 — Café Management")
    from colorama import Fore, Style
    print(f"""
  {Fore.CYAN}[F49]{Style.RESET_ALL} Café Software Discovery    — Tìm phần mềm quản lý NET
  {Fore.CYAN}[F50]{Style.RESET_ALL} Dump Customer Database     — Dump DB khách hàng
  {Fore.CYAN}[F51]{Style.RESET_ALL} Player Time Management     — Quản lý thời gian chơi
                                       (cộng/trừ giờ, lock, restart, msg)

  {Fore.YELLOW}[A]{Style.RESET_ALL} Run all   {Fore.YELLOW}[B]{Style.RESET_ALL} Back
""")


def run_phase_menu(phase_num, scanner):
    """Run a phase sub-menu."""
    phase_menus = {
        1: (show_recon_menu, recon, ["F01", "F02", "F03", "F04", "F05"]),
        2: (show_vuln_menu, vuln, ["F06", "F07", "F08", "F09", "F10", "F11", "F12"]),
        3: (show_exploit_menu, exploit, ["F13", "F14", "F15", "F16", "F17", "F18"]),
        4: (show_post_menu, post, ["F19", "F20", "F21", "F22", "F23", "F24", "F25"]),
        5: (show_audit_menu, audit, ["F26", "F27", "F28", "F29", "F30"]),
        6: (_show_mass_menu, mass, ["F31", "F32", "F33", "F34", "F35", "F36", "F37", "F38"]),
        7: (_show_boot_menu, bootmgr, ["F39", "F40", "F41", "F42", "F43"]),
        8: (_show_postintrude_menu, postintrude, ["F44", "F45", "F46", "F47", "F48"]),
        9: (_show_cafe_menu, cafemgr, ["F49", "F50", "F51"]),
    }

    show_menu, module, flow_ids = phase_menus[phase_num]

    while True:
        show_menu()
        choice = prompt(f"phase{phase_num}")

        uc = choice.upper()

        if uc in ("B", "BACK"):
            break
        elif uc in ("Q", "QUIT", "EXIT"):
            sys.exit(0)
        elif uc == "A":
            module.run_all(scanner)
            input(f"\n  {Fore.CYAN}Press ENTER to continue...{Style.RESET_ALL}")
        elif uc in FLOWS:
            name, func = FLOWS[uc]
            status(f"Running {uc}: {name}...", "run")
            try:
                func(scanner)
            except KeyboardInterrupt:
                status("Interrupted!", "warn")
            except Exception as e:
                status(f"Error: {e}", "error")
            input(f"\n  {Fore.CYAN}Press ENTER to continue...{Style.RESET_ALL}")
        elif uc in flow_ids or any(uc == fid for fid in flow_ids):
            pass  # Already handled above
        else:
            status(f"Unknown option: {choice}", "warn")


def run_full_auto(scanner):
    """Run all 30 flows automatically."""
    header("⚡ FULL AUTOMATED PENTEST — ALL 30 FLOWS")

    if not config["target"]:
        status("No target set! Use -t or [T] first.", "error")
        return

    status(f"Target: {config['target']}", "info")
    if not confirm("Run ALL 30 flows? This may take 30-60 minutes."):
        return

    phases = [
        ("RECON", recon),
        ("VULN ASSESSMENT", vuln),
        ("EXPLOITATION", exploit),
        ("POST-EXPLOITATION", post),
        ("AUDIT", audit),
    ]

    for phase_name, module in phases:
        try:
            module.run_all(scanner)
        except KeyboardInterrupt:
            status(f"Phase {phase_name} interrupted!", "warn")
            if not confirm("Continue to next phase?"):
                break
        except Exception as e:
            status(f"Phase {phase_name} error: {e}", "error")

    status("Full automated pentest complete!", "ok")


# ═══════════════════════════════════════════════════════
# MAIN
# ═══════════════════════════════════════════════════════
def main():
    # Parse CLI arguments
    parser = argparse.ArgumentParser(
        description="Kazop — Internet Cafe Pentest Framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-t", "--target", help="Target IP address")
    parser.add_argument("-r", "--range", help="Target network range (e.g., 192.168.5.0/24)")
    parser.add_argument("-f", "--flow", help="Run specific flow(s), comma-separated (e.g., F01,F06)")
    parser.add_argument("--auto", action="store_true", help="Run all 30 flows automatically")
    parser.add_argument("--intrude", action="store_true", help="Active intrusion mode")
    parser.add_argument("--mass", action="store_true", help="Mass exploitation (all machines)")
    parser.add_argument("--cafe", action="store_true", help="Café management mode")
    parser.add_argument("--detect", action="store_true", help="Auto-detect network (no manual config)")
    parser.add_argument("--storage", help="Storage server IP")
    parser.add_argument("--routers", help="Router IPs, comma-separated")
    parser.add_argument("--timing", default="-T4", help="Nmap timing template (default: -T4)")

    args = parser.parse_args()

    # Show banner
    show_banner()

    # Find nmap
    nmap_path = find_nmap()
    if nmap_path:
        config["nmap_path"] = nmap_path
        status(f"Nmap: {nmap_path}", "ok")
    else:
        status("Nmap not found — scanning flows will be limited!", "warn")
        status("Install: choco install nmap  OR  https://nmap.org/download", "info")

    scanner = NmapScanner(nmap_path)

    # Apply CLI args
    config["nmap_timing"] = args.timing

    if args.target:
        config.set_target(args.target)
        status(f"Target: {args.target}", "ok")

    if args.range:
        config["target_range"] = args.range

    if args.storage:
        config["storage_ip"] = args.storage

    if args.routers:
        config["router_ips"] = [r.strip() for r in args.routers.split(",")]

    # Load saved config
    config.load()

    # CLI mode: auto-detect
    if args.detect:
        auto_config(scanner, config)
        if args.auto:
            run_full_auto(scanner)
        elif args.mass:
            f38_mass_intrusion_auto(scanner)
        elif args.intrude:
            active_intrusion_full(scanner)
        # If no further mode specified, fall through to interactive

    # CLI mode: run specific flows
    if args.flow:
        flow_ids = [f.strip().upper() for f in args.flow.split(",")]
        for fid in flow_ids:
            if fid in FLOWS:
                name, func = FLOWS[fid]
                status(f"Running {fid}: {name}", "run")
                try:
                    func(scanner)
                except Exception as e:
                    status(f"{fid} error: {e}", "error")
            else:
                status(f"Unknown flow: {fid}", "error")
        return

    # CLI mode: full auto
    if args.auto:
        if not config["target"]:
            status("Need -t <target> for auto mode!", "error")
            return
        run_full_auto(scanner)
        return

    # CLI mode: active intrusion
    if args.intrude:
        if not config["target"]:
            status("Need -t <target> for intrusion mode!", "error")
            return
        active_intrusion_full(scanner)
        return

    # CLI mode: mass exploitation
    if args.mass:
        if not config["target"]:
            status("Need -t <target> for mass mode!", "error")
            return
        f38_mass_intrusion_auto(scanner)
        return

    # CLI mode: café management
    if args.cafe:
        cafemgr.f49_cafe_discovery(scanner)
        cafemgr.f51_player_time_mgmt(scanner)
        return

    # ═══════════════════════════════════════
    # INTERACTIVE MODE
    # ═══════════════════════════════════════
    while True:
        try:
            show_banner()

            if config["target"]:
                status(f"Target: {config['target']}", "ok")
                if config.get("storage_ip"):
                    status(f"Storage: {config['storage_ip']}", "info")
            else:
                status("No target set — press [T] to configure", "warn")

            show_main_menu()
            choice = prompt()
            uc = choice.upper()

            if uc in ("Q", "QUIT", "EXIT"):
                print(f"\n  {Fore.CYAN}Goodbye!{Style.RESET_ALL}\n")
                break

            elif uc in ("1", "2", "3", "4", "5", "6", "7", "8", "9"):
                run_phase_menu(int(uc), scanner)

            elif uc == "0":
                run_full_auto(scanner)
                input(f"\n  {Fore.CYAN}Press ENTER to continue...{Style.RESET_ALL}")

            elif uc in ("T", "D"):
                set_target_interactive(scanner)
                input(f"\n  {Fore.CYAN}Press ENTER to continue...{Style.RESET_ALL}")

            elif uc == "A":
                show_targets()
                input(f"\n  {Fore.CYAN}Press ENTER to continue...{Style.RESET_ALL}")

            elif uc == "S":
                show_settings()

            elif uc == "H":
                show_help()
                input(f"\n  {Fore.CYAN}Press ENTER to continue...{Style.RESET_ALL}")

            elif uc.startswith("F") and uc in FLOWS:
                name, func = FLOWS[uc]
                status(f"Running {uc}: {name}", "run")
                try:
                    func(scanner)
                except KeyboardInterrupt:
                    status("Interrupted!", "warn")
                except Exception as e:
                    status(f"Error: {e}", "error")
                    import traceback
                    if config["verbose"]:
                        traceback.print_exc()
                input(f"\n  {Fore.CYAN}Press ENTER to continue...{Style.RESET_ALL}")

            elif uc in ("INTRUDE", "INTRUSION", "HACK", "ATTACK"):
                if not config["target"]:
                    status("Set target first! Press [T]", "error")
                else:
                    active_intrusion_full(scanner)
                input(f"\n  {Fore.CYAN}Press ENTER to continue...{Style.RESET_ALL}")

            elif uc in ("MASS", "MASSATTACK", "MASSEXPLOIT"):
                if not config["target"]:
                    status("Set target first! Press [T]", "error")
                else:
                    f38_mass_intrusion_auto(scanner)
                input(f"\n  {Fore.CYAN}Press ENTER to continue...{Style.RESET_ALL}")

            elif uc in ("CONSOLE", "REMOTE", "PS"):
                bootmgr.f43_remote_console(scanner)

            elif uc in ("CAFE", "CAFEMGR", "TIME"):
                cafemgr.f51_player_time_mgmt(scanner)
                input(f"\n  {Fore.CYAN}Press ENTER to continue...{Style.RESET_ALL}")

            elif uc in ("TOOLS", "HUB"):
                postintrude.f46_tool_hub(scanner)
                input(f"\n  {Fore.CYAN}Press ENTER to continue...{Style.RESET_ALL}")

            else:
                status(f"Unknown command: {choice}", "warn")
                status("Type H for help, or a flow ID (F01-F51)", "info")

        except KeyboardInterrupt:
            print(f"\n\n  {Fore.YELLOW}Ctrl+C — Type Q to quit{Style.RESET_ALL}")
            continue


if __name__ == "__main__":
    main()
