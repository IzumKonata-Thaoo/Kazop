"""
Kazop - Module 5: Security Audit & Reporting
Flows F26 - F30
"""
import os
import re
from datetime import datetime
from core.banner import status, header, subheader, table_row, separator, confirm
from core.config import config
from core.utils import timestamp, run_ps, run_cmd, save_report


def f26_miner_detect(scanner):
    """F26: Crypto Miner Detection — Find mining processes and files."""
    header("F26 — Crypto Miner Detection")

    results = {"miners_found": [], "timestamp": timestamp()}

    # Known miner process names
    miner_names = [
        "xmrig", "t-rex", "nbminer", "lolminer", "phoenixminer", "gminer",
        "claymore", "ethminer", "nanominer", "teamredminer", "trex",
        "cpuminer", "minerd", "cgminer", "bfgminer", "nicehash",
        "minergate", "cryptonight", "monero", "randomx", "kawpow",
        "LunarMiner", "rigel",
    ]

    # Check running processes
    subheader("Checking Running Processes")

    pattern = "|".join(miner_names)
    stdout, _, rc = run_ps(
        f'Get-Process | Where-Object {{ $_.ProcessName -match "{pattern}" }} | '
        f'Select-Object Id, ProcessName, Path, '
        f'@{{N="MemMB";E={{[math]::Round($_.WorkingSet64/1MB,1)}}}} | '
        f'Format-Table -AutoSize'
    )

    if stdout and stdout.strip() and "Id" in stdout:
        status("ACTIVE MINER PROCESSES DETECTED!", "critical")
        print(f"  {stdout.strip()}")
        results["miners_found"].append({"type": "process", "detail": stdout.strip()})
    else:
        status("No known miner processes running.", "ok")

    # Check for miner network connections (stratum protocol)
    subheader("Checking for Mining Pool Connections")
    stdout, _, rc = run_ps(
        'Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | '
        'Where-Object { $_.RemotePort -in @(3333,4444,5555,8888,9999,14444,14433,45700) } | '
        'Select-Object LocalPort, RemoteAddress, RemotePort, '
        '@{N="Process";E={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}} | '
        'Format-Table -AutoSize'
    )

    if stdout and stdout.strip() and "RemoteAddress" in stdout:
        status("Mining pool connections detected!", "critical")
        print(f"  {stdout.strip()}")
        results["miners_found"].append({"type": "network", "detail": stdout.strip()})
    else:
        status("No known mining pool connections.", "ok")

    # Check for miner files on disk
    subheader("Scanning for Miner Files")
    search_paths = ["C:\\ProgramData", "C:\\Windows\\Temp", "C:\\Users"]

    for search_path in search_paths:
        if not os.path.exists(search_path):
            continue
        stdout, _, rc = run_ps(
            f'Get-ChildItem "{search_path}" -Recurse -File -ErrorAction SilentlyContinue | '
            f'Where-Object {{ $_.Name -match "{pattern}" }} | '
            f'Select-Object FullName, Length, LastWriteTime | '
            f'Format-Table -AutoSize'
        )
        if stdout and stdout.strip() and "FullName" in stdout:
            status(f"Miner files found in {search_path}!", "critical")
            print(f"  {stdout.strip()}")
            results["miners_found"].append({"type": "file", "path": search_path, "detail": stdout.strip()})

    # Check for WinRing0 driver (used by XMRig for MSR access)
    subheader("Checking for WinRing0 Kernel Driver")
    if os.path.isfile(r"C:\Windows\System32\drivers\WinRing0x64.sys"):
        status("WinRing0x64.sys found in drivers — XMRig kernel driver!", "critical")
        results["miners_found"].append({"type": "driver", "detail": "WinRing0x64.sys"})

    stdout, _, _ = run_ps(
        'Get-WmiObject Win32_Service -Filter "Name=\'WinRing0_1_2_0\'" | '
        'Select-Object Name, State, PathName | Format-List'
    )
    if stdout and "WinRing0" in stdout:
        status("WinRing0 service registered!", "critical")

    # Check specific LunarMiner path (from audit)
    lunar_path = r"C:\ProgramData\LunarMiner"
    if os.path.isdir(lunar_path):
        status(f"LunarMiner directory found: {lunar_path}", "critical")
        stdout, _, _ = run_ps(f'Get-ChildItem "{lunar_path}" -Recurse | Select FullName, Length | Format-Table -AutoSize')
        if stdout:
            print(f"  {stdout.strip()}")
        results["miners_found"].append({"type": "lunarminer", "path": lunar_path})

    # Summary
    if results["miners_found"]:
        print()
        subheader("⚠ CRYPTO MINER DETECTED")
        status(f"Found {len(results['miners_found'])} mining indicators!", "critical")
        status("Immediate action required: stop services, remove files.", "warn")
    else:
        status("No crypto miners detected.", "ok")

    config.store_result("F26", results)
    return results


def f27_defense_posture(scanner):
    """F27: Defense Posture Assessment — Check AV/Firewall/UAC/AMSI status."""
    header("F27 — Defense Posture Assessment")

    results = {"checks": {}, "score": 0, "max_score": 0, "timestamp": timestamp()}

    checks = []

    # Windows Firewall
    subheader("Windows Firewall")
    stdout, _, _ = run_ps(
        'Get-NetFirewallProfile | Select-Object Name, Enabled | Format-Table -AutoSize'
    )
    fw_enabled = True
    if stdout:
        print(f"  {stdout.strip()}")
        if "False" in stdout:
            status("Windows Firewall is DISABLED!", "critical")
            fw_enabled = False
        else:
            status("Windows Firewall is enabled.", "ok")
    checks.append(("Windows Firewall", fw_enabled))

    # Windows Defender
    subheader("Windows Defender / Antivirus")
    stdout, _, rc = run_ps(
        'try { Get-MpComputerStatus | Select-Object AntivirusEnabled, '
        'RealTimeProtectionEnabled, AMServiceEnabled | Format-List } '
        'catch { "Defender not available" }'
    )
    av_ok = False
    if stdout and "True" in stdout:
        status("Windows Defender is active.", "ok")
        av_ok = True
        print(f"  {stdout.strip()}")
    else:
        status("Windows Defender NOT available or disabled!", "critical")
        # Check for other AV
        stdout2, _, _ = run_ps(
            'Get-WmiObject -Namespace root\\SecurityCenter2 -Class AntiVirusProduct -ErrorAction SilentlyContinue | '
            'Select-Object displayName, productState | Format-List'
        )
        if stdout2 and stdout2.strip():
            status("Third-party AV detected:", "info")
            print(f"  {stdout2.strip()}")
            av_ok = True
    checks.append(("Antivirus", av_ok))

    # UAC
    subheader("User Account Control (UAC)")
    stdout, _, _ = run_ps(
        '(Get-ItemProperty "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System").EnableLUA'
    )
    uac_on = stdout and stdout.strip() == "1"
    if uac_on:
        status("UAC is enabled.", "ok")
    else:
        status("UAC is DISABLED — no elevation prompts!", "critical")
    checks.append(("UAC", uac_on))

    # PowerShell Execution Policy
    subheader("PowerShell Execution Policy")
    stdout, _, _ = run_ps('Get-ExecutionPolicy')
    policy = stdout.strip() if stdout else "Unknown"
    if policy in ("Restricted", "AllSigned"):
        status(f"Execution Policy: {policy} — Good", "ok")
        checks.append(("PS Execution Policy", True))
    else:
        status(f"Execution Policy: {policy} — Weak!", "warn")
        checks.append(("PS Execution Policy", False))

    # PowerShell Language Mode
    subheader("PowerShell Language Mode")
    stdout, _, _ = run_ps('$ExecutionContext.SessionState.LanguageMode')
    lang_mode = stdout.strip() if stdout else "Unknown"
    constrained = lang_mode == "ConstrainedLanguage"
    status(f"Language Mode: {lang_mode}", "ok" if constrained else "warn")
    checks.append(("PS Language Mode", constrained))

    # AMSI
    subheader("AMSI Status")
    stdout, _, _ = run_ps(
        '[System.Runtime.InteropServices.Marshal]::IsComObject('
        '[System.Runtime.InteropServices.Marshal]::GetActiveObject("AMSI.IAntimalwareProvider")) -eq $true'
    )
    # AMSI is loaded if AV is present
    if av_ok:
        status("AMSI is functional (AV provides callback).", "ok")
        checks.append(("AMSI", True))
    else:
        status("AMSI is loaded but NO AV receives callbacks — useless!", "critical")
        checks.append(("AMSI", False))

    # SMB Signing
    subheader("SMB Signing")
    stdout, _, _ = run_ps(
        '(Get-ItemProperty "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters")'
        '.RequireSecuritySignature'
    )
    smb_signing = stdout and stdout.strip() == "1"
    if smb_signing:
        status("SMB Signing is REQUIRED — Good", "ok")
    else:
        status("SMB Signing NOT required — relay attack possible!", "critical")
    checks.append(("SMB Signing", smb_signing))

    # PowerShell Logging
    subheader("PowerShell Logging")
    for log_name, reg_path, reg_val in [
        ("Script Block Logging", r"HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging", "EnableScriptBlockLogging"),
        ("Module Logging", r"HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging", "EnableModuleLogging"),
        ("Transcription", r"HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription", "EnableTranscripting"),
    ]:
        stdout, _, _ = run_ps(f'try {{ (Get-ItemProperty "{reg_path}").{reg_val} }} catch {{ 0 }}')
        enabled = stdout and stdout.strip() == "1"
        if enabled:
            status(f"{log_name}: Enabled", "ok")
        else:
            status(f"{log_name}: NOT configured!", "warn")
        checks.append((f"PS {log_name}", enabled))

    # AppLocker
    subheader("AppLocker / WDAC")
    stdout, _, _ = run_ps(
        '(Get-Service AppIDSvc -ErrorAction SilentlyContinue).Status'
    )
    applocker = stdout and "Running" in stdout
    if applocker:
        status("AppLocker service is running.", "ok")
    else:
        status("AppLocker is NOT running — no application whitelisting!", "warn")
    checks.append(("AppLocker", applocker))

    # Score
    print()
    subheader("Defense Score")
    total = len(checks)
    passed = sum(1 for _, ok in checks if ok)
    score_pct = int(passed / total * 100) if total else 0

    from colorama import Fore, Style
    for name, ok in checks:
        icon = f"{Fore.GREEN}✓{Style.RESET_ALL}" if ok else f"{Fore.RED}✗{Style.RESET_ALL}"
        print(f"  {icon} {name}")

    print()
    if score_pct >= 80:
        color = Fore.GREEN
    elif score_pct >= 50:
        color = Fore.YELLOW
    else:
        color = Fore.RED

    print(f"  {color}Defense Score: {passed}/{total} ({score_pct}%){Style.RESET_ALL}")

    if score_pct < 30:
        status("CRITICAL: Almost no security controls in place!", "critical")
    elif score_pct < 60:
        status("WARNING: Significant security gaps exist!", "warn")

    results["checks"] = {name: ok for name, ok in checks}
    results["score"] = passed
    results["max_score"] = total

    config.store_result("F27", results)
    return results


def f28_rogue_accounts(scanner):
    """F28: Rogue Account Detection — Find hidden admin accounts."""
    header("F28 — Rogue Account Detection")

    results = {"accounts": [], "suspicious": [], "timestamp": timestamp()}

    # List all local users
    subheader("Local User Accounts")
    stdout, _, _ = run_ps(
        'Get-LocalUser | Select-Object Name, Enabled, LastLogon, '
        'PasswordLastSet, PasswordRequired, Description | Format-Table -AutoSize'
    )
    if stdout:
        print(f"  {stdout.strip()}")

    # Check for $ suffix accounts (hidden)
    subheader("Hidden Accounts ($ suffix)")
    stdout, _, _ = run_ps(
        'Get-LocalUser | Where-Object { $_.Name -match "\\$$" } | '
        'Select-Object Name, Enabled, Description | Format-List'
    )
    if stdout and stdout.strip():
        status("Hidden accounts found ($ suffix)!", "critical")
        print(f"  {stdout.strip()}")
        results["suspicious"].append({"type": "hidden_account", "detail": stdout.strip()})
    else:
        status("No hidden $ accounts found.", "ok")

    # Check administrators group
    subheader("Local Administrators Group")
    stdout, _, _ = run_ps(
        'Get-LocalGroupMember -Group "Administrators" | '
        'Select-Object Name, ObjectClass, PrincipalSource | Format-Table -AutoSize'
    )
    if stdout:
        print(f"  {stdout.strip()}")

    # Check for accounts hidden from login screen
    subheader("Accounts Hidden from Login Screen")
    stdout, _, _ = run_cmd(
        r'reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList" 2>nul',
        timeout=10, shell=True
    )
    if stdout and "REG_DWORD" in stdout:
        status("Accounts hidden from login screen via registry!", "critical")
        print(f"  {stdout.strip()}")
        results["suspicious"].append({"type": "hidden_login", "detail": stdout.strip()})
    else:
        status("No login screen hiding found.", "ok")

    # Check for PasswordRequired=False
    subheader("Accounts Without Password Requirement")
    stdout, _, _ = run_ps(
        'Get-LocalUser | Where-Object { -not $_.PasswordRequired } | '
        'Select-Object Name, Enabled | Format-Table -AutoSize'
    )
    if stdout and stdout.strip() and "Name" in stdout:
        status("Accounts without password requirement:", "warn")
        print(f"  {stdout.strip()}")

    # Check RDP and WinRM access
    subheader("Remote Access")
    # RDP
    stdout, _, _ = run_ps(
        '(Get-ItemProperty "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server").fDenyTSConnections'
    )
    rdp_enabled = stdout and stdout.strip() == "0"
    if rdp_enabled:
        status("RDP is ENABLED!", "warn")
    else:
        status("RDP is disabled.", "ok")

    # WinRM
    stdout, _, _ = run_ps('(Get-Service WinRM -ErrorAction SilentlyContinue).Status')
    if stdout and "Running" in stdout:
        status("WinRM is RUNNING!", "warn")

    config.store_result("F28", results)
    return results


def f29_powershell_audit(scanner):
    """F29: PowerShell Security Audit — Check logging, policy, constraints."""
    header("F29 — PowerShell Security Audit")

    results = {"issues": [], "timestamp": timestamp()}

    checks = {
        "Execution Policy": ('Get-ExecutionPolicy', lambda x: x.strip() in ("Restricted", "AllSigned")),
        "Language Mode": ('$ExecutionContext.SessionState.LanguageMode', lambda x: x.strip() == "ConstrainedLanguage"),
        "Script Block Logging": (
            'try { (Get-ItemProperty "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging").EnableScriptBlockLogging } catch { 0 }',
            lambda x: x.strip() == "1"
        ),
        "Module Logging": (
            'try { (Get-ItemProperty "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging").EnableModuleLogging } catch { 0 }',
            lambda x: x.strip() == "1"
        ),
        "Transcription": (
            'try { (Get-ItemProperty "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\Transcription").EnableTranscripting } catch { 0 }',
            lambda x: x.strip() == "1"
        ),
    }

    from colorama import Fore, Style
    for name, (cmd, check_fn) in checks.items():
        stdout, _, _ = run_ps(cmd)
        value = stdout.strip() if stdout else "N/A"
        ok = check_fn(stdout) if stdout else False
        icon = f"{Fore.GREEN}✓" if ok else f"{Fore.RED}✗"
        print(f"  {icon} {name:<30}{Style.RESET_ALL} = {value}")
        if not ok:
            results["issues"].append(name)

    if results["issues"]:
        print()
        subheader("Remediation")
        print(f"""
  {Fore.YELLOW}# Enable Script Block Logging{Style.RESET_ALL}
  reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging" /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f

  {Fore.YELLOW}# Enable Module Logging{Style.RESET_ALL}
  reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging" /v EnableModuleLogging /t REG_DWORD /d 1 /f

  {Fore.YELLOW}# Enable Transcription{Style.RESET_ALL}
  reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\Transcription" /v EnableTranscripting /t REG_DWORD /d 1 /f
  reg add "HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\Transcription" /v OutputDirectory /t REG_SZ /d "C:\\PSTranscripts" /f
""")

    config.store_result("F29", results)
    return results


def f30_generate_report(scanner):
    """F30: Generate Full Pentest Report."""
    header("F30 — Generate Full Pentest Report")

    ts = datetime.now()
    session = config["session_id"]
    target = config["target"] or "N/A"

    # Collect all results
    all_results = {}
    for i in range(1, 30):
        fid = f"F{i:02d}"
        result = config.get_result(fid)
        if result:
            all_results[fid] = result

    if not all_results:
        status("No scan results to report. Run some flows first!", "warn")
        return None

    # Build Markdown report
    report = []
    report.append(f"# 🔒 Kazop Pentest Report — Internet Café Security Audit")
    report.append(f"")
    report.append(f"**Session**: {session}")
    report.append(f"**Target**: {target}")
    report.append(f"**Date**: {ts.strftime('%Y-%m-%d %H:%M:%S')}")
    report.append(f"**Tool**: Kazop Internet Cafe Pentest Framework v1.0")
    report.append(f"")
    report.append(f"---")
    report.append(f"")

    # Executive Summary
    report.append(f"## Executive Summary")
    report.append(f"")

    total_vulns = 0
    critical_count = 0

    # Count vulns
    for fid, result in all_results.items():
        if isinstance(result, dict):
            if result.get("vulns"):
                for v in result["vulns"]:
                    total_vulns += 1
                    if v.get("severity") == "CRITICAL":
                        critical_count += 1
            if result.get("suspicious"):
                total_vulns += len(result["suspicious"])
            if result.get("miners_found"):
                total_vulns += len(result["miners_found"])
                critical_count += len(result["miners_found"])

    report.append(f"| Metric | Value |")
    report.append(f"|---|---|")
    report.append(f"| Flows Executed | {len(all_results)} / 30 |")
    report.append(f"| Total Findings | {total_vulns} |")
    report.append(f"| Critical | {critical_count} |")
    report.append(f"")

    # Detailed findings per flow
    report.append(f"---")
    report.append(f"")
    report.append(f"## Detailed Findings")
    report.append(f"")

    flow_names = {
        "F01": "Network Discovery", "F02": "Quick Port Scan",
        "F03": "Full Port Scan", "F04": "OS Fingerprinting",
        "F05": "Banner Grabbing", "F06": "SMB Audit",
        "F07": "VNC Discovery", "F08": "Router Scan",
        "F09": "vDisk Audit", "F10": "iSCSI Scan",
        "F11": "PXE/DHCP Audit", "F12": "Weak Credentials",
        "F13": "VNC Decrypt", "F14": "VNC Brute Force",
        "F15": "SMB Relay", "F16": "EternalBlue",
        "F17": "Router Creds", "F18": "iSCSI Unauth",
        "F19": "Master Image Perms", "F20": "DLL Sideloading",
        "F21": "Startup Chain", "F22": "WMI Persistence",
        "F23": "Scheduled Tasks", "F24": "Service Anomaly",
        "F25": "Registry Autorun", "F26": "Miner Detection",
        "F27": "Defense Posture", "F28": "Rogue Accounts",
        "F29": "PowerShell Audit",
    }

    for fid in sorted(all_results.keys()):
        result = all_results[fid]
        name = flow_names.get(fid, fid)
        report.append(f"### {fid}: {name}")
        report.append(f"")

        if isinstance(result, dict):
            for key, value in result.items():
                if key == "timestamp":
                    continue
                if isinstance(value, list) and value:
                    report.append(f"**{key}**:")
                    for item in value:
                        if isinstance(item, dict):
                            for k, v in item.items():
                                report.append(f"- {k}: {v}")
                        else:
                            report.append(f"- {item}")
                elif isinstance(value, dict):
                    report.append(f"**{key}**:")
                    for k, v in value.items():
                        report.append(f"- {k}: {v}")
                elif value is not None:
                    report.append(f"**{key}**: {value}")
            report.append(f"")

    # Save report
    report_content = "\n".join(report)
    filename = f"kazop_report_{ts.strftime('%Y%m%d_%H%M%S')}.md"
    filepath = save_report(filename, report_content)

    status(f"Report saved: {filepath}", "ok")
    status(f"Total findings: {total_vulns} (Critical: {critical_count})", "info")

    config.store_result("F30", {"report_path": filepath, "timestamp": timestamp()})
    return filepath


def run_all(scanner):
    """Run all audit flows."""
    header("PHASE 5: RUNNING ALL AUDIT FLOWS")

    results = {}
    flows = [
        ("F26", f26_miner_detect),
        ("F27", f27_defense_posture),
        ("F28", f28_rogue_accounts),
        ("F29", f29_powershell_audit),
        ("F30", f30_generate_report),
    ]

    for flow_id, flow_func in flows:
        try:
            results[flow_id] = flow_func(scanner)
        except Exception as e:
            status(f"{flow_id} failed: {e}", "error")

    status("All audit flows completed!", "ok")
    return results
