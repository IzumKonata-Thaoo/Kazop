"""
Kazop - Module 4: Post-Exploitation
Flows F19 - F25
"""
import os
import re
from core.banner import status, header, subheader, table_row, separator, confirm
from core.config import config
from core.utils import timestamp, run_ps, run_cmd


def f19_master_image_perms(scanner):
    """F19: Master Image Permission Audit — Check writable boot-critical files."""
    header("F19 — Master Image Permission Audit")

    results = {"writable": [], "timestamp": timestamp()}

    # Boot-critical paths commonly found in internet cafés
    critical_paths = [
        (r"G:\SuperPCClient", "SuperPC boot system (kernel driver!)"),
        (r"G:\GCP Menu\Launcher", "GCP Game Launcher (Electron — DLL target)"),
        (r"G:\Game Online", "Game directory (DLL sideload target)"),
        (r"G:\Game Offline", "Game directory (DLL sideload target)"),
        (r"G:\Game Online\Riot Vanguard", "Riot Vanguard anti-cheat (kernel driver!)"),
        (r"O:\SystemUpdate", "System update images (3-4 GB each)"),
        (r"B:\Bclient\NBMSClient\data", "NBMS config (vDisk.ini — boot redirect!)"),
        (r"B:\Bclient\NBMSClient\ClientTool", "Startup chain (start_config.ini)"),
        (r"C:\System updates\Boot command", "Boot command directory"),
    ]

    subheader("Checking permissions on boot-critical paths")

    for path, desc in critical_paths:
        if not os.path.exists(path):
            status(f"{path} — not found (skipping)", "info")
            continue

        # Use icacls to check permissions
        stdout, stderr, rc = run_cmd(f'icacls "{path}"', timeout=10, shell=True)

        if rc == 0:
            # Check for dangerous permissions
            dangerous = False
            dangerous_entries = []

            for line in stdout.split("\n"):
                line = line.strip()
                # Check if Users, Everyone, or Authenticated Users have Write
                if any(group in line for group in ["BUILTIN\\Users", "Everyone", "Authenticated Users"]):
                    if any(perm in line for perm in ["(W)", "(M)", "(F)", "WRITE", "MODIFY", "FULL"]):
                        dangerous = True
                        dangerous_entries.append(line)

            if dangerous:
                status(f"{path}", "critical")
                status(f"  Description: {desc}", "warn")
                for entry in dangerous_entries:
                    status(f"  Permission: {entry}", "vuln")
                results["writable"].append({
                    "path": path,
                    "description": desc,
                    "permissions": dangerous_entries,
                    "severity": "CRITICAL",
                })
            else:
                status(f"{path} — permissions OK", "ok")
        else:
            status(f"{path} — access denied (cannot check)", "warn")

    # Summary
    if results["writable"]:
        print()
        subheader("CRITICAL FINDINGS")
        status(f"{len(results['writable'])} boot-critical paths are writable by unprivileged users!", "critical")
        status("Malware written here persists through reboot on ALL clients.", "critical")

        print()
        subheader("Remediation")
        status("Fix permissions (Users should be Read+Execute only):", "info")
        for item in results["writable"]:
            path = item["path"]
            from colorama import Fore, Style
            print(f'  {Fore.YELLOW}icacls "{path}" /remove:g "BUILTIN\\Users" /T{Style.RESET_ALL}')
            print(f'  {Fore.YELLOW}icacls "{path}" /grant:r "BUILTIN\\Users:(OI)(CI)(RX)" /T{Style.RESET_ALL}')
    else:
        status("No dangerous permissions found on checked paths.", "ok")

    config.store_result("F19", results)
    return results


def f20_dll_sideload(scanner):
    """F20: DLL Sideloading Discovery — Find hijackable DLLs."""
    header("F20 — DLL Sideloading Discovery")

    results = {"targets": [], "timestamp": timestamp()}

    # Known DLL sideloading targets in café software
    dll_targets = {
        r"G:\GCP Menu\Launcher": {
            "app": "GCP Launcher (Electron)",
            "autorun": True,
            "dlls": [
                "ffmpeg.dll", "d3dcompiler_47.dll", "libEGL.dll",
                "libGLESv2.dll", "vulkan-1.dll", "vk_swiftshader.dll",
            ],
        },
        r"G:\Game Online\Riot Vanguard": {
            "app": "Riot Vanguard",
            "autorun": True,
            "dlls": ["vgtray.exe"],  # Can be replaced
        },
    }

    # Common DLL names used for sideloading
    common_sideload_dlls = [
        "version.dll", "winmm.dll", "d3d11.dll", "dxgi.dll",
        "d3d9.dll", "dinput8.dll", "xinput1_3.dll", "winhttp.dll",
        "dbghelp.dll", "dwmapi.dll",
    ]

    subheader("Checking known DLL sideloading targets")

    for base_path, info in dll_targets.items():
        if not os.path.isdir(base_path):
            status(f"{base_path} — not found", "info")
            continue

        subheader(f"{info['app']} — {base_path}")

        # Check if directory is writable
        stdout, _, rc = run_cmd(f'icacls "{base_path}"', timeout=10, shell=True)
        writable = False
        if rc == 0:
            for line in stdout.split("\n"):
                if any(g in line for g in ["BUILTIN\\Users", "Everyone"]):
                    if any(p in line for p in ["(W)", "(M)", "(F)"]):
                        writable = True

        if writable:
            status(f"Directory is WRITABLE by Users!", "critical")
        else:
            status(f"Directory not writable — safe from DLL sideload", "ok")
            continue

        # Check DLLs
        for dll_name in info["dlls"]:
            dll_path = os.path.join(base_path, dll_name)
            if os.path.isfile(dll_path):
                size = os.path.getsize(dll_path)
                size_str = f"{size / 1024:.1f} KB" if size < 1024*1024 else f"{size / (1024*1024):.1f} MB"

                # Check if signed
                stdout, _, _ = run_ps(
                    f'(Get-AuthenticodeSignature "{dll_path}").Status'
                )
                signed = stdout.strip() if stdout else "Unknown"

                if signed == "Valid":
                    status(f"  {dll_name} ({size_str}) — Signed ✓", "info")
                else:
                    status(f"  {dll_name} ({size_str}) — {signed}", "warn")

                results["targets"].append({
                    "path": dll_path,
                    "dll": dll_name,
                    "app": info["app"],
                    "autorun": info["autorun"],
                    "signed": signed,
                    "writable_dir": writable,
                })

    # Scan game directories for sideload opportunities
    subheader("Scanning game directories for DLL sideload targets")
    game_dirs = [r"G:\Game Online", r"G:\Game Offline"]

    for game_base in game_dirs:
        if not os.path.isdir(game_base):
            continue

        try:
            for entry in os.scandir(game_base):
                if entry.is_dir():
                    # Check if any common sideload DLLs exist
                    for dll in common_sideload_dlls:
                        dll_path = os.path.join(entry.path, dll)
                        if os.path.isfile(dll_path):
                            status(f"  {entry.name}/{dll} — sideload target", "warn")
                            results["targets"].append({
                                "path": dll_path,
                                "dll": dll,
                                "app": entry.name,
                                "autorun": False,
                            })
        except PermissionError:
            status(f"  Cannot read {game_base}", "warn")

    if results["targets"]:
        print()
        subheader("Summary")
        autorun_count = sum(1 for t in results["targets"] if t.get("autorun"))
        status(f"Found {len(results['targets'])} DLL sideloading targets", "vuln")
        if autorun_count:
            status(f"  {autorun_count} are in AUTORUN applications — highest risk!", "critical")

    config.store_result("F20", results)
    return results


def f21_startup_chain(scanner):
    """F21: Startup Chain Injection Check — start_config.ini analysis."""
    header("F21 — Startup Chain Injection Check")

    results = {"injectable": False, "entries": [], "timestamp": timestamp()}

    config_path = r"B:\Bclient\NBMSClient\ClientTool\start_config.ini"

    if not os.path.isfile(config_path):
        status(f"File not found: {config_path}", "warn")
        status("This may not be the boot server, or NBMS uses a different path.", "info")
        config.store_result("F21", results)
        return results

    # Read config
    subheader(f"Reading: {config_path}")
    try:
        with open(config_path, "r", encoding="utf-8", errors="replace") as f:
            content = f.read()

        from colorama import Fore, Style
        print(f"  {Fore.CYAN}─── File Content ───{Style.RESET_ALL}")
        for line in content.strip().split("\n"):
            print(f"  {line}")
        print(f"  {Fore.CYAN}────────────────────{Style.RESET_ALL}")

        # Parse entries
        for line in content.split("\n"):
            match = re.match(r"(\d+)=(.+)", line.strip())
            if match:
                idx, exe = match.groups()
                results["entries"].append({"index": int(idx), "executable": exe.strip()})

        status(f"Found {len(results['entries'])} startup entries", "info")

    except Exception as e:
        status(f"Cannot read file: {e}", "error")
        config.store_result("F21", results)
        return results

    # Check if file is writable
    stdout, _, rc = run_cmd(f'icacls "{config_path}"', timeout=10, shell=True)
    if rc == 0:
        for line in stdout.split("\n"):
            if any(g in line for g in ["Authenticated Users", "BUILTIN\\Users", "Everyone"]):
                if any(p in line for p in ["(M)", "(W)", "(F)"]):
                    results["injectable"] = True
                    status("File is WRITABLE by authenticated users!", "critical")
                    status(f"Permission: {line.strip()}", "vuln")

    if results["injectable"]:
        subheader("Attack Scenario")
        max_idx = max(e["index"] for e in results["entries"]) if results["entries"] else 8
        status(f"Add entry: {max_idx + 1}=malware.exe", "warn")
        status("This runs BEFORE user login on every boot!", "critical")
        status("All ~90 clients execute the same start_config.ini.", "critical")

        subheader("Remediation")
        from colorama import Fore, Style
        print(f'  {Fore.YELLOW}icacls "{config_path}" /remove:g "NT AUTHORITY\\Authenticated Users"{Style.RESET_ALL}')
        print(f'  {Fore.YELLOW}icacls "{config_path}" /grant:r "BUILTIN\\Administrators:(F)"{Style.RESET_ALL}')

    config.store_result("F21", results)
    return results


def f22_wmi_persistence(scanner):
    """F22: WMI Persistence Scanner — Detect event subscriptions."""
    header("F22 — WMI Persistence Scanner")

    results = {"subscriptions": [], "timestamp": timestamp()}

    subheader("Checking WMI Event Subscriptions")

    # Event Filters
    status("Querying __EventFilter...", "run")
    stdout, _, rc = run_ps(
        'Get-WmiObject -Namespace root\\subscription -Class __EventFilter 2>$null | '
        'Select-Object Name, Query | Format-List'
    )
    if stdout and stdout.strip():
        status("WMI Event Filters found!", "warn")
        print(f"  {stdout.strip()}")
        results["subscriptions"].append({"type": "EventFilter", "detail": stdout.strip()})
    else:
        status("No WMI Event Filters found.", "ok")

    # Consumers
    status("Querying CommandLineEventConsumer...", "run")
    stdout, _, rc = run_ps(
        'Get-WmiObject -Namespace root\\subscription -Class CommandLineEventConsumer 2>$null | '
        'Select-Object Name, CommandLineTemplate | Format-List'
    )
    if stdout and stdout.strip():
        status("WMI CommandLine Consumers found!", "critical")
        print(f"  {stdout.strip()}")
        results["subscriptions"].append({"type": "CommandLineConsumer", "detail": stdout.strip()})

        # Check for suspicious content
        lower = stdout.lower()
        if any(sus in lower for sus in ["miner", "xmrig", "stratum", "pool", "wallet",
                                         "hidden", "bypass", "downloadstring", "iex"]):
            status("SUSPICIOUS content in WMI consumer — possible malware!", "critical")
    else:
        status("No WMI CommandLine Consumers found.", "ok")

    # Bindings
    status("Querying __FilterToConsumerBinding...", "run")
    stdout, _, rc = run_ps(
        'Get-WmiObject -Namespace root\\subscription -Class __FilterToConsumerBinding 2>$null | '
        'Select-Object -ExpandProperty __PATH'
    )
    if stdout and stdout.strip():
        status("WMI Bindings found!", "warn")
        for line in stdout.strip().split("\n"):
            status(f"  {line.strip()}", "info")
        results["subscriptions"].append({"type": "Binding", "detail": stdout.strip()})
    else:
        status("No WMI Bindings found.", "ok")

    # WMI Repository size check
    subheader("WMI Repository Size Check")
    repo_path = r"C:\Windows\System32\wbem\Repository\OBJECTS.DATA"
    if os.path.isfile(repo_path):
        size_mb = os.path.getsize(repo_path) / (1024 * 1024)
        if size_mb > 50:
            status(f"WMI Repository: {size_mb:.1f} MB — LARGE (suspicious!)", "warn")
        else:
            status(f"WMI Repository: {size_mb:.1f} MB — normal", "ok")

    config.store_result("F22", results)
    return results


def f23_scheduled_tasks(scanner):
    """F23: Scheduled Task Audit — Find suspicious scheduled tasks."""
    header("F23 — Scheduled Task Audit")

    results = {"suspicious": [], "timestamp": timestamp()}

    subheader("SYSTEM-level Scheduled Tasks")
    stdout, _, rc = run_ps(
        'Get-ScheduledTask | Where-Object {$_.Principal.UserId -eq "SYSTEM" -or '
        '$_.Principal.UserId -eq "NT AUTHORITY\\SYSTEM"} | '
        'Select-Object TaskName, TaskPath, State, '
        '@{N="Action";E={$_.Actions.Execute}} | Format-Table -AutoSize'
    )
    if stdout:
        print(f"  {stdout.strip()}")

    # Check for suspicious patterns
    subheader("Anomaly Detection")
    stdout, _, rc = run_ps(
        'Get-ScheduledTask | ForEach-Object { '
        '  $task = $_; '
        '  $_.Actions | ForEach-Object { '
        '    [PSCustomObject]@{ '
        '      Name=$task.TaskName; '
        '      Path=$task.TaskPath; '
        '      Execute=$_.Execute; '
        '      Arguments=$_.Arguments; '
        '      State=$task.State '
        '    } '
        '  } '
        '} | Where-Object { '
        '  $_.Execute -match "powershell|cmd|wscript|cscript|mshta|rundll32|regsvr32" -or '
        '  $_.Arguments -match "hidden|bypass|downloadstring|iex|enc|base64|wget|curl" -or '
        '  $_.Execute -match "Temp|AppData|ProgramData|Downloads" -or '
        '  $_.Execute -match "miner|xmrig|stratum|pool" '
        '} | Format-List'
    )

    if stdout and stdout.strip():
        status("Suspicious scheduled tasks detected!", "critical")
        print(f"  {stdout.strip()}")
        results["suspicious"].append(stdout.strip())
    else:
        status("No obviously suspicious tasks found.", "ok")

    # Check tasks in unusual paths
    subheader("Tasks with executables in unusual locations")
    stdout, _, rc = run_ps(
        'Get-ScheduledTask | ForEach-Object { '
        '  $task = $_; '
        '  $_.Actions | Where-Object { '
        '    $_.Execute -and '
        '    $_.Execute -notmatch "^(C:\\\\Windows|C:\\\\Program Files|%)" '
        '  } | ForEach-Object { '
        '    [PSCustomObject]@{Name=$task.TaskName; Execute=$_.Execute; State=$task.State} '
        '  } '
        '} | Format-Table -AutoSize'
    )
    if stdout and stdout.strip():
        status("Tasks with non-standard executable paths:", "warn")
        print(f"  {stdout.strip()}")

    config.store_result("F23", results)
    return results


def f24_service_anomaly(scanner):
    """F24: Service Anomaly Detection — Find unsigned/suspicious services."""
    header("F24 — Service Anomaly Detection")

    results = {"suspicious": [], "timestamp": timestamp()}

    # Find non-Microsoft auto-start services
    subheader("Non-Microsoft Auto-Start Services")
    stdout, _, rc = run_ps(
        'Get-WmiObject Win32_Service | Where-Object { '
        '  $_.StartMode -eq "Auto" -and '
        '  $_.PathName -notmatch "Windows\\\\System32|svchost\\.exe" '
        '} | Select-Object Name, DisplayName, PathName, State, StartMode | '
        'Format-List'
    )
    if stdout:
        print(f"  {stdout.strip()}")

    # Check for unsigned executables
    subheader("Signature Check on Service Executables")
    stdout, _, rc = run_ps(
        'Get-WmiObject Win32_Service | Where-Object { '
        '  $_.StartMode -eq "Auto" -and $_.PathName '
        '} | ForEach-Object { '
        '  $path = $_.PathName -replace \'\"\',"" -replace " -.+","" -split " " | Select-Object -First 1; '
        '  if (Test-Path $path) { '
        '    $sig = (Get-AuthenticodeSignature $path).Status; '
        '    if ($sig -ne "Valid") { '
        '      [PSCustomObject]@{Service=$_.Name; Path=$path; Signature=$sig; State=$_.State} '
        '    } '
        '  } '
        '} | Format-List'
    )

    if stdout and stdout.strip():
        status("UNSIGNED service executables found!", "critical")
        print(f"  {stdout.strip()}")
        results["suspicious"].append({"type": "unsigned_service", "detail": stdout.strip()})

        # Flag known suspicious names
        lower = stdout.lower()
        for name in ["fnetsvc", "lunarminer", "cryptoservice", "minerd", "xmrig"]:
            if name in lower:
                status(f"Known suspicious service: {name}!", "critical")
    else:
        status("All auto-start services are signed.", "ok")

    # Check specific suspicious services
    subheader("Checking known suspicious service names")
    sus_names = ["FNetSvc", "P2PSyncService", "NetTimeSvc", "LunarMinerAgent"]
    for sname in sus_names:
        stdout, _, rc = run_ps(
            f'Get-WmiObject Win32_Service -Filter "Name=\'{sname}\'" | '
            f'Select-Object Name, PathName, StartType, State, Description | Format-List'
        )
        if stdout and stdout.strip() and sname.lower() in stdout.lower():
            status(f"Service '{sname}' exists:", "warn")
            for line in stdout.strip().split("\n"):
                if line.strip():
                    print(f"    {line.strip()}")

    config.store_result("F24", results)
    return results


def f25_registry_autorun(scanner):
    """F25: Registry Autorun Audit — Check all autorun locations."""
    header("F25 — Registry Autorun Audit")

    results = {"entries": [], "suspicious": [], "timestamp": timestamp()}

    # Registry locations for autorun
    reg_locations = [
        ("HKLM Run", r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        ("HKLM RunOnce", r"HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("HKLM Run (WOW64)", r"HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        ("HKCU Run", r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        ("HKCU RunOnce", r"HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("UserInit", r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"),
        ("Shell", r"HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"),
    ]

    for name, reg_path in reg_locations:
        subheader(f"{name}")
        stdout, _, rc = run_ps(
            f'try {{ Get-ItemProperty -Path "{reg_path}" -ErrorAction Stop | '
            f'Select-Object * -ExcludeProperty PS* | Format-List }} catch {{ "  (not found)" }}'
        )
        if stdout and stdout.strip() and "(not found)" not in stdout:
            print(f"  {stdout.strip()}")

            # Check for suspicious entries
            for line in stdout.split("\n"):
                line = line.strip()
                if ":" in line and any(sus in line.lower() for sus in [
                    "temp", "appdata", "programdata", "hidden", "bypass",
                    "miner", "xmrig", "stratum", "powershell -e",
                    "downloadstring", "iex", "cmd /c",
                ]):
                    status(f"SUSPICIOUS: {line}", "critical")
                    results["suspicious"].append(line)
        else:
            status("(empty or not found)", "info")

    # Check IFEO (Image File Execution Options) — used for debugger hijacking
    subheader("Image File Execution Options (Debugger Hijack)")
    stdout, _, rc = run_ps(
        'Get-ChildItem "HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options" | '
        'ForEach-Object { '
        '  $debugger = (Get-ItemProperty $_.PSPath -Name Debugger -ErrorAction SilentlyContinue).Debugger; '
        '  if ($debugger) { '
        '    [PSCustomObject]@{Target=$_.PSChildName; Debugger=$debugger} '
        '  } '
        '} | Format-Table -AutoSize'
    )
    if stdout and stdout.strip():
        status("IFEO Debugger entries found!", "critical")
        print(f"  {stdout.strip()}")
        results["suspicious"].append(f"IFEO: {stdout.strip()}")
    else:
        status("No IFEO debugger hijacks found.", "ok")

    if results["suspicious"]:
        print()
        status(f"Found {len(results['suspicious'])} suspicious autorun entries!", "critical")

    config.store_result("F25", results)
    return results


def run_all(scanner):
    """Run all post-exploitation flows."""
    header("PHASE 4: RUNNING ALL POST-EXPLOITATION FLOWS")

    results = {}
    flows = [
        ("F19", f19_master_image_perms),
        ("F20", f20_dll_sideload),
        ("F21", f21_startup_chain),
        ("F22", f22_wmi_persistence),
        ("F23", f23_scheduled_tasks),
        ("F24", f24_service_anomaly),
        ("F25", f25_registry_autorun),
    ]

    for flow_id, flow_func in flows:
        try:
            results[flow_id] = flow_func(scanner)
        except Exception as e:
            status(f"{flow_id} failed: {e}", "error")

    status("All post-exploitation flows completed!", "ok")
    return results
