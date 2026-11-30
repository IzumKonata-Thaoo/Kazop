"""
Kazop - Auto Dependency Installer
Tự động cài đặt mọi thứ cần thiết khi chạy tool.
"""
import subprocess
import sys
import os
import shutil
import platform


def check_python_packages():
    """Check and install required Python packages."""
    required = {
        "nmap": "python-nmap",
        "colorama": "colorama",
        "rich": "rich",
        "Crypto": "pycryptodome",
        "requests": "requests",
    }
    missing = []
    for module, package in required.items():
        try:
            __import__(module)
        except ImportError:
            missing.append(package)

    if missing:
        print(f"  [*] Installing Python packages: {', '.join(missing)}")
        for pkg in missing:
            try:
                subprocess.check_call(
                    [sys.executable, "-m", "pip", "install", pkg, "-q"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                print(f"  [+] Installed: {pkg}")
            except subprocess.CalledProcessError:
                print(f"  [-] Failed to install: {pkg}")
                print(f"      Run manually: pip install {pkg}")
    return len(missing) == 0 or all(
        _try_import(m) for m in required.keys()
    )


def _try_import(module):
    try:
        __import__(module)
        return True
    except ImportError:
        return False


def find_nmap():
    """Find nmap binary on the system."""
    # Check PATH first
    nmap_path = shutil.which("nmap")
    if nmap_path:
        return nmap_path

    # Common Windows install locations
    if platform.system() == "Windows":
        candidates = [
            r"C:\Program Files (x86)\Nmap\nmap.exe",
            r"C:\Program Files\Nmap\nmap.exe",
            r"C:\nmap\nmap.exe",
            os.path.expanduser(r"~\AppData\Local\Programs\Nmap\nmap.exe"),
        ]
        for path in candidates:
            if os.path.isfile(path):
                return path

    return None


def check_nmap():
    """Check if nmap is installed, offer to install if not."""
    nmap_path = find_nmap()
    if nmap_path:
        try:
            result = subprocess.run(
                [nmap_path, "--version"],
                capture_output=True, text=True, timeout=10
            )
            version_line = result.stdout.strip().split("\n")[0] if result.stdout else "unknown"
            print(f"  [+] Nmap found: {nmap_path}")
            print(f"      {version_line}")
            return nmap_path
        except Exception:
            pass

    print("  [!] Nmap NOT found on system")
    print("  [*] Nmap is required for scanning flows.")
    print()
    print("  Install options:")
    print("    1. Download from: https://nmap.org/download.html")
    print("    2. Chocolatey:    choco install nmap")
    print("    3. Winget:        winget install Nmap.Nmap")
    print()

    if platform.system() == "Windows":
        # Try chocolatey
        choco = shutil.which("choco")
        if choco:
            try:
                ans = input("  [?] Install nmap via Chocolatey? [Y/n]: ").strip().lower()
                if ans in ("", "y", "yes"):
                    print("  [*] Installing nmap via Chocolatey...")
                    subprocess.run(
                        ["choco", "install", "nmap", "-y", "--no-progress"],
                        timeout=300,
                    )
                    nmap_path = find_nmap()
                    if nmap_path:
                        print(f"  [+] Nmap installed: {nmap_path}")
                        return nmap_path
            except Exception as e:
                print(f"  [-] Chocolatey install failed: {e}")

        # Try winget
        winget = shutil.which("winget")
        if winget and not nmap_path:
            try:
                ans = input("  [?] Install nmap via Winget? [Y/n]: ").strip().lower()
                if ans in ("", "y", "yes"):
                    print("  [*] Installing nmap via Winget...")
                    subprocess.run(
                        ["winget", "install", "Nmap.Nmap", "--accept-source-agreements",
                         "--accept-package-agreements"],
                        timeout=300,
                    )
                    nmap_path = find_nmap()
                    if nmap_path:
                        print(f"  [+] Nmap installed: {nmap_path}")
                        return nmap_path
            except Exception as e:
                print(f"  [-] Winget install failed: {e}")

    print("  [!] Please install nmap manually and restart Kazop.")
    return None


def check_tool(name, install_cmd=None):
    """Check if an external tool is available."""
    path = shutil.which(name)
    if path:
        return path

    if install_cmd and platform.system() == "Windows":
        choco = shutil.which("choco")
        if choco:
            try:
                print(f"  [*] Installing {name}...")
                subprocess.run(
                    ["choco", "install", install_cmd, "-y", "--no-progress"],
                    timeout=300, capture_output=True,
                )
                path = shutil.which(name)
                if path:
                    print(f"  [+] {name} installed: {path}")
                    return path
            except Exception:
                pass

    return None


def setup_all():
    """Run all dependency checks. Returns (success, nmap_path)."""
    print()
    print("  ══════════════════════════════════════════")
    print("    Kazop Dependency Check")
    print("  ══════════════════════════════════════════")
    print()

    # Python packages
    print("  ── Python Packages ──")
    pkg_ok = check_python_packages()
    print()

    # Nmap
    print("  ── Nmap Scanner ──")
    nmap_path = check_nmap()
    print()

    if pkg_ok and nmap_path:
        print("  [+] All dependencies satisfied!")
    elif not nmap_path:
        print("  [!] Kazop can run in limited mode without nmap.")
        print("      Scanning flows (F01-F05, F06-F12) will be unavailable.")

    print()
    return pkg_ok, nmap_path


def ensure_tool(name, install_cmd):
    """Ensure a tool is installed — auto-install if missing."""
    path = shutil.which(name)
    if path:
        return path

    # Try pip install
    if install_cmd.startswith("pip"):
        try:
            subprocess.check_call(
                [sys.executable, "-m"] + install_cmd.split(),
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=120,
            )
            path = shutil.which(name)
            if path:
                print(f"  [+] Installed: {name}")
                return path
        except Exception:
            pass

    # Try choco
    if platform.system() == "Windows":
        choco = shutil.which("choco")
        if choco and install_cmd.startswith("choco"):
            try:
                parts = install_cmd.split()
                pkg = parts[-1] if len(parts) > 2 else name
                subprocess.run(
                    ["choco", "install", pkg, "-y", "--no-progress"],
                    timeout=300, capture_output=True,
                )
                path = shutil.which(name)
                if path:
                    print(f"  [+] Installed via choco: {name}")
                    return path
            except Exception:
                pass

    print(f"  [!] Could not auto-install {name}. Install manually: {install_cmd}")
    return None


if __name__ == "__main__":
    setup_all()
