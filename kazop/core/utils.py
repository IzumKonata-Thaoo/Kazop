"""
Kazop - Utility Functions
"""
import subprocess
import os
import re
import struct
import socket
from datetime import datetime


def run_cmd(cmd, timeout=120, shell=False):
    """Run a system command and return (stdout, stderr, returncode)."""
    try:
        if isinstance(cmd, str) and not shell:
            cmd = cmd.split()
        result = subprocess.run(
            cmd, capture_output=True, text=True,
            timeout=timeout, shell=shell,
            encoding="utf-8", errors="replace"
        )
        return result.stdout, result.stderr, result.returncode
    except subprocess.TimeoutExpired:
        return "", "Command timed out", -1
    except Exception as e:
        return "", str(e), -1


def run_ps(script, timeout=120):
    """Run a PowerShell command and return output."""
    cmd = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script]
    return run_cmd(cmd, timeout=timeout)


def ip_to_hex_le(ip):
    """Convert IP to little-endian hex (as used in vDisk.ini)."""
    parts = ip.split(".")
    if len(parts) != 4:
        return None
    # Little-endian: reverse byte order
    hex_str = "".join(f"{int(p):02x}" for p in reversed(parts))
    return hex_str


def hex_le_to_ip(hex_str):
    """Convert little-endian hex back to IP."""
    if len(hex_str) != 8:
        return None
    pairs = [hex_str[i:i+2] for i in range(0, 8, 2)]
    return ".".join(str(int(p, 16)) for p in reversed(pairs))


def ultravnc_decrypt(encrypted_hex):
    """
    Decrypt UltraVNC password from registry/ini hex.
    UltraVNC uses fixed DES key: E8 4A D6 60 C4 72 1A E0
    ECB mode, no padding.
    """
    try:
        from Crypto.Cipher import DES

        # Fixed key used by UltraVNC/RealVNC
        key = bytes([0xE8, 0x4A, 0xD6, 0x60, 0xC4, 0x72, 0x1A, 0xE0])

        # Parse hex string
        encrypted_hex = encrypted_hex.strip().replace(" ", "")
        encrypted = bytes.fromhex(encrypted_hex)

        # DES ECB decrypt
        cipher = DES.new(key, DES.MODE_ECB)
        decrypted = cipher.decrypt(encrypted[:8])

        # Strip null padding
        password = decrypted.rstrip(b"\x00").decode("ascii", errors="replace")
        return password
    except ImportError:
        return "[pycryptodome not installed - cannot decrypt]"
    except Exception as e:
        return f"[decrypt error: {e}]"


def tightvnc_decrypt(encrypted_hex):
    """Decrypt TightVNC password (same DES method)."""
    return ultravnc_decrypt(encrypted_hex)


def parse_vnc_ini(filepath):
    """Parse UltraVNC.ini and extract password."""
    result = {"path": filepath, "password_encrypted": None, "password_decrypted": None}
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if line.lower().startswith("passwd="):
                    encrypted = line.split("=", 1)[1].strip()
                    result["password_encrypted"] = encrypted
                    result["password_decrypted"] = ultravnc_decrypt(encrypted)
                elif line.lower().startswith("passwd2="):
                    result["view_password_encrypted"] = line.split("=", 1)[1].strip()
    except Exception as e:
        result["error"] = str(e)
    return result


def check_port(host, port, timeout=3):
    """Quick TCP port check."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, int(port)))
        sock.close()
        return result == 0
    except Exception:
        return False


def grab_banner(host, port, timeout=5):
    """Grab banner from a TCP port."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, int(port)))

        # For HTTP ports, send a GET request
        if port in (80, 443, 5800, 8080, 8443, 16800):
            sock.send(b"GET / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")

        banner = sock.recv(4096).decode("utf-8", errors="replace")
        sock.close()
        return banner.strip()
    except Exception:
        return None


def is_private_ip(ip):
    """Check if IP is in private range."""
    parts = [int(p) for p in ip.split(".")]
    if parts[0] == 10:
        return True
    if parts[0] == 172 and 16 <= parts[1] <= 31:
        return True
    if parts[0] == 192 and parts[1] == 168:
        return True
    return False


def format_host_table(hosts):
    """Format host list as a nice table."""
    if not hosts:
        return "  No hosts found."

    lines = []
    lines.append(f"  {'IP':<18} {'MAC':<20} {'Hostname':<20} {'OS':<30}")
    lines.append(f"  {'─'*18} {'─'*20} {'─'*20} {'─'*30}")
    for h in hosts:
        ip = h.get("ip", "?")
        mac = h.get("mac", "?")
        hostname = h.get("hostname", "?") or "?"
        os_name = h.get("os", "?") or "?"
        if len(os_name) > 28:
            os_name = os_name[:28] + "…"
        lines.append(f"  {ip:<18} {mac:<20} {hostname:<20} {os_name:<30}")

    lines.append(f"\n  Total: {len(hosts)} hosts")
    return "\n".join(lines)


def format_port_table(ports):
    """Format port list as a nice table."""
    if not ports:
        return "  No open ports found."

    lines = []
    lines.append(f"  {'Port':<8} {'State':<8} {'Service':<15} {'Version':<40}")
    lines.append(f"  {'─'*8} {'─'*8} {'─'*15} {'─'*40}")
    for p in ports:
        port_str = f"{p['port']}/{p.get('protocol', 'tcp')}"
        state = p.get("state", "?")
        service = p.get("service", "?")
        version = p.get("version", "")
        if len(version) > 38:
            version = version[:38] + "…"
        lines.append(f"  {port_str:<8} {state:<8} {service:<15} {version:<40}")

    return "\n".join(lines)


def timestamp():
    """Return current timestamp string."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def save_report(filename, content, report_dir=None):
    """Save report content to file."""
    if report_dir is None:
        report_dir = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "reports"
        )
    os.makedirs(report_dir, exist_ok=True)
    filepath = os.path.join(report_dir, filename)
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(content)
    return filepath
