"""
Kazop - Nmap Scanner Wrapper
"""
import subprocess
import os
import re
import xml.etree.ElementTree as ET
from datetime import datetime


class NmapScanner:
    """Wrapper around nmap for consistent scanning."""

    def __init__(self, nmap_path=None):
        self.nmap_path = nmap_path or "nmap"
        self.last_output = ""
        self.last_xml = None

    def _run(self, args, timeout=600):
        """Execute nmap with given arguments."""
        cmd = [self.nmap_path] + args
        from core.banner import status
        status(f"Running: nmap {' '.join(args)}", "run")

        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=timeout, encoding="utf-8", errors="replace"
            )
            self.last_output = result.stdout + result.stderr
            return result.stdout, result.returncode
        except subprocess.TimeoutExpired:
            status(f"Nmap timed out after {timeout}s", "warn")
            return "", -1
        except FileNotFoundError:
            status("Nmap not found! Install nmap first.", "error")
            return "", -1
        except Exception as e:
            status(f"Nmap error: {e}", "error")
            return "", -1

    def _run_xml(self, args, timeout=600):
        """Execute nmap with XML output and parse results."""
        # Create temp XML output file
        xml_file = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "reports", f"nmap_{datetime.now().strftime('%H%M%S')}.xml"
        )
        os.makedirs(os.path.dirname(xml_file), exist_ok=True)

        full_args = args + ["-oX", xml_file]
        stdout, rc = self._run(full_args, timeout)

        hosts = []
        if os.path.isfile(xml_file):
            try:
                tree = ET.parse(xml_file)
                root = tree.getroot()
                self.last_xml = root

                for host_elem in root.findall(".//host"):
                    host = self._parse_host(host_elem)
                    if host:
                        hosts.append(host)
            except ET.ParseError:
                pass

        return hosts, stdout

    def _parse_host(self, host_elem):
        """Parse a single host element from nmap XML."""
        host = {
            "ip": None,
            "mac": None,
            "hostname": None,
            "os": None,
            "status": "unknown",
            "ports": [],
        }

        # Status
        status_elem = host_elem.find("status")
        if status_elem is not None:
            host["status"] = status_elem.get("state", "unknown")

        # Addresses
        for addr in host_elem.findall("address"):
            if addr.get("addrtype") == "ipv4":
                host["ip"] = addr.get("addr")
            elif addr.get("addrtype") == "mac":
                host["mac"] = addr.get("addr")
                vendor = addr.get("vendor", "")
                if vendor:
                    host["mac_vendor"] = vendor

        # Hostname
        for hn in host_elem.findall(".//hostname"):
            host["hostname"] = hn.get("name")
            break

        # OS
        for osmatch in host_elem.findall(".//osmatch"):
            host["os"] = osmatch.get("name")
            break

        # Ports
        for port_elem in host_elem.findall(".//port"):
            port = {
                "port": int(port_elem.get("portid", 0)),
                "protocol": port_elem.get("protocol", "tcp"),
                "state": "unknown",
                "service": "",
                "version": "",
                "scripts": {},
            }

            state = port_elem.find("state")
            if state is not None:
                port["state"] = state.get("state", "unknown")

            service = port_elem.find("service")
            if service is not None:
                port["service"] = service.get("name", "")
                parts = []
                for attr in ("product", "version", "extrainfo"):
                    val = service.get(attr, "")
                    if val:
                        parts.append(val)
                port["version"] = " ".join(parts)

            # Scripts
            for script in port_elem.findall("script"):
                port["scripts"][script.get("id", "")] = script.get("output", "")

            if port["state"] == "open":
                host["ports"].append(port)

        # Host scripts
        host["scripts"] = {}
        for script in host_elem.findall(".//hostscript/script"):
            host["scripts"][script.get("id", "")] = script.get("output", "")

        return host if host["ip"] else None

    # ═══════════════════════════════════════════════════
    # SCAN METHODS
    # ═══════════════════════════════════════════════════

    def host_discovery(self, target_range, timing="-T4"):
        """F01: ARP/ICMP host discovery."""
        args = ["-sn", timing, target_range]
        return self._run_xml(args, timeout=120)

    def quick_scan(self, target, timing="-T4"):
        """F02: Quick scan top 1000 ports."""
        args = ["-sV", "-sC", timing, target]
        return self._run_xml(args, timeout=300)

    def full_scan(self, target, timing="-T4"):
        """F03: Full port scan."""
        args = ["-sV", "-sC", "-O", "-p-", timing, target]
        return self._run_xml(args, timeout=600)

    def os_detect(self, target, timing="-T4"):
        """F04: OS fingerprinting."""
        args = ["-O", "--osscan-guess", timing, target]
        return self._run_xml(args, timeout=180)

    def banner_grab(self, target, ports=None, timing="-T4"):
        """F05: Banner grabbing."""
        args = ["--script", "banner", "-sV", timing]
        if ports:
            args += ["-p", ports]
        args.append(target)
        return self._run_xml(args, timeout=300)

    def smb_audit(self, target, timing="-T4"):
        """F06: SMB security audit."""
        scripts = "smb-vuln-ms17-010,smb-security-mode,smb-enum-shares,smb-os-discovery,smb-enum-users"
        args = ["--script", scripts, "-p", "445,139,135", timing, target]
        return self._run_xml(args, timeout=300)

    def vnc_scan(self, target, timing="-T4"):
        """F07: VNC discovery."""
        args = [
            "--script", "vnc-info,vnc-brute,vnc-title",
            "-p", "5800,5900,5901,16800,16900",
            "-sV", timing, target
        ]
        return self._run_xml(args, timeout=180)

    def router_scan(self, targets, timing="-T4"):
        """F08: Router admin panel scan."""
        args = [
            "--script", "http-title,http-auth,http-headers",
            "-p", "80,443,8080,8443",
            "-sV", timing
        ] + (targets if isinstance(targets, list) else [targets])
        return self._run_xml(args, timeout=180)

    def vdisk_scan(self, target, timing="-T4"):
        """F09: Virtual disk protocol scan."""
        args = [
            "-sV", "--script", "banner",
            "-p", "9980,9981,9926,9900,9916",
            timing, target
        ]
        return self._run_xml(args, timeout=120)

    def iscsi_scan(self, target, timing="-T4"):
        """F10: iSCSI discovery."""
        args = [
            "--script", "iscsi-info,iscsi-brute,iscsi-enum-targets",
            "-p", "3260",
            "-sV", timing, target
        ]
        return self._run_xml(args, timeout=120)

    def pxe_scan(self, target_range, timing="-T4"):
        """F11: PXE/DHCP/TFTP scan."""
        args = [
            "-sU", "--script", "dhcp-discover,tftp-enum",
            "-p", "67,68,69,4011",
            timing, target_range
        ]
        return self._run_xml(args, timeout=180)

    def eternalblue_check(self, target, timing="-T4"):
        """F16: EternalBlue MS17-010 check."""
        args = [
            "--script", "smb-vuln-ms17-010",
            "-p", "445", timing, target
        ]
        return self._run_xml(args, timeout=120)

    def custom_scan(self, target, args_str):
        """Run custom nmap scan with user-provided arguments."""
        args = args_str.split() + [target]
        return self._run_xml(args, timeout=600)
