"""
Kazop - Configuration Management
"""
import json
import os
from datetime import datetime


DEFAULT_CONFIG = {
    "target": None,                      # Primary target IP
    "target_range": None,                # Network range (e.g., 192.168.5.0/24)
    "server_ip": None,                   # Café server IP
    "storage_ip": None,                  # Storage/vDisk server IP
    "router_ips": [],                    # Router IPs
    "client_range": None,                # Client IP range
    "cashier_ip": None,                  # Cashier IP
    "nmap_path": None,                   # Path to nmap binary
    "nmap_timing": "-T4",               # Nmap timing template
    "nmap_extra_args": "",              # Extra nmap arguments
    "output_dir": "reports",            # Report output directory
    "threads": 10,                      # Concurrent threads
    "timeout": 300,                     # Command timeout (seconds)
    "verbose": False,                   # Verbose output
    "session_id": None,                 # Session identifier
    "scan_results": {},                 # Store scan results between flows
    # Internet café specific
    "cafe_software": {
        "boot_system": "SuperPC",       # SuperPC, CCBoot, etc.
        "management": "NBMS/BarRemote", # Management software
        "vnc": "UltraVNC",             # VNC software
        "game_launcher": "GCP Menu",   # Game launcher
        "router": "iKuai",            # Router type
    },
    "known_ports": {
        "vnc_http": [5800, 16800],
        "vnc_rfb": [5900, 16900],
        "smb": [445, 139, 135],
        "vdisk": [9980, 9981],
        "iscsi": [3260],
        "bar_remote": [9926],
        "pxe": [67, 68, 69, 4011],
        "router_admin": [80, 443],
    },
}


class KazopConfig:
    """Global configuration for Kazop."""

    def __init__(self):
        self._data = dict(DEFAULT_CONFIG)
        self._data["session_id"] = datetime.now().strftime("KAZOP_%Y%m%d_%H%M%S")
        self._config_file = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "data", "kazop_config.json"
        )

    def __getitem__(self, key):
        return self._data.get(key)

    def __setitem__(self, key, value):
        self._data[key] = value

    def get(self, key, default=None):
        return self._data.get(key, default)

    def update(self, **kwargs):
        self._data.update(kwargs)

    def save(self):
        """Save config to disk."""
        os.makedirs(os.path.dirname(self._config_file), exist_ok=True)
        with open(self._config_file, "w", encoding="utf-8") as f:
            json.dump(self._data, f, indent=2, default=str)

    def load(self):
        """Load config from disk if it exists."""
        if os.path.isfile(self._config_file):
            try:
                with open(self._config_file, "r", encoding="utf-8") as f:
                    saved = json.load(f)
                self._data.update(saved)
                return True
            except Exception:
                pass
        return False

    def set_target(self, target):
        """Set the primary target."""
        self._data["target"] = target
        # Auto-detect network range
        parts = target.rsplit(".", 1)
        if len(parts) == 2:
            self._data["target_range"] = f"{parts[0]}.0/24"

    def set_cafe_preset(self, server_ip, storage_ip=None, router_ips=None,
                        client_range=None, cashier_ip=None):
        """Configure for a specific internet café."""
        self._data["server_ip"] = server_ip
        self._data["target"] = server_ip
        if storage_ip:
            self._data["storage_ip"] = storage_ip
        if router_ips:
            self._data["router_ips"] = router_ips
        if client_range:
            self._data["client_range"] = client_range
        if cashier_ip:
            self._data["cashier_ip"] = cashier_ip
        parts = server_ip.rsplit(".", 1)
        if len(parts) == 2:
            self._data["target_range"] = f"{parts[0]}.0/24"

    def store_result(self, flow_id, result):
        """Store result from a flow for use by later flows."""
        if "scan_results" not in self._data:
            self._data["scan_results"] = {}
        self._data["scan_results"][flow_id] = result

    def get_result(self, flow_id):
        """Get stored result from a previous flow."""
        return self._data.get("scan_results", {}).get(flow_id)

    def summary(self):
        """Return config summary string."""
        lines = []
        lines.append(f"  Session:    {self._data['session_id']}")
        lines.append(f"  Target:     {self._data.get('target', 'NOT SET')}")
        lines.append(f"  Range:      {self._data.get('target_range', 'NOT SET')}")
        lines.append(f"  Server:     {self._data.get('server_ip', 'NOT SET')}")
        lines.append(f"  Storage:    {self._data.get('storage_ip', 'NOT SET')}")
        lines.append(f"  Routers:    {self._data.get('router_ips', [])}")
        lines.append(f"  Nmap:       {self._data.get('nmap_path', 'NOT FOUND')}")
        return "\n".join(lines)


# Global config instance
config = KazopConfig()
