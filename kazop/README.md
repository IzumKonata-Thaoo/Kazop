# ⚡ KAZOP — Internet Cafe Pentest Framework

```
██╗  ██╗ █████╗ ███████╗ ██████╗ ██████╗ 
██║ ██╔╝██╔══██╗╚══███╔╝██╔═══██╗██╔══██╗
█████╔╝ ███████║  ███╔╝ ██║   ██║██████╔╝
██╔═██╗ ██╔══██║ ███╔╝  ██║   ██║██╔═══╝ 
██║  ██╗██║  ██║███████╗╚██████╔╝██║     
╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═╝     
    Internet Cafe Pentest Framework v1.0
```

Automated penetration testing framework designed specifically for **Internet Café / Gaming Café (phòng NET)** environments.

## 🎯 Target Applications (10)

| # | Application | Description |
|---|---|---|
| 01 | **SuperPC** | Diskless boot / disk protection system |
| 02 | **NBMS/BarRemote** | Café management (Mai Hoàng/JSTC) |
| 03 | **FNetClient/VNC** | Remote access (UltraVNC/TightVNC) |
| 04 | **GCP Menu** | Electron game launcher (DLL target) |
| 05 | **iKuai Router** | Network gateway / DHCP |
| 06 | **Windows SMB** | File sharing / relay attack surface |
| 07 | **vDisk Protocol** | Proprietary virtual disk (port 9980/9981) |
| 08 | **PXE/DHCP** | Network boot services |
| 09 | **Windows WMI** | Management + persistence vector |
| 10 | **Gaming Apps** | Vanguard, Steam (DLL sideload) |

## ⚡ 30 Attack Flows

### Phase 1: Reconnaissance (F01-F05)
| Flow | Name | Description |
|---|---|---|
| F01 | Network Discovery | ARP/ICMP host scan |
| F02 | Quick Port Scan | Top 1000 ports + service detection |
| F03 | Full Port Scan | All 65535 ports |
| F04 | OS Fingerprinting | OS detection |
| F05 | Banner Grabbing | Service banner extraction |

### Phase 2: Vulnerability Assessment (F06-F12)
| Flow | Name | Description |
|---|---|---|
| F06 | SMB Audit | Signing, shares, EternalBlue check |
| F07 | VNC Discovery | Find VNC + extract config |
| F08 | Router Admin Scan | iKuai admin panel detection |
| F09 | vDisk Protocol Audit | Port 9980/9981 analysis |
| F10 | iSCSI Discovery | Port 3260 target scan |
| F11 | PXE/DHCP Audit | Boot service security |
| F12 | Weak Credential Scan | Default password check |

### Phase 3: Exploitation (F13-F18)
| Flow | Name | Description |
|---|---|---|
| F13 | VNC Password Decrypt | UltraVNC DES decryption |
| F14 | VNC Brute Force | Password brute force |
| F15 | SMB Relay Setup | NTLM relay attack config |
| F16 | EternalBlue Check | MS17-010 vulnerability |
| F17 | Router Default Creds | iKuai default logins |
| F18 | iSCSI Unauth Access | Connect without CHAP |

### Phase 4: Post-Exploitation (F19-F25)
| Flow | Name | Description |
|---|---|---|
| F19 | Master Image Perms | Writable boot file audit |
| F20 | DLL Sideload Discovery | Hijackable DLL search |
| F21 | Startup Chain Check | start_config.ini injection |
| F22 | WMI Persistence Scan | Event subscription check |
| F23 | Scheduled Task Audit | Suspicious task scan |
| F24 | Service Anomaly Detect | Unsigned/rogue services |
| F25 | Registry Autorun Audit | All autorun locations |

### Phase 5: Audit & Report (F26-F30)
| Flow | Name | Description |
|---|---|---|
| F26 | Crypto Miner Detection | Mining process/file scan |
| F27 | Defense Posture Check | AV/FW/UAC/AMSI status |
| F28 | Rogue Account Detection | Hidden admin accounts |
| F29 | PowerShell Security | Logging/policy audit |
| F30 | Generate Full Report | Complete pentest report |

### Active Intrusion Mode
Full chain: Recon → Exploit → Post-exploit → Report with actual server info extraction.

## 🚀 Usage

### Interactive Mode
```bash
python kazop.py
```

### CLI Mode
```bash
# Set target and run specific flows
python kazop.py -t 192.168.5.131 -f F01,F06,F13

# Full automated scan (all 30 flows)
python kazop.py -t 192.168.5.131 --auto

# Active intrusion mode
python kazop.py -t 192.168.5.131 --intrude

# Full café configuration
python kazop.py -t 192.168.5.131 --storage 192.168.5.253 --routers "192.168.5.5,192.168.5.6,192.168.5.8"
```

### Windows Launcher
```
kazop.bat
```

## 📦 Dependencies

Auto-installed on first run:
- **nmap** — Network scanner (install separately: `choco install nmap`)
- **python-nmap** — Nmap Python bindings
- **colorama** — Terminal colors
- **rich** — Rich terminal UI
- **pycryptodome** — VNC password decryption
- **requests** — HTTP requests

## 📁 Project Structure

```
kazop/
├── kazop.py           # Main entry point
├── kazop.bat          # Windows launcher
├── requirements.txt   # Python dependencies
├── core/
│   ├── banner.py      # ASCII art & UI
│   ├── config.py      # Configuration
│   ├── installer.py   # Auto-dependency install
│   ├── scanner.py     # Nmap wrapper
│   └── utils.py       # Utilities
├── modules/
│   ├── recon.py       # F01-F05: Reconnaissance
│   ├── vuln.py        # F06-F12: Vulnerability Assessment
│   ├── exploit.py     # F13-F18: Exploitation
│   ├── post.py        # F19-F25: Post-Exploitation
│   ├── audit.py       # F26-F30: Audit & Report
│   └── intrusion.py   # Active intrusion chain
├── reports/           # Generated reports
└── data/              # Config & data files
```

## ⚠️ Legal Disclaimer

**CHỈ sử dụng trên hệ thống BẠN ĐƯỢC PHÉP kiểm tra!**

This tool is for authorized penetration testing only. Unauthorized access to computer systems is illegal. The author is not responsible for any misuse of this tool.
