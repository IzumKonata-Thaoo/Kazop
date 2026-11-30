"""
Kazop - ASCII Art Banner & UI Components
"""
import os
import sys
from datetime import datetime

try:
    from colorama import Fore, Back, Style, init
    init(autoreset=True)
except ImportError:
    # Fallback if colorama not installed yet
    class _Fake:
        def __getattr__(self, name):
            return ""
    Fore = Back = Style = _Fake()


# ═══════════════════════════════════════════════════════════
# ASCII ART BANNER
# ═══════════════════════════════════════════════════════════

KAZOP_BANNER = r"""
{R}██╗  ██╗{Y} █████╗ {C}███████╗{M} ██████╗ {B}██████╗ {X}
{R}██║ ██╔╝{Y}██╔══██╗{C}╚══███╔╝{M}██╔═══██╗{B}██╔══██╗{X}
{R}█████╔╝ {Y}███████║{C}  ███╔╝ {M}██║   ██║{B}██████╔╝{X}
{R}██╔═██╗ {Y}██╔══██║{C} ███╔╝  {M}██║   ██║{B}██╔═══╝ {X}
{R}██║  ██╗{Y}██║  ██║{C}███████╗{M}╚██████╔╝{B}██║     {X}
{R}╚═╝  ╚═╝{Y}╚═╝  ╚═╝{C}╚══════╝{M} ╚═════╝ {B}╚═╝     {X}
"""

SUBTITLE = """
{W}╔══════════════════════════════════════════════════════════════╗
║  {C}Internet Cafe Pentest Framework{W}  │  {Y}v2.0{W}  │  {G}51 Flows{W}      ║
║  {M}Mass Exploit + Café Mgmt + Boot Control{W}                     ║
║  {R}⚠  Authorized testing only — Chỉ dùng cho pentest hợp pháp{W} ║
╚══════════════════════════════════════════════════════════════╝
"""

TARGET_APPS = """
{W}┌─── {Y}Target Applications{W} ────────────────────────────────────────┐
│  {C}[01]{W} SuperPC        {DIM}Diskless boot / disk protection{W}         │
│  {C}[02]{W} NBMS/BarRemote {DIM}Café management (Mai Hoàng/JSTC){W}       │
│  {C}[03]{W} FNetClient/VNC {DIM}Remote access (UltraVNC/TightVNC){W}      │
│  {C}[04]{W} GCP Menu       {DIM}Electron game launcher (DLL target){W}    │
│  {C}[05]{W} iKuai Router   {DIM}Network gateway / DHCP{W}                 │
│  {C}[06]{W} Windows SMB    {DIM}File sharing / relay attack surface{W}    │
│  {C}[07]{W} vDisk Protocol {DIM}Proprietary virtual disk (9980/9981){W}   │
│  {C}[08]{W} PXE/DHCP       {DIM}Network boot services{W}                  │
│  {C}[09]{W} Windows WMI    {DIM}Management + persistence vector{W}        │
│  {C}[10]{W} Gaming Apps    {DIM}Vanguard, Steam (DLL sideload){W}         │
└───────────────────────────────────────────────────────────────┘
"""


def _c(text):
    """Replace color placeholders with colorama codes."""
    return text.format(
        R=Fore.RED,
        G=Fore.GREEN,
        Y=Fore.YELLOW,
        B=Fore.BLUE,
        M=Fore.MAGENTA,
        C=Fore.CYAN,
        W=Fore.WHITE,
        DIM=Style.DIM,
        BRIGHT=Style.BRIGHT,
        X=Style.RESET_ALL
    )


def show_banner():
    os.system("cls" if os.name == "nt" else "clear")
    print(_c(KAZOP_BANNER))
    print(_c(SUBTITLE))


def show_targets():
    print(_c(TARGET_APPS))


def show_main_menu():
    menu = """
{W}┌─── {R}★ {Y}ATTACK PHASES{W} ─────────────────────────────────────────────┐
│                                                               │
│  {G}[1]{W} RECON             {DIM}Network discovery & port scanning{W}     │
│  {G}[2]{W} VULN ASSESS       {DIM}Vulnerability scanning & checks{W}      │
│  {G}[3]{W} EXPLOIT           {DIM}Active exploitation flows{W}             │
│  {G}[4]{W} POST-EXPLOIT      {DIM}Persistence & lateral movement{W}       │
│  {G}[5]{W} AUDIT             {DIM}Security audit & miner detection{W}     │
│  {R}[6]{W} MASS EXPLOIT      {DIM}Khai thac TOAN BO may trong mang{W}    │
│  {R}[7]{W} BOOT MANAGER      {DIM}Quan ly boot, inject script{W}          │
│  {R}[8]{W} POST-INTRUSION    {DIM}SQL dump, creds, lateral move{W}        │
│  {R}[9]{W} CAFE MANAGER      {DIM}Quan ly thoi gian, khach hang{W}        │
│  {Y}[0]{W} FULL AUTO         {DIM}Run ALL 51 flows automatically{W}       │
│                                                               │
│  {C}[T]{W} Set Target        {DIM}Configure target IP/range{W}            │
│  {C}[A]{W} Target Apps       {DIM}Show 10 target applications{W}          │
│  {C}[S]{W} Settings          {DIM}Tool configuration{W}                   │
│  {C}[H]{W} Help              {DIM}Usage guide & documentation{W}          │
│  {C}[Q]{W} Quit              {DIM}Exit Kazop{W}                           │
│                                                               │
│  {DIM}Quick: intrude | mass | console | cafe | tools{W}            │
│                                                               │
└───────────────────────────────────────────────────────────────┘
"""
    print(_c(menu))


def show_recon_menu():
    menu = """
{W}┌─── {G}PHASE 1: RECONNAISSANCE{W} ─────────────────────────────────────┐
│                                                               │
│  {C}[F01]{W}  Network Discovery       {DIM}ARP/ICMP host scan (-sn){W}    │
│  {C}[F02]{W}  Quick Port Scan         {DIM}Top 1000 ports (-sV){W}        │
│  {C}[F03]{W}  Full Port Scan          {DIM}All 65535 ports (-p-){W}       │
│  {C}[F04]{W}  OS Fingerprinting       {DIM}OS detection (-O --osscan){W}  │
│  {C}[F05]{W}  Banner Grabbing         {DIM}Service banners (--script){W}  │
│                                                               │
│  {Y}[A]{W}  Run ALL Recon    {R}[B]{W}  Back    {R}[Q]{W}  Quit                │
└───────────────────────────────────────────────────────────────┘
"""
    print(_c(menu))


def show_vuln_menu():
    menu = """
{W}┌─── {Y}PHASE 2: VULNERABILITY ASSESSMENT{W} ─────────────────────────┐
│                                                               │
│  {C}[F06]{W}  SMB Audit               {DIM}Signing, shares, MS17-010{W}   │
│  {C}[F07]{W}  VNC Discovery           {DIM}Find VNC + extract config{W}   │
│  {C}[F08]{W}  Router Admin Scan       {DIM}iKuai admin panels (80/443){W} │
│  {C}[F09]{W}  vDisk Protocol Audit    {DIM}Port 9980/9981 analysis{W}     │
│  {C}[F10]{W}  iSCSI Discovery         {DIM}Port 3260 target scan{W}       │
│  {C}[F11]{W}  PXE/DHCP Audit          {DIM}Boot service security{W}       │
│  {C}[F12]{W}  Weak Credential Scan    {DIM}Default passwords check{W}     │
│                                                               │
│  {Y}[A]{W}  Run ALL Vuln    {R}[B]{W}  Back    {R}[Q]{W}  Quit                │
└───────────────────────────────────────────────────────────────┘
"""
    print(_c(menu))


def show_exploit_menu():
    menu = """
{W}┌─── {R}PHASE 3: EXPLOITATION{W} ─────────────────────────────────────┐
│                                                               │
│  {C}[F13]{W}  VNC Password Decrypt    {DIM}UltraVNC DES decryption{W}     │
│  {C}[F14]{W}  VNC Brute Force         {DIM}Password brute force{W}        │
│  {C}[F15]{W}  SMB Relay Setup         {DIM}NTLM relay attack config{W}    │
│  {C}[F16]{W}  EternalBlue Check       {DIM}MS17-010 exploit check{W}      │
│  {C}[F17]{W}  Router Default Creds    {DIM}iKuai default logins{W}        │
│  {C}[F18]{W}  iSCSI Unauth Access     {DIM}Connect without CHAP{W}        │
│                                                               │
│  {Y}[A]{W}  Run ALL Exploit  {R}[B]{W}  Back    {R}[Q]{W}  Quit               │
└───────────────────────────────────────────────────────────────┘
"""
    print(_c(menu))


def show_post_menu():
    menu = """
{W}┌─── {M}PHASE 4: POST-EXPLOITATION{W} ──────────────────────────────┐
│                                                               │
│  {C}[F19]{W}  Master Image Perms      {DIM}Writable boot file audit{W}    │
│  {C}[F20]{W}  DLL Sideload Discovery  {DIM}Hijackable DLL search{W}       │
│  {C}[F21]{W}  Startup Chain Check     {DIM}start_config.ini inject{W}     │
│  {C}[F22]{W}  WMI Persistence Scan    {DIM}Event subscription check{W}    │
│  {C}[F23]{W}  Scheduled Task Audit    {DIM}Suspicious tasks scan{W}       │
│  {C}[F24]{W}  Service Anomaly Detect  {DIM}Unsigned/rogue services{W}     │
│  {C}[F25]{W}  Registry Autorun Audit  {DIM}All autorun locations{W}       │
│                                                               │
│  {Y}[A]{W}  Run ALL Post     {R}[B]{W}  Back    {R}[Q]{W}  Quit               │
└───────────────────────────────────────────────────────────────┘
"""
    print(_c(menu))


def show_audit_menu():
    menu = """
{W}┌─── {C}PHASE 5: SECURITY AUDIT{W} ──────────────────────────────────┐
│                                                               │
│  {C}[F26]{W}  Crypto Miner Detect     {DIM}Mining process/file scan{W}    │
│  {C}[F27]{W}  Defense Posture Check   {DIM}AV/FW/UAC/AMSI status{W}      │
│  {C}[F28]{W}  Rogue Account Detect    {DIM}Hidden admin accounts{W}       │
│  {C}[F29]{W}  PowerShell Security     {DIM}Logging/policy audit{W}        │
│  {C}[F30]{W}  Generate Full Report    {DIM}HTML/MD pentest report{W}      │
│                                                               │
│  {Y}[A]{W}  Run ALL Audit    {R}[B]{W}  Back    {R}[Q]{W}  Quit               │
└───────────────────────────────────────────────────────────────┘
"""
    print(_c(menu))


def status(msg, level="info"):
    """Print a status message with appropriate color."""
    icons = {
        "info":    f"{Fore.CYAN}[*]{Style.RESET_ALL}",
        "ok":      f"{Fore.GREEN}[+]{Style.RESET_ALL}",
        "warn":    f"{Fore.YELLOW}[!]{Style.RESET_ALL}",
        "error":   f"{Fore.RED}[-]{Style.RESET_ALL}",
        "vuln":    f"{Fore.RED}[VULN]{Style.RESET_ALL}",
        "critical":f"{Fore.RED}{Style.BRIGHT}[CRITICAL]{Style.RESET_ALL}",
        "run":     f"{Fore.BLUE}[>]{Style.RESET_ALL}",
        "result":  f"{Fore.GREEN}[✓]{Style.RESET_ALL}",
    }
    icon = icons.get(level, icons["info"])
    print(f"  {icon} {msg}")


def header(text):
    """Print a section header."""
    line = "═" * 60
    print(f"\n  {Fore.CYAN}{line}{Style.RESET_ALL}")
    print(f"  {Fore.YELLOW}{Style.BRIGHT}  {text}{Style.RESET_ALL}")
    print(f"  {Fore.CYAN}{line}{Style.RESET_ALL}\n")


def subheader(text):
    """Print a subsection header."""
    print(f"\n  {Fore.GREEN}── {text} ──{Style.RESET_ALL}\n")


def table_row(key, value, color=None):
    """Print a key-value table row."""
    c = color or Fore.WHITE
    print(f"  {Fore.CYAN}│{Style.RESET_ALL} {key:<28} {c}{value}{Style.RESET_ALL}")


def separator():
    print(f"  {Fore.CYAN}{'─' * 60}{Style.RESET_ALL}")


def prompt(text="kazop"):
    """Show input prompt."""
    try:
        return input(f"\n  {Fore.RED}kazop{Fore.WHITE}>{Fore.YELLOW} ").strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return "q"
    finally:
        print(Style.RESET_ALL, end="")


def confirm(msg):
    """Ask yes/no confirmation."""
    try:
        ans = input(f"  {Fore.YELLOW}[?]{Style.RESET_ALL} {msg} [Y/n]: ").strip().lower()
        return ans in ("", "y", "yes")
    except (EOFError, KeyboardInterrupt):
        return False


def show_progress(current, total, label=""):
    """Simple progress bar."""
    pct = int(current / total * 100) if total else 0
    filled = int(pct / 2)
    bar = f"{'█' * filled}{'░' * (50 - filled)}"
    print(f"\r  {Fore.CYAN}[{bar}] {pct}% {label}{Style.RESET_ALL}", end="", flush=True)
    if current >= total:
        print()
