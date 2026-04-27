# AutoRecon Professional

> **Automated Network Reconnaissance, Scanning & Information Gathering Tool**  
> *Version 3.0 – For authorized security assessments only*

![Bash](https://img.shields.io/badge/shell-bash-green?logo=gnu-bash)
![License](https://img.shields.io/badge/license-MIT-blue)
![Version](https://img.shields.io/badge/version-3.0-red)

---

## 📖 Description

**AutoRecon Professional** is a powerful, multi‑threaded Bash script that automates the entire network reconnaissance process. It combines techniques from ARP scanning, ICMP sweeps, port scanning, service detection, OS fingerprinting, and even post‑exploitation script generation – all in one tool.

Designed for penetration testers, security analysts, and system administrators, this tool helps you quickly discover live hosts, identify open ports, grab service banners, detect web servers (HTTP/HTTPS) with titles and server headers, check for common vulnerabilities (old Apache/IIS, anonymous FTP, outdated SSH), and generate professional HTML/CSV reports.

> ⚠️ **IMPORTANT – LEGAL & ETHICAL USE ONLY**  
> This tool is intended **exclusively** for:
> - Penetration testing on systems you **own** or have **written permission** to test.
> - Security assessments within a legal engagement (e.g., your own lab, authorised corporate network).
> - Educational purposes in a controlled environment.  
> **Unauthorised use** against any system without explicit consent is **illegal** and may violate laws such as the Computer Fraud and Abuse Act (CFAA) or similar regulations in your country. The author assumes **no liability** for misuse. **You have been warned.**

---

## ✨ Features

| Feature | Description |
|---------|-------------|
| **Network Discovery** | ARP scan + ICMP ping sweep (multi‑threaded) |
| **OS Fingerprinting** | TTL‑based detection (Linux/Windows/Solaris/Cisco) |
| **Port Scanning** | Multi‑threaded TCP connect scan on a configurable port list (default: 22 common ports) |
| **Service Recognition** | Maps ports to service names (SSH, HTTP, SMB, MySQL, etc.) |
| **Web Inspection** | Grabs HTTP/HTTPS titles, server headers, SSL certificate info |
| **Vulnerability Hints** | Flags old Apache/2.2, IIS/6, outdated SSH, anonymous FTP |
| **Service‑Specific Checks** | SMB share enumeration (`smbclient`, `enum4linux`), FTP anonymous login, SSH banner grabbing |
| **Post‑Exploitation Helper** | Generates a standalone script (`post_exploit.sh`) to collect system info, passwords, configs, and history on compromised Linux hosts |
| **Report Generation** | CSV + professional interactive HTML report with statistics |
| **Parallel Execution** | Up to 255 threads for ping sweeps and port scans |
| **Logging** | Detailed `main.log` and `errors.log` |
| **Command‑Line Options** | Network range, ports, threads, timeout, verbose mode, help |

---

## 📋 Requirements

- **Operating System**: Linux (Debian/Ubuntu/Kali/Parrot recommended). Some functions require `sudo` for ARP scan.
- **Dependencies** (install if missing):

```bash
# Essential (usually pre‑installed)
bash, ping, timeout, seq, xargs, curl, grep, sed, awk, tr, arp

# Optional (for enhanced features)
arp-scan          # Better ARP discovery
smbclient         # SMB share listing
enum4linux        # Detailed SMB enumeration
openssl           # SSL certificate inspection
sshpass           # Automated SSH execution (post‑exploit)
```

**Install all optional dependencies (Kali/Parrot/Debian):**

```bash
sudo apt update && sudo apt install -y arp-scan smbclient enum4linux openssl sshpass
```

---

## 🚀 Installation

```bash
git clone https://github.com/AlirezaRahi/AutoRecon-Pro.git
cd AutoRecon-Pro
chmod +x autorecon_pro.sh
```

> *Rename the script to `autorecon_pro.sh` if you named the repository differently.*

---

## 🛠️ Usage

### Basic Example

```bash
sudo ./autorecon_pro.sh
```

The script will ask for a network range (e.g., `192.168.1`). It then:
1. Discovers live hosts.
2. Scans open ports.
3. Performs OS detection & service checks.
4. Generates reports in `autorecon_YYYYMMDD_HHMMSS/`.

### Command‑Line Options

```bash
./autorecon_pro.sh [options]
```

| Option | Description | Default |
|--------|-------------|---------|
| `-n, --network NETWORK` | Target network (e.g., `10.0.0`) | `192.168.1` |
| `-p, --ports PORTS` | Comma‑separated ports to scan | `21,22,23,25,53,80,110,111,135,139,143,443,445,993,995,1723,3306,3389,5900,8080,8443` |
| `-t, --threads N` | Number of parallel threads | `50` |
| `--timeout N` | Timeout in seconds per connection | `2` |
| `-v, --verbose` | Show more runtime details | `false` |
| `-h, --help` | Display help message | – |

**Examples:**

```bash
# Scan network 10.0.0/24 with more threads
sudo ./autorecon_pro.sh -n 10.0.0 -t 100

# Scan only web ports
sudo ./autorecon_pro.sh -p 80,443,8080,8443 -n 172.16.5

# Increase timeout for slow networks
sudo ./autorecon_pro.sh --timeout 5 -v
```

> **Note:** `sudo` is required for ARP scanning (`arp-scan` or raw access to ARP cache). The rest works without root, but some features (like low‑level TCP connect) may benefit from root privileges.

---

## 📁 Output Structure

```
autorecon_YYYYMMDD_HHMMSS/
├── logs/
│   ├── main.log          # All INFO/WARN/ERROR messages
│   └── errors.log        # Captured error traces
├── results/
│   ├── final_report.csv  # Machine‑readable report
│   └── final_report.html # Interactive HTML report
├── scans/
│   ├── live_hosts.txt    # Responding IPs
│   ├── arp_scan.txt      # ARP discovery results
│   ├── <IP>_ports.txt    # Open ports per host
│   ├── <IP>_http.txt     # HTTP headers + title
│   ├── <IP>_https.txt    # SSL certificate info
│   ├── <IP>_smb.txt      # SMB enumeration
│   ├── <IP>_ftp.txt      # FTP anonymous test
│   └── <IP>_ssh.txt      # SSH banner
└── exploits/
    └── post_exploit.sh    # Post‑exploitation data collector
```

---

## 📊 Sample Report

The HTML report includes:

- **Summary boxes**: total live hosts, open ports, Linux/Windows count.
- **Table** with columns: IP, OS fingerprint, open ports (per line), HTTP title, web server version, vulnerability notes.
- **Responsive design** with search & hover effects.

---

## ⚠️ Legal Disclaimer

**Read carefully before using.**

- This software is provided **“AS IS”** without warranty of any kind.
- You **must** obtain written authorisation from the owner of any system you scan.
- Scanning networks or systems without permission may be considered **illegal activity** under laws such as:
  - **USA**: Computer Fraud and Abuse Act (CFAA)
  - **EU**: Directive 2013/40/EU on attacks against information systems
  - **UK**: Computer Misuse Act 1990
  - **Other countries**: similar cybercrime statutes
- The author (**Alireza Rahi**) does **not** condone malicious use. Any illegal actions taken using this tool are the **sole responsibility** of the user.
- If you cannot accept these terms, **do not download or use this tool**.

> 🛡️ **Use responsibly. Test only your own lab or explicitly authorised targets.**

---

## 🧪 Post‑Exploitation Script

After the scan, the script offers to run `post_exploit.sh` on discovered Linux hosts. This script (located in `exploits/`) gathers:

- System info (`uname -a`, `/etc/os-release`)
- Password files (`/etc/passwd`, `/etc/shadow` – if readable)
- Logged‑in users (`w`, `last`)
- Network configuration (`ip addr`, `netstat -tuln`)
- Running processes (`ps aux`)
- Sensitive config files (first 20 `.conf` files)
- Command history from `/home/*/.bash_history`
- Cron jobs

All data is compressed into `/tmp/.sys-<PID>/info.tar.gz`. You can modify the script to upload the archive to your C2 server (commented `curl` line).

> **Do not use on any system without explicit permission.**

---

## 🐞 Troubleshooting

| Problem | Possible Solution |
|---------|------------------|
| `arp-scan: command not found` | Install `arp-scan` or ignore (script falls back to ARP cache) |
| `ping: permission denied` | Run with `sudo` or set `cap_net_raw` |
| `No live hosts found` | Check your network range and firewall settings |
| `enum4linux` not showing shares | Install `enum4linux` via `sudo apt install enum4linux` |
| HTML report missing statistics | Ensure `final_report.csv` has data (check logs) |

---

## 📜 License

This project is licensed under the **MIT License** – see the [LICENSE](LICENSE) file for details.

---

## 📞 Contact

**Alireza Rahi**
- 📧 Email: [alireza.rahi@outlook.com](mailto:alireza.rahi@outlook.com)
- 💼 LinkedIn: [Alireza Rahi](https://www.linkedin.com/in/alireza-rahi-6938b4154/)
- 💻 GitHub: [AlirezaRahi](https://github.com/AlirezaRahi)
- 🎓 ORCID: [0009-0001-3466-170X](https://orcid.org/0009-0001-3466-170X)

Feel free to open an issue or pull request for improvements, but **only** for educational or defensive enhancements.

---

**Happy (authorised) hacking!** 🔐