# NetSentry 🔭

**A multithreaded network scanner for security auditing and learning.**

> **Author:** Mohamed Solaiman  
> **Built during:** Google Cybersecurity Professional Certificate (Oct–Nov 2025)

---

## ⚠️ Ethical Use Disclaimer

NetSentry is designed **strictly for authorized security auditing, educational purposes, and network reconnaissance on systems you own or have explicit written permission to test.** Unauthorized scanning of networks, systems, or devices without consent is **illegal** and may violate local, state, national, and international laws. The author assumes **no liability** for misuse of this tool. By using NetSentry, you agree to comply with all applicable laws and regulations.

---

## Overview

NetSentry is a command-line network scanner that helps identify live hosts and open ports on a target network. It supports ARP ping sweeps, TCP port scanning, and UDP port scanning with configurable multithreading for speed. Results can be exported to JSON for further analysis or reporting.

Built as part of my Google Cybersecurity Professional Certificate coursework, this tool demonstrates fundamental network reconnaissance techniques including ARP discovery, TCP/UDP socket probing, and concurrent scanning patterns.

## Features

- **ARP Ping Sweep** 🌐 — Discover live hosts and their MAC addresses on a local subnet
- **TCP Port Scan** 🔌 — Identify open TCP ports using multithreaded connection probing
- **UDP Port Scan** 📡 — Identify open UDP ports on a target host
- **Custom Port Range** 🎯 — Scan specific port ranges instead of the full spectrum
- **Configurable Threads** ⚡ — Adjust the number of concurrent threads for scan speed
- **JSON Export** 💾 — Save scan results to a structured JSON file with `--export`

## Requirements

- Python 3.8+
- [Scapy](https://scapy.readthedocs.io/) — for ARP scanning
- [termcolor](https://pypi.org/project/termcolor/) — for colored terminal output

```bash
pip install scapy termcolor
```

## Installation

```bash
git clone https://github.com/mohamedsolaiman/netsentry.git
cd netsentry
```

## Usage

```
python3 main.py <target> [options]
```

### Command-Line Arguments

| Argument | Description |
|---|---|
| `target` | Target IP address or subnet (required) |
| `-arp` | Perform ARP ping sweep |
| `-pT` | Perform TCP port scan |
| `-pU` | Perform UDP port scan |
| `-p`, `--ports` | Port range to scan (default: `1-65535`) |
| `-t`, `--threads` | Number of threads (default: `100`) |
| `--export` | Export results to a JSON file |

### Examples

**1. ARP ping sweep on a subnet:**
```bash
python3 main.py 192.168.1.0/24 -arp
```

**2. TCP port scan with custom range and 50 threads:**
```bash
python3 main.py 192.168.1.100 -pT -p 1-1000 -t 50
```

**3. UDP port scan and export results:**
```bash
python3 main.py 10.0.0.1 -pU --export scan_results.json
```

**4. Full scan with JSON export:**
```bash
python3 main.py 192.168.1.0/24 -arp -pT -p 1-1024 -t 200 --export full_scan.json
```

## JSON Export Format

When using `--export`, the output JSON file contains:

```json
{
    "tool": "NetSentry",
    "author": "Mohamed Solaiman",
    "scan_timestamp": "2025-10-30 14:22:01",
    "target": "192.168.1.100",
    "arp_hosts": [
        {"ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:ff"}
    ],
    "open_ports": [
        {"port": 80, "protocol": "TCP", "state": "open"},
        {"port": 443, "protocol": "TCP", "state": "open"}
    ]
}
```

## Project Structure

- `main.py` — Core scanner logic, CLI argument parsing, and all scan modes

## License

MIT License — Copyright (c) 2025 Mohamed Solaiman
