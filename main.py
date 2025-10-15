#!/usr/bin/env python3
"""
NetSentry - Multithreaded Network Scanner
Author: Mohamed Solaiman

A network reconnaissance tool for identifying live hosts and open ports.
Built as part of my Google Cybersecurity Professional Certificate coursework.

DISCLAIMER: This tool is intended for authorized security auditing and
educational purposes only. Unauthorized scanning of networks you do not own
or have explicit permission to test is illegal. Always obtain proper
authorization before scanning any network.
"""

from datetime import datetime
import argparse
import socket
import re
import json
import concurrent.futures
from queue import Queue
import scapy.all as scapy
from termcolor import colored


# Global list to collect scan results for JSON export
scan_results = {
    "tool": "NetSentry",
    "author": "Mohamed Solaiman",
    "scan_timestamp": None,
    "target": None,
    "arp_hosts": [],
    "open_ports": [],
}


def parse_cli_args():
    """Parse and return command-line arguments for NetSentry."""
    parser = argparse.ArgumentParser(
        prog="netsentry",
        description="NetSentry - Multithreaded Network Scanner by Mohamed Solaiman"
    )
    parser.add_argument("target", help="Target URL or IP address to scan")
    parser.add_argument(
        "-arp",
        dest="arp",
        help="Perform ARP ping scan on the target subnet",
        required=False,
        action="store_true",
    )
    parser.add_argument(
        "-pT",
        dest="tcpPortScan",
        help="Run a TCP port scan against the target",
        required=False,
        action="store_true",
    )
    parser.add_argument(
        "-pU",
        dest="udpPortScan",
        help="Run a UDP port scan against the target",
        required=False,
        action="store_true",
    )
    parser.add_argument(
        "-p",
        "--ports",
        dest="ports",
        help="Port range to scan (default: 1-65535)",
        required=False,
        action="store",
        default="1-65535",
    )
    parser.add_argument(
        "-t",
        "--threads",
        dest="threads",
        help="Number of concurrent threads (default: 100)",
        required=False,
        action="store",
        default=100,
        type=int,
    )
    parser.add_argument(
        "--export",
        dest="export_file",
        help="Export scan results to a JSON file (e.g., --export results.json)",
        required=False,
        action="store",
        default=None,
    )
    return parser.parse_args()


def perform_arp_sweep(ip_range):
    """Send ARP requests to discover live hosts on a subnet.

    Args:
        ip_range: CIDR notation IP range (e.g., 192.168.1.0/24)
    """
    if not re.match(r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]*$", ip_range):
        print(colored("[-] Invalid IP range for ARP sweep. Use CIDR notation (e.g., 192.168.1.0/24)", 'red', attrs=['bold']))
        exit(1)

    try:
        arp_probe = scapy.ARP(pdst=ip_range)
        broadcast_frame = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
        arp_packet = broadcast_frame / arp_probe
        live_hosts = scapy.srp(arp_packet, timeout=3, verbose=False)[0]

        for _, response in live_hosts:
            host_info = {"ip": response.psrc, "mac": response.hwsrc}
            scan_results["arp_hosts"].append(host_info)
            print(f"[+]\t{response.psrc}\t{response.hwsrc}")
    except Exception as err:
        print(colored(f"[-] ARP sweep failed: {err}", 'red', attrs=['dark']))


def probe_port(port_num, host_addr, scan_mode):
    """Attempt to connect to a single port on the target host.

    Args:
        port_num: The port number to probe
        host_addr: The target host IP or hostname
        scan_mode: 'T' for TCP or 'U' for UDP
    """
    try:
        if scan_mode == "T":
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            sock.connect((host_addr, port_num))
            sock.close()
            port_entry = {"port": port_num, "protocol": "TCP", "state": "open"}
            scan_results["open_ports"].append(port_entry)
            print(f"[*]\t{port_num}\tOpen")
        elif scan_mode == "U":
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(1)
            sock.connect((host_addr, port_num))
            port_entry = {"port": port_num, "protocol": "UDP", "state": "open"}
            scan_results["open_ports"].append(port_entry)
            print(f"[*]\t{port_num}\tOpen")
            sock.close()
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user (Ctrl+C)")
        exit(1)
    except:
        pass


def worker_thread(host_addr, scan_mode, port_queue):
    """Worker function that pulls ports from the queue and probes them.

    Args:
        host_addr: Target host to scan
        scan_mode: 'T' for TCP or 'U' for UDP
        port_queue: Thread-safe queue of port numbers
    """
    while True:
        try:
            port = port_queue.get_nowait()
            probe_port(port, host_addr, scan_mode)
            port_queue.task_done()
        except queue.Empty:
            break


def export_results(filepath):
    """Write the accumulated scan results to a JSON file.

    Args:
        filepath: Output file path for the JSON export
    """
    try:
        with open(filepath, 'w') as json_file:
            json.dump(scan_results, json_file, indent=4)
        print(colored(f"\n[+] Scan results exported to: {filepath}", 'green', attrs=['bold']))
    except Exception as err:
        print(colored(f"\n[-] Failed to export results: {err}", 'red', attrs=['bold']))


def run_netsentry():
    """Main entry point for NetSentry scanner."""
    args = parse_cli_args()
    host_addr = args.target
    start_port, end_port = map(int, args.ports.split("-"))
    scan_mode = ""
    port_queue = Queue()

    scan_results["scan_timestamp"] = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    scan_results["target"] = host_addr

    print(colored("=" * 65, 'cyan', attrs=['dark']))
    print(colored(
        f"\tNetSentry Scanner - Scan initiated at {datetime.now().strftime('%d/%m/%Y %H:%M:%S')}",
        'cyan', attrs=['dark']))
    print(colored("=" * 65, 'cyan', attrs=['dark']))

    if args.arp:
        print(colored("-" * 50, 'light_red'))
        print(colored("\tARP Ping Sweep Results", 'light_red'))
        print(colored("-" * 50, 'light_red'))
        print(colored("=" * 30, 'black'))
        print(colored("\tHost IP\tMAC Address", 'black', attrs=['bold']))
        print(colored("=" * 30, 'black'))
        perform_arp_sweep(host_addr)

    if args.tcpPortScan or args.udpPortScan:
        print(colored("-" * 50, 'light_red'))
        if args.tcpPortScan:
            print(colored("\tTCP Port Scan Results", 'light_red'))
            scan_mode = "T"
        elif args.udpPortScan:
            print(colored("\tUDP Port Scan Results", 'light_red'))
            scan_mode = "U"
        print(colored("-" * 50, 'light_red'))
        print()
        print(colored("=" * 30, 'dark_grey'))
        print(colored("\tPort\tState", 'dark_grey', attrs=['bold']))
        print(colored("=" * 30, 'dark_grey'))

        for port in range(start_port, end_port + 1):
            port_queue.put(port)
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.threads) as executor:
            for _ in range(args.threads):
                executor.submit(worker_thread, host_addr, scan_mode, port_queue)
        port_queue.join()

    # Export results to JSON if --export flag is provided
    if args.export_file:
        export_results(args.export_file)

    print(colored("\n[*] NetSentry scan complete.", 'cyan', attrs=['bold']))


if __name__ == "__main__":
    run_netsentry()
