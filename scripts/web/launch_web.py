"""Thin Windows web launcher; keep server policy in the existing CLI."""

from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser


def eligible_lan_addresses() -> list[dict[str, str]]:
    # One PowerShell invocation; no temporary files or shell interpolation of input.
    command = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$exclude = 'Virtual|Hyper-V|VMware|VirtualBox|vEthernet|WSL|TAP|TUN|WireGuard|OpenVPN|AnyConnect|GlobalProtect|Fortinet|VPN|Bluetooth|Docker|Loopback'
$rows = @(foreach ($a in (Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -eq 'Up' -and -not $_.Virtual -and $_.InterfaceDescription -notmatch $exclude -and $_.Name -notmatch $exclude })) {
    foreach ($ip in (Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
        [PSCustomObject]@{ ip = $ip.IPAddress; name = $a.Name }
    }
})
ConvertTo-Json -InputObject $rows -Compress
"""
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", command],
            capture_output=True, text=True, encoding="utf-8", check=True,
        )
        rows = json.loads(result.stdout)
        if not isinstance(rows, list):
            return []
    except (OSError, subprocess.CalledProcessError, ValueError):
        return []
    from fwmigrate.web_support.lan_server import validate_lan_host

    import click

    eligible = []
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("ip"), str) or not isinstance(row.get("name"), str):
            continue
        try:
            validate_lan_host(row["ip"])
        except (click.ClickException, KeyError):
            continue
        eligible.append(row)
    return eligible


def choose_lan() -> tuple[str, str, int, str]:
    from fwmigrate.web_support.lan_server import validate_lan_host

    rows = eligible_lan_addresses()
    if len(rows) == 1:
        host, name = rows[0]["ip"], rows[0]["name"]
        print(f"Detected LAN interface: {name} ({host})")
    elif rows:
        print("Available LAN interfaces:")
        for index, row in enumerate(rows, 1):
            print(f"  [{index}] {row['name']} ({row['ip']})")
        choice = int(input(f"Select interface [1-{len(rows)}, default 1]: ").strip() or "1")
        if not 1 <= choice <= len(rows):
            raise ValueError("Invalid interface selection.")
        host, name = rows[choice - 1]["ip"], rows[choice - 1]["name"]
    else:
        host = input("Enter the private LAN IPv4 address to bind: ").strip()
        name = host
    validate_lan_host(host)
    port = int(input("Port [5000]: ").strip() or "5000")
    if not 1 <= port <= 65535:
        raise ValueError("Port must be between 1 and 65535.")
    dns = input("Optional internal DNS hostname (Enter to skip): ").strip()
    return host, name, port, dns


def check_bind(host: str, port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            sock.bind((host, port))
        except OSError as exc:
            raise ValueError(f"Cannot bind {host}:{port}: {exc}") from exc


def open_when_ready(url: str, stop: threading.Event) -> None:
    deadline = time.monotonic() + 30
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    while not stop.is_set() and time.monotonic() < deadline:
        try:
            with opener.open(url + "api/capabilities", timeout=1) as response:
                if response.status == 200 and not stop.is_set():
                    webbrowser.open(url)
                    return
        except OSError:
            pass
        stop.wait(0.2)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("local", "lan"))
    mode = parser.parse_args().mode
    import click
    from fwmigrate.main import cli

    stop = threading.Event()
    try:
        if mode == "local":
            host, port = "127.0.0.1", 5000
            check_bind(host, port)
            args = ["serve", "--host", host, "--port", str(port)]
            threading.Thread(target=open_when_ready, args=(f"http://{host}:{port}/", stop), daemon=True).start()
        else:
            print("LAB ONLY: LAN hosting has no authentication or transport encryption.")
            print("Use synthetic data on an isolated network. No internet exposure.")
            host, name, port, dns = choose_lan()
            check_bind(host, port)
            args = ["serve", "--lan", "--host", host, "--port", str(port), "--threads", "4", "--interface-name", name]
            if dns:
                args.extend(["--dns-hostname", dns])
        cli.main(args=args, standalone_mode=False)
        return 0
    except click.ClickException as exc:
        exc.show()
        return exc.exit_code
    except (ValueError, OSError, EOFError) as exc:
        print(f"Startup failed: {exc}", file=sys.stderr)
        return 1
    except (KeyboardInterrupt, click.Abort):
        return 0
    finally:
        stop.set()


if __name__ == "__main__":
    raise SystemExit(main())
