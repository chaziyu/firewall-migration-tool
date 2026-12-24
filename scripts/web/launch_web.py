"""Windows loopback development launcher."""

from __future__ import annotations

import argparse
import socket
import secrets
import sys
import threading


def check_bind(host: str, port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            sock.bind((host, port))
        except OSError as exc:
            raise ValueError(f"Cannot bind {host}:{port}: {exc}") from exc


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", nargs="?", default="local", choices=("local",))
    parser.parse_args()
    import click
    from fwmigrate.main import cli
    from fwmigrate.web_support.local_server import open_when_ready

    stop = threading.Event()
    try:
        host, port = "127.0.0.1", 5000
        check_bind(host, port)
        token = secrets.token_urlsafe(32)
        url = f"http://{host}:{port}/"
        threading.Thread(target=open_when_ready, args=(url, stop),
                         kwargs={"browser_url": url + "#fw-local-ai=" + token}, daemon=True).start()
        cli.main(args=["serve", "--host", host, "--port", str(port)],
                 standalone_mode=False, obj={"local_ai_token": token})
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
