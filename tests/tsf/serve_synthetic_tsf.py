"""Serve the built app on loopback for the synthetic TSF browser workflow."""

import argparse
from pathlib import Path
import sys
import threading

from werkzeug.serving import WSGIRequestHandler, make_server

from fwmigrate.web import create_app
from tests.support.analysis import make_zip_bytes


class QuietHandler(WSGIRequestHandler):
    def log_request(self, *args, **kwargs):
        pass


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    root = parser.parse_args().root.resolve()
    root.mkdir(parents=True, exist_ok=True)
    config = (
        '<config><devices><entry name="localhost.localdomain"><vsys><entry name="vsys1">'
        '<address><entry name="server"><ip-netmask>{address}</ip-netmask></entry></address>'
        '</entry></vsys></entry></devices></config>'
    )
    widths = (44, 40, 7, 11, 6, 19, 12)
    rows = (
        ("destination", "nexthop", "metric", "flags", "age", "interface", "next-AS"),
        ("192.0.2.0/24", "192.0.2.1", "10", "A S", "", "ethernet1/1", ""),
    )
    table = "\n".join("".join(str(value).ljust(width) for value, width in zip(row, widths)).rstrip() for row in rows)
    files = {
        "running-config.xml": config.format(address="192.0.2.1").encode(),
        "mergesp.xml": b"<config/>",
        "show_system_info.txt": b"hostname: synthetic-fw\nmodel: PA-TEST\nserial: 1234567890\n",
        "techsupport.txt": ("> show routing route\nVIRTUAL ROUTER: blue (id 1)\n" + table + "\n").encode(),
        "show_log_system.txt": b"2026-12-04 12:00:00 connection timed out\npassword=synthetic-password\n",
    }
    (root / "synthetic-tsf.zip").write_bytes(make_zip_bytes(files))
    files["running-config.xml"] = config.format(address="192.0.2.2").encode()
    (root / "synthetic-comparison.zip").write_bytes(make_zip_bytes(files))
    app = create_app({"WEB_MODE": "local", "TSF_SESSIONS_DIR": str(root / "sessions")})
    server = make_server("127.0.0.1", 0, app, threaded=True, request_handler=QuietHandler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    print(server.server_port, flush=True)
    try:
        sys.stdin.readline()
    finally:
        server.shutdown()
        worker.join()
        server.server_close()


if __name__ == "__main__":
    main()
