"""Sample only the isolated TSF WebView2 host and its owned processes."""

import json
import sys
import time

import psutil


def main():
    pid, profile = int(sys.argv[1]), sys.argv[2].lower()
    seen = {}
    peak = 0
    while psutil.pid_exists(pid):
        processes = {}
        try:
            root = psutil.Process(pid)
            processes = {p.pid: p for p in [root, *root.children(recursive=True)]}
        except psutil.Error:
            pass
        for proc in psutil.process_iter(["name", "cmdline"]):
            try:
                if (proc.info["name"] or "").lower() == "msedgewebview2.exe" and any(
                    profile in arg.lower() for arg in proc.info["cmdline"] or []
                ):
                    processes[proc.pid] = proc
            except psutil.Error:
                pass
        total = 0
        for proc in processes.values():
            try:
                seen[proc.pid] = proc.create_time()
                total += proc.memory_info().rss
            except psutil.Error:
                pass
        peak = max(peak, total)
        time.sleep(0.2)
    remaining = []
    for _ in range(50):
        remaining = []
        for pid, created in seen.items():
            try:
                proc = psutil.Process(pid)
                if proc.create_time() == created and proc.is_running():
                    remaining.append(pid)
            except psutil.Error:
                pass
        if not remaining:
            break
        time.sleep(0.2)
    print(json.dumps({"peak_working_set_bytes": peak, "observed_processes": len(seen), "remaining_pids": remaining}))


if __name__ == "__main__":
    main()
