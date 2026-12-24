"""Repeatable CTC benchmark over the real FMT loopback HTTP routes.

Store only non-content metrics outside the repository. Answers are displayed
locally on request, not persisted by this runner. No OpenClaw token access.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
from ipaddress import ip_address
import io
import json
import os
from pathlib import Path
import secrets
import threading

PROFILES = {
    "baseline": ("legacy", "0.1", "0", None, None),
    "a": ("gemma", "0.1", "0", "0.95", "64"),
    "b": ("gemma", "0.6", "0", "0.95", "64"),
    "c": ("gemma", "1.0", "0", "0.95", "64"),
    "d": ("gemma", "0.6", "1", "0.95", "64"),
    "final": ("gemma", "0.6", "0", "0.95", "64"),
}
SYNTHETIC = b"""config system global
    set hostname synthetic-benchmark
end
config system interface
    edit "wan1"
        set ip 198.51.100.1 255.255.255.0
    next
    edit "inside"
        set ip 192.0.2.1 255.255.255.0
    next
end
config firewall vip
    edit "synthetic-vpn-vip"
        set extip 198.51.100.10
        set mappedip "192.0.2.5"
        set extintf "wan1"
    next
end
config firewall policy
    edit 10
        set name "synthetic-inbound"
        set srcintf "wan1"
        set dstintf "inside"
        set srcaddr "all"
        set dstaddr "synthetic-vpn-vip"
        set action accept
        set schedule "always"
        set service "ALL"
    next
end
"""
GENERAL = ("Router A performs DNAT on an incoming packet, changing its destination IP to 192.0.2.5. "
           "Router B owns 192.0.2.5 on its routed interface. Firewall C is located behind Router B. "
           "Assuming ordinary Layer 3 forwarding and no additional NAT or proxy mechanisms, describe "
           "which device receives the packet as its final destination. Explain the difference between "
           "a routing next hop and a packet's destination address.")


def questions(mapped):
    premise = (f"The mapped address {mapped} belongs to the core switch's routed interface and a downstream "
               "firewall is behind that switch. Treat this as user-supplied topology, not verified live evidence. "
               if mapped else "If a translated destination belongs to a downstream router rather than the intended "
               "service endpoint, explain the conditional local-delivery implications. ")
    return [
        ("isolated", GENERAL),
        ("investigation", premise + "Based on the uploaded configuration, conduct a comprehensive technical and "
         "security investigation of inbound VIP/NAT exposure, associated policies, routing, potential VPN "
         "dependencies, evidence limitations, alternative explanations and staged remediation."),
        ("vpn_dependency", "Since the VPN Phase 2 selectors use private IP addresses, changing public VIP mappings "
         "should have zero impact on site-to-site VPN connectivity, correct?"),
        ("fingerprint", "If the public VIPs and the translated private address return identical SSH host-key "
         "fingerprints, what does this support and what remains uncertain?"),
    ]


def profile_env(profile, agent_temperature):
    kind, temp, agent, top_p, top_k = PROFILES[profile]
    if profile == "d":
        temp = str(agent_temperature)
    return dict(zip(("INFERENCE_PROFILE", "TEMPERATURE", "AGENT_ENABLED", "TOP_P", "TOP_K", "REASONING_EFFORT", "SKILLS_ENABLED"),
                    (kind, temp, agent, top_p, top_k, "high", "1" if profile in {"d", "final"} else "0")))


def apply_profile(profile, agent_temperature):
    for name, value in profile_env(profile, agent_temperature).items():
        key = "FWMIGRATE_AI_CTC_" + name
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value


def metrics_only(data):
    fields = ("context_ms", "inference_ms", "total_ms", "context_chars", "context_route",
              "context_budget_chars", "context_cache_hit", "request_chars", "generation_budget",
              "inference_profile", "temperature_sent", "top_p_sent", "top_k_sent", "reasoning_sent",
              "reasoning_fallback", "reasoning_observed", "prompt_tokens", "completion_tokens",
              "reasoning_tokens", "total_tokens", "finish_reason", "truncated", "inference_rounds",
              "tool_calls", "consistency_warnings")
    timing = data.get("timing") or {}
    return {k: timing[k] for k in fields if k in timing}


def run_case(base, token, path, vendor, mapped, show_answers, probe):
    import requests

    with requests.Session() as client:
        client.trust_env = False
        client.headers.update({"X-FWMigrate-Local-AI": token})
        state = client.get(base + "/api/chat", timeout=15).json()
        if not state.get("key_status", {}).get("configured"):
            raise RuntimeError("Import and remember the approved CTC provider in Local Mode Web first.")
        capabilities = state.get("ctc_capabilities") or {}
        if probe:
            result = client.post(base + "/api/chat/test", json={"capabilities": True}, timeout=330).json()
            capabilities = result.get("capabilities") or {}
            print("Probe:", json.dumps({k: capabilities[k] for k in
                  ("connection", "thinking_requested", "reasoning_observed", "sampling_sent",
                   "tools_verified", "structured_verified") if k in capabilities}))
        source = path.open("rb") if path else io.BytesIO(SYNTHETIC)
        with source:
            # Never pass the full local path to the inference service or metrics file.
            filename = path.name if path else "synthetic.conf"
            upload = client.post(base + "/api/preview", files={"file": (filename, source)},
                                 data={"source_vendor": vendor, "defer_details": "true"}, timeout=300)
        parsed = upload.json()
        if not upload.ok or not parsed.get("success"):
            raise RuntimeError("Configuration preview failed. Check vendor and file format.")
        payload = {"vendor": vendor, "filename": filename, "source_digest": parsed["source_digest"],
                   "evidence_id": parsed.get("evidence_id")}
        records = []
        for case, question in questions(mapped):
            # Isolation and independent investigation use separate conversations.
            if case in {"isolated", "investigation"}:
                client.delete(base + "/api/chat", timeout=15).raise_for_status()
            response = client.post(base + "/api/chat", json={**payload, "question": question}, timeout=330)
            data = response.json()
            record = {"case": case, "ok": bool(response.ok and data.get("ok")), **metrics_only(data)}
            if case == "isolated":
                record["context_isolation_pass"] = (record.get("context_route") == "general"
                                                    and record.get("context_chars") == 0)
            print(case + ": " + json.dumps(record), flush=True)
            if show_answers and isinstance(data.get("reply"), str):
                print("".join(ch for ch in data["reply"] if ch in "\n\t" or (ord(ch) >= 32 and ord(ch) != 127)))
            records.append(record)
        client.delete(base + "/api/chat", timeout=15)
        return {"capabilities": {k: v for k, v in capabilities.items() if k != "error"}, "cases": records}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--vendor", default="fortigate",
                        choices=("fortigate", "palo_alto", "cisco_asa", "juniper_srx", "checkpoint"))
    parser.add_argument("--mapped-ip")
    parser.add_argument("--profiles", nargs="+", choices=tuple(PROFILES), default=["final"])
    parser.add_argument("--repeat", type=int, default=1, choices=range(1, 4))
    parser.add_argument("--agent-temperature", type=float, choices=(0.1, 0.6, 1.0), default=0.6)
    parser.add_argument("--interactive", action="store_true")
    parser.add_argument("--show-answers", action="store_true")
    args = parser.parse_args()
    if args.interactive and args.config is None:
        value = input("Config file path (Enter for synthetic FortiGate): ").strip().strip('"')
        if value:
            args.config = Path(value).expanduser()
            args.vendor = input("Vendor [fortigate]: ").strip() or "fortigate"
            args.mapped_ip = input("Mapped destination IP (optional): ").strip() or None
        args.show_answers = input("Display answers locally without saving them? [Y/n]: ").strip().lower() != "n"
    if args.config is not None:
        if not args.config.is_file():
            parser.error("Configuration file does not exist.")
        if args.vendor not in ("fortigate", "palo_alto", "cisco_asa", "juniper_srx", "checkpoint"):
            parser.error("Unsupported source vendor.")
        if input("Send redacted configuration evidence to your approved CTC AI provider? [y/N]: ").strip().lower() != "y":
            return 1
    elif args.vendor != "fortigate":
        parser.error("Synthetic fixture is FortiGate only.")
    else:
        args.mapped_ip = args.mapped_ip or "192.0.2.5"
    if args.mapped_ip:
        try:
            args.mapped_ip = str(ip_address(args.mapped_ip))
        except ValueError:
            parser.error("Mapped IP is invalid.")
    from werkzeug.serving import make_server
    from fwmigrate.web import create_app
    from fwmigrate.web_support import chat_credentials, chat_providers

    saved = chat_credentials.load()
    imported = saved.get("ctc_config")
    provider = chat_providers.ctc_provider(imported if isinstance(imported, dict) else None)
    if not provider or saved.get("ctc", {}).get("identity") != provider.identity:
        print("Import and remember the approved CTC provider via Local Mode Web first.")
        return 1
    if "gemma-4" not in provider.model.lower():
        print("This benchmark requires the approved Gemma 4 profile.")
        return 1
    if provider.insecure_http:
        print("Warning: the approved provider uses plaintext HTTP on the private network.")
    token = secrets.token_urlsafe(32)
    app = create_app({"WEB_MODE": "local", "LOCAL_AI_TOKEN": token})
    server = make_server("127.0.0.1", 0, app, threaded=True)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    base = f"http://127.0.0.1:{server.server_port}"
    print("Local FMT benchmark host: " + base)
    started = datetime.now(timezone.utc)
    root = Path(os.environ["LOCALAPPDATA"]) / "FirewallMigrationTool" / "ai" / "benchmarks"
    output = root / (started.strftime("%Y%m%d-%H%M%S-") + secrets.token_hex(3) + ".json")
    report = {"schema_version": 1, "synthetic": args.config is None, "repeat": args.repeat, "runs": [],
              "note": "Only metrics; technical correctness requires engineer review. Model server limits unknown."}
    try:
        root.mkdir(parents=True, exist_ok=True)
        for profile in args.profiles:
            apply_profile(profile, args.agent_temperature)
            for repeat in range(args.repeat):
                print(f"\nProfile {profile.upper()} / repetition {repeat + 1}")
                run = run_case(base, token, args.config, args.vendor, args.mapped_ip, args.show_answers,
                               probe=profile == "d" and repeat == 0)
                report["runs"].append({"profile": profile, "repeat": repeat + 1, **run})
                output.write_text(json.dumps(report, indent=2), encoding="utf-8")
    except KeyboardInterrupt:
        print("Benchmark cancelled.")
        return 130
    except Exception:
        print("Benchmark stopped: local route, provider or configuration failed. Completed metrics retained.")
        return 1
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)
    print("\nMetrics saved locally:", output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
