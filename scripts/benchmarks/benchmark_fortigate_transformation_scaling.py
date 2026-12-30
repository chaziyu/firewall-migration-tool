"""Profile transformation work at 1x/2x/4x/8x synthetic fixed-fanout sizes."""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import tracemalloc
from pathlib import Path
from time import perf_counter

from scripts.benchmarks.benchmark_fortigate_transformation import _rss_bytes
from scripts.benchmarks.fortigate_relationships_snapshot import _plain


def _config(scale: int, domain: str):
    from fwmigrate.vendors.fortigate.model.config import FortiGateConfig
    from fwmigrate.vendors.fortigate.model.firewall.policy import FGFirewallPolicy
    from fwmigrate.vendors.fortigate.model.nat.ip_pool import FGIPPool
    from fwmigrate.vendors.fortigate.model.objects.address import FGAddress, FGAddressGroup
    from fwmigrate.vendors.fortigate.model.objects.service import FGService
    from fwmigrate.vendors.fortigate.model.vpn.ipsec import FGIPsecPhase2
    from fwmigrate.vendors.fortigate.model.vpn.ssl_vpn import FGSSLVPNPortal, FGSSLVPNSettings

    count = 12 * scale
    config = FortiGateConfig()
    if domain in {"nat", "combined"}:
        config.nat.ip_pools = [FGIPPool(name=f"pool-{i}", type="overload", startip=f"198.51.100.{i % 250 + 1}", endip=f"198.51.100.{i % 250 + 1}") for i in range(count)]
        config.firewall.firewall_policies = [FGFirewallPolicy(
            policy_id=i + 1, vdom="root", nat="enable", ippool="enable", poolname=[f"pool-{i}"],
        ) for i in range(count)]
    if domain in {"vpn", "combined"}:
        addresses, groups, phase2 = [], [], []
        for i in range(count):
            left, right = f"a-{i}", f"b-{i}"
            addresses.extend((
                FGAddress(name=left, type="iprange", start_ip=f"10.{i // 250}.{i % 250}.1", end_ip=f"10.{i // 250}.{i % 250}.5"),
                FGAddress(name=right, type="iprange", start_ip=f"172.{i // 250}.{i % 250}.1", end_ip=f"172.{i // 250}.{i % 250}.5"),
            ))
            groups.append(FGAddressGroup(name=f"group-{i}", members=[left, right]))
            phase2.append(FGIPsecPhase2(name=f"p2-{i}", src_addr_type="name", src_name=f"group-{i}", dst_addr_type="name", dst_name=f"group-{i}"))
        config.objects.addresses = addresses
        config.objects.address_groups = groups
        config.vpn.ipsec_phase2 = phase2
    if domain in {"services", "combined"}:
        config.objects.services = [FGService(name=f"service-{i}", protocol="TCP/UDP/SCTP", tcp_portrange="80 443:1024-65535 8080-8090", udp_portrange="53 123", sctp_portrange="5000-5004") for i in range(count)]
    if domain in {"ssl", "combined"}:
        config.vpn.ssl_vpn_settings = [FGSSLVPNSettings(vdom="root", status="enable", default_portal=f"portal-{i}") for i in range(count)]
        config.vpn.ssl_vpn_portals = [FGSSLVPNPortal(name=f"portal-{i}", vdom="root", tunnel_mode="enable", split_tunneling="enable") for i in range(count)]
    return config


def _measure(scale: int, domain: str, warmup: int, repeat: int) -> dict:
    from fwmigrate.vendors.fortigate.derived import build_derived_views
    from fwmigrate.vendors.fortigate.transform.vpn.ssl_vpn import build_ssl_vpn_observations

    config = _config(scale, domain)

    def run():
        derived = build_derived_views(config)
        if domain in {"ssl", "combined"}:
            build_ssl_vpn_observations(config, context=derived.transformation_context)
            build_ssl_vpn_observations(config, context=derived.transformation_context)
        return derived

    for _ in range(warmup):
        run()
    samples, peak_heap = [], 0
    for _ in range(repeat):
        tracemalloc.start()
        started = perf_counter()
        derived = run()
        samples.append((perf_counter() - started) * 1000)
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        peak_heap = max(peak_heap, peak)
    ordered = sorted(samples)
    output = _plain({"nat": derived.nat, "vpn": derived.vpn, "services": derived.services})
    return {
        "domain": domain, "scale": scale, "sample_count": repeat, "warmups": warmup,
        "median_ms": statistics.median(samples),
        "p95_ms": ordered[min(len(ordered) - 1, int(0.95 * len(ordered)))],
        "python_heap_peak_bytes": peak_heap,
        "process_rss_bytes_after_sample": _rss_bytes(),
        "serialized_transform_output_bytes": len(json.dumps(output, sort_keys=True).encode()),
        "input_counts": {"policies": len(config.firewall.firewall_policies), "pools": len(config.nat.ip_pools),
                         "vpn_phase2": len(config.vpn.ipsec_phase2), "address_groups": len(config.objects.address_groups),
                         "services": len(config.objects.services), "ssl_settings": len(config.vpn.ssl_vpn_settings),
                         "ssl_portals": len(config.vpn.ssl_vpn_portals)},
        "work_counts": dict(derived.transformation_context.work_counts),
        "memo_entries_after_analysis": len(derived.transformation_context._memo),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--repeat", type=int, default=7)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.warmup < 0 or args.repeat < 3:
        parser.error("--warmup must be nonnegative and --repeat at least 3")
    cases = [(domain, scale) for domain in ("nat", "vpn", "services", "ssl", "combined", "sparse") for scale in (1, 2, 4, 8)]
    results = []
    for domain, scale in cases:
        measured_domain = "sparse" if domain == "sparse" else domain
        results.append(_measure(scale, measured_domain, args.warmup, args.repeat))
    payload = json.dumps({"schema_version": 1, "python": sys.version, "platform": platform.platform(),
                          "native_fortigate_extension": True, "warmups": args.warmup, "repeat": args.repeat,
                          "cases": results}, sort_keys=True, indent=2) + "\n"
    if args.output:
        args.output.write_text(payload, encoding="utf-8")
    else:
        print(payload, end="")


if __name__ == "__main__":
    main()
