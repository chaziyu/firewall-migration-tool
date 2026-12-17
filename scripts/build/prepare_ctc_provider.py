"""Stage an explicitly provisioned, non-secret provider file for private local packaging."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from fwmigrate.web_support.chat_providers import parse_provider_config, provider_config_path, read_provider_config


def prepare_provider(output: Path) -> None:
    source = provider_config_path()
    if source is None:
        raise ValueError("Local provider configuration is missing")
    config = read_provider_config(source)
    provider = parse_provider_config(config)
    if provider is None:
        raise ValueError("Local provider configuration is invalid or disabled")
    if output.resolve() == source.resolve():
        raise ValueError("Output must not overwrite the original provider file")
    output.parent.mkdir(parents=True, exist_ok=True)
    metadata = {
        "enabled": 1,
        "base_url": provider.base_url,
        "model": provider.model,
        "timeout": provider.timeout,
        "allow_http": int(provider.insecure_http),
    }
    output.write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        prepare_provider(args.output)
    except (OSError, ValueError):
        # Do not print configuration values or file contents into build logs.
        print("Invalid or missing private provider.json; only approved non-secret deployment settings are accepted.")
        return 1
    print("Prepared private non-secret AI provider configuration.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
