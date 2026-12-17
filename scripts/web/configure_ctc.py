"""One-time local CTC provider setup; no credentials are collected."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from fwmigrate.web_support.chat_providers import parse_provider_config, provider_config_path


def save_configuration(path: Path, *, base_url: str, model: str, allow_http: bool = False) -> None:
    config = {
        "enabled": 1,
        "base_url": base_url,
        "model": model,
        "allow_http": int(allow_http),
        "timeout": 300,
    }
    provider = parse_provider_config(config)
    if provider is None:
        raise ValueError("Invalid provider configuration")
    config.update(base_url=provider.base_url, model=provider.model, allow_http=int(provider.insecure_http))
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as handle:
            temporary = Path(handle.name)
            json.dump(config, handle, indent=2)
            handle.write("\n")
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main() -> int:
    try:
        path = provider_config_path()
        if path is None:
            raise ValueError("Local configuration path unavailable")
        print("Configure the approved CTC inference endpoint for local web and desktop.")
        print("Do not enter an API token here. Tokens belong in AI Chat settings.")
        if path.exists() and input("Replace the existing provider configuration? [y/N]: ").strip().lower() != "y":
            print("Existing configuration retained.")
            return 0
        base_url = input("Approved API base URL (without /chat/completions): ").strip()
        model = input("Approved model identifier: ").strip()
        allow_http = False
        if base_url.lower().startswith("http://"):
            print("HTTP sends credentials and prompts without encryption. Use approved test data only.")
            allow_http = input("Allow temporary private-network HTTP testing? [y/N]: ").strip().lower() == "y"
        save_configuration(path, base_url=base_url, model=model, allow_http=allow_http)
    except (OSError, ValueError, EOFError, KeyboardInterrupt):
        print("Configuration not saved. Check the approved endpoint, model and local file permissions.")
        return 1
    print("Local CTC provider configured for both web and desktop. Enter your authorized token in AI Chat.")
    print("Existing FWMIGRATE_AI_CTC_* environment variables override this file.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
