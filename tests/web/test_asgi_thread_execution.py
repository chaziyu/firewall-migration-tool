from __future__ import annotations

import asyncio

import httpx
import pytest
from starlette.requests import Request

from fwmigrate.vendors.fortigate.parser import parse_fortigate_config
from fwmigrate.vendors.fortigate.source_report import FortiGateSourceReporter
from fwmigrate.web_asgi import create_asgi_app
from fwmigrate.web_support.asgi_transport import run_blocking


SOURCE = (
    "config firewall address\n"
    " edit web\n"
    "  set subnet 192.0.2.1 255.255.255.255\n"
    " next\n"
    "end"
)


def _threaded_app():
    return create_asgi_app(
        config={"TESTING": True, "WEB_MODE": "local", "EXECUTION_MODE": "threaded"}
    )


def test_threaded_dispatch_completes_results_errors_and_native_analysis():
    app = _threaded_app()
    request = Request(
        {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "GET",
            "scheme": "http",
            "path": "/",
            "raw_path": b"/",
            "query_string": b"",
            "headers": [],
            "client": ("127.0.0.1", 1),
            "server": ("127.0.0.1", 80),
            "app": app,
        }
    )

    async def exercise():
        assert await asyncio.wait_for(run_blocking(request, lambda: 42), 2) == 42

        def fail():
            raise ValueError("worker failure")

        with pytest.raises(ValueError, match="worker failure"):
            await asyncio.wait_for(run_blocking(request, fail), 2)

        def parse_native():
            tree = parse_fortigate_config(SOURCE)
            try:
                return len(tree.configs)
            finally:
                tree.release()

        assert await asyncio.wait_for(run_blocking(request, parse_native), 10) == 1
        analysis = await asyncio.wait_for(
            run_blocking(request, FortiGateSourceReporter().analyze_source, SOURCE),
            20,
        )
        assert analysis.extracted.config.objects.addresses[0].name == "web"

    asyncio.run(exercise())


def test_threaded_asgi_preview_accepts_multipart_and_concurrent_uploads():
    app = _threaded_app()

    async def exercise():
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1") as client:
            no_upload = await asyncio.wait_for(
                client.post("/api/preview", json={"source_vendor": "fortigate"}), 5
            )
            assert no_upload.status_code == 400

            async def upload(index: int) -> str:
                source = SOURCE.replace("web", f"web-{index}")
                response = await asyncio.wait_for(
                    client.post(
                        "/api/preview",
                        files={"file": (f"sample-{index}.conf", source.encode(), "text/plain")},
                        data={"source_vendor": "fortigate", "defer_details": "true"},
                    ),
                    20,
                )
                assert response.status_code == 200, response.text[:300]
                return response.json()["source_digest"]

            digests = await asyncio.wait_for(
                asyncio.gather(*(upload(index) for index in range(4))), 25
            )
            assert len(set(digests)) == 4

    asyncio.run(exercise())
