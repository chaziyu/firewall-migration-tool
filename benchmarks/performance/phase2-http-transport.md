# Phase 2 — Desktop HTTP transport

**Status:** Complete. Waitress is the desktop default; wsgiref remains an explicit rollback and comparison backend.

## Configuration

- `waitress==3.0.2`, Python 3.14 compatible.
- Bind `127.0.0.1` on an ephemeral port; default to 4 worker threads.
- Limit connections to 64; idle channel timeout is 60 seconds.
- Match the existing Flask upload limit. Disable trusted proxies, traceback exposure, and request lookahead.
- Roll back with `FWMIGRATE_DESKTOP_HTTP_SERVER=wsgiref`.
- No Flask route or API contract changed. The native `READY <url>` flow, desktop token checks, registered-file transfers, updater drain gate, and shutdown path remain in place.

## Loopback transport results

Measured on Windows 11, Python 3.14.10, 30 requests per latency case, four concurrent clients, and three 8 MiB synthetic upload/download repetitions. The app ran in a child server process. The complete machine-readable data is in [phase2-http-transport.json](phase2-http-transport.json).

| Backend | Threads | Persistent GET p50/p95 | TCP connections for 30 GETs | 40-request concurrent wall time / connections | Upload p50/p95 | Download p50/p95 | Peak process RSS / threads |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| wsgiref | — | 22.68 / 47.34 ms | 30 | 189.69 ms / 40 | 98.3 / 151.0 ms | 57.4 / 98.7 ms | 54.8 MB / 12 |
| Waitress | 2 | 15.71 / 23.14 ms | 1 | 59.66 ms / 4 | 85.5 / 92.8 ms | 41.2 / 42.8 ms | 57.9 MB / 14 |
| Waitress | 4 | 13.79 / 21.53 ms | 1 | 53.59 ms / 4 | 104.6 / 114.8 ms | 41.5 / 44.7 ms | 57.6 MB / 16 |
| Waitress | 8 | 16.26 / 22.62 ms | 1 | 72.13 ms / 4 | 294.1 / 376.9 ms | 40.9 / 46.2 ms | 59.2 MB / 20 |

The 4-thread setting reduced persistent-request p95 by 55% and four-client wall time by 72%. It reused one TCP connection per persistent client. All 8 MiB transfer hashes matched. Four threads had a 6% higher median upload time than wsgiref, with a lower p95; download p50 was 28% lower. Eight threads had a large upload slowdown, so 4 is the selected setting.

## Startup and packaged acceptance

The same staged PyInstaller package and native launcher were used for both backend comparisons. Ten measured launches per backend succeeded after one initial observation. Warm capabilities readiness was 921 ms p50 / 1,148 ms p95 on Waitress and 924 ms / 1,242 ms on wsgiref. Waitress process private memory was 198.3 MiB p50 versus 195.2 MiB; sampled thread count was 157 versus 153. This is a small resource increase, with no measured readiness regression.

A fresh PyInstaller backend was then built with Waitress as its default and staged beside the installed native launcher and frontend. It completed the READY, shell, capabilities, and native Quit checks in all 3 initial launches, then in all 10 repeated launches without a server override. The repeated sample had 910 ms warm capabilities readiness p50 / 1,024 ms p95, with 198.5 MiB private memory p50. The first post-build launch measured 2,516 ms; a later first observation after those initial runs measured 805 ms. Neither is a controlled OS-cold result because the Windows file cache was not reset. See [repeated default package acceptance](desktop-waitress-default-package-repeat/startup-benchmark.json) and [initial package acceptance](desktop-waitress-default-package-acceptance/startup-benchmark.json).

Build scripts now install the desktop extra and collect Waitress in both PyInstaller and Nuitka-hybrid packaging paths. The isolated PyInstaller build and runtime were verified here. The full installer and Nuitka-hybrid runtime remain part of the plan's later deployment acceptance.

## Validation

- `pytest tests/web/test_desktop_server.py tests/web/test_desktop_launcher.py`: 40 passed.
- `pytest tests/web/test_web_request_controls.py tests/web/test_local_server.py`: 32 passed, including update-drain behavior and the non-desktop local server.
- Ruff on `scripts/desktop_server.py`, `tests/web/test_desktop_server.py`, and `tests/web/test_desktop_launcher.py`: passed.
- Isolated PyInstaller onedir backend build: passed.
- Native launcher READY, authenticated capabilities, first paint, and native Quit: passed in 3/3 runs with the compiled Waitress default.
- A single wsgiref comparison attempt timed out waiting for native Quit; resending Quit closed the staged app. The subsequent 10-run wsgiref comparison and 10-run Waitress comparison both completed successfully.

The benchmark uses synthetic payload bytes only; it records no firewall configuration or credentials. OS-cold startup and the full Nuitka/installer deployment paths were not measured in this phase.
