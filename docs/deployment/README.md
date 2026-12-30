# Deployment Guide

## Static Web / Cloudflare and IIS

The [Cloudflare application](https://firewall-migration-tool.23120943.workers.dev/) serves static React and Python WASM assets. Configuration processing uses a dedicated browser worker and the existing Flask application through a tab-local WSGI adapter, rather than a hosted Python process.

This is the browser-local deployment edition. Use synthetic inputs; there is no identity authentication or validated customer-use guarantee. The public Cloudflare site checks Malaysian IP geolocation before every network asset request and applies HTTP security headers; the offline browser cache remains device-local. Live device collection, active exposure probing, TSF and native update operations are blocked. A refresh starts a new Python runtime. Browser cache and memory limits differ from native deployment.

For IIS use the [Windows Server static deployment guide](windows_server.md). See the [browser runtime guide](../../browser-runtime/README.md) for Cloudflare deployment, geographic restrictions and environment settings, local build steps, security boundaries, memory limits, cache policy, verification and troubleshooting. The last successful deployment remains live if a subsequent build fails.

## Local development

Run [Local Mode Web.bat](../../Local%20Mode%20Web.bat). It selects local mode, binds 127.0.0.1:5000, and opens the browser on readiness. The loopback launcher uses runtime preparation and frontend source fingerprints; missing or stale builds invoke npm, and --rebuild forces a rebuild. See [development setup](../development/README.md).

## Desktop

Download the signed installer from [GitHub Releases](https://github.com/chaziyu/firewall-migration-tool/releases/latest). See [desktop architecture](../architecture/desktop.md) and [desktop release procedure](desktop_release.md) for building and publishing.

## AI Chat (Google AI / Gemini)

Firewall Migration Tool uses a single OpenAI-compatible **Google AI (Gemini)** REST integration across Desktop EXE, Local Mode Web, and Static Web with no external AI SDK.

- Open **AI Assistant** and paste your Google AI API key once.
- FMT verifies the key against `GET https://generativelanguage.googleapis.com/v1beta/models` (using the `x-goog-api-key` header) and automatically loads the latest `generateContent`-capable Gemini models.
- **Desktop EXE & Local Mode Web:** the key and selected model are persisted in one atomic current-user DPAPI-encrypted record at `%LOCALAPPDATA%\FirewallMigrationTool\ai\credentials.dat`.
- **Static Web:** the key is kept strictly in tab session memory (never written to `localStorage` or `IndexedDB`).
- Chat requests use `POST https://generativelanguage.googleapis.com/v1beta/openai/chat/completions` with `Authorization: Bearer <API_KEY>`.
- Switch between `gemini-flash-lite-latest`, `gemini-4-hydrogen`, and `gemini-4-helium` directly from the chat bar dropdown.
