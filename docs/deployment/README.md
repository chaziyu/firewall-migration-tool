# Deployment Guide

## Static Web / Cloudflare and IIS

The [Cloudflare application](https://firewall-migration-tool.23120943.workers.dev/) serves static React and Python WASM assets. Configuration processing uses a dedicated browser worker and the existing Flask application through a tab-local WSGI adapter, rather than a hosted Python process.

This is the browser-local deployment edition. Use synthetic inputs; there is no identity authentication or validated customer-use guarantee. The public Cloudflare site checks Malaysian IP geolocation before every network asset request and applies HTTP security headers; the offline browser cache remains device-local. Live device collection, active exposure probing, TSF, AI (including CTC AI on LAN/VPN) and native update operations are blocked. Ask AI provides instructions for using CTC AI in the Windows desktop app or Local Mode Web with the approved provider JSON. A refresh starts a new Python runtime. Browser cache and memory limits differ from native deployment.

For IIS use the [Windows Server static deployment guide](windows_server.md). See the [browser runtime guide](../../browser-runtime/README.md) for Cloudflare deployment, geographic restrictions and environment settings, local build steps, security boundaries, memory limits, cache policy, verification and troubleshooting. The last successful deployment remains live if a subsequent build fails.

## Local development

Run [Local Mode Web.bat](../../Local%20Mode%20Web.bat). It selects local mode, binds 127.0.0.1:5000, and opens the browser on readiness. The loopback launcher uses runtime preparation and frontend source fingerprints; missing or stale builds invoke npm, and --rebuild forces a rebuild. See [development setup](../development/README.md).

## Desktop

Download the signed installer from [GitHub Releases](https://github.com/chaziyu/firewall-migration-tool/releases/latest). See [desktop architecture](../architecture/desktop.md) and [desktop release procedure](desktop_release.md) for building and publishing.

## AI Chat providers

Chat history is bounded to 20 recent messages in server memory. Closing and reopening Config Assistant or refreshing a restored workspace retrieves history only for the same source digest, evidence identity, vendor and filename. Explicit workspace reset, new upload/live collection, New chat, or provider changes clear the conversation without deleting provider credentials. Browser shutdown cannot reliably notify the server; inactive sessions expire after 30 minutes, and desktop/server shutdown discards in-memory history. Legacy previews without a stable source identity do not restore history on reopening. No conversation is persisted to disk.

CTC Internal AI is the only supported OpenAI-compatible inference provider for authenticated desktop and Local Mode Web on Windows. Static Web cannot import or use it.

### Department provisioning (recommended)

Keep one complete provisioning JSON in an approved department-restricted company location. Use a dedicated, revocable inference-only token approved for distribution. This is a synthetic example, not a live configuration:

```json
{
  "schema_version": 1,
  "provider": "ctc",
  "enabled": 1,
  "base_url": "https://10.0.0.5/api",
  "model": "approved-model-id",
  "api_key": "REPLACE_WITH_APPROVED_DEDICATED_TOKEN",
  "timeout": 300,
  "reasoning_effort": "high",
  "generation_tokens": 8192,
  "detailed_generation_tokens": 16384,
  "context_chars": 20000,
  "allow_http": 0
}
```

1. Launch the standard desktop EXE or open the browser automatically launched by Local Mode Web.bat. No separate private installer is needed.
2. Open AI Chat settings, import the JSON (maximum 16 KiB). Confirm the displayed destination and model; never import a file from an untrusted source.
3. Test connection using the synthetic prompt, then use only data permitted by corporate policy. The imported configuration and token are automatically stored in one atomic current-user DPAPI-encrypted record at `%LOCALAPPDATA%\FirewallMigrationTool\ai\credentials.dat`. Neither the original JSON nor plaintext token is written by the application. The downloaded file remains outside the application's control; delete local plaintext copies in accordance with company policy.
4. Reopen the EXE or restart Local Mode Web to restore the profile under the same Windows account. Import a replacement for token rotation or endpoint changes; use Remove provider to delete the imported profile and token. Existing legacy provider.json metadata may remain; remove it manually if no longer needed.

The browser launched by Local Mode Web receives a fresh process-bound capability in the URL fragment, removes it from the address bar and keeps it in tab session storage. AI endpoints require that capability (or native desktop authentication); ordinary loopback access is insufficient to unlock DPAPI credentials. Refreshing the launched tab is supported. Opening a separate tab manually, or navigating directly to the API, may require restarting the BAT to obtain a fresh authorized tab. The raw loopback CLI without the launcher does not support persistent credentials/import. LAN and public Flask hosting are retired.

### Transport and overrides

Imports permit only literal RFC1918 IPv4 endpoints; hostname-based imports require a future managed allowlist or signature policy. HTTPS certificate verification is mandatory unless `allow_http: 1` explicitly enables temporary private-network HTTP testing. No redirects or inherited proxies are accepted. HTTP exposes tokens and prompts in transit; use only approved test credentials and non-sensitive synthetic data. Department sharing access does not revoke downloaded copies or tokens; revoke tokens at the inference service.

Legacy non-secret `%LOCALAPPDATA%\FirewallMigrationTool\ai\provider.json` is still supported as a fallback. Environment variables from [the example](../../.env.example) are optional explicit overrides, not automatically loaded from .env. Conflicting overrides reject import; saved tokens are bound to endpoint and model. No external AI provider fallback. Legacy Gemini credentials are ignored and removed on the next credential-store write. Structured summaries use existing redaction but arbitrary names/comments may still be confidential. Never commit real provisioning JSON, credentials or customer data to GitHub or include them in an installer.


Reasoning defaults to `high` for the current harness experiment. Previously imported V1 profiles containing the old persisted `medium` default but no generation budget are treated as high in memory; reimport with explicit generation budgets and `medium` to retain that setting. Environment overrides take precedence. Generation budgets default to 8,192 / 16,384 tokens and are bounded at 32,768; configuration context defaults to 20,000 characters (maximum 50,000). These requested limits are not proof of model support. The timing tooltip includes provider-reported usage and finish reason when available; partial length-limited responses are labelled and empty/malformed completions receive specific safe errors. Provisioning accepts `low`, `medium`, `high` or `off`. A minimal connection test does not establish model support. An explicit unsupported-parameter response permits one retry without the field; that endpoint/model/effort combination omits it until process restart. Successful requests do not prove the inference server honours the field. Do not increase effort or token budgets without measuring the approved model's latency and context limits.


Chat focuses configuration retrieval on the current question and recent user context, prioritises typed entities and scoped VIP policy references, and can attach configuration-only simulator evidence. Automatic FortiGate VIP analysis uses the existing inbound NAT audit and route lookup. Explicit packet traces require an unambiguous source, destination, transport, port and scope. No live probes run automatically. The model must distinguish parsed facts, user-reported topology, simulator results and unknown operational state.


The V2 harness uses eight recent messages (16,000 characters maximum) plus a bounded session-local buffer of earlier user statements, not AI-generated facts. Report context targets 20,000 characters by default and may expand for detailed questions up to the 50,000-character hard limit. Explicit policy IDs and scoped VIP references are prioritised; the model receives a coverage warning for omitted records. Earlier statements are unverified and may be superseded by later corrections. No additional inference requests, live probes or persistent conversation storage are introduced.

Frequently requested immutable report sections and FortiGate inbound NAT risk results can reuse the existing source-scoped derived cache, subject to its existing memory and admission limits. Source authorization is still checked on each request; no raw configuration or customer data is persisted by this feature.


V3 routes clearly self-contained hypothetical questions and basic networking definitions in Report chat to a configuration-free prompt (0 configuration characters, no report generation or prior report turns). Ambiguous or source-dependent questions remain grounded in authorized source evidence. Source authorization still runs on every Report request, including hypothetical questions. General scenario turns remain visible in chat history but are not reused as evidence for real investigations. Narrow standalone lookups target up to 8,000 characters; focused investigations use up to the configured context target (20,000 maximum); comprehensive requests may expand to 50,000. The timing tooltip reports the selected context route and budget. High reasoning and token settings are unchanged.

For FortiGate VIP investigations, structured mapping and scoped policy-reference evidence is prioritized. When user statements mention ownership of a literal mapped IP, the harness quotes them as unverified statements and supplies the conditional local-delivery rule; it does not invent a downstream inventory or infer ownership from a subnet or next hop. Other vendor packet traces remain scoped to explicit simulator inputs. Report rows prioritize decision fields before display metadata, and derived evidence has a bounded share of the context budget.

### Gemma 4 inference and local benchmark

Auto mode selects the native Gemma profile when the registered model ID contains `gemma-4`. It requests native thinking with `chat_template_kwargs.enable_thinking`, temperature 0.6, top P 0.95 and top K 64; generation limits remain 8192/16384. The official [vLLM Gemma 4 guide](https://docs.vllm.ai/projects/recipes/en/stable/Google/Gemma4.html) describes the required server-side parsers. Settings may be overridden using the documented non-secret environment/provisioning fields. `inference_profile=legacy` selects the existing OpenAI-style behavior. Explicit native parameter rejection permits one reduced-parameter retry, recorded in diagnostics; success alone cannot establish actual thinking or sampling behavior.

The default is single-inference with task guidance, structured evidence and heuristic consistency checks enabled. Test connection sends one short synthetic prompt (plus any explicit compatibility retry). Native tool calling is off by default; an administrator can opt in with `agent_enabled=1` in a new provisioning import or the corresponding environment override. Only then does Test connection run the extended synthetic capability probe (up to four requests plus compatibility retries, no customer source data). A successful tool round trip also remains required for comprehensive investigations with server-authorized source evidence. Older imported profiles that predate `skills_enabled` revert to tools off without rewriting credentials; explicit environment overrides still apply. Results are process-local and expire after 30 minutes. General questions, workspace chat, legacy client previews and narrow/focused report requests remain single-inference. Six allowlisted tools access existing typed previews, configured routes, scoped packet traces, VPN rows, VIP references and validation findings. There is no live network access, shell, external agent dependency or configuration modification. Three inference rounds and six tool calls are the maximum; each round is subject to the configured token budget, and the agent shares the provider timeout deadline between calls. Tool results are bounded and not stored in chat history. Heuristic consistency warnings and conditional ownership caveats are not an answer correctness proof. Set `skills_enabled=0` to disable task guidance and consistency checks for controlled benchmark comparisons; it is independent of `agent_enabled`.

After importing and remembering the approved provider once in Local Mode Web, run the benchmark directly from the repository root: `.\.venv\Scripts\python.exe -m scripts.benchmarks.benchmark_gemma_chat --interactive`. Prepare the runtime and frontend with `Local Mode Web.bat` first. Enter a local configuration path (or leave blank for synthetic FortiGate), optional mapped address and whether to display answers. Real configuration evidence requires explicit consent. The benchmark starts a temporary authenticated loopback server on an available port, uploads once per run and submits the same cases automatically. Only non-content metrics are written to `%LOCALAPPDATA%/FirewallMigrationTool/ai/benchmarks/`. The default quick run uses the final single-inference profile (temperature 0.6, skills enabled, tools off). Use `--repeat 3` for repeated measurements, `--profiles baseline a b c d final` for all experimental profiles, or `--agent-temperature 1.0` for an alternative experimental agent temperature. The final sampling default is provisional: the initial benchmark recorded 20 successful responses without truncation and native reasoning observed, but did not establish comparative answer accuracy or native tool support. Actual technical accuracy requires local engineer review; no provider support or performance improvement is assumed. The runner does not read the OpenClaw configuration or change shared CTC server settings.
