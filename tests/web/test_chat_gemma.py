"""Synthetic Gemma transport, capability and bounded tool regression tests."""

from __future__ import annotations

import io
import json
import urllib.error

import pytest

from fwmigrate.web_support import chat_agent, chat_capabilities, chat_providers, chat_skills
from scripts.benchmarks.benchmark_gemma_chat import metrics_only, profile_env, questions


def gemma(**overrides):
    provider = chat_providers.parse_provider_config({
        "enabled": 1, "base_url": "https://inference.example.invalid/api",
        "model": "synthetic/gemma-4-26B-A4B-it", **overrides,
    })
    assert provider is not None
    return provider


def test_native_profile_payload(monkeypatch):
    requests = []

    class Opener:
        def open(self, request, timeout):
            requests.append(json.loads(request.data))
            return io.BytesIO(b'{"choices":[{"finish_reason":"stop","message":{"content":"OK","reasoning":"not returned"}}]}')

    monkeypatch.setattr(chat_providers.urllib.request, "build_opener", lambda *_: Opener())
    metrics = {}
    assert chat_providers.call_ctc(provider=gemma(), api_key="fake", messages=[{"role":"user","content":"test"}],
                                   diagnostics=metrics) == "OK"
    payload = requests[0]
    assert payload["chat_template_kwargs"] == {"enable_thinking": True}
    assert (payload["temperature"], payload["top_p"], payload["top_k"]) == (0.6, 0.95, 64)
    assert "reasoning_effort" not in payload
    assert metrics["reasoning_observed"] is True
    assert "not returned" not in json.dumps(metrics)
    assert gemma(inference_profile="legacy").gemma_native is False
    assert not gemma().agent_enabled and gemma().skills_enabled


def test_native_rejection_retries_once(monkeypatch):
    requests = []
    monkeypatch.setattr(chat_providers, "_rejected_native", chat_providers.OrderedDict())

    class Opener:
        def open(self, request, timeout):
            data = json.loads(request.data)
            requests.append(data)
            if "chat_template_kwargs" in data:
                error = {"error": {"param": "chat_template_kwargs", "code": "unsupported_parameter"}}
                raise urllib.error.HTTPError(request.full_url, 400, "bad", {}, io.BytesIO(json.dumps(error).encode()))
            return io.BytesIO(b'{"choices":[{"message":{"content":"OK"}}]}')

    monkeypatch.setattr(chat_providers.urllib.request, "build_opener", lambda *_: Opener())
    args = {"provider": gemma(), "api_key": "fake", "messages": [{"role": "user", "content": "test"}]}
    diagnostics = {}
    assert chat_providers.call_ctc(**args, diagnostics=diagnostics) == "OK"
    assert chat_providers.call_ctc(**args) == "OK"
    assert len(requests) == 3
    assert "chat_template_kwargs" in requests[0] and "chat_template_kwargs" not in requests[1]
    assert diagnostics["reasoning_fallback"] is True


def tool(name="lookup_configuration", args=None, ident="call_1"):
    return {"id": ident, "type": "function", "function": {"name": name,
            "arguments": json.dumps(args if args is not None else {"section": "vips", "query": "synthetic"})}}


def test_tools_validate_name_arguments_and_scope():
    assert chat_agent.normalize_call(tool())[1]["section"] == "vips"
    with pytest.raises(chat_providers.CtcResponseError):
        chat_agent.normalize_call(tool(name="shell"))
    with pytest.raises(chat_providers.CtcResponseError):
        chat_agent.normalize_call(tool(args={"section": "raw", "query": "synthetic"}))
    with pytest.raises(chat_providers.CtcResponseError):
        chat_agent.normalize_call(tool(args={"section": "vips", "query": "synthetic", "path": "local"}))
    with pytest.raises(chat_providers.CtcResponseError):
        chat_agent.normalize_call(tool(name="trace_packet", args={"src_ip":"192.0.2.1"}))


def test_agent_returns_final_answer_and_never_stores_reasoning(monkeypatch):
    sent = []

    def fake(**kwargs):
        sent.append(list(kwargs["messages"]))
        if len(sent) == 1:
            kwargs["tool_calls_out"].append(tool())
            return ""
        return "Final answer"

    class Evidence:
        def run(self, name, args):
            assert name == "lookup_configuration"
            return {"rows": ["synthetic"]}

    monkeypatch.setattr(chat_agent, "call_ctc", fake)
    messages = [{"role": "user", "content": "investigate"}]
    metrics = {}
    assert chat_agent.run_agent(gemma(), "fake", messages, 1024, metrics, Evidence()) == "Final answer"
    assert len(messages) == 1
    assert sent[1][-1]["role"] == "tool"
    assert metrics["inference_rounds"] == 2 and metrics["tool_calls"] == 1


def test_agent_duplicate_requests_fail_closed(monkeypatch):
    def fake(**kwargs):
        kwargs["tool_calls_out"].extend([tool(), tool()])
        return ""

    class Evidence:
        def run(self, name, args):
            pytest.fail("Invalid calls must not execute")

    monkeypatch.setattr(chat_agent, "call_ctc", fake)
    with pytest.raises(chat_providers.CtcResponseError, match="Duplicate"):
        chat_agent.run_agent(gemma(), "fake", [{"role": "user", "content": "investigate"}], 1024, {}, Evidence())


def test_probe_requires_actual_tool_round_trip(monkeypatch):
    monkeypatch.setattr(chat_capabilities, "_cache", chat_capabilities.OrderedDict())

    def fake(**kwargs):
        if kwargs.get("tool_calls_out") is not None:
            kwargs["tool_calls_out"].append(tool(name="probe_value", args={}))
            return ""
        if kwargs["messages"][-1]["role"] == "tool":
            return kwargs["messages"][-1]["content"]
        if kwargs.get("response_format"):
            return '{"value":7}'
        kwargs["diagnostics"].update(reasoning_sent="native", reasoning_observed=True, top_p_sent=0.95, top_k_sent=64)
        return "391"

    monkeypatch.setattr(chat_capabilities, "call_ctc", fake)
    profile = gemma()
    result = chat_capabilities.probe_capabilities(profile, "fake")
    assert result["tools_verified"] and result["structured_verified"] and result["reasoning_observed"]
    assert chat_capabilities.capabilities(profile)["tools_verified"]


def test_skill_warnings_and_benchmark_redaction():
    assert "outer IKE/IPsec endpoints" in chat_skills.task_guidance("VPN")
    assert chat_skills.consistency_warnings("VPN change has zero impact.", "VPN")
    assert chat_skills.consistency_warnings("Delivery", "DNAT", "Mapped destination ownership check")
    assert profile_env("a", 0.6)["AGENT_ENABLED"] == "0"
    assert profile_env("a", 0.6)["SKILLS_ENABLED"] == "0"
    assert profile_env("final", 0.6)["AGENT_ENABLED"] == "0"
    assert profile_env("final", 0.6)["SKILLS_ENABLED"] == "1"
    assert profile_env("d", 0.6)["TEMPERATURE"] == "0.6"
    assert questions("192.0.2.5")[0][0] == "isolated"
    assert metrics_only({"reply":"private", "timing":{"total_ms":1,"untrusted":"private"}}) == {"total_ms":1}


def test_final_profile_skills_work_without_agent(monkeypatch):
    from fwmigrate.web_support import chat_service

    calls = []
    def fake(**kwargs):
        calls.append(kwargs)
        return "VPN changes have zero impact."

    monkeypatch.setattr(chat_providers, "call_ctc", fake)
    metrics = {}
    ok, answer = chat_service.ask_ctc(
        provider=gemma(), api_key="synthetic-token", question="Will changing VIPs affect VPN?",
        config_summary="Synthetic configuration", vendor="fortigate", filename="synthetic.conf",
        chat_history=[], diagnostics=metrics,
    )
    assert ok and len(calls) == 1
    assert "outer IKE/IPsec endpoints" in calls[0]["messages"][0]["content"]
    assert "Consistency warning" in answer
    assert metrics["inference_rounds"] == 1 and metrics["tool_calls"] == 0


def test_old_imported_profile_defaults_to_tools_off(monkeypatch):
    monkeypatch.delenv("FWMIGRATE_AI_CTC_AGENT_ENABLED", raising=False)
    monkeypatch.delenv("FWMIGRATE_AI_CTC_SKILLS_ENABLED", raising=False)
    old = {"enabled": 1, "base_url": "https://inference.example.invalid/api",
           "model": "synthetic/gemma-4", "agent_enabled": 1}
    provider = chat_providers.ctc_provider(old)
    assert provider and not provider.agent_enabled and provider.skills_enabled
    explicit = chat_providers.ctc_provider({**old, "skills_enabled": 1})
    assert explicit and explicit.agent_enabled
    monkeypatch.setenv("FWMIGRATE_AI_CTC_AGENT_ENABLED", "1")
    assert chat_providers.ctc_provider(old).agent_enabled
