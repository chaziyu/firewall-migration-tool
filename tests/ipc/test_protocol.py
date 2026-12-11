import json

from fwmigrate.ipc.protocol import MAX_MESSAGE_BYTES, DeferredResponse, JsonLineDispatcher


def _request(method, params=None, request_id="r1", version=1):
    return json.dumps({"version": version, "id": request_id, "method": method, "params": params or {}}).encode()


def test_dispatch_returns_versioned_result_and_rejects_unknown_method():
    dispatcher = JsonLineDispatcher()
    dispatcher.register("system.ping", lambda _params: {"ready": True})

    result = json.loads(dispatcher.dispatch(_request("system.ping")))
    missing = json.loads(dispatcher.dispatch(_request("system.missing")))

    assert result == {"version": 1, "id": "r1", "ok": True, "result": {"ready": True}}
    assert missing["error"]["code"] == "method_not_found"
    assert missing["id"] == "r1"


def test_dispatch_rejects_invalid_json_version_and_oversized_messages():
    dispatcher = JsonLineDispatcher()

    invalid_json = json.loads(dispatcher.dispatch(b"{"))
    bad_version = json.loads(dispatcher.dispatch(_request("system.ping", version=2)))
    oversized = json.loads(dispatcher.dispatch(b" " * (MAX_MESSAGE_BYTES + 1)))

    assert invalid_json["error"]["code"] == "invalid_json"
    assert bad_version["error"]["code"] == "unsupported_version"
    assert oversized["error"]["code"] == "message_too_large"


def test_dispatch_does_not_return_handler_exception_details():
    dispatcher = JsonLineDispatcher()
    dispatcher.register("secret.failure", lambda _params: (_ for _ in ()).throw(RuntimeError("private config text")))

    response = json.loads(dispatcher.dispatch(_request("secret.failure")))

    assert response["error"] == {"code": "internal_error", "message": "IPC operation failed."}
    assert "private config text" not in json.dumps(response)


def test_dispatch_async_defers_only_the_selected_response():
    dispatcher = JsonLineDispatcher()
    dispatcher.register("task.run", lambda _params: DeferredResponse(lambda settle: settle(result={"done": True})))
    writes = []

    deferred = dispatcher.dispatch_async(_request("task.run"), writes.append)

    assert deferred is None
    assert json.loads(writes[0]) == {"version": 1, "id": "r1", "ok": True, "result": {"done": True}}
    sync = json.loads(dispatcher.dispatch(_request("task.run")))
    assert sync["error"]["code"] == "async_dispatch_required"
