"""Mocked tests for the Canva Connect Open WebUI tool.

No test contacts Canva. httpx.MockTransport answers the Connect API.
"""

from __future__ import annotations

import asyncio
import base64
import inspect
import json
import os
import stat
import urllib.parse
from pathlib import Path

import httpx
import pytest

import canva_connect_tool as tool
from canva_connect_tool import DEFAULT_SCOPES, Tools, _parse_pages, _pkce_challenge
from canva_oauth_callback import build_callback_page, main as callback_main


ACCESS = "access-token-PLAINTEXT-do-not-leak"
REFRESH = "refresh-token-PLAINTEXT-do-not-leak"
SECRET = "cnvca-test-secret-value-0123456789"
CLIENT = "OC-TEST-CLIENT"
USER = {"id": "user-1", "name": "Case User"}
OTHER = {"id": "user-2", "name": "Other User"}
PUBLIC_METHODS = {
    "connect_canva",
    "complete_canva_connection",
    "canva_connection_status",
    "disconnect_canva",
    "list_designs",
    "get_design",
    "create_design",
    "export_design",
    "upload_asset_from_url",
    "list_folder_items",
    "list_brand_templates",
    "get_brand_template_dataset",
    "autofill_brand_template",
}


class Clock:
    def __init__(self, value: float = 1_700_000_000.0) -> None:
        self.value = value

    def __call__(self) -> float:
        return self.value


def run(coro):
    return asyncio.run(coro)


def make_tools(tmp_path: Path, handler=None) -> Tools:
    tools = Tools()
    tools.valves.client_id = CLIENT
    tools.valves.client_secret = SECRET
    tools.valves.redirect_uri = "http://127.0.0.1:8765/callback"
    tools.valves.token_store_path = str(tmp_path / "canva_connect" / "tokens.json")
    tools._poll_interval_seconds = 0
    tools.valves.export_poll_seconds = 5
    tools._now = Clock()
    if handler is not None:
        tools._http_transport = httpx.MockTransport(handler)
    return tools


def note(bucket: list[dict], request: httpx.Request) -> dict:
    item = {
        "method": request.method,
        "path": request.url.path,
        "params": dict(request.url.params),
        "body": request.content.decode(),
        "authorization": request.headers.get("authorization", ""),
        "content_type": request.headers.get("content-type", ""),
    }
    bucket.append(item)
    return item


def token_json(access: str = ACCESS, refresh: str = REFRESH, scope: str | None = None) -> dict:
    return {
        "access_token": access,
        "refresh_token": refresh,
        "token_type": "Bearer",
        "expires_in": 14400,
        "scope": DEFAULT_SCOPES if scope is None else scope,
    }


def json_response(status: int, payload: dict, headers: dict | None = None) -> httpx.Response:
    return httpx.Response(status, json=payload, headers=headers)


def seed(
    tools: Tools,
    user_id: str = "user-1",
    access: str = ACCESS,
    refresh: str = REFRESH,
    expires_at: float | None = None,
    scope: str | None = None,
) -> None:
    if expires_at is None:
        expires_at = tools._now() + 3600
    path = Path(tools._store_path())
    data = {"version": 1, "users": {}}
    if path.exists() and path.stat().st_size:
        data = json.loads(path.read_text())
    data["users"][user_id] = {
        "access_token": tools._seal(access),
        "refresh_token": tools._seal(refresh),
        "expires_at": expires_at,
        "scope": DEFAULT_SCOPES if scope is None else scope,
        "token_type": "Bearer",
        "canva_user_id": "canva-user-" + user_id,
        "canva_team_id": "team-" + user_id,
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data))


def store(tools: Tools) -> dict:
    return json.loads(Path(tools._store_path()).read_text())


def authorize_query(message: str) -> dict[str, list[str]]:
    start = message.find("https://www.canva.com/api/oauth/authorize?")
    assert start >= 0, message
    url = message[start:].split()[0]
    return urllib.parse.parse_qs(urllib.parse.urlparse(url).query)


def basic(header: str) -> str:
    scheme, encoded = header.split(" ", 1)
    assert scheme == "Basic"
    return base64.b64decode(encoded).decode()


def forms(body: str) -> dict[str, list[str]]:
    return urllib.parse.parse_qs(body)


def test_public_methods_are_async_and_helpers_are_private():
    tools = Tools()
    names = {
        name
        for name, value in inspect.getmembers(tools, inspect.ismethod)
        if not name.startswith("_")
    }
    assert names == PUBLIC_METHODS
    for name in names:
        assert inspect.iscoroutinefunction(getattr(Tools, name))


def test_pages_parser():
    assert _parse_pages("") == []
    assert _parse_pages("2-4") == [2, 3, 4]
    assert _parse_pages("1, 5") == [1, 5]
    with pytest.raises(tool.CanvaError):
        _parse_pages("0")


def test_connect_and_exchange_uses_pkce_and_hides_secrets(tmp_path: Path):
    seen: list[dict] = []
    code = "auth-code-PLAINTEXT=with-equals"

    def handler(request: httpx.Request) -> httpx.Response:
        item = note(seen, request)
        if item["path"] == "/rest/v1/oauth/token":
            parsed = forms(item["body"])
            assert parsed["grant_type"] == ["authorization_code"]
            assert parsed["code"] == [code]
            assert "client_secret" not in parsed
            assert SECRET not in item["body"]
            assert basic(item["authorization"]) == f"{CLIENT}:{SECRET}"
            assert item["content_type"].startswith("application/x-www-form-urlencoded")
            verifier = parsed["code_verifier"][0]
            assert 43 <= len(verifier) <= 128
            assert verifier.replace("-", "").replace("_", "").isalnum()
            return json_response(200, token_json())
        if item["path"] == "/rest/v1/users/me":
            assert item["authorization"] == f"Bearer {ACCESS}"
            return json_response(200, {"team_user": {"user_id": "cu-1", "team_id": "ct-1"}})
        return json_response(500, {"code": "internal_error", "message": item["path"]})

    tools = make_tools(tmp_path, handler)
    started = run(tools.connect_canva(__user__=USER))
    query = authorize_query(started)
    assert query["code_challenge_method"] == ["S256"]
    assert query["response_type"] == ["code"]
    assert query["client_id"] == [CLIENT]
    assert query["redirect_uri"] == ["http://127.0.0.1:8765/callback"]
    assert "design:content:read" in query["scope"][0]
    assert "asset:write" in query["scope"][0]
    assert SECRET not in started
    assert "code_verifier" not in started

    snapshot = Path(tools._store_path()).read_text()
    assert "code_verifier" in snapshot
    pending = store(tools)["users"]["user-1"]["pending"]["code_verifier"]
    assert pending.startswith("v1.")

    tools.valves.redirect_uri = "https://evil.example/callback"
    redirect = (
        "Please finish with this link: "
        "http://127.0.0.1:8765/callback?code="
        + urllib.parse.quote(code, safe="")
        + "&state="
        + query["state"][0]
    )
    finished = run(tools.complete_canva_connection(redirect, __user__=USER))
    assert "Canva is connected" in finished
    assert "cu-1" in finished
    assert "ct-1" in finished
    assert ACCESS not in finished
    assert REFRESH not in finished
    assert code not in finished
    assert SECRET not in finished

    token_call = next(item for item in seen if item["path"] == "/rest/v1/oauth/token")
    parsed = forms(token_call["body"])
    verifier = parsed["code_verifier"][0]
    assert parsed["redirect_uri"] == ["http://127.0.0.1:8765/callback"]
    assert _pkce_challenge(verifier) == query["code_challenge"][0]
    assert verifier not in snapshot
    assert verifier not in started

    saved = Path(tools._store_path()).read_text()
    assert ACCESS not in saved
    assert REFRESH not in saved
    assert SECRET not in saved
    assert verifier not in saved
    mode = stat.S_IMODE(os.stat(tools._store_path()).st_mode)
    assert mode == 0o600
    directory_mode = stat.S_IMODE(os.stat(Path(tools._store_path()).parent).st_mode)
    assert directory_mode == 0o700

    before_status = len(seen)
    status = run(tools.canva_connection_status(__user__=USER))
    assert len(seen) == before_status
    assert "cu-1" in status
    assert "in 4 h" in status
    assert ACCESS not in status
    assert REFRESH not in status
    assert SECRET not in status


def test_state_mismatch_keeps_pending_and_wrong_state_is_rejected(tmp_path: Path):
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        note(seen, request)
        return json_response(500, {"code": "internal_error", "message": "should not be called yet"})

    tools = make_tools(tmp_path, handler)
    started = run(tools.connect_canva(__user__=USER))
    state = authorize_query(started)["state"][0]
    wrong = run(
        tools.complete_canva_connection(
            f"http://127.0.0.1:8765/callback?code=abc123456789&state=not-the-state",
            __user__=USER,
        )
    )
    assert "does not match" in wrong
    assert seen == []
    assert "pending" in store(tools)["users"]["user-1"]

    def handler_ok(request: httpx.Request) -> httpx.Response:
        item = note(seen, request)
        if item["path"] == "/rest/v1/oauth/token":
            return json_response(200, token_json())
        if item["path"] == "/rest/v1/users/me":
            return json_response(500, {"code": "internal_error", "message": "profile down"})
        return json_response(500, {"code": "internal_error", "message": item["path"]})

    tools._http_transport = httpx.MockTransport(handler_ok)
    finished = run(
        tools.complete_canva_connection(
            f"http://127.0.0.1:8765/callback?code=abc123456789&state={state}",
            __user__=USER,
        )
    )
    assert "Canva is connected" in finished
    assert "profile could not be read" in finished
    assert "refresh_token" in store(tools)["users"]["user-1"]
    assert "pending" not in store(tools)["users"]["user-1"]


def test_expired_attempt_and_access_denied_do_not_exchange(tmp_path: Path):
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        note(seen, request)
        raise AssertionError("token endpoint should not be called")

    tools = make_tools(tmp_path, handler)
    run(tools.connect_canva(__user__=USER))
    tools._now.value += 601
    expired = run(
        tools.complete_canva_connection(
            "http://127.0.0.1:8765/callback?code=abc123456789&state=whatever",
            __user__=USER,
        )
    )
    assert "expired" in expired
    assert "pending" not in store(tools)["users"]["user-1"]
    denied = run(
        tools.complete_canva_connection(
            "http://127.0.0.1:8765/callback?error=access_denied&state=x",
            __user__=USER,
        )
    )
    assert "cancelled" in denied
    assert seen == []
    missing = run(tools.connect_canva(__user__={}))
    assert "user id" in missing


def test_token_error_redacts_the_authorization_code(tmp_path: Path):
    code = "auth-code-PLAINTEXT-do-not-leak"

    def handler(request: httpx.Request) -> httpx.Response:
        return json_response(
            400,
            {"code": "invalid_grant", "message": f"code {code} already used"},
        )

    tools = make_tools(tmp_path, handler)
    started = run(tools.connect_canva(__user__=USER))
    state = authorize_query(started)["state"][0]
    result = run(
        tools.complete_canva_connection(
            f"http://127.0.0.1:8765/callback?code={code}&state={state}",
            __user__=USER,
        )
    )
    assert code not in result
    assert "rejected" in result.lower() or "already used" not in result or "[redacted]" in result
    assert "[redacted]" in result
    assert SECRET not in result


def test_refresh_rotates_and_retries_unauthorized(tmp_path: Path):
    seen: list[dict] = []
    design_calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        item = note(seen, request)
        if item["path"] == "/rest/v1/oauth/token":
            parsed = forms(item["body"])
            assert parsed["grant_type"] == ["refresh_token"]
            assert parsed["refresh_token"] == [REFRESH]
            assert SECRET not in item["body"]
            return json_response(
                200,
                token_json(access="access-token-ROTATED-do-not-leak", refresh="refresh-token-ROTATED-do-not-leak"),
            )
        if item["path"] == "/rest/v1/designs":
            design_calls["n"] += 1
            if item["authorization"].endswith(ACCESS):
                return json_response(401, {"code": "invalid_access_token", "message": f"bad {ACCESS}"})
            assert item["authorization"] == "Bearer access-token-ROTATED-do-not-leak"
            return json_response(
                200,
                {"items": [{"id": "DAFVztcvd9z", "title": "Summer fair", "page_count": 2, "urls": {}}]},
            )
        return json_response(500, {"code": "internal_error", "message": item["path"]})

    tools = make_tools(tmp_path, handler)
    seed(tools, expires_at=tools._now() + 3600)
    listed = run(tools.list_designs(query="fair", __user__=USER))
    assert "Summer fair" in listed
    assert "DAFVztcvd9z" in listed
    assert ACCESS not in listed
    assert "access-token-ROTATED-do-not-leak" not in listed
    assert design_calls["n"] == 2
    saved = Path(tools._store_path()).read_text()
    assert REFRESH not in saved
    assert "refresh-token-ROTATED-do-not-leak" not in saved
    assert tools._unseal(store(tools)["users"]["user-1"]["refresh_token"]) == "refresh-token-ROTATED-do-not-leak"

    tools._now.value += 20000
    seen.clear()

    def handler_second(request: httpx.Request) -> httpx.Response:
        item = note(seen, request)
        if item["path"] == "/rest/v1/oauth/token":
            parsed = forms(item["body"])
            assert parsed["refresh_token"] == ["refresh-token-ROTATED-do-not-leak"]
            return json_response(200, token_json(access="access-3-PLAINTEXT-do-not-leak", refresh="refresh-3-PLAINTEXT-do-not-leak"))
        if item["path"] == "/rest/v1/designs":
            return json_response(200, {"items": [{"id": "DAFVztcvd9z", "title": "Summer fair"}]})
        return json_response(500, {"code": "internal_error", "message": item["path"]})

    tools._http_transport = httpx.MockTransport(handler_second)
    again = run(tools.list_designs(__user__=USER))
    assert "Summer fair" in again
    assert "refresh-3-PLAINTEXT-do-not-leak" not in again


def test_parallel_refresh_uses_the_single_use_token_once(tmp_path: Path):
    refresh_calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/v1/oauth/token":
            parsed = forms(request.content.decode())
            presented = parsed["refresh_token"][0]
            refresh_calls.append(presented)
            if presented != REFRESH or refresh_calls.count(REFRESH) > 1:
                return json_response(400, {"code": "invalid_grant", "message": "Invalid refresh token"})
            return json_response(
                200,
                token_json(access="access-shared-PLAINTEXT-do-not-leak", refresh="refresh-shared-PLAINTEXT-do-not-leak"),
            )
        if request.url.path == "/rest/v1/designs":
            assert request.headers["authorization"] == "Bearer access-shared-PLAINTEXT-do-not-leak"
            return json_response(200, {"items": [{"id": "DAF111", "title": "Shared list"}]})
        return json_response(500, {"code": "internal_error", "message": request.url.path})

    tools = make_tools(tmp_path, handler)
    seed(tools, expires_at=0)

    async def both():
        return await asyncio.gather(
            tools.list_designs(__user__=USER),
            tools.list_designs(__user__=USER),
        )

    first, second = run(both())
    assert "Shared list" in first
    assert "Shared list" in second
    assert refresh_calls == [REFRESH]


def test_invalid_grant_disconnects_without_echoing_the_refresh_token(tmp_path: Path):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/rest/v1/oauth/token":
            return json_response(400, {"code": "invalid_grant", "message": f"Invalid refresh token {REFRESH}"})
        return json_response(500, {"code": "internal_error", "message": "designs should not be called"})

    tools = make_tools(tmp_path, handler)
    seed(tools, expires_at=0)
    result = run(tools.list_designs(__user__=USER))
    assert REFRESH not in result
    assert "[redacted]" in result
    assert "disconnected" in result.lower()
    assert "user-1" not in store(tools)["users"]


def test_missing_scope_rate_limit_and_search(tmp_path: Path):
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        item = note(seen, request)
        if item["path"] == "/rest/v1/designs" and item["params"].get("query") == "holiday":
            assert item["params"]["sort_by"] == "relevance"
            return json_response(
                429,
                {"code": "too_many_requests", "message": "Too many requests"},
                headers={"Retry-After": "30"},
            )
        if item["path"] == "/rest/v1/exports":
            return json_response(403, {"code": "missing_scope", "message": "Missing required scope"})
        return json_response(500, {"code": "internal_error", "message": item["path"]})

    tools = make_tools(tmp_path, handler)
    seed(tools, scope="asset:read")
    missing = run(tools.export_design(design_id="DAFVztcvd9z", file_format="png", __user__=USER))
    assert "design:content:read" in missing
    assert "connect again" in missing
    assert seen == []

    seed(tools, scope="")
    api_missing = run(tools.export_design(design_id="DAFVztcvd9z", file_format="pdf", __user__=USER))
    assert "missing_scope" in api_missing or "scope" in api_missing.lower()
    assert ACCESS not in api_missing

    seed(tools, scope=DEFAULT_SCOPES)
    seen.clear()
    limited = run(tools.list_designs(query="holiday", __user__=USER))
    assert "30" in limited
    assert "rate limit" in limited.lower()
    assert ACCESS not in limited


def test_create_get_export_upload_folder_and_autofill(tmp_path: Path):
    seen: list[dict] = []
    export_gets = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        item = note(seen, request)
        if item["method"] == "POST" and item["path"] == "/rest/v1/designs":
            body = json.loads(item["body"])
            assert body["design_type"] == {"type": "custom", "width": 1080, "height": 1350}
            assert body["title"] == "Market poster"
            return json_response(
                200,
                {
                    "design": {
                        "id": "DAFNEW123",
                        "title": "Market poster",
                        "urls": {"edit_url": "https://www.canva.com/api/design/new/edit"},
                    }
                },
            )
        if item["method"] == "GET" and item["path"] == "/rest/v1/designs/DAFVztcvd9z":
            return json_response(
                200,
                {"design": {"id": "DAFVztcvd9z", "title": "From a link", "page_count": 1, "urls": {}}},
            )
        if item["method"] == "POST" and item["path"] == "/rest/v1/exports":
            body = json.loads(item["body"])
            assert body["design_id"] == "DAFVztcvd9z"
            assert body["format"]["type"] == "pdf"
            assert body["format"]["pages"] == [2, 3, 4]
            assert body["format"]["size"] == "a4"
            return json_response(200, {"job": {"id": "job-export-1", "status": "in_progress"}})
        if item["path"] == "/rest/v1/exports/job-export-1":
            export_gets["n"] += 1
            if export_gets["n"] == 1:
                return json_response(200, {"job": {"id": "job-export-1", "status": "in_progress"}})
            return json_response(
                200,
                {
                    "job": {
                        "id": "job-export-1",
                        "status": "success",
                        "urls": ["https://export-download.canva.com/fair.pdf"],
                    }
                },
            )
        if item["method"] == "POST" and item["path"] == "/rest/v1/url-asset-uploads":
            body = json.loads(item["body"])
            assert body == {"name": "fair.png", "url": "https://cdn.example.com/photos/fair.png"}
            return json_response(200, {"job": {"id": "job-upload-1", "status": "in_progress"}})
        if item["path"] == "/rest/v1/url-asset-uploads/job-upload-1":
            return json_response(
                200,
                {
                    "job": {
                        "id": "job-upload-1",
                        "status": "success",
                        "asset": {"id": "Msd59349ff", "name": "fair.png", "type": "image"},
                    }
                },
            )
        if item["path"] == "/rest/v1/folders/root/items":
            assert "brand_template" in item["params"]["item_types"]
            return json_response(
                200,
                {
                    "items": [
                        {"type": "folder", "folder": {"id": "FAF123", "name": "Posters"}},
                        {
                            "type": "design",
                            "design": {
                                "id": "DAFVztcvd9z",
                                "title": "Summer fair",
                                "urls": {"edit_url": "https://www.canva.com/api/design/example/edit"},
                            },
                        },
                    ]
                },
            )
        if item["path"] == "/rest/v1/brand-templates":
            assert item["params"]["dataset"] == "non_empty"
            return json_response(
                200,
                {"items": [{"id": "DEMzWSwy3BI", "title": "Sale template", "create_url": "https://www.canva.com/design/template/remix"}]},
            )
        if item["path"] == "/rest/v1/brand-templates/DEMzWSwy3BI/dataset":
            return json_response(
                200,
                {"dataset": {"headline": {"type": "text"}, "photo": {"type": "image"}}},
            )
        if item["method"] == "POST" and item["path"] == "/rest/v1/autofills":
            body = json.loads(item["body"])
            assert body["type"] == "create_from_brand_template"
            assert body["brand_template_id"] == "DEMzWSwy3BI"
            assert body["data"]["headline"] == {"type": "text", "text": "Today only"}
            assert body["data"]["photo"] == {"type": "image", "asset_id": "Msd59349ff"}
            return json_response(200, {"job": {"id": "job-fill-1", "status": "in_progress"}})
        if item["path"] == "/rest/v1/autofills/job-fill-1":
            return json_response(
                200,
                {
                    "job": {
                        "id": "job-fill-1",
                        "status": "success",
                        "result": {
                            "type": "create_design",
                            "design": {
                                "id": "DAFFILL1",
                                "title": "Filled sale",
                                "urls": {"edit_url": "https://www.canva.com/api/design/filled/edit"},
                            },
                            "trial_information": {"uses_remaining": 2},
                        },
                    }
                },
            )
        return json_response(500, {"code": "internal_error", "message": f"{item['method']} {item['path']}"})

    tools = make_tools(tmp_path, handler)
    seed(tools)
    created = run(tools.create_design(title="Market poster", width=1080, height=1350, __user__=USER))
    assert "DAFNEW123" in created
    assert "7 days" in created
    assert ACCESS not in created

    fetched = run(tools.get_design("https://www.canva.com/design/DAFVztcvd9z/edit?utm=1", __user__=USER))
    assert "From a link" in fetched

    exported = run(
        tools.export_design(
            design_id="DAFVztcvd9z",
            file_format="pdf",
            pages="2-4",
            pdf_paper_size="a4",
            __user__=USER,
        )
    )
    assert "https://export-download.canva.com/fair.pdf" in exported
    assert "24 hours" in exported
    assert export_gets["n"] == 2
    assert ACCESS not in exported

    uploaded = run(
        tools.upload_asset_from_url("https://cdn.example.com/photos/fair.png", __user__=USER)
    )
    assert "Msd59349ff" in uploaded
    local = run(tools.upload_asset_from_url("http://127.0.0.1/secret.png", __user__=USER))
    assert "localhost" in local.lower() or "public" in local.lower()

    folder = run(tools.list_folder_items(include_brand_templates=True, __user__=USER))
    assert "Posters" in folder
    assert "FAF123" in folder

    templates = run(tools.list_brand_templates(autofill_only=True, __user__=USER))
    assert "DEMzWSwy3BI" in templates
    dataset = run(tools.get_brand_template_dataset("DEMzWSwy3BI", __user__=USER))
    assert "headline: text" in dataset
    assert "photo: image" in dataset

    filled = run(
        tools.autofill_brand_template(
            brand_template_id="DEMzWSwy3BI",
            data_json='{"headline": "Today only", "photo": {"type": "image", "asset_id": "Msd59349ff"}}',
            __user__=USER,
        )
    )
    assert "DAFFILL1" in filled
    assert "uses remaining: 2" in filled
    assert ACCESS not in filled


def test_create_validation_and_preferred_export_format(tmp_path: Path):
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        item = note(seen, request)
        if item["path"] == "/rest/v1/exports":
            body = json.loads(item["body"])
            assert body["format"]["type"] == "jpg"
            assert body["format"]["quality"] == 80
            return json_response(
                200,
                {"job": {"id": "job-jpg", "status": "failed", "error": {"code": "license_required", "message": "Premium element"}}},
            )
        return json_response(500, {"code": "internal_error", "message": item["path"]})

    tools = make_tools(tmp_path, handler)
    tiny = run(tools.create_design(width=10, height=10, __user__=USER))
    assert "40" in tiny and "8000" in tiny
    both = run(tools.create_design(preset="presentation", width=100, height=100, __user__=USER))
    assert "not both" in both
    huge = run(tools.create_design(width=8000, height=8000, __user__=USER))
    assert "25,000,000" in huge
    assert seen == []

    seed(tools)
    user = {"id": "user-1", "valves": Tools.UserValves(preferred_export_format="jpg")}
    failed = run(tools.export_design(design_id="DAFVztcvd9z", jpg_quality=80, __user__=user))
    assert "license_required" in failed
    assert "regular export quality" in failed


def test_disconnect_revokes_and_users_do_not_share_tokens(tmp_path: Path):
    seen: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        item = note(seen, request)
        if item["path"] == "/rest/v1/oauth/revoke":
            assert forms(item["body"])["token"] == [REFRESH]
            assert basic(item["authorization"]) == f"{CLIENT}:{SECRET}"
            assert SECRET not in item["body"]
            return json_response(200, {})
        if item["path"] == "/rest/v1/oauth/token":
            assert forms(item["body"])["refresh_token"] == ["refresh-user-2-PLAINTEXT-do-not-leak"]
            return json_response(
                200,
                token_json(access="access-user-2-new-do-not-leak", refresh="refresh-user-2-new-do-not-leak"),
            )
        if item["path"] == "/rest/v1/designs":
            return json_response(200, {"items": []})
        return json_response(500, {"code": "internal_error", "message": item["path"]})

    tools = make_tools(tmp_path, handler)
    seed(tools, user_id="user-1", refresh=REFRESH, expires_at=tools._now() + 3600)
    seed(
        tools,
        user_id="user-2",
        access="access-user-2-PLAINTEXT-do-not-leak",
        refresh="refresh-user-2-PLAINTEXT-do-not-leak",
        expires_at=0,
    )
    other_before = store(tools)["users"]["user-2"]["refresh_token"]
    listed = run(tools.list_designs(__user__=OTHER))
    assert "No designs matched." in listed
    assert store(tools)["users"]["user-1"]["refresh_token"] != other_before
    assert tools._unseal(store(tools)["users"]["user-1"]["refresh_token"]) == REFRESH

    disconnected = run(tools.disconnect_canva(__user__=USER))
    assert "revoked" in disconnected.lower()
    assert REFRESH not in disconnected
    assert "user-1" not in store(tools)["users"]
    assert "user-2" in store(tools)["users"]


def test_callback_page_escapes_and_refuses_every_interface():
    page = build_callback_page(
        "http://127.0.0.1:8765/callback?code=<script>alert(1)</script>&state=abc",
        {"code": ["<script>alert(1)</script>"], "state": ["abc"]},
    )
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;" in page
    assert "client secret" in page
    denied = build_callback_page(
        "http://127.0.0.1:8765/callback?error=access_denied",
        {"error": ["access_denied"]},
    )
    assert "did not grant access" in denied
    with pytest.raises(SystemExit):
        callback_main(["--host", "0.0.0.0"])


def test_missing_credentials_do_not_call_canva(tmp_path: Path):
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError(request.url)

    tools = make_tools(tmp_path, handler)
    tools.valves.client_secret = ""
    result = run(tools.connect_canva(__user__=USER))
    assert "client secret" in result.lower()
    assert "cnvca" not in result or "starts with cnvca" in result
