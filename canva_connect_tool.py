"""
title: Canva Connect
author: open-webui-canva-connect
description: Connect a user's Canva account and list, create, export, and autofill designs with the Canva Connect REST API. Performs OAuth authorization-code with PKCE on the Open WebUI server so a self-hosted instance does not need Canva's MCP login.
required_open_webui_version: 0.5.0
requirements: httpx
version: 1.0.0
licence: MIT
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
import urllib.parse
from datetime import datetime, timezone
from typing import Any

import httpx
from pydantic import BaseModel, Field

try:
    import fcntl
except ImportError:  # pragma: no cover - Windows hosts without fcntl
    fcntl = None


# Canva Connect (public/private apps), checked against the REST docs:
# https://www.canva.dev/docs/apps/rest-apis/authentication/
# Token endpoint is POST {api_base}/v1/oauth/token (not the MCP well-known /auth/v1 URL).
# Access tokens currently last 4 hours (expires_in). Refresh tokens are single-use and rotate.
AUTHORIZE_PATH = "/oauth/authorize"
TOKEN_PATH = "/v1/oauth/token"
REVOKE_PATH = "/v1/oauth/revoke"
PENDING_TTL_SECONDS = 10 * 60
REFRESH_SKEW_SECONDS = 60
STORE_READ_LIMIT = 5_000_000
DEFAULT_SCOPES = (
    "asset:read asset:write "
    "design:meta:read design:content:read design:content:write "
    "folder:read "
    "brandtemplate:meta:read brandtemplate:content:read "
    "profile:read"
)
EXPORT_FORMATS = {
    "png",
    "jpg",
    "gif",
    "pptx",
    "mp4",
    "pdf",
    "csv",
    "html_bundle",
    "html_standalone",
}
VIDEO_QUALITIES = {
    "horizontal_480p",
    "horizontal_720p",
    "horizontal_1080p",
    "horizontal_4k",
    "vertical_480p",
    "vertical_720p",
    "vertical_1080p",
    "vertical_4k",
}
DESIGN_SORTS = {
    "relevance",
    "modified_descending",
    "modified_ascending",
    "title_descending",
    "title_ascending",
}
FOLDER_SORTS = {
    "created_ascending",
    "created_descending",
    "modified_ascending",
    "modified_descending",
    "title_ascending",
    "title_descending",
}
OWNERSHIP = {"any", "owned", "shared"}
FOLDER_ITEM_TYPES = {"design", "folder", "image", "brand_template"}
KNOWN_PRESETS = ("doc", "email", "presentation", "whiteboard")
ERROR_HINTS = {
    "missing_scope": (
        "Enable the missing scope on the Canva integration, then disconnect and connect again. "
        "Write scopes do not include read."
    ),
    "license_required": "Try regular export quality, or use a Canva plan that includes the premium elements.",
    "approval_required": "This design needs reviewer approval in Canva before it can be exported.",
    "quota_exceeded": "The Canva autofill quota is used up.",
    "design_not_fillable": "This template has no autofill fields.",
    "autofill_data_invalid": "Call get_brand_template_dataset and match those field names and types.",
    "fetch_failed": "Canva could not download the URL. It must be public on the internet.",
    "file_too_big": "URL uploads of video are limited to 100 MB.",
    "import_failed": "Canva could not import that file.",
}


class CanvaError(Exception):
    """A message that is safe to show in chat. It must not contain tokens or secrets."""

    def __init__(self, message: str, *, invalid_grant: bool = False):
        super().__init__(message)
        self.invalid_grant = invalid_grant


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def _pkce_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return _b64url(digest)


def _new_verifier() -> str:
    # 64 bytes -> 86 unreserved characters, inside Canva's 43-128 range.
    verifier = secrets.token_urlsafe(64)
    if not 43 <= len(verifier) <= 128:
        raise CanvaError("Could not generate a PKCE code verifier.")
    return verifier


def _const_eq(left: str, right: str) -> bool:
    left_b = left.encode("utf-8")
    right_b = right.encode("utf-8")
    if len(left_b) != len(right_b):
        return False
    return hmac.compare_digest(left_b, right_b)


def _json_body(response: httpx.Response) -> Any:
    if not response.content:
        return {}
    try:
        return response.json()
    except json.JSONDecodeError:
        return {}


def _err_code(body: Any) -> str:
    if isinstance(body, dict) and body.get("code"):
        return str(body["code"])
    return ""


def _err_message(body: Any) -> str:
    if isinstance(body, dict) and body.get("message"):
        return str(body["message"])
    return ""


def _fmt_ts(value: Any) -> str:
    if not isinstance(value, (int, float)):
        return ""
    stamp = float(value)
    if stamp > 10_000_000_000:
        stamp = stamp / 1000
    try:
        moment = datetime.fromtimestamp(stamp, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return ""
    return moment.strftime("%Y-%m-%d %H:%M UTC")


def _fmt_remaining(seconds: float) -> str:
    if seconds <= 0:
        return "expired"
    minutes = int(seconds // 60)
    if minutes < 90:
        return f"in {max(minutes, 1)} min"
    hours, mins = divmod(minutes, 60)
    return f"in {hours} h {mins} min"


def _validate_redirect(uri: str) -> str | None:
    parsed = urllib.parse.urlparse(uri)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return "Redirect URI must be an absolute http or https URL."
    if parsed.fragment:
        return "Redirect URI must not include a # fragment."
    if parsed.scheme == "http" and host not in {"127.0.0.1", "localhost"}:
        return (
            "Canva only allows an http redirect on 127.0.0.1 or localhost. "
            "Use https for any other host."
        )
    return None


def _validate_https_base(url: str, label: str) -> str:
    cleaned = (url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme != "https" or not parsed.netloc:
        raise CanvaError(f"The {label} valve must be an https URL.")
    return cleaned


def _user_id(user: dict | None) -> str:
    if not isinstance(user, dict):
        raise CanvaError(
            "Open WebUI did not pass a user id, so Canva tokens cannot be stored for this person."
        )
    user_id = str(user.get("id") or "").strip()
    if not user_id:
        raise CanvaError(
            "Open WebUI did not pass a user id, so Canva tokens cannot be stored for this person."
        )
    return user_id


def _safe_id(value: str, label: str) -> str:
    text = (value or "").strip()
    if not text or any(piece in text for piece in ("/", "\\", "..", " ")):
        raise CanvaError(f"The {label} is missing or is not a valid id.")
    return text


def _coerce_design_id(value: str) -> str:
    text = (value or "").strip()
    match = re.search(r"/design/([A-Za-z0-9_-]{5,})", text)
    if match:
        return match.group(1)
    return text


def _clamp_limit(limit: int, default: int, maximum: int) -> int:
    try:
        number = int(limit)
    except (TypeError, ValueError):
        return default
    if number <= 0:
        return default
    return min(number, maximum)


def _parse_pages(pages: str | int | None) -> list[int]:
    if pages is None or pages == "" or pages == 0:
        return []
    text = str(pages).strip()
    if not text:
        return []
    found: list[int] = []
    for part in text.split(","):
        piece = part.strip()
        if not piece:
            continue
        if re.fullmatch(r"\d+\s*-\s*\d+", piece):
            start_s, end_s = re.split(r"\s*-\s*", piece)
            start, end = int(start_s), int(end_s)
            if start < 1 or end < start or end - start > 100:
                raise CanvaError(f"Page range `{piece}` is invalid. Page numbers start at 1.")
            found.extend(range(start, end + 1))
        elif re.fullmatch(r"\d+", piece):
            number = int(piece)
            if number < 1:
                raise CanvaError("Page numbers start at 1.")
            found.append(number)
        else:
            raise CanvaError(
                f"Could not read pages `{pages}`. Use numbers such as 1,2,5 or a range such as 2-4."
            )
    return found


def _normalize_scopes(scopes: str) -> str:
    seen: list[str] = []
    for piece in (scopes or "").replace(",", " ").split():
        if piece not in seen:
            seen.append(piece)
    return " ".join(seen)


def _parse_callback(pasted: str) -> tuple[str, str]:
    text = (pasted or "").strip().strip("`\"'").strip()
    if not text:
        raise CanvaError("Paste the full redirect URL from the browser address bar.")
    match = re.search(r"https?://\S+", text)
    if match:
        text = match.group(0).rstrip(").,>\"'")
    looks_like_query = (
        text.startswith("http://")
        or text.startswith("https://")
        or text.startswith("?")
        or "code=" in text
        or "error=" in text
    )
    if not looks_like_query:
        if len(text) < 8 or any(char.isspace() for char in text):
            raise CanvaError("Paste the full redirect URL from the browser address bar.")
        return text, ""
    if text.startswith("http://") or text.startswith("https://"):
        parsed = urllib.parse.urlparse(text)
        query = parsed.query or (parsed.fragment if "=" in parsed.fragment else "")
    else:
        query = text[1:] if text.startswith("?") else text
    params = urllib.parse.parse_qs(query, keep_blank_values=False)
    if "error" in params:
        err = params["error"][0]
        description = (params.get("error_description") or [""])[0]
        if err == "access_denied":
            raise CanvaError(
                "Canva did not grant access because the approval was cancelled. "
                "Start the connection again and approve the requested permissions."
            )
        detail = f" ({description})" if description else ""
        raise CanvaError(f"Canva returned OAuth error `{err}`{detail}. Start the connection again.")
    code = (params.get("code") or [""])[0].strip()
    state = (params.get("state") or [""])[0].strip()
    if not code:
        raise CanvaError(
            "That URL has no authorization code. Copy the entire address bar after Canva redirects."
        )
    return code, state


def _preferred_format(user: dict | None) -> str:
    if not isinstance(user, dict):
        return ""
    valves = user.get("valves")
    if valves is None:
        return ""
    raw = getattr(valves, "preferred_export_format", "")
    if not raw and isinstance(valves, dict):
        raw = valves.get("preferred_export_format", "")
    return str(raw or "").strip().lower()


def _normalize_autofill(data: dict[str, Any]) -> dict[str, Any]:
    normalized: dict[str, Any] = {}
    for name, value in data.items():
        field = str(name).strip()
        if not field:
            raise CanvaError("Autofill field names cannot be empty.")
        if isinstance(value, str):
            normalized[field] = {"type": "text", "text": value}
            continue
        if not isinstance(value, dict) or not value.get("type"):
            raise CanvaError(
                f"Autofill field `{field}` must be a string or an object with a type "
                "(text, image, video, chart, or sheet)."
            )
        normalized[field] = value
    if not normalized:
        raise CanvaError("Autofill data is empty.")
    return normalized


def _format_design(design: dict[str, Any]) -> str:
    title = design.get("title") or "(untitled)"
    design_id = design.get("id") or ""
    lines = [f"- {title} (id: {design_id})"]
    kinds = design.get("design_types") or []
    if kinds:
        lines.append(f"  type: {', '.join(str(kind) for kind in kinds)}")
    if design.get("page_count") is not None:
        lines.append(f"  pages: {design.get('page_count')}")
    updated = _fmt_ts(design.get("updated_at"))
    if updated:
        lines.append(f"  updated: {updated}")
    urls = design.get("urls") or {}
    edit = urls.get("edit_url") or design.get("url") or ""
    view = urls.get("view_url") or ""
    if edit:
        lines.append(f"  edit: {edit}")
    if view and view != edit:
        lines.append(f"  view: {view}")
    return "\n".join(lines)


def _format_folder_item(item: dict[str, Any]) -> str:
    kind = item.get("type") or "item"
    payload = item.get(kind) if isinstance(item.get(kind), dict) else item
    if not isinstance(payload, dict):
        payload = {}
    if kind == "design":
        label = payload.get("title") or "(untitled design)"
    elif kind == "brand_template":
        label = payload.get("title") or "(untitled template)"
    else:
        label = payload.get("name") or payload.get("title") or "(untitled)"
    lines = [f"- [{kind}] {label} (id: {payload.get('id') or ''})"]
    updated = _fmt_ts(payload.get("updated_at"))
    if updated:
        lines.append(f"  updated: {updated}")
    if payload.get("create_url"):
        lines.append(f"  create from template: {payload['create_url']}")
    urls = payload.get("urls") or {}
    if urls.get("edit_url"):
        lines.append(f"  edit: {urls['edit_url']}")
    return "\n".join(lines)


def _format_template(item: dict[str, Any]) -> str:
    lines = [f"- {item.get('title') or '(untitled)'} (id: {item.get('id') or ''})"]
    updated = _fmt_ts(item.get("updated_at"))
    if updated:
        lines.append(f"  updated: {updated}")
    if item.get("view_url"):
        lines.append(f"  view: {item['view_url']}")
    if item.get("create_url"):
        lines.append(f"  create: {item['create_url']}")
    return "\n".join(lines)


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    blocks = bytearray()
    counter = 0
    while len(blocks) < length:
        block = hmac.new(
            key,
            b"canva-connect-stream|" + nonce + counter.to_bytes(4, "big"),
            hashlib.sha256,
        ).digest()
        blocks.extend(block)
        counter += 1
    return bytes(blocks[:length])


class Tools:
    """Open WebUI tool. Public methods are exposed to the model. Helpers start with `_`."""

    class Valves(BaseModel):
        client_id: str = Field(
            default="",
            description="Canva integration client ID from Outside Canva > Configuration > Credentials.",
        )
        client_secret: str = Field(
            default="",
            description="Canva client secret. It is shown once and starts with cnvca. Never paste it into chat.",
        )
        redirect_uri: str = Field(
            default="http://127.0.0.1:8765/callback",
            description=(
                "Must match a Redirect URL on the Canva integration exactly. "
                "Default: http://127.0.0.1:8765/callback"
            ),
        )
        scopes: str = Field(
            default=DEFAULT_SCOPES,
            description=(
                "Space-separated Canva scopes. Each one must also be enabled on the integration. "
                "Write does not include read."
            ),
        )
        token_store_path: str = Field(
            default="",
            description=(
                "File for sealed per-user tokens. Empty uses $DATA_DIR/canva_connect/tokens.json "
                "when DATA_DIR or /app/backend/data exists, otherwise ~/.open-webui/canva_connect/tokens.json."
            ),
        )
        api_base_url: str = Field(
            default="https://api.canva.com/rest",
            description="Canva Connect API origin. Use https://api.canva.cn/rest in China.",
        )
        authorize_base_url: str = Field(
            default="https://www.canva.com/api",
            description="Canva authorize origin. Use https://www.canva.cn/api in China.",
        )
        export_poll_seconds: int = Field(
            default=40,
            description="How long to wait for an export, upload, or autofill job before returning its id. Capped at 180.",
        )

    class UserValves(BaseModel):
        preferred_export_format: str = Field(
            default="png",
            description="Export format used when a request does not name one: png, jpg, pdf, gif, pptx, mp4, csv, html_bundle, or html_standalone.",
        )

    def __init__(self) -> None:
        self.valves = self.Valves()
        self._now = time.time
        self._poll_interval_seconds = 2.0
        self._timeout = 45.0
        self._http_transport: httpx.BaseTransport | None = None
        self._seal_key: bytes | None = None
        self._seal_key_id: tuple[str, str] | None = None
        self._async_lock: asyncio.Lock | None = None
        self._async_lock_loop: asyncio.AbstractEventLoop | None = None

    async def connect_canva(self, __user__: dict | None = None) -> str:
        """
        Start connecting the current user's Canva account.
        Call this when the user wants to connect, link, or sign in to Canva.
        Show the returned URL unchanged and ask them to paste the full redirect URL back.
        Do not invent an authorization code and do not ask for the client secret.

        :return: Instructions and the Canva authorization URL. No tokens or secrets.
        """
        try:
            self._check_config()
            user_id = _user_id(__user__)
            url, redirect = await asyncio.to_thread(self._sync_begin_connect, user_id)
            return self._connect_message(url, redirect)
        except CanvaError as exc:
            return str(exc)
        except AssertionError:
            raise
        except Exception as exc:
            return f"Unexpected error starting the Canva connection ({exc.__class__.__name__})."

    async def complete_canva_connection(
        self, redirect_url: str, __user__: dict | None = None
    ) -> str:
        """
        Finish connecting Canva by exchanging the redirect URL or authorization code the user pasted.
        Call this only with the URL or code the user just pasted. Pass it through unchanged.
        The code works once and only matches the sign-in started for this user.

        :param redirect_url: The full browser address-bar URL after Canva redirects, or the authorization code from that URL.
        :return: Whether Canva is connected, plus the Canva user id and granted scopes. Never tokens.
        """
        try:
            self._check_config()
            user_id = _user_id(__user__)
            code, state = _parse_callback(redirect_url)
            meta = await asyncio.to_thread(self._sync_complete_connect, user_id, code, state)
        except CanvaError as exc:
            return str(exc)
        except AssertionError:
            raise
        except Exception as exc:
            return f"Unexpected error finishing the Canva connection ({exc.__class__.__name__})."

        profile_note = ""
        canva_user = ""
        team_id = ""
        try:
            profile = await self._api_json(
                user_id, "GET", "/v1/users/me", scope="", retry_auth=False
            )
            team_user = profile.get("team_user") if isinstance(profile, dict) else None
            if isinstance(team_user, dict):
                canva_user = str(team_user.get("user_id") or "")
                team_id = str(team_user.get("team_id") or "")
                await asyncio.to_thread(self._sync_save_profile, user_id, canva_user, team_id)
        except CanvaError as exc:
            profile_note = str(exc)

        lines = ["Canva is connected for this user."]
        if canva_user:
            lines.append(f"Canva user id: {canva_user}")
        if team_id:
            lines.append(f"Canva team id: {team_id}")
        lines.append(f"Scopes: {meta.get('scope') or '(not listed)'}")
        expires_in = meta.get("expires_in")
        if expires_in:
            lines.append(
                f"Access token lifetime: {int(float(expires_in))} seconds. It refreshes automatically."
            )
        lines.append("Tokens stay on this server and are not shown here.")
        if profile_note:
            lines.append(f"Connected, but the Canva profile could not be read. {profile_note}")
        return "\n".join(lines)

    async def canva_connection_status(self, __user__: dict | None = None) -> str:
        """
        Report whether the current user has connected Canva.
        Call this before asking the user to connect again.
        This does not call Canva and does not reveal tokens.

        :return: Connection status, granted scopes, and access-token expiry.
        """
        try:
            user_id = _user_id(__user__)
            return await asyncio.to_thread(self._sync_status, user_id)
        except CanvaError as exc:
            return str(exc)
        except AssertionError:
            raise
        except Exception as exc:
            return f"Unexpected error reading Canva status ({exc.__class__.__name__})."

    async def disconnect_canva(self, __user__: dict | None = None) -> str:
        """
        Disconnect the current user's Canva account.
        Revokes the refresh token at Canva, which also revokes its access tokens and the user's consent, then deletes the saved tokens.

        :return: Whether the local tokens were removed and whether Canva confirmed revocation.
        """
        try:
            user_id = _user_id(__user__)
            return await asyncio.to_thread(self._sync_disconnect, user_id)
        except CanvaError as exc:
            return str(exc)
        except AssertionError:
            raise
        except Exception as exc:
            return f"Unexpected error disconnecting Canva ({exc.__class__.__name__})."

    async def list_designs(
        self,
        query: str = "",
        ownership: str = "",
        sort_by: str = "",
        limit: int = 25,
        continuation: str = "",
        __user__: dict | None = None,
    ) -> str:
        """
        List or search designs in the connected Canva account.
        Use this when the user wants to browse designs or find one by words in the title.
        Pass continuation back, unchanged, to get the next page. Do not invent design ids.

        :param query: Search words. Empty lists designs instead of searching.
        :param ownership: any, owned, or shared. Empty means any.
        :param sort_by: relevance, modified_descending, modified_ascending, title_descending, or title_ascending. Empty uses relevance for a search and modified_descending otherwise.
        :param limit: How many designs to return, from 1 to 100.
        :param continuation: Continuation token from a previous page. Empty for the first page.
        :return: Design titles, ids, and edit links.
        """
        try:
            user_id = _user_id(__user__)
            ownership_value = (ownership or "any").strip().lower()
            if ownership_value not in OWNERSHIP:
                raise CanvaError("ownership must be any, owned, or shared.")
            sort_value = (sort_by or "").strip().lower()
            if not sort_value:
                sort_value = "relevance" if query.strip() else "modified_descending"
            if sort_value not in DESIGN_SORTS:
                raise CanvaError(
                    "sort_by must be relevance, modified_descending, modified_ascending, "
                    "title_descending, or title_ascending."
                )
            if len(query) > 255:
                raise CanvaError("The design search must be 255 characters or fewer.")
            params: dict[str, Any] = {
                "ownership": ownership_value,
                "sort_by": sort_value,
                "limit": _clamp_limit(limit, 25, 100),
            }
            if query.strip():
                params["query"] = query.strip()
            if continuation.strip():
                params["continuation"] = continuation.strip()
            payload = await self._api_json(
                user_id,
                "GET",
                "/v1/designs",
                scope="design:meta:read",
                params=params,
            )
            return _format_collection(
                payload,
                "design",
                "No designs matched.",
                _format_design,
            )
        except CanvaError as exc:
            return str(exc)
        except AssertionError:
            raise
        except Exception as exc:
            return f"Unexpected error listing Canva designs ({exc.__class__.__name__})."

    async def get_design(self, design_id: str, __user__: dict | None = None) -> str:
        """
        Get one Canva design by id or by a canva.com design URL.
        Use this after list_designs when the user wants details or the edit link for a specific design.

        :param design_id: The design id, such as DAFVztcvd9z, or a Canva design URL.
        :return: The design's title, id, page count, and edit link.
        """
        try:
            user_id = _user_id(__user__)
            design_key = _safe_id(_coerce_design_id(design_id), "design id")
            payload = await self._api_json(
                user_id,
                "GET",
                f"/v1/designs/{urllib.parse.quote(design_key, safe='')}",
                scope="design:meta:read",
            )
            design = payload.get("design") if isinstance(payload, dict) else None
            if not isinstance(design, dict):
                raise CanvaError("Canva did not return that design.")
            return _format_design(design)
        except CanvaError as exc:
            return str(exc)
        except AssertionError:
            raise
        except Exception as exc:
            return f"Unexpected error reading a Canva design ({exc.__class__.__name__})."

    async def create_design(
        self,
        title: str = "",
        preset: str = "",
        width: int = 0,
        height: int = 0,
        asset_id: str = "",
        __user__: dict | None = None,
    ) -> str:
        """
        Create a Canva design from a preset type or from a custom pixel size.
        Presets are doc, email, presentation, and whiteboard.
        For a social post or other size, leave preset empty and set width and height, for example 1080 and 1350.
        A blank design that nobody edits is permanently deleted after 7 days.

        :param title: Name of the new design. Empty lets Canva name it.
        :param preset: doc, email, presentation, or whiteboard. Empty when width and height are set.
        :param width: Custom width in pixels, from 40 to 8000. Use with height.
        :param height: Custom height in pixels, from 40 to 8000. Use with width.
        :param asset_id: Optional image asset id to place in the design.
        :return: The new design id and edit link.
        """
        try:
            user_id = _user_id(__user__)
            body = self._create_design_body(title, preset, width, height, asset_id)
            payload = await self._api_json(
                user_id,
                "POST",
                "/v1/designs",
                scope="design:content:write",
                json_body=body,
            )
            design = payload.get("design") if isinstance(payload, dict) else None
            if not isinstance(design, dict):
                raise CanvaError("Canva did not return the new design.")
            return (
                "Created a Canva design.\n"
                + _format_design(design)
                + "\nBlank designs that nobody edits are permanently deleted after 7 days."
            )
        except CanvaError as exc:
            return str(exc)
        except AssertionError:
            raise
        except Exception as exc:
            return f"Unexpected error creating a Canva design ({exc.__class__.__name__})."

    async def export_design(
        self,
        design_id: str = "",
        file_format: str = "",
        pages: str = "",
        width: int = 0,
        height: int = 0,
        jpg_quality: int = 90,
        pdf_paper_size: str = "",
        export_quality: str = "regular",
        video_quality: str = "",
        transparent_background: bool = False,
        job_id: str = "",
        __user__: dict | None = None,
    ) -> str:
        """
        Export a Canva design and return the download link or links.
        Download links expire after 24 hours.
        If the export is still running, call this again with the returned job_id.

        :param design_id: Design id or Canva design URL. Not required when job_id is set.
        :param file_format: png, jpg, pdf, gif, pptx, mp4, csv, html_bundle, or html_standalone. Empty uses the user's preferred format, otherwise png.
        :param pages: Pages to export, such as 1,2,5 or 2-4. Empty exports all pages. Page numbers start at 1.
        :param width: Optional export width in pixels for png, jpg, or gif.
        :param height: Optional export height in pixels for png, jpg, or gif.
        :param jpg_quality: JPEG quality from 1 to 100. Used only for jpg.
        :param pdf_paper_size: a4, a3, letter, or legal. Used for Canva Docs PDF export.
        :param export_quality: regular or pro. pro can fail when the design has unpaid premium elements.
        :param video_quality: For mp4, one of horizontal_1080p, vertical_1080p, horizontal_720p, vertical_720p, horizontal_480p, vertical_480p, horizontal_4k, vertical_4k. Empty uses horizontal_1080p.
        :param transparent_background: Request a transparent PNG. Requires a Canva plan with that feature.
        :param job_id: An existing export job id to check, instead of starting a new export.
        :return: Download URLs, or the job id if the export is still running.
        """
        try:
            user_id = _user_id(__user__)
            if job_id.strip():
                export_id = _safe_id(job_id, "export job id")
                payload = await self._poll(
                    user_id,
                    f"/v1/exports/{urllib.parse.quote(export_id, safe='')}",
                    "design:content:read",
                )
                return self._format_export(payload, export_id)
            design_key = _safe_id(_coerce_design_id(design_id), "design id")
            fmt_name = self._export_format_name(file_format, __user__)
            body = {
                "design_id": design_key,
                "format": self._build_export_format(
                    fmt_name,
                    pages,
                    width,
                    height,
                    jpg_quality,
                    pdf_paper_size,
                    export_quality,
                    video_quality,
                    transparent_background,
                ),
            }
            payload = await self._api_json(
                user_id,
                "POST",
                "/v1/exports",
                scope="design:content:read",
                json_body=body,
            )
            export_id = str(((payload.get("job") or {}) if isinstance(payload, dict) else {}).get("id") or "")
            status = str(((payload.get("job") or {}) if isinstance(payload, dict) else {}).get("status") or "")
            if status == "in_progress" and export_id:
                payload = await self._poll(
                    user_id,
                    f"/v1/exports/{urllib.parse.quote(export_id, safe='')}",
                    "design:content:read",
                )
            return self._format_export(payload, export_id)
        except CanvaError as exc:
            return str(exc)
        except AssertionError:
            raise
        except Exception as exc:
            return f"Unexpected error exporting a Canva design ({exc.__class__.__name__})."

    async def upload_asset_from_url(
        self,
        url: str = "",
        name: str = "",
        job_id: str = "",
        __user__: dict | None = None,
    ) -> str:
        """
        Upload an image or video into the user's Canva library from a public URL.
        Canva's servers download the URL, so localhost and private links will not work.
        Video URL uploads are limited to 100 MB. If the job is still running, call this again with job_id.

        :param url: Public https or http URL of the file. Not required when job_id is set.
        :param name: Asset name. Empty uses the file name from the URL.
        :param job_id: An existing URL upload job id to check, instead of starting a new upload.
        :return: The new asset id, or the job id if the upload is still running.
        """
        try:
            user_id = _user_id(__user__)
            if job_id.strip():
                upload_id = _safe_id(job_id, "upload job id")
                payload = await self._poll(
                    user_id,
                    f"/v1/url-asset-uploads/{urllib.parse.quote(upload_id, safe='')}",
                    "asset:write",
                )
                return self._format_upload(payload, upload_id)
            asset_url = self._public_asset_url(url)
            asset_name = (name or "").strip() or _filename_from_url(asset_url)
            if not 1 <= len(asset_name) <= 255:
                raise CanvaError("The asset name must be between 1 and 255 characters.")
            payload = await self._api_json(
                user_id,
                "POST",
                "/v1/url-asset-uploads",
                scope="asset:write",
                json_body={"name": asset_name, "url": asset_url},
            )
            upload_id = str(((payload.get("job") or {}) if isinstance(payload, dict) else {}).get("id") or "")
            status = str(((payload.get("job") or {}) if isinstance(payload, dict) else {}).get("status") or "")
            if status == "in_progress" and upload_id:
                payload = await self._poll(
                    user_id,
                    f"/v1/url-asset-uploads/{urllib.parse.quote(upload_id, safe='')}",
                    "asset:write",
                )
            return self._format_upload(payload, upload_id)
        except CanvaError as exc:
            return str(exc)
        except AssertionError:
            raise
        except Exception as exc:
            return f"Unexpected error uploading a Canva asset ({exc.__class__.__name__})."

    async def list_folder_items(
        self,
        folder_id: str = "root",
        item_types: str = "",
        sort_by: str = "",
        limit: int = 25,
        continuation: str = "",
        include_brand_templates: bool = False,
        __user__: dict | None = None,
    ) -> str:
        """
        List designs, folders, and images in a Canva folder.
        The library root is folder id root. The uploads folder is folder id uploads.
        Brand templates are omitted unless include_brand_templates is true or item_types includes brand_template.

        :param folder_id: Folder id, or root, or uploads.
        :param item_types: Comma-separated types: design, folder, image, brand_template. Empty uses Canva's default.
        :param sort_by: created_ascending, created_descending, modified_ascending, modified_descending, title_ascending, or title_descending.
        :param limit: How many items to return, from 1 to 100.
        :param continuation: Continuation token from a previous page.
        :param include_brand_templates: Also list brand templates. Requires a Canva plan that has them.
        :return: Folder items with their type and id.
        """
        try:
            user_id = _user_id(__user__)
            folder_key = _safe_id(folder_id or "root", "folder id")
            params: dict[str, Any] = {"limit": _clamp_limit(limit, 25, 100)}
            types = self._folder_types(item_types, include_brand_templates)
            if types:
                params["item_types"] = types
            sort_value = (sort_by or "").strip().lower()
            if sort_value:
                if sort_value not in FOLDER_SORTS:
                    raise CanvaError(
                        "sort_by must be created_ascending, created_descending, modified_ascending, "
                        "modified_descending, title_ascending, or title_descending."
                    )
                params["sort_by"] = sort_value
            if continuation.strip():
                params["continuation"] = continuation.strip()
            payload = await self._api_json(
                user_id,
                "GET",
                f"/v1/folders/{urllib.parse.quote(folder_key, safe='')}/items",
                scope="folder:read",
                params=params,
            )
            return _format_collection(payload, "item", "That folder is empty.", _format_folder_item)
        except CanvaError as exc:
            return str(exc)
        except AssertionError:
            raise
        except Exception as exc:
            return f"Unexpected error listing a Canva folder ({exc.__class__.__name__})."

    async def list_brand_templates(
        self,
        query: str = "",
        ownership: str = "",
        sort_by: str = "",
        limit: int = 25,
        continuation: str = "",
        autofill_only: bool = False,
        __user__: dict | None = None,
    ) -> str:
        """
        List brand templates the connected user can use.
        Brand templates require a Canva plan such as Pro, Teams, or Enterprise, and a role that can access them.
        Use autofill_only when the user wants templates that have autofill fields.

        :param query: Search words. Empty lists templates.
        :param ownership: any, owned, or shared. Empty means any.
        :param sort_by: relevance, modified_descending, modified_ascending, title_descending, or title_ascending.
        :param limit: How many templates to return, from 1 to 100.
        :param continuation: Continuation token from a previous page.
        :param autofill_only: Only return templates that have autofill data fields.
        :return: Template titles, ids, and links.
        """
        try:
            user_id = _user_id(__user__)
            ownership_value = (ownership or "any").strip().lower()
            if ownership_value not in OWNERSHIP:
                raise CanvaError("ownership must be any, owned, or shared.")
            sort_value = (sort_by or "").strip().lower()
            if sort_value and sort_value not in DESIGN_SORTS:
                raise CanvaError(
                    "sort_by must be relevance, modified_descending, modified_ascending, "
                    "title_descending, or title_ascending."
                )
            params: dict[str, Any] = {
                "ownership": ownership_value,
                "limit": _clamp_limit(limit, 25, 100),
            }
            if query.strip():
                params["query"] = query.strip()
            if sort_value:
                params["sort_by"] = sort_value
            if continuation.strip():
                params["continuation"] = continuation.strip()
            if autofill_only:
                params["dataset"] = "non_empty"
            payload = await self._api_json(
                user_id,
                "GET",
                "/v1/brand-templates",
                scope="brandtemplate:meta:read",
                params=params,
            )
            return _format_collection(
                payload,
                "brand template",
                "No brand templates matched. The account may not have brand templates on this plan.",
                _format_template,
            )
        except CanvaError as exc:
            return str(exc)
        except AssertionError:
            raise
        except Exception as exc:
            return f"Unexpected error listing Canva brand templates ({exc.__class__.__name__})."

    async def get_brand_template_dataset(
        self, brand_template_id: str, __user__: dict | None = None
    ) -> str:
        """
        List the autofill fields on a brand template and the type each field accepts.
        Call this before autofill_brand_template. Requires a Canva plan with brand templates.

        :param brand_template_id: The brand template id from list_brand_templates.
        :return: Field names, types, and an example JSON object to pass to autofill.
        """
        try:
            user_id = _user_id(__user__)
            template_id = _safe_id(brand_template_id, "brand template id")
            payload = await self._api_json(
                user_id,
                "GET",
                f"/v1/brand-templates/{urllib.parse.quote(template_id, safe='')}/dataset",
                scope="brandtemplate:content:read",
            )
            dataset = payload.get("dataset") if isinstance(payload, dict) else None
            if not isinstance(dataset, dict) or not dataset:
                return "This brand template has no autofill fields."
            lines = ["Autofill fields:"]
            example: dict[str, Any] = {}
            for name, spec in dataset.items():
                kind = spec.get("type") if isinstance(spec, dict) else "unknown"
                lines.append(f"- {name}: {kind}")
                if kind == "text":
                    example[str(name)] = "text value"
                elif kind == "image":
                    example[str(name)] = {"type": "image", "asset_id": "ASSET_ID"}
                elif kind == "video":
                    example[str(name)] = {"type": "video", "asset_id": "ASSET_ID"}
                else:
                    example[str(name)] = {"type": kind}
            lines.append("Example data_json:")
            lines.append(json.dumps(example, indent=2))
            lines.append("A plain string is sent as text. Image fields need an asset id from upload_asset_from_url.")
            return "\n".join(lines)
        except CanvaError as exc:
            return str(exc)
        except AssertionError:
            raise
        except Exception as exc:
            return f"Unexpected error reading a Canva template dataset ({exc.__class__.__name__})."

    async def autofill_brand_template(
        self,
        brand_template_id: str = "",
        data_json: str = "",
        title: str = "",
        job_id: str = "",
        __user__: dict | None = None,
    ) -> str:
        """
        Create a design by filling a brand template's autofill fields.
        Get the field names from get_brand_template_dataset first.
        Autofill requires Canva Pro, Teams, Enterprise, or a remaining autofill trial.
        If the job is still running, call this again with job_id.

        :param brand_template_id: Brand template id. Not required when job_id is set.
        :param data_json: JSON object of field names to values. A string value is sent as text. Image values look like {"type":"image","asset_id":"..."}.
        :param title: Title for the new design. Empty keeps the template title.
        :param job_id: An existing autofill job id to check, instead of starting a new job.
        :return: The new design id and edit link, or the job id if autofill is still running.
        """
        try:
            user_id = _user_id(__user__)
            if job_id.strip():
                autofill_id = _safe_id(job_id, "autofill job id")
                payload = await self._poll(
                    user_id,
                    f"/v1/autofills/{urllib.parse.quote(autofill_id, safe='')}",
                    "design:content:write",
                )
                return self._format_autofill(payload, autofill_id)
            template_id = _safe_id(brand_template_id, "brand template id")
            data = self._parse_autofill_data(data_json)
            body: dict[str, Any] = {
                "type": "create_from_brand_template",
                "brand_template_id": template_id,
                "data": data,
            }
            cleaned_title = (title or "").strip()
            if cleaned_title:
                if not 1 <= len(cleaned_title) <= 255:
                    raise CanvaError("The design title must be between 1 and 255 characters.")
                body["title"] = cleaned_title
            payload = await self._api_json(
                user_id,
                "POST",
                "/v1/autofills",
                scope="design:content:write",
                json_body=body,
            )
            autofill_id = str(((payload.get("job") or {}) if isinstance(payload, dict) else {}).get("id") or "")
            status = str(((payload.get("job") or {}) if isinstance(payload, dict) else {}).get("status") or "")
            if status == "in_progress" and autofill_id:
                payload = await self._poll(
                    user_id,
                    f"/v1/autofills/{urllib.parse.quote(autofill_id, safe='')}",
                    "design:content:write",
                )
            return self._format_autofill(payload, autofill_id)
        except CanvaError as exc:
            return str(exc)
        except AssertionError:
            raise
        except Exception as exc:
            return f"Unexpected error autofilling a Canva template ({exc.__class__.__name__})."

    def _check_config(self) -> None:
        if not self._client_id():
            raise CanvaError(
                "The Canva client ID valve is empty. An admin must set it from the Canva "
                "Developer Portal. Do not paste a client secret into chat."
            )
        secret = self._client_secret()
        if not secret:
            raise CanvaError(
                "The Canva client secret valve is empty. An admin must set it from the Canva "
                "Developer Portal. Do not paste the client secret into chat."
            )
        if len(secret) < 12:
            raise CanvaError(
                "The Canva client secret in Valves looks incomplete. Paste the full secret. "
                "It starts with cnvca and is shown only once."
            )
        redirect_error = _validate_redirect(self._redirect_uri())
        if redirect_error:
            raise CanvaError(redirect_error)
        if not self._scopes():
            raise CanvaError(
                "The scopes valve is empty. Set the scopes that are enabled on the Canva integration."
            )
        _validate_https_base(self.valves.api_base_url, "API base URL")
        _validate_https_base(self.valves.authorize_base_url, "authorize base URL")

    def _client_id(self) -> str:
        return (self.valves.client_id or "").strip()

    def _client_secret(self) -> str:
        return (self.valves.client_secret or "").strip()

    def _redirect_uri(self) -> str:
        return (self.valves.redirect_uri or "").strip()

    def _scopes(self) -> str:
        return _normalize_scopes(self.valves.scopes or "")

    def _api_root(self) -> str:
        return _validate_https_base(self.valves.api_base_url, "API base URL")

    def _basic_auth(self) -> str:
        raw = f"{self._client_id()}:{self._client_secret()}".encode("utf-8")
        return "Basic " + base64.b64encode(raw).decode("ascii")

    def _redact(self, text: str, *extra: str) -> str:
        if not text:
            return ""
        for secret in (self._client_secret(), *extra):
            if not secret or len(secret) < 12:
                continue
            text = text.replace(secret, "[redacted]")
            encoded = urllib.parse.quote(secret, safe="")
            if encoded and encoded != secret:
                text = text.replace(encoded, "[redacted]")
        return text

    def _sealing_key(self) -> bytes:
        client_id = self._client_id()
        secret = self._client_secret()
        if not client_id or not secret:
            raise CanvaError("Canva client credentials are missing, so tokens cannot be stored.")
        key_id = (client_id, secret)
        if self._seal_key is not None and self._seal_key_id == key_id:
            return self._seal_key
        salt = b"canva-connect-open-webui-v1|" + client_id.encode("utf-8")
        key = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt, 50_000, dklen=32)
        self._seal_key = key
        self._seal_key_id = key_id
        return key

    def _seal(self, plaintext: str) -> str:
        key = self._sealing_key()
        nonce = secrets.token_bytes(16)
        data = plaintext.encode("utf-8")
        ciphertext = bytes(a ^ b for a, b in zip(data, _keystream(key, nonce, len(data))))
        mac = hmac.new(key, b"canva-connect-seal|" + nonce + ciphertext, hashlib.sha256).digest()
        return "v1." + _b64url(nonce + mac + ciphertext)

    def _unseal(self, sealed: str) -> str:
        if not isinstance(sealed, str) or not sealed.startswith("v1."):
            raise CanvaError(
                "Saved Canva tokens could not be unlocked. Connect this user again."
            )
        try:
            raw = _b64url_decode(sealed[3:])
        except (ValueError, TypeError) as exc:
            raise CanvaError(
                "Saved Canva tokens could not be unlocked. Connect this user again."
            ) from exc
        if len(raw) < 48:
            raise CanvaError("Saved Canva tokens could not be unlocked. Connect this user again.")
        nonce, mac, ciphertext = raw[:16], raw[16:48], raw[48:]
        key = self._sealing_key()
        expected = hmac.new(key, b"canva-connect-seal|" + nonce + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(mac, expected):
            raise CanvaError(
                "Saved Canva tokens could not be unlocked with the current client secret. "
                "If the secret changed, connect this user again."
            )
        plain = bytes(a ^ b for a, b in zip(ciphertext, _keystream(key, nonce, len(ciphertext))))
        try:
            return plain.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CanvaError(
                "Saved Canva tokens could not be unlocked. Connect this user again."
            ) from exc

    def _store_path(self) -> str:
        configured = (self.valves.token_store_path or "").strip()
        if configured:
            return os.path.abspath(os.path.expanduser(configured))
        data_dir = os.environ.get("DATA_DIR") or os.environ.get("OPEN_WEBUI_DATA_DIR")
        if not data_dir and os.path.isdir("/app/backend/data"):
            data_dir = "/app/backend/data"
        if not data_dir:
            data_dir = os.path.join(os.path.expanduser("~"), ".open-webui")
        return os.path.join(os.path.abspath(data_dir), "canva_connect", "tokens.json")

    def _locked(self, mutator: Any) -> Any:
        path = self._store_path()
        directory = os.path.dirname(path)
        created_directory = not os.path.isdir(directory)
        try:
            os.makedirs(directory, mode=0o700, exist_ok=True)
        except OSError as exc:
            raise CanvaError(f"Could not create the Canva token directory ({exc.__class__.__name__}).") from exc
        if created_directory:
            _chmod(directory, 0o700)
        try:
            fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        except OSError as exc:
            raise CanvaError(f"Could not open the Canva token file ({exc.__class__.__name__}).") from exc
        try:
            _chmod(path, 0o600)
            if fcntl is not None:
                fcntl.flock(fd, fcntl.LOCK_EX)
            data = self._read_store(fd)
            result = mutator(data)
            self._write_store(fd, data)
            return result
        finally:
            if fcntl is not None:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            os.close(fd)

    def _read_store(self, fd: int) -> dict[str, Any]:
        os.lseek(fd, 0, os.SEEK_SET)
        raw = os.read(fd, STORE_READ_LIMIT + 1)
        if len(raw) > STORE_READ_LIMIT:
            raise CanvaError("The Canva token file is unexpectedly large and was not modified.")
        if not raw.strip():
            return {"version": 1, "users": {}}
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CanvaError(
                "The Canva token file is unreadable. Move it aside and connect again."
            ) from exc
        if not isinstance(data, dict) or not isinstance(data.get("users"), dict):
            raise CanvaError("The Canva token file has an unexpected shape. Move it aside and connect again.")
        data.setdefault("version", 1)
        return data

    def _write_store(self, fd: int, data: dict[str, Any]) -> None:
        payload = json.dumps(data, indent=2, sort_keys=True).encode("utf-8")
        os.lseek(fd, 0, os.SEEK_SET)
        os.ftruncate(fd, 0)
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise CanvaError("Could not write the Canva token file.")
            view = view[written:]
        os.fsync(fd)

    def _lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._async_lock is None or self._async_lock_loop is not loop:
            self._async_lock = asyncio.Lock()
            self._async_lock_loop = loop
        return self._async_lock

    def _sync_begin_connect(self, user_id: str) -> tuple[str, str]:
        verifier = _new_verifier()
        state = secrets.token_urlsafe(32)
        challenge = _pkce_challenge(verifier)
        redirect = self._redirect_uri()
        scopes = self._scopes()

        def mutator(data: dict[str, Any]) -> None:
            record = data["users"].get(user_id)
            if not isinstance(record, dict):
                record = {}
            record["pending"] = {
                "state": state,
                "code_verifier": self._seal(verifier),
                "redirect_uri": redirect,
                "scopes": scopes,
                "created_at": self._now(),
            }
            data["users"][user_id] = record

        self._locked(mutator)
        query = urllib.parse.urlencode(
            [
                ("code_challenge", challenge),
                ("code_challenge_method", "S256"),
                ("scope", scopes),
                ("response_type", "code"),
                ("client_id", self._client_id()),
                ("state", state),
                ("redirect_uri", redirect),
            ],
            quote_via=urllib.parse.quote,
        )
        base = _validate_https_base(self.valves.authorize_base_url, "authorize base URL")
        return f"{base}{AUTHORIZE_PATH}?{query}", redirect

    def _connect_message(self, url: str, redirect: str) -> str:
        host = (urllib.parse.urlparse(redirect).hostname or "").lower()
        localhost_note = ""
        if host == "localhost":
            localhost_note = (
                "\nCanva's own examples use 127.0.0.1 rather than localhost. "
                "If the redirect is rejected, register http://127.0.0.1:8765/callback instead.\n"
            )
        return (
            "Show this exact URL to the user and ask them to open it and approve access:\n\n"
            f"{url}\n\n"
            f"After approval, Canva redirects the browser to {redirect}. "
            "The page can say the site cannot be reached when the optional local helper is not running. "
            "The authorization code is still in the address bar.\n"
            "Ask the user to copy that full URL and paste it here. Then call complete_canva_connection "
            "with the pasted URL, unchanged. Do not invent a code.\n"
            "On the same computer as the browser, `python canva_oauth_callback.py` can show the URL "
            "with a copy box. That helper never sees the client secret and does not exchange the code.\n"
            f"{localhost_note}"
            "This sign-in attempt expires in 10 minutes. The code works once. "
            "Do not ask the user for the client secret."
        )

    def _sync_complete_connect(self, user_id: str, code: str, state: str) -> dict[str, Any]:
        outcome: dict[str, Any] = {}

        def mutator(data: dict[str, Any]) -> None:
            record = data["users"].get(user_id)
            if not isinstance(record, dict):
                record = {}
            pending = record.get("pending")
            if not isinstance(pending, dict):
                outcome["error"] = CanvaError(
                    "There is no Canva sign-in in progress for this user. Start connect_canva first."
                )
                data["users"][user_id] = record
                return
            age = self._now() - float(pending.get("created_at") or 0)
            if age > PENDING_TTL_SECONDS:
                record.pop("pending", None)
                data["users"][user_id] = record
                outcome["error"] = CanvaError(
                    "That Canva sign-in attempt expired after 10 minutes. Start it again."
                )
                return
            expected_state = str(pending.get("state") or "")
            if state and not _const_eq(state, expected_state):
                raise CanvaError(
                    "That redirect URL does not match the Canva sign-in started for this user. "
                    "Paste the full URL from the latest approval, or start the connection again."
                )
            try:
                verifier = self._unseal(str(pending.get("code_verifier") or ""))
            except CanvaError as exc:
                record.pop("pending", None)
                data["users"][user_id] = record
                outcome["error"] = exc
                return
            redirect = str(pending.get("redirect_uri") or self._redirect_uri())
            try:
                payload = self._sync_token_request(
                    {
                        "grant_type": "authorization_code",
                        "code": code,
                        "code_verifier": verifier,
                        "redirect_uri": redirect,
                    }
                )
            except CanvaError as exc:
                if exc.invalid_grant:
                    record.pop("pending", None)
                    data["users"][user_id] = record
                outcome["error"] = exc
                return
            if not payload.get("refresh_token"):
                record.pop("pending", None)
                data["users"][user_id] = record
                outcome["error"] = CanvaError(
                    "Canva did not return a refresh token, so the connection cannot be kept. "
                    "Start the connection again."
                )
                return
            self._apply_token_payload(record, payload, str(pending.get("scopes") or ""))
            data["users"][user_id] = record
            outcome["meta"] = {
                "scope": record.get("scope") or "",
                "expires_in": payload.get("expires_in"),
            }

        self._locked(mutator)
        if "error" in outcome:
            raise outcome["error"]
        return outcome.get("meta") or {}

    def _apply_token_payload(self, record: dict[str, Any], payload: dict[str, Any], fallback_scope: str) -> None:
        expires_in = float(payload.get("expires_in") or 14400)
        record["access_token"] = self._seal(str(payload["access_token"]))
        record["refresh_token"] = self._seal(str(payload["refresh_token"]))
        record["expires_at"] = self._now() + expires_in
        record["token_type"] = str(payload.get("token_type") or "Bearer")
        record["scope"] = str(payload.get("scope") or fallback_scope or record.get("scope") or "")
        record["connected_at"] = self._now()
        record.pop("pending", None)

    def _sync_token_request(self, form: dict[str, str]) -> dict[str, Any]:
        secrets = [
            form.get("code") or "",
            form.get("code_verifier") or "",
            form.get("refresh_token") or "",
        ]
        url = self._api_root() + TOKEN_PATH
        try:
            with httpx.Client(
                transport=self._http_transport,
                timeout=self._timeout,
                follow_redirects=False,
            ) as client:
                response = client.post(
                    url,
                    data=form,
                    headers={
                        "Authorization": self._basic_auth(),
                        "Accept": "application/json",
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                )
        except httpx.HTTPError as exc:
            raise CanvaError(
                f"Could not reach Canva to exchange tokens ({exc.__class__.__name__})."
            ) from exc
        if 300 <= response.status_code < 400:
            raise CanvaError("Canva redirected the token request. The token endpoint was not called.")
        body = _json_body(response)
        if response.status_code >= 400:
            raise self._token_error(response.status_code, body, secrets)
        if not isinstance(body, dict) or not body.get("access_token"):
            raise CanvaError("Canva returned a token response without an access token.")
        return body

    def _token_error(self, status: int, body: Any, secrets: list[str]) -> CanvaError:
        code = _err_code(body)
        message = self._redact(_err_message(body) or "the token request was rejected", *secrets)
        hint = ""
        if "redirect" in message.lower():
            hint = (
                " The redirect URI must match the Developer Portal value exactly, "
                "including scheme, host, port, and path."
            )
        invalid_grant = code == "invalid_grant"
        if status == 429 or code == "too_many_requests":
            text = self._rate_limit_text(None, message)
        elif code == "invalid_scope":
            text = (
                f"Canva rejected the requested scopes ({message}). "
                "Enable every scope in the valve on the Canva integration, then try again. "
                "Write scopes do not include read."
            )
        elif invalid_grant:
            text = (
                f"Canva rejected the authorization code or refresh token ({message}). "
                "It may be expired, already used, or tied to a different redirect URI."
                f"{hint} Start the connection again."
            )
        elif code in {"invalid_client", "unauthorized_client", "invalid_access_token"} or status == 401:
            text = (
                f"Canva rejected the client ID or client secret ({message}). "
                "Check the Valves. The secret starts with cnvca and is shown only once. "
                "Do not paste it into chat."
            )
        else:
            text = f"Canva token request failed ({status} {code or 'error'}). {message}{hint}"
        return CanvaError(self._redact(text, *secrets), invalid_grant=invalid_grant)

    def _sync_save_profile(self, user_id: str, canva_user_id: str, team_id: str) -> None:
        def mutator(data: dict[str, Any]) -> None:
            record = data["users"].get(user_id)
            if not isinstance(record, dict):
                return
            if canva_user_id:
                record["canva_user_id"] = canva_user_id
            if team_id:
                record["canva_team_id"] = team_id

        self._locked(mutator)

    def _sync_status(self, user_id: str) -> str:
        found: dict[str, Any] = {}

        def mutator(data: dict[str, Any]) -> None:
            record = data["users"].get(user_id)
            found["record"] = record if isinstance(record, dict) else None

        self._locked(mutator)
        record = found.get("record")
        if not isinstance(record, dict):
            return (
                "Canva is not connected for this user. "
                "Ask them to connect if they want to use their Canva account."
            )
        pending = record.get("pending") if isinstance(record.get("pending"), dict) else None
        pending_note = ""
        if pending:
            remaining = PENDING_TTL_SECONDS - (self._now() - float(pending.get("created_at") or 0))
            if remaining > 0:
                pending_note = (
                    f"A new sign-in is also in progress and expires in {int(remaining)} seconds. "
                    "Paste the redirect URL to finish it."
                )
            else:
                pending_note = "An unfinished sign-in attempt has expired. Start it again if they still need a new connection."
        if "refresh_token" not in record:
            if pending_note:
                return "Canva is not connected yet. " + pending_note
            return "Canva is not connected for this user."
        try:
            self._unseal(str(record.get("refresh_token") or ""))
        except CanvaError as exc:
            return str(exc)
        expires_at = float(record.get("expires_at") or 0)
        remaining = expires_at - self._now()
        lines = ["Canva is connected for this user."]
        if record.get("canva_user_id"):
            lines.append(f"Canva user id: {record['canva_user_id']}")
        if record.get("canva_team_id"):
            lines.append(f"Canva team id: {record['canva_team_id']}")
        lines.append(f"Scopes: {record.get('scope') or '(unknown)'}")
        lines.append(
            f"Access token expires {_fmt_remaining(remaining)} ({_fmt_ts(expires_at) or 'unknown'})."
        )
        lines.append("The next Canva request refreshes it automatically. Tokens are not shown.")
        lines.append(f"Token file: {self._store_path()}")
        if pending_note:
            lines.append(pending_note)
        return "\n".join(lines)

    def _sync_disconnect(self, user_id: str) -> str:
        outcome: dict[str, Any] = {"found": False}

        def mutator(data: dict[str, Any]) -> None:
            record = data["users"].get(user_id)
            if not isinstance(record, dict):
                return
            outcome["found"] = True
            refresh = ""
            if record.get("refresh_token"):
                try:
                    refresh = self._unseal(str(record["refresh_token"]))
                except CanvaError as exc:
                    outcome["unlock_error"] = str(exc)
            data["users"].pop(user_id, None)
            outcome["refresh"] = refresh

        self._locked(mutator)
        if not outcome.get("found"):
            return "Canva was not connected for this user. Nothing was removed."
        refresh = str(outcome.get("refresh") or "")
        revoke_note = "Canva confirmed the refresh token was revoked. That also revokes its access tokens and this user's consent."
        if refresh:
            try:
                self._check_config()
                self._sync_revoke(refresh)
            except CanvaError as exc:
                revoke_note = (
                    "The saved tokens were removed on this server, but Canva did not confirm revocation. "
                    f"{exc} The user can also remove the integration from their Canva account settings."
                )
        elif outcome.get("unlock_error"):
            revoke_note = (
                "The saved tokens were removed on this server, but they could not be unlocked for revocation. "
                f"{outcome['unlock_error']}"
            )
        else:
            revoke_note = "Removed the unfinished Canva sign-in for this user."
        return "Disconnected this user from Canva. " + revoke_note

    def _sync_revoke(self, refresh_token: str) -> None:
        url = self._api_root() + REVOKE_PATH
        try:
            with httpx.Client(
                transport=self._http_transport,
                timeout=self._timeout,
                follow_redirects=False,
            ) as client:
                response = client.post(
                    url,
                    data={"token": refresh_token},
                    headers={"Authorization": self._basic_auth(), "Accept": "application/json"},
                )
        except httpx.HTTPError as exc:
            raise CanvaError(f"Could not reach Canva to revoke the token ({exc.__class__.__name__}).") from exc
        if response.status_code >= 400:
            body = _json_body(response)
            message = self._redact(_err_message(body) or "revoke failed", refresh_token)
            raise CanvaError(
                self._redact(
                    f"Canva revoke failed ({response.status_code} {_err_code(body) or 'error'}). {message}",
                    refresh_token,
                )
            )

    def _sync_access_token(self, user_id: str, force: bool) -> str:
        outcome: dict[str, Any] = {}

        def mutator(data: dict[str, Any]) -> None:
            record = data["users"].get(user_id)
            if not isinstance(record, dict) or "refresh_token" not in record:
                raise CanvaError(
                    "Canva is not connected for this user. Ask them to connect their Canva account."
                )
            access = ""
            if record.get("access_token") and not force:
                try:
                    access = self._unseal(str(record["access_token"]))
                except CanvaError:
                    access = ""
            expires_at = float(record.get("expires_at") or 0)
            if access and not force and expires_at - self._now() > REFRESH_SKEW_SECONDS:
                outcome["token"] = access
                return
            try:
                refresh = self._unseal(str(record["refresh_token"]))
            except CanvaError as exc:
                data["users"].pop(user_id, None)
                outcome["error"] = exc
                return
            try:
                payload = self._sync_token_request(
                    {"grant_type": "refresh_token", "refresh_token": refresh}
                )
            except CanvaError as exc:
                if exc.invalid_grant:
                    data["users"].pop(user_id, None)
                    outcome["error"] = CanvaError(
                        "The saved Canva refresh token was rejected, so this user was disconnected. "
                        "Refresh tokens work once and are replaced on every refresh. Connect again. "
                        f"{exc}"
                    )
                else:
                    outcome["error"] = exc
                return
            if not payload.get("refresh_token") or not payload.get("access_token"):
                data["users"].pop(user_id, None)
                outcome["error"] = CanvaError(
                    "Canva did not return a new refresh token, so this user was disconnected. Connect again."
                )
                return
            self._apply_token_payload(record, payload, str(record.get("scope") or ""))
            data["users"][user_id] = record
            outcome["token"] = str(payload["access_token"])

        self._locked(mutator)
        if "error" in outcome:
            raise outcome["error"]
        token = str(outcome.get("token") or "")
        if not token:
            raise CanvaError("Canva is not connected for this user.")
        return token

    async def _access_token(self, user_id: str, force: bool = False) -> str:
        async with self._lock():
            return await asyncio.to_thread(self._sync_access_token, user_id, force)

    def _sync_granted_scopes(self, user_id: str) -> set[str]:
        found: dict[str, Any] = {}

        def mutator(data: dict[str, Any]) -> None:
            record = data["users"].get(user_id)
            if isinstance(record, dict):
                found["scope"] = str(record.get("scope") or "")

        self._locked(mutator)
        return set(str(found.get("scope") or "").split())

    async def _require_scope(self, user_id: str, scope: str) -> None:
        granted = await asyncio.to_thread(self._sync_granted_scopes, user_id)
        if granted and scope not in granted:
            visible = " ".join(sorted(granted))
            raise CanvaError(
                f"This Canva connection is missing the `{scope}` scope. "
                f"Granted scopes: {visible}. "
                "Enable it on the Canva integration, then disconnect and connect again. "
                "Write scopes do not include read."
            )

    async def _api_json(
        self,
        user_id: str,
        method: str,
        path: str,
        *,
        scope: str,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        retry_auth: bool = True,
    ) -> dict[str, Any]:
        if scope:
            await self._require_scope(user_id, scope)
        token = await self._access_token(user_id, force=False)
        response = await self._request(method, path, token, params=params, json_body=json_body)
        if retry_auth and _unauthorized(response):
            token = await self._access_token(user_id, force=True)
            response = await self._request(method, path, token, params=params, json_body=json_body)
            if _unauthorized(response):
                await asyncio.to_thread(self._sync_drop_user, user_id)
                raise CanvaError(
                    "Canva rejected the access token even after a refresh. "
                    "The saved connection was removed. Connect again."
                )
        if response.status_code >= 400:
            raise self._error_from_response(response, scope, token)
        body = _json_body(response)
        if not isinstance(body, dict):
            raise CanvaError("Canva returned a response that was not a JSON object.")
        return body

    def _sync_drop_user(self, user_id: str) -> None:
        def mutator(data: dict[str, Any]) -> None:
            data["users"].pop(user_id, None)

        self._locked(mutator)

    async def _request(
        self,
        method: str,
        path: str,
        token: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> httpx.Response:
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
        }
        kwargs: dict[str, Any] = {}
        if params:
            kwargs["params"] = params
        if json_body is not None:
            kwargs["json"] = json_body
        try:
            async with httpx.AsyncClient(
                transport=self._http_transport,
                timeout=self._timeout,
                follow_redirects=False,
            ) as client:
                return await client.request(
                    method,
                    self._api_root() + path,
                    headers=headers,
                    **kwargs,
                )
        except httpx.HTTPError as exc:
            raise CanvaError(
                f"Could not reach Canva ({exc.__class__.__name__}). "
                "Check this server's network access to api.canva.com."
            ) from exc

    def _error_from_response(self, response: httpx.Response, scope: str, token: str) -> CanvaError:
        if 300 <= response.status_code < 400:
            return CanvaError("Canva redirected an API request. No Canva data was returned.")
        body = _json_body(response)
        code = _err_code(body)
        message = self._redact(_err_message(body) or "the request was rejected", token)
        if response.status_code == 429 or code == "too_many_requests":
            text = self._rate_limit_text(response, message)
        else:
            text = self._explain(response.status_code, code, message, scope, body)
        return CanvaError(self._redact(text, token))

    def _rate_limit_text(self, response: httpx.Response | None, message: str) -> str:
        retry = ""
        if response is not None:
            retry = response.headers.get("retry-after") or response.headers.get("Retry-After") or ""
        if retry:
            return f"Canva rate limit reached. Wait {retry} seconds and try again. {message}"
        return f"Canva rate limit reached. Wait about a minute and try again. {message}"

    def _explain(self, status: int, code: str, message: str, scope: str, body: Any) -> str:
        hint = ERROR_HINTS.get(code, "")
        if code == "missing_scope" and scope:
            hint = f"This action needs `{scope}`. " + hint
        upsell = ""
        if isinstance(body, dict) and body.get("upsell_url"):
            upsell = f" Upgrade URL: {body['upsell_url']}"
        if code == "permission_denied":
            return f"Canva refused access. {message} {hint}{upsell}".strip()
        if code in {"not_found", "design_not_found", "folder_not_found", "asset_not_found"}:
            return f"Canva could not find that item. {message}".strip()
        if hint or upsell:
            return f"Canva request failed ({status} {code}). {message} {hint}{upsell}".strip()
        label = code or "error"
        return f"Canva request failed ({status} {label}). {message}".strip()

    async def _poll(self, user_id: str, path: str, scope: str) -> dict[str, Any]:
        attempts, interval = self._poll_plan()
        payload: dict[str, Any] = {}
        for attempt in range(attempts):
            payload = await self._api_json(user_id, "GET", path, scope=scope)
            status = str(((payload.get("job") or {}) if isinstance(payload, dict) else {}).get("status") or "")
            if status != "in_progress":
                return payload
            if attempt < attempts - 1 and interval > 0:
                await asyncio.sleep(interval)
        return payload

    def _poll_plan(self) -> tuple[int, float]:
        try:
            budget = int(self.valves.export_poll_seconds)
        except (TypeError, ValueError):
            budget = 40
        budget = max(1, min(budget, 180))
        interval = float(self._poll_interval_seconds)
        if interval <= 0:
            return budget, 0.0
        return max(1, int(budget / interval)), interval

    def _create_design_body(
        self, title: str, preset: str, width: int, height: int, asset_id: str
    ) -> dict[str, Any]:
        preset_name = (preset or "").strip().lower()
        has_preset = bool(preset_name)
        has_size = bool(width or height)
        if has_preset and has_size:
            raise CanvaError("Set a preset type or a custom width and height, not both.")
        if preset_name and not re.fullmatch(r"[a-z0-9_]+", preset_name):
            raise CanvaError(
                "The preset must be a short name such as doc, presentation, whiteboard, or email."
            )
        body: dict[str, Any] = {}
        if preset_name:
            body["design_type"] = {"type": "preset", "name": preset_name}
        elif has_size:
            if not width or not height:
                raise CanvaError("A custom design needs both width and height.")
            custom_w, custom_h = _design_pixels(width, height)
            body["design_type"] = {"type": "custom", "width": custom_w, "height": custom_h}
        elif not (asset_id or "").strip():
            raise CanvaError(
                "Tell me the design type (doc, presentation, whiteboard, or email) "
                "or a custom width and height in pixels."
            )
        cleaned_title = (title or "").strip()
        if cleaned_title:
            if len(cleaned_title) > 255:
                raise CanvaError("The design title must be 255 characters or fewer.")
            body["title"] = cleaned_title
        if (asset_id or "").strip():
            body["asset_id"] = _safe_id(asset_id, "asset id")
        return body

    def _export_format_name(self, file_format: str, user: dict | None) -> str:
        name = (file_format or "").strip().lower() or _preferred_format(user) or "png"
        if name == "jpeg":
            name = "jpg"
        if name not in EXPORT_FORMATS:
            choices = ", ".join(sorted(EXPORT_FORMATS))
            raise CanvaError(f"Unsupported export format `{name}`. Use one of: {choices}.")
        return name

    def _build_export_format(
        self,
        name: str,
        pages: str,
        width: int,
        height: int,
        jpg_quality: int,
        pdf_paper_size: str,
        export_quality: str,
        video_quality: str,
        transparent_background: bool,
    ) -> dict[str, Any]:
        fmt: dict[str, Any] = {"type": name}
        parsed_pages = _parse_pages(pages)
        if parsed_pages:
            fmt["pages"] = parsed_pages
        quality = (export_quality or "").strip().lower()
        if quality:
            if quality not in {"regular", "pro"}:
                raise CanvaError("export_quality must be regular or pro.")
            if name in {"pdf", "jpg", "png", "gif", "mp4"}:
                fmt["export_quality"] = quality
        if name in {"png", "jpg", "gif"}:
            if int(width or 0):
                fmt["width"] = _export_pixels(width, "width")
            if int(height or 0):
                fmt["height"] = _export_pixels(height, "height")
        if name == "jpg":
            try:
                level = int(jpg_quality)
            except (TypeError, ValueError) as exc:
                raise CanvaError("jpg_quality must be a number from 1 to 100.") from exc
            if not 1 <= level <= 100:
                raise CanvaError("jpg_quality must be between 1 and 100.")
            fmt["quality"] = level
        if name == "pdf" and (pdf_paper_size or "").strip():
            size = pdf_paper_size.strip().lower()
            if size not in {"a4", "a3", "letter", "legal"}:
                raise CanvaError("pdf_paper_size must be a4, a3, letter, or legal.")
            fmt["size"] = size
        if name == "mp4":
            video = (video_quality or "horizontal_1080p").strip().lower()
            if video not in VIDEO_QUALITIES:
                choices = ", ".join(sorted(VIDEO_QUALITIES))
                raise CanvaError(f"video_quality must be one of: {choices}.")
            fmt["quality"] = video
        if name == "png" and transparent_background:
            fmt["transparent_background"] = True
        return fmt

    def _public_asset_url(self, url: str) -> str:
        text = (url or "").strip()
        parsed = urllib.parse.urlparse(text)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise CanvaError("The asset URL must be a public http or https URL.")
        host = (parsed.hostname or "").lower()
        if host in {"localhost", "127.0.0.1", "0.0.0.0", "::1"}:
            raise CanvaError(
                "Canva's servers download the asset URL, so a localhost address will not work. "
                "Use a public https URL."
            )
        if len(text) < 8 or len(text) > 2048:
            raise CanvaError("The asset URL must be between 8 and 2048 characters.")
        return text

    def _folder_types(self, item_types: str, include_brand_templates: bool) -> str:
        pieces = [part.strip() for part in (item_types or "").split(",") if part.strip()]
        if include_brand_templates and "brand_template" not in pieces:
            pieces = pieces or ["design", "folder", "image"]
            pieces.append("brand_template")
        unknown = [part for part in pieces if part not in FOLDER_ITEM_TYPES]
        if unknown:
            raise CanvaError(
                "item_types must be a comma-separated list of design, folder, image, or brand_template."
            )
        return ",".join(pieces)

    def _parse_autofill_data(self, raw: str | dict[str, Any]) -> dict[str, Any]:
        if isinstance(raw, dict):
            data = raw
        else:
            text = (raw or "").strip()
            if not text:
                raise CanvaError(
                    "Autofill data is empty. Call get_brand_template_dataset and pass a JSON object of field values."
                )
            try:
                data = json.loads(text)
            except json.JSONDecodeError as exc:
                raise CanvaError(f"Autofill data is not valid JSON ({exc.msg}).") from exc
        if not isinstance(data, dict):
            raise CanvaError("Autofill data must be a JSON object of field names to values.")
        return _normalize_autofill(data)

    def _format_export(self, payload: dict[str, Any], job_id: str) -> str:
        job = payload.get("job") if isinstance(payload, dict) else None
        if not isinstance(job, dict):
            raise CanvaError("Canva did not return an export job.")
        status = str(job.get("status") or "")
        export_id = str(job.get("id") or job_id)
        if status == "success":
            urls = [str(url) for url in job.get("urls") or [] if url]
            if not urls:
                return f"Export job {export_id} succeeded but Canva did not return a download link."
            lines = [f"Export ready (job {export_id}). Download links expire in 24 hours."]
            lines.extend(f"- {url}" for url in urls)
            return "\n".join(lines)
        if status == "failed":
            return _format_job_failure("Export", job)
        return (
            f"The export is still running (job id: {export_id}). "
            "Call export_design again with this job_id. Do not start a second export yet."
        )

    def _format_upload(self, payload: dict[str, Any], job_id: str) -> str:
        job = payload.get("job") if isinstance(payload, dict) else None
        if not isinstance(job, dict):
            raise CanvaError("Canva did not return an upload job.")
        status = str(job.get("status") or "")
        upload_id = str(job.get("id") or job_id)
        if status == "success":
            asset = job.get("asset") if isinstance(job.get("asset"), dict) else {}
            return (
                "Uploaded the asset to Canva.\n"
                f"- name: {asset.get('name') or '(unnamed)'}\n"
                f"- asset id: {asset.get('id') or ''}\n"
                f"- type: {asset.get('type') or 'asset'}"
            )
        if status == "failed":
            return _format_job_failure("Upload", job)
        return (
            f"The upload is still running (job id: {upload_id}). "
            "Call upload_asset_from_url again with this job_id."
        )

    def _format_autofill(self, payload: dict[str, Any], job_id: str) -> str:
        job = payload.get("job") if isinstance(payload, dict) else None
        if not isinstance(job, dict):
            raise CanvaError("Canva did not return an autofill job.")
        status = str(job.get("status") or "")
        autofill_id = str(job.get("id") or job_id)
        if status == "success":
            result = job.get("result") if isinstance(job.get("result"), dict) else {}
            design = result.get("design") if isinstance(result.get("design"), dict) else {}
            lines = ["Autofill finished. A new Canva design was created."]
            if design:
                lines.append(_format_design(design))
            trial = result.get("trial_information") if isinstance(result.get("trial_information"), dict) else None
            if trial and trial.get("uses_remaining") is not None:
                lines.append(f"Autofill trial uses remaining: {trial.get('uses_remaining')}")
                if trial.get("upgrade_url"):
                    lines.append(f"Upgrade URL: {trial['upgrade_url']}")
            return "\n".join(lines)
        if status == "failed":
            return _format_job_failure("Autofill", job)
        return (
            f"Autofill is still running (job id: {autofill_id}). "
            "Call autofill_brand_template again with this job_id."
        )


def _format_collection(
    payload: dict[str, Any],
    noun: str,
    empty: str,
    formatter: Any,
) -> str:
    items = payload.get("items") if isinstance(payload, dict) else None
    if not isinstance(items, list) or not items:
        return empty
    lines = [formatter(item) for item in items if isinstance(item, dict)]
    text = "\n".join(lines) if lines else empty
    continuation = payload.get("continuation") if isinstance(payload, dict) else ""
    if continuation:
        text += (
            f"\nMore {noun}s are available. Pass this continuation token unchanged to get the next page:\n"
            f"{continuation}"
        )
    return text


def _format_job_failure(kind: str, job: dict[str, Any]) -> str:
    error = job.get("error") if isinstance(job.get("error"), dict) else {}
    code = str(error.get("code") or "failed")
    message = str(error.get("message") or "the job failed")
    hint = ERROR_HINTS.get(code, "")
    suffix = f" {hint}" if hint else ""
    return f"{kind} failed ({code}). {message}.{suffix}".rstrip()


def _design_pixels(width: int, height: int) -> tuple[int, int]:
    try:
        custom_w = int(width)
        custom_h = int(height)
    except (TypeError, ValueError) as exc:
        raise CanvaError("Custom design width and height must be whole numbers of pixels.") from exc
    if not 40 <= custom_w <= 8000 or not 40 <= custom_h <= 8000:
        raise CanvaError("Custom design width and height must each be between 40 and 8000 pixels.")
    if custom_w * custom_h > 25_000_000:
        raise CanvaError(
            "Custom design area must be at most 25,000,000 pixels. For example, 5000 by 5000 is allowed."
        )
    return custom_w, custom_h


def _export_pixels(value: int, label: str) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise CanvaError(f"Export {label} must be a whole number of pixels.") from exc
    if not 40 <= number <= 25000:
        raise CanvaError(f"Export {label} must be between 40 and 25000 pixels.")
    return number


def _filename_from_url(url: str) -> str:
    name = os.path.basename(urllib.parse.urlparse(url).path).strip()
    if not name or name in {".", ".."}:
        return "Uploaded asset"
    return name[:255]


def _unauthorized(response: httpx.Response) -> bool:
    if response.status_code == 401:
        return True
    code = _err_code(_json_body(response))
    return code in {"invalid_access_token", "revoked_access_token"}


def _chmod(path: str, mode: int) -> None:
    try:
        os.chmod(path, mode)
    except OSError:
        return
