# Canva Connect for Open WebUI

A single-file [Open WebUI](https://docs.openwebui.com/) tool that lets a chat use the signed-in user's Canva account through the [Canva Connect REST API](https://www.canva.dev/docs/connect/).

The tool performs Canva's OAuth itself: authorization code with PKCE (S256), plus the client secret from a Canva integration you create. That is the flow that works on a self-hosted Open WebUI when Canva's MCP login does not.

| File | Role |
| --- | --- |
| `canva_connect_tool.py` | The Open WebUI tool. Paste this file into Workspace → Tools. |
| `canva_oauth_callback.py` | Optional local page that only displays the redirect URL so it is easy to copy. It does not exchange the code. |
| `tests/test_canva_connect_tool.py` | Tests with the Canva API mocked. |
| `requirements-dev.txt` | `httpx`, `pydantic`, and `pytest` for running the tests. Open WebUI already ships `httpx` and `pydantic`. |

## Why the chat pastes the redirect URL

Canva Connect apps that act as a user (public or private integrations) must use the authorization-code grant **with PKCE and a client secret**. The authorize URL is `https://www.canva.com/api/oauth/authorize`. The token URL is `POST https://api.canva.com/rest/v1/oauth/token` with HTTP Basic auth (`client_id:client_secret`) and a form body that includes `code_verifier` and the same `redirect_uri` used to start the flow.

Three constraints decide the flow:

- Canva's browser blocks the token request (CORS). The client secret and the PKCE `code_verifier` have to stay on the Open WebUI server. They must not be sent to the browser or written into the chat.
- The redirect URI has to be registered exactly on the integration. Open WebUI tools cannot add an HTTP route, and a typical self-hosted instance is not a public HTTPS URL you can register. A callback that lands on the Open WebUI server is the wrong place for this.
- The redirect hits the **user's browser**. If nothing is listening on `127.0.0.1`, the browser shows "site can't be reached", but the address bar still contains `code` and `state`.

So the tool does this:

1. `connect_canva` stores a sealed `code_verifier` and `state` for that Open WebUI user and returns the Canva authorize URL.
2. The user approves in the browser.
3. The user pastes the full address-bar URL (or just the `code`) back into the chat.
4. `complete_canva_connection` checks `state`, exchanges the code, and stores the tokens.

The optional helper `canva_oauth_callback.py` binds to `127.0.0.1` only and shows a copy box. It never sees the client secret or the verifier, and it does not call Canva's token endpoint. Run it on the same computer as the browser when you want a page instead of a failed connection message.

This is not Canva's MCP server ("Canva for AI assistants") and not a service app (client credentials, no user). Those are different products. The MCP well-known metadata advertises `https://api.canva.com/auth/v1/oauth/token`. This tool uses the Connect token endpoint, `https://api.canva.com/rest/v1/oauth/token`.

## Create the Canva integration

1. Open the [Canva Developer Portal](https://www.canva.com/developers/) and go to **Your apps**.
2. Create an app whose surface is **Outside Canva** (Canva for your platform). Choose a **public** or **private** app.
   - Do not create a **service app**. Service apps use client credentials and cannot act as a user.
   - Do not use **Canva for AI assistants** (the MCP app). That is the OAuth path that fails in self-hosted Open WebUI.
3. A private app only works for people on that Canva team. A public app can be used by other Canva users after Canva's review, but your own team can use it while you are developing.
4. Return navigation is not required. This tool does not embed Canva.

### Redirect URL

In **Outside Canva → Redirect URLs**, add this URI exactly:

```text
http://127.0.0.1:8765/callback
```

Canva compares the whole URI: scheme, host, port, and path. There is no fragment. `http://` is allowed only for `127.0.0.1` and `localhost`. Every other host must be `https://`. Canva's own samples use `127.0.0.1`, not `localhost`. If you register a different URI, put that same string in the `redirect_uri` valve.

The redirect is handled by the user's browser, not by the Open WebUI server. Port 8765 does not need to be open on the server.

### Scopes

In **Outside Canva → Configuration**, enable every scope you will request. Canva does not treat a write scope as including read. Request scopes explicitly. The tool's default valve is:

```text
asset:read asset:write design:meta:read design:content:read design:content:write folder:read brandtemplate:meta:read brandtemplate:content:read profile:read
```

| Scope | Used for |
| --- | --- |
| `asset:read` | Reading assets the API returns with designs and uploads. |
| `asset:write` | Uploading an asset from a public URL. |
| `design:meta:read` | Listing, searching, and reading designs. |
| `design:content:read` | Exporting a design. |
| `design:content:write` | Creating a design and autofilling a brand template. |
| `folder:read` | Listing folder items. The library root is `root`. Uploads are `uploads`. |
| `brandtemplate:meta:read` | Listing brand templates. |
| `brandtemplate:content:read` | Reading a brand template's autofill fields. |
| `profile:read` | Reading the Canva user and team id after connect. |

Brand templates and autofill also need a Canva plan that includes them (Pro, Teams, Enterprise, or an autofill trial). Export of some premium elements needs a plan that includes them, or `export_quality` of `regular`.

### Credentials

In **Outside Canva → Configuration → Credentials**, copy the **client ID** and the **client secret**. The secret is shown once and starts with `cnvca`. Put both in the tool Valves. Do not paste the secret into a chat.

## Install the tool

1. In Open WebUI, open **Workspace → Tools → Create** (or import).
2. Paste the full contents of `canva_connect_tool.py`. The metadata docstring at the top (`title`, `requirements: httpx`, and the rest) is what Open WebUI reads.
3. Open the tool's **Valves** and fill them in. Valves are visible to people who can edit tools. Treat the client secret like a password.
4. Enable the tool on the model you chat with.

### Valves

| Valve | What to put |
| --- | --- |
| `client_id` | Client ID from the integration credentials. |
| `client_secret` | Client secret (`cnvca…`). Never put this in chat. |
| `redirect_uri` | `http://127.0.0.1:8765/callback`, or the exact URI you registered. |
| `scopes` | The scope string above, matching the scopes enabled on the integration. |
| `token_store_path` | Leave empty unless you want a specific file. Empty uses `$DATA_DIR/canva_connect/tokens.json` when `DATA_DIR` or `OPEN_WEBUI_DATA_DIR` is set, otherwise `/app/backend/data/canva_connect/tokens.json` if that directory exists, otherwise `~/.open-webui/canva_connect/tokens.json`. |
| `api_base_url` | `https://api.canva.com/rest`. In China, `https://api.canva.cn/rest`. |
| `authorize_base_url` | `https://www.canva.com/api`. In China, `https://www.canva.cn/api`. |
| `export_poll_seconds` | How long to wait for an export, upload, or autofill job. Default 40, capped at 180. |

Each user can set **User Valves → preferred export format** (`png` by default). Tokens are not stored in User Valves, because those are shown in the UI.

## Connect from a chat

1. Ask the model to connect Canva. It should call `connect_canva` and show the URL unchanged.
2. Open that URL, sign in to Canva, and approve the requested scopes.
3. The browser goes to `http://127.0.0.1:8765/callback?code=…&state=…`.
   - If you started the helper first (`python canva_oauth_callback.py` on the same computer as the browser), the page shows the URL and a copy button.
   - If you did not, the browser may say the site cannot be reached. Copy the full URL from the address bar anyway.
4. Paste that URL into the chat. The model calls `complete_canva_connection` with it.
5. The reply says Canva is connected, lists the Canva user id, team id, and granted scopes, and says how long the access token lasts. It does not include the access token, refresh token, verifier, or client secret.

The sign-in attempt expires after 10 minutes. The authorization code works once. Access tokens currently last 4 hours (`expires_in` is 14400; the tool honors whatever Canva returns). Refresh tokens are single-use and rotate on every refresh. Canva does not publish a fixed refresh-token lifetime. `invalid_grant` on refresh means that user needs to connect again.

To disconnect, ask the model to disconnect Canva. The tool revokes the refresh token at Canva (which drops that token lineage and the user's consent) and deletes the local record. Local tokens are still deleted if revocation fails.

### Optional copy page

On the computer where the browser runs, before opening the authorize URL:

```bash
python canva_oauth_callback.py
```

It listens on `http://127.0.0.1:8765/callback` and refuses to bind to `0.0.0.0`. It does not log the query string, because that query string contains the authorization code.

### Example prompts

- "Connect my Canva account."
- "Search my Canva designs for holiday."
- "Create a 1080 by 1350 design titled Spring post."
- "Export design DAFVztcvd9z as a PDF of pages 2-4."
- "Upload this public image into Canva: https://example.com/fair.png"
- "List the root folder, then list brand templates that can be autofilled."

If an export, upload, or autofill is still running when the wait ends, the tool returns a job id. Ask the model to check that same job. It passes `job_id` back so it does not start a second job.

## What the model can call

All of these are per Open WebUI user (`__user__`). Helpers on the class start with `_` and are not exposed.

| Method | What it does |
| --- | --- |
| `connect_canva` | Starts OAuth and returns the authorize URL. |
| `complete_canva_connection` | Exchanges the pasted redirect URL or code. |
| `canva_connection_status` | Says whether this user is connected, which scopes were granted, and when the access token expires. Does not call Canva. |
| `disconnect_canva` | Revokes the refresh token and deletes the local record. |
| `list_designs` | Lists or searches designs (`query`, `ownership`, `sort_by`, `continuation`). |
| `get_design` | Reads one design by id or by a `canva.com/design/…` URL. |
| `create_design` | Creates a design from a preset (`doc`, `email`, `presentation`, `whiteboard`) or a custom size (each side 40–8000 px, area at most 25,000,000). |
| `export_design` | Exports PNG, JPG, GIF, PPTX, MP4, PDF, CSV, `html_bundle`, or `html_standalone` and returns the download links. Links expire after 24 hours. |
| `upload_asset_from_url` | Asks Canva to fetch a public `http` or `https` URL into the user's library. |
| `list_folder_items` | Lists a folder. `root` and `uploads` are the built-in folder ids. |
| `list_brand_templates` | Lists brand templates. `autofill_only` asks for templates that have fields. |
| `get_brand_template_dataset` | Lists autofill field names and types, plus an example JSON payload. |
| `autofill_brand_template` | Creates a design from a brand template. A plain string value is sent as text. |

Errors name the Canva code when there is one: missing scope, expired or revoked token, rate limit (including `Retry-After`), `license_required`, `approval_required`, autofill quota, and a design or folder that was not found. A missing scope is also caught locally when the stored grant does not include it, before calling Canva.

## Where tokens live

Tokens are stored per Open WebUI user id in one JSON file. The access token, refresh token, and PKCE verifier are sealed with a key derived from the client secret (PBKDF2-HMAC-SHA256) and an HMAC-SHA256 keystream. The file is mode `0600`. A directory the tool itself creates is mode `0700`. The tool does not change the mode of an existing Open WebUI data directory.

The chat output is redacted for those secrets, including the URL-encoded form. Design edit links are not secrets and are shown. Continuation tokens are shown so the model can request the next page.

Refresh uses a file lock and an asyncio lock so two chats do not spend the same single-use refresh token. If more than one Open WebUI process serves the same users, they must share this file. Separate copies will invalidate each other the first time both refresh.

Changing the client secret makes old sealed tokens unreadable. Disconnect (local delete still works) and connect again.

## Run the tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

The tests use `httpx.MockTransport`. They do not call Canva. They cover the PKCE exchange (including Basic auth and a redirect URI pinned at the start of the attempt), refresh and rotation, a single-use refresh under two parallel calls, `invalid_grant`, missing scope, rate limit, create, export, URL upload, folders, autofill, and the callback helper refusing to bind every interface.

## Troubleshooting

**Redirect URI mismatch.** The URI in the valve, the URI registered in the portal, and the URI sent when exchanging the code must be identical, including `http` versus `https`, the host, the port, and the path. The tool sends the URI it stored when the attempt started, so changing the valve in the middle of a sign-in does not rewrite an attempt already in progress.

**`localhost` versus `127.0.0.1`.** Register `http://127.0.0.1:8765/callback`. A `localhost` URI can fail even when it looks equivalent.

**HTTPS required.** Any host other than `127.0.0.1` or `localhost` must be `https`. A custom scheme is rejected for confidential clients.

**The browser says the site cannot be reached.** That is expected when the helper is not running. Copy the full URL from the address bar, including `code` and `state`, and paste it into the chat.

**`invalid_grant` or "code already used".** Authorization codes are single-use and short-lived. Start `connect_canva` again and paste the new URL. Do not reuse an old one. The same error on a later API call means the refresh token was already used or revoked. Connect again.

**State does not match.** The pasted URL is from a different attempt, a different Open WebUI user, or an old tab. Paste the URL from the latest approval, or start over. A mismatch does not throw away the attempt that is still pending.

**`invalid_client`.** The client id or secret in Valves does not match the integration, or the secret was rotated. Paste the current secret into Valves. Do not paste it into the chat.

**Missing PKCE (`code_challenge`).** Something else built the authorize URL. Use `connect_canva`. The challenge method is `S256`.

**`missing_scope` or `permission_denied`.** Enable that scope on the integration, then disconnect and connect so Canva issues a token that includes it. Adding a scope in the portal does not change a token that was already issued. Write scopes do not include read.

**This keeps sending you to Canva's MCP login.** The Open WebUI connection for "Canva" MCP is a different OAuth client. Disable that connection for this model and enable this tool instead. Do not point the tool at `https://api.canva.com/auth/v1/oauth/token`.

**`invalid_scope`.** A scope in the valve is not enabled on the integration, or it is not a Connect scope. The scope list is space-separated.

**CORS error in the browser console.** Expected if a page tries to exchange the code itself. Leave the exchange to `complete_canva_connection`.

**Two Open WebUI replicas.** Point `token_store_path` at one shared file. Refresh tokens are single-use. Two stores will revoke each other.

**Rate limit (`too_many_requests`).** The message includes `Retry-After` when Canva sends it. Wait and retry the same call.

**Autofill says the plan does not include it, or `quota_exceeded`.** Brand template autofill needs Pro, Teams, Enterprise, or a remaining trial. The reply includes `uses_remaining` and the upsell URL when Canva sends them.

**`license_required` on export.** The design uses a premium element the account cannot export. Retry with export quality `regular`, or use a plan that includes those elements.

**`approval_required`.** A reviewer still has to approve the design in Canva.

**Private app: user cannot authorize.** The Canva user has to be on the integration's team. Use a public integration, or invite the user to the team.

**New design disappeared.** Canva permanently deletes a blank design that nobody edits after 7 days.

**Upload fails with `fetch_failed`.** Canva's servers download the URL. `localhost`, `127.0.0.1`, and other addresses the tool recognizes as loopback are rejected before the call. The URL has to be public `http` or `https`. Video URL uploads are limited to 100 MB (`file_too_big`).

**Several redirect URLs are registered.** That is fine. The one in the valve is the one this tool uses. It still has to match one registered URI exactly.

**Tokens could not be unlocked.** The client secret changed, or the token file was copied from another integration. Disconnect and connect again.
