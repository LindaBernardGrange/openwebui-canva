#!/usr/bin/env python3
"""Optional local page for the Canva redirect.

Canva sends the browser to the registered redirect URI with ?code= and ?state=.
This program only displays that URL so it can be pasted into Open WebUI.

It does not have the Canva client secret, does not have the PKCE code verifier,
and does not exchange the authorization code. Run it on the same computer as the
browser, before opening the authorization URL:

    python canva_oauth_callback.py

The default address is http://127.0.0.1:8765/callback — register that exact URI
on the Canva integration.
"""

from __future__ import annotations

import argparse
import html
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
DEFAULT_PATH = "/callback"


def build_callback_page(full_url: str, params: dict[str, list[str]]) -> str:
    """Return an HTML page that shows the redirect URL and nothing else."""
    error = (params.get("error") or [""])[0]
    description = (params.get("error_description") or [""])[0]
    code = (params.get("code") or [""])[0]
    safe_url = html.escape(full_url, quote=True)
    if error:
        detail = html.escape(description) if description else ""
        body = (
            "<h1>Canva did not grant access</h1>"
            f"<p>Error: <code>{html.escape(error)}</code></p>"
            + (f"<p>{detail}</p>" if detail else "")
            + "<p>Go back to the chat and start the Canva connection again.</p>"
        )
    elif not code:
        body = (
            "<h1>Waiting for Canva</h1>"
            "<p>Open the authorization link from the chat. "
            "Canva will redirect back to this page.</p>"
        )
    else:
        body = (
            "<h1>Copy this URL into the Open WebUI chat</h1>"
            "<p>This page did not exchange the code and does not have your Canva client secret. "
            "The code works once and only for a few minutes. Paste the whole URL, not just the code.</p>"
            f"<textarea readonly rows=\"6\" cols=\"88\">{safe_url}</textarea>"
            "<p><button type=\"button\" id=\"copy\">Copy URL</button></p>"
            "<script>\n"
            "document.getElementById('copy').addEventListener('click', function () {\n"
            "  var box = document.querySelector('textarea');\n"
            "  box.select();\n"
            "  navigator.clipboard.writeText(box.value);\n"
            "});\n"
            "</script>"
        )
    return (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<title>Canva connection</title>"
        "<style>body{font-family:sans-serif;max-width:46rem;margin:2rem auto;padding:0 1rem;}"
        "textarea{width:100%;}</style></head><body>"
        f"{body}</body></html>\n"
    )


def make_handler(expected_path: str, host: str, port: int) -> type[BaseHTTPRequestHandler]:
    class CallbackHandler(BaseHTTPRequestHandler):
        server_version = "canva-oauth-callback/1.0"

        def do_GET(self) -> None:  # noqa: N802 - stdlib handler name
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path != expected_path:
                body = b"Not found. This helper only serves the Canva redirect path.\n"
                self.send_response(404)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            params = urllib.parse.parse_qs(parsed.query)
            request_host = self.headers.get("Host") or f"{host}:{port}"
            full_url = f"http://{request_host}{self.path}"
            page = build_callback_page(full_url, params).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(page)

        def log_message(self, fmt: str, *args: object) -> None:
            # The request target contains the one-time authorization code. Do not log it.
            sys.stderr.write("canva oauth callback: request received\n")

    return CallbackHandler


def serve(host: str, port: int, path: str) -> None:
    if host in {"0.0.0.0", "::", ""}:
        raise SystemExit(
            "Refusing to listen on every interface. This page shows a one-time Canva code. "
            "Use 127.0.0.1."
        )
    if host not in {"127.0.0.1", "localhost"}:
        print(
            "Warning: this page displays a one-time Canva authorization code. "
            "Anyone who can open this port can read it.",
            file=sys.stderr,
        )
    handler = make_handler(path, host, port)
    server = ThreadingHTTPServer((host, port), handler)
    print(f"Listening on http://{host}:{port}{path}")
    print("Leave this running, then open the Canva link from the chat.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Show the Canva OAuth redirect so it can be pasted into Open WebUI.")
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    parser.add_argument("--path", default=DEFAULT_PATH)
    args = parser.parse_args(argv)
    if not args.path.startswith("/"):
        raise SystemExit("Path must start with /.")
    serve(args.host, args.port, args.path)


if __name__ == "__main__":
    main()
