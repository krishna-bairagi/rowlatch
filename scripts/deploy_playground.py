#!/usr/bin/env python3
"""Deploy RowLatch Interactive Browser Playground (apps/playground/public) to Vercel with ssoProtection=null."""
from __future__ import annotations
import base64
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PUBLIC_DIR = ROOT / "apps" / "playground" / "public"
ENV_PATH = ROOT.parent / ".env"
PROJECT_NAME = "rowlatch-playground"


def load_token() -> str:
    token = os.environ.get("VERCEL_TOKEN", "").strip()
    if token:
        return token
    if ENV_PATH.exists():
        for line in ENV_PATH.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line.startswith("VERCEL_TOKEN="):
                return line.split("=", 1)[1].strip().strip('"').strip("'")
    raise RuntimeError("VERCEL_TOKEN not found in environment or parent .env")


def api_request(token: str, method: str, path: str, payload: dict | None = None) -> dict:
    url = f"https://api.vercel.com{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "User-Agent": "rowlatch-deployer/0.1.0",
        },
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> int:
    token = load_token()
    if not (PUBLIC_DIR / "index.html").exists() or not (PUBLIC_DIR / "main.js").exists():
        print("ERROR: Build playground first (`bun run build:playground`).", file=sys.stderr)
        return 1

    files = []
    for p in sorted(PUBLIC_DIR.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(PUBLIC_DIR).as_posix()
        files.append(
            {
                "file": rel,
                "data": base64.b64encode(p.read_bytes()).decode("ascii"),
                "encoding": "base64",
            }
        )

    deploy_payload = {
        "name": PROJECT_NAME,
        "target": "production",
        "files": files,
        "projectSettings": {"framework": None},
    }
    res = api_request(token, "POST", "/v13/deployments?skipAutoDetectionConfirmation=1", deploy_payload)
    deploy_url = res.get("url", "")
    aliases = res.get("alias", [])
    print(f"DEPLOYED: https://{deploy_url} (state={res.get('readyState')})")

    # Ensure public access (disable Vercel SSO protection)
    try:
        api_request(token, "PATCH", f"/v9/projects/{PROJECT_NAME}", {"ssoProtection": None})
        print("SSO_PROTECTION: disabled (public)")
    except urllib.error.HTTPError as err:
        print(f"WARN: ssoProtection patch returned HTTP {err.code}", file=sys.stderr)

    print(f"ALIASES: {['https://' + a for a in aliases]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
