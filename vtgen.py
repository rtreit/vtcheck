"""
vtgen — Generate a comprehensive VirusTotal v3 test plan.

Component A (unrestricted): This script runs where third-party libs are OK.
It scrapes VT docs, builds a test plan JSON, and can optionally use Azure
OpenAI to enrich tests (extra substitutions/headers/notes).

Env variables (optional for AI):
- AZURE_OPENAI_ENDPOINT, AZURE_OPENAI_KEY, AZURE_OPENAI_DEPLOYMENT
- AZURE_OPENAI_API_VERSION (default: 2024-02-15-preview)
"""
from __future__ import annotations

import argparse
import json
import os
import re
from typing import Any, Dict, List, Optional, Set, Tuple

import httpx
from bs4 import BeautifulSoup


BASE_DOC = "https://docs.virustotal.com/reference/overview"
BASE_API = "https://www.virustotal.com/api/v3"

# Default safe substitutions for path variables
SUBS: dict[str, str] = {
    "ip": "8.8.8.8",
    "domain": "example.com",
    "file": "44d88612fea8a8f36de82e1278abb02f",  # EICAR MD5
    "hash": "44d88612fea8a8f36de82e1278abb02f",
    "url": "http://www.example.com",
    "comment": "12618083",
}

def fetch(client: httpx.Client, url: str) -> str:
    r = client.get(url, timeout=20.0)
    r.raise_for_status()
    return r.text


def discover_pages(client: httpx.Client) -> List[str]:
    seen: Set[str] = set()
    queue: List[str] = [BASE_DOC]
    pages: List[str] = []
    while queue:
        url = queue.pop()
        if url in seen:
            continue
        seen.add(url)
        html = fetch(client, url)
        pages.append(url)
        soup = BeautifulSoup(html, "lxml")
        for a in soup.select("a[href]"):
            href = str(a.get("href") or "")
            if href.startswith("/reference/"):
                href = "https://docs.virustotal.com" + href
            if href.startswith("https://docs.virustotal.com/reference/") and href not in seen:
                queue.append(href)
    return pages


def extract_endpoints(html: str) -> List[Tuple[str, str, str]]:
    eps: Set[Tuple[str, str, str]] = set()
    # Look for METHOD and a following /api/v3 path; be tolerant about spacing
    pattern = re.compile(
        r"(?is)\b(get|post|put|patch|delete)\b.{0,160}?(?:https?://[^\s'\"<>]+)?(/api/v3[^\s'\"<>]*)",
    )
    for m in pattern.finditer(html):
        method = m.group(1).upper()
        path = m.group(2)
        if not path.startswith("/"):
            path = "/" + path
        # Take a small snippet around the match
        start = max(0, m.start() - 100)
        end = min(len(html), m.end() + 60)
        snippet = re.sub(r"\s+", " ", html[start:end]).strip()[:160]
        eps.add((method, path, snippet))
    return sorted(eps)


def maybe_ai_augment(client: httpx.Client, endpoint: Dict[str, Any]) -> Dict[str, Any]:
    ep = os.getenv("AZURE_OPENAI_ENDPOINT")
    key = os.getenv("AZURE_OPENAI_KEY")
    dep = os.getenv("AZURE_OPENAI_DEPLOYMENT")
    api_version = os.getenv("AZURE_OPENAI_API_VERSION", "2024-02-15-preview")
    if not (ep and key and dep):
        return endpoint
    try:
        url = f"{ep}/openai/deployments/{dep}/chat/completions?api-version={api_version}"
        prompt = (
            "You are generating safe, deterministic API probe inputs for VirusTotal v3.\n"
            f"Endpoint: {endpoint.get('method')} {endpoint.get('path')}\n"
            "Return ONLY JSON with optional keys subs_additions (object of {name:value}), \n"
            "headers_additions (object), and notes (string). Use benign values."
        )
        payload = {
            "messages": [
                {"role": "system", "content": "You produce minimal JSON only."},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.0,
        }
        resp = client.post(
            url,
            headers={
                "api-key": key,
                "Content-Type": "application/json",
            },
            json=payload,
            timeout=20.0,
        )
        resp.raise_for_status()
        data = resp.json()
        content = (
            data.get("choices", [{}])[0]
            .get("message", {})
            .get("content", "{}")
        )
        # Attempt to parse JSON; if not valid, ignore
        add = json.loads(content)
        subs_add = add.get("subs_additions") or {}
        headers_add = add.get("headers_additions") or {}
        notes = add.get("notes") or ""
        if isinstance(subs_add, dict):
            endpoint.setdefault("subs", {}).update({k: str(v) for k, v in subs_add.items()})
        if isinstance(headers_add, dict):
            endpoint.setdefault("headers", {}).update({k: str(v) for k, v in headers_add.items()})
        if isinstance(notes, str) and notes:
            endpoint["ai_notes"] = notes
        return endpoint
    except Exception:
        return endpoint


def build_test_plan(client: httpx.Client, use_ai: bool) -> Dict[str, Any]:
    pages = discover_pages(client)
    endpoints: List[Dict[str, Any]] = []
    for url in pages:
        html = fetch(client, url)
        for method, path, desc in extract_endpoints(html):
            entry = {
                "method": method,
                "path": path,
                "description": desc,
                "url": BASE_API + path,
                "subs": SUBS,
                "headers": {"User-Agent": "vtgen/0.1"},
            }
            endpoints.append(maybe_ai_augment(client, entry) if use_ai else entry)

    # Deduplicate on (method, path)
    dedup: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for e in endpoints:
        dedup[(e["method"], e["path"])] = e

    return {
        "generated_at": __import__("datetime").datetime.utcnow().isoformat() + "Z",
        "endpoint_count": len(dedup),
        "base_api": BASE_API,
        "plan": list(dedup.values()),
    }


def load_dotenv(path: str = ".env") -> None:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))
    except FileNotFoundError:
        pass


def main() -> None:
    ap = argparse.ArgumentParser(description="Generate a VirusTotal v3 test plan (unrestricted env)")
    ap.add_argument("--out", default="vt_test_plan.json", help="Output JSON file")
    ap.add_argument("--ai", action="store_true", help="Use Azure OpenAI to augment tests if configured")
    args = ap.parse_args()

    load_dotenv()
    with httpx.Client(follow_redirects=True, headers={"User-Agent": "vtgen/0.1"}) as client:
        plan = build_test_plan(client, use_ai=args.ai)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(plan, f, ensure_ascii=False, indent=2)
    print(f"Wrote {args.out} with {plan['endpoint_count']} endpoints")


if __name__ == "__main__":
    main()
