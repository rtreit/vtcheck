# vtcheck

Discover and test access to VirusTotal APIs.

This project has two components:
- A) Generator (unrestricted): scrapes VT docs and produces a JSON test plan. Can optionally use Azure OpenAI to enrich tests. Uses extras (httpx, bs4, lxml).
- B) Runner (restricted): stdlib-only program that reads the plan and executes probes against VT using your x-apikey.

## What it does
- Scrapes VirusTotal API v3 documentation to discover endpoints.
- Probes each endpoint with your x-apikey and writes a CSV report.

## Requirements
- Python 3.13 (3.12+ works)
- uv recommended for managing and running
- Component A (generator): optional extras `gen` (httpx, beautifulsoup4, lxml)
- Component B (runner): stdlib-only

## Setup and run (Windows PowerShell)
### Component A — Generate a test plan (unrestricted)
Preferred (uv):
```
uv sync --python 3.13 -E gen
uv run python .\vtgen.py --out vt_test_plan.json  # add --ai to use Azure OpenAI
```

Azure OpenAI (optional): set in environment or .env
```
$env:AZURE_OPENAI_ENDPOINT = "https://<your-endpoint>.openai.azure.com"
$env:AZURE_OPENAI_KEY = "<key>"
$env:AZURE_OPENAI_DEPLOYMENT = "<deployment>"
# $env:AZURE_OPENAI_API_VERSION = "2024-02-15-preview"  # optional
```

### Component B — Run probes from a plan (restricted, stdlib-only)
Preferred (uv):
```
uv sync --python 3.13
$env:VT_API_KEY = "<your VT key>"
uv run python .\main.py --plan .\vt_test_plan.json --sleep 1.2 --out vt_api_results.csv
```

Fallback (no uv):
```
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
$env:VT_API_KEY = "<your VT key>"
python .\main.py --plan .\vt_test_plan.json --sleep 1.2 --out vt_api_results.csv
```

Optional: Put `VT_API_KEY=...` in a `.env` file alongside `main.py`. The generator also honors `.env` for Azure OpenAI settings.

Notes
- VT API key is read from `VT_API_KEY` or `--api-key`.
- Results are written to `vt_api_results.csv` with columns: method, path, description, status, rate_remaining, note.
- Default sleep of 1.2s targets safe rate limits; adjust if your plan allows higher QPS.
 - Use `--max` to cap tests, `--include` to filter by substring, or `--dry-run` to list tests without calling VT.
