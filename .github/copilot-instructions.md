# Copilot instructions for vtcheck

## Documentation and reports

Follow `.github/instructions/documentation.instructions.md` for
documentation, reports, plans, reviews, issue text, pull request text, and
release notes.

Purpose and scope
- Minimal Python 3.13 project to “discover and test access to VirusTotal APIs.”
- Two components:
  - A) `vtgen.py` (unrestricted): Scrapes VT docs and produces a JSON test plan; may use extras like httpx/bs4/lxml and optional Azure OpenAI.
  - B) `main.py` (restricted): Stdlib-only runner that reads the plan and executes probes, writing a CSV.
- Keep contributions lightweight and script-first unless the user asks for packaging or broader scaffolding.

Repository layout
- `vtgen.py` — generator (Component A). Uses optional extras group `gen` and can optionally call Azure OpenAI based on `.env`.
- `main.py` — runner (Component B). Stdlib-only CLI that reads a JSON plan (`--plan`), probes via urllib, and writes a CSV. Flags: `--api-key`, `--out`, `--sleep`, `--max`, `--include`, `--dry-run`.
- `pyproject.toml` — project metadata with `requires-python = ">=3.13"`. No runtime dependencies by default; optional extras group `[project.optional-dependencies].gen` for the generator.
- `README.md` — usage with uv (preferred) and fallback venv steps.

Runtime and environment
- Target Python 3.13. If unavailable locally, keep code compatible with 3.12+ and avoid using 3.13-only features unless requested.
- Use uv for environment and running. Avoid `pip install`, `pipx`, and manual venv commands unless explicitly requested.
  - Add deps: `uv add <package>` (use `--dev` for dev-only).
  - Sync env: `uv sync` (creates/updates `.venv`); use `-E gen` to include generator extras.
  - Run generator: `uv run python .\\vtgen.py --out vt_test_plan.json` (add `--ai` for Azure OpenAI augmentation).
  - Run runner: `uv run python .\\main.py --plan .\\vt_test_plan.json`.
  - Commit `pyproject.toml` and the uv lockfile if generated.
- Constrained environment: Runner has no external dependencies at runtime; rely on the Python standard library only.

How to run (Windows PowerShell)
- Generator (A):
  - `uv sync --python 3.13 -E gen`
  - `uv run python .\\vtgen.py --out vt_test_plan.json`
- Runner (B):
  - `uv sync --python 3.13`
  - `uv run python .\\main.py --plan .\\vt_test_plan.json`
- Fallback (if uv unavailable):
  - `py -3.13 -m venv .venv`
  - `.\\.venv\\Scripts\\Activate.ps1`
  - `python .\\main.py --plan .\\vt_test_plan.json`

Developer conventions
- Keep runner logic in `main.py` until growth warrants a `vtcheck/` package. Introduce modules only when needed and with clear names (e.g., `vtcheck/virustotal.py`).
- HTTP:
  - Runner uses only the Python standard library (`urllib.request`) with timeout, short UA, and `x-apikey` from env var `VT_API_KEY`.
  - Generator may use `httpx` and `beautifulsoup4`/`lxml` (declared in the `gen` extras).
- Prefer small functions with explicit inputs/outputs. CLI flags are parsed via `argparse` in both `vtgen.py` and `main.py`.

Testing and quality gates
- No test framework is configured yet. If you add tests, place them under `tests/` and use `pytest` installed via uv: `uv add --dev pytest` and run with `uv run pytest`. Keep fast, focused tests.
- Linting/formatting are not set up. If you introduce tools (ruff, black, mypy), install with uv (e.g., `uv add --dev ruff`) and keep minimal config by default.

Cross-cutting notes
- Networking/HTTP:
  - Runner: stdlib `urllib` only; include timeout, short UA, and `x-apikey`.
  - Generator: can use `httpx` and HTML parsing extras from the `gen` group.
- CLI: Implemented with `argparse` in both `vtgen.py` and `main.py`; keep options minimal and well-documented in `README.md`.

When in doubt
- Preserve the simple structure, avoid unnecessary files, and document any new dependency or convention in `README.md` and commits.
- Ask for confirmation before introducing packaging changes, secrets management tooling, or non-trivial dependencies.

Emojis
- Do not add emojis to code, README, or any other part of the project. 
