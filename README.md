# GhostRecon

AI-assisted website reconnaissance — Linux-native, slim, recon-only sibling of GHOSTWIRE.

Point it at a target you are **authorized** to test. It runs passive OSINT (and, in `--mode full`, active recon), then an AI backend (Google Gemini Flash by default) **ranks and explains** the findings. The AI never invents facts: scanners produce factual findings with IDs (`F-001…`), and every AI-reported issue must cite a real finding ID or it is dropped.

> **Authorized use only.** You (the operator) are solely liable for every target you run this against. A non-bypassable consent gate records that before any scan.

---

## Install (Kali / Ubuntu / Debian)

```bash
cd GhostRecon
bash install.sh              # venv + Python deps + .env from template
# or, to also pull the active-recon tools from apt up front:
bash install.sh --with-tools
```

Then add your free Gemini key:

```bash
nano .env                    # set GOOGLE_API_KEY=...   (https://aistudio.google.com/apikey)
source .venv/bin/activate
```

If `python3 -m venv` fails on a minimal box: `sudo apt install -y python3-venv`.

---

## Usage

**Interactive wizard** (recommended first run):

```bash
python3 ghostrecon.py
```

**Headless** (CI / scripted — requires explicit authorization flags):

```bash
python3 ghostrecon.py example.com \
  --mode full --headless --i-am-authorized --operator enkil --scope example.com
```

Passive only (default, zero packets at the target beyond ordinary HTTP/DNS):

```bash
python3 ghostrecon.py example.com
```

### Key flags

| Flag | Meaning |
|------|---------|
| `--mode passive\|full` | `passive` = OSINT only (default); `full` = active recon, no throttle |
| `--scope HOST/CIDR` | Authorized scope entry (repeatable; subdomains auto-included) |
| `--scope-file FILE` | Scope entries from a file (default: `./scope.txt` if present) |
| `--operator TAG` | Operator recorded in the report + consent record |
| `--ai gemini\|groq\|ollama\|none` | AI backend (default from `.env`) |
| `--headless` | Non-interactive; requires `--i-am-authorized` + `--operator` |
| `--i-am-authorized` | Affirm authorization + accept liability (required in `--headless`) |
| `--allow-private` | Permit private/reserved IP targets (authorized internal testing only) |
| `--auto-install` / `--no-auto-install` | Toggle auto-install of missing active tools (on by default in full mode) |
| `--tools httpx,nmap` | Force a specific active toolset (overrides the AI plan) |
| `--diff FILE\|latest` | Compare attack-surface drift against a prior JSON report (or `latest` in `--out`) |
| `-q`, `--quiet` | Suppress per-step live CLI progress / streaming lines (show phase summaries only) |

---

## What it checks

**Passive:** DNS (A/AAAA/MX/NS/TXT/CNAME/SOA), WHOIS, TLS (protocol/cipher/cert validity + expiry), HTTP security-header presence & **directive quality** (HSTS `max-age`, weak CSP `'unsafe-inline'`/`'unsafe-eval'`) + **CORS origin-reflection audit**, WAF/CDN edge fingerprinting, technology fingerprint, **JS bundle & `.js.map` source-map inspection** (API/internal endpoints, cloud buckets, and redacted high-confidence secrets), certificate-transparency subdomains (crt.sh) + **dangling CNAME / subdomain-takeover detection**, SPF/DMARC, `robots.txt` / `security.txt` / `sitemap.xml` / `.git/config` / `.env` exposure (content-verified + secret-redacted), Wayback URLs, and **Shodan** host intel (keyless InternetDB, or authenticated host API) + optional VirusTotal domain reputation.

**Active (`--mode full`, Linux tools):** `nmap`, `subfinder`, `httpx`, `katana`, `gau`, `ffuf` (with `-ac` soft-404 auto-calibration), `nuclei` (fed by `httpx`'s live in-scope host pool). Missing tools are auto-installed (apt / `go install`) on demand — that is the point of the "intelligent" installer. The AI planner picks which tools fit each target using passive tech, WAF, Shodan, JS, and takeover signals.

Every active step is **scope-checked** before it runs, and every redirect hop is **SSRF-guarded** (private/reserved IPs are refused unless `--allow-private`).

---

## AI design

- **Flash by default** (`gemini-3.1-flash-lite`): recon reasoning is light and the loop is call-heavy, so the cheap, high-rate model is the right fit. The real free-tier limiter is requests-per-day, so GhostRecon makes only **~2 LLM calls per scan** (one planner, one assessor).
- **Citation-enforced:** the assessor must reference real finding IDs; uncited issues are dropped and counted.
- **Backends:** Gemini (primary), Groq, Ollama, or `none` (deterministic assessment with no AI).

Output: JSON + Markdown + interactive single-file HTML reports (severity KPI filters, instant search, clickable finding-ID citation jumps, and `--diff` attack-surface drift tracking) under `results/`.

---

## Configuration

Copy `.env.example` → `.env` (install.sh does this). Nothing is hardcoded.

```ini
AI_PROVIDER=gemini
GOOGLE_API_KEY=            # required for Gemini
GOOGLE_MODEL=gemini-3.1-flash-lite
SHODAN_API_KEY=           # optional — enables the richer Shodan host API
VIRUSTOTAL_API_KEY=       # optional — enables VT domain reputation
```

---

## Legal

GhostRecon is for authorized security testing, CTFs, and lab/coursework only. The operator named at runtime accepts full and sole responsibility for scope and authorization; the authors accept none. Scanning targets you do not own or have written permission to test may be illegal.

## License

MIT — see [LICENSE](LICENSE).
