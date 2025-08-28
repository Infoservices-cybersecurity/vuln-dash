
# Threat & Vulnerability Dashboard (MVP)

Beginner-friendly starter that ingests NVD CVEs, CISA KEV, and Exploit‑DB metadata into SQLite,
then exposes a tiny API (FastAPI) + a simple Streamlit dashboard.

## 0) Requirements
- Python 3.11+
- (Optional) Git (to clone Exploit‑DB metadata locally)
- VS Code is perfect for editing/running

## 1) Setup
```bash
# open a terminal in this folder
python -m venv .venv
# Activate:
#  - Windows PowerShell:
. .venv/Scripts/Activate.ps1
#  - macOS/Linux:
source .venv/bin/activate

pip install -r requirements.txt

# (optional) add your NVD API key to .env (improves rate limits)
cp .env.example .env
# edit .env and paste your key
```

## 2) Initialize the database
```bash
python scripts/init_db.py
```

## 3) Pull data
```bash
# NVD (last 24h by default)
python scripts/fetch_nvd.py

# CISA KEV (actively exploited + ransomware flag)
python scripts/fetch_kev.py

# Exploit‑DB metadata (first clone, then parse)
git clone https://gitlab.com/exploit-database/exploitdb.git data/exploitdb
python scripts/fetch_exploitdb.py

# (Optional) EPSS enrichment (for all CVEs currently in DB)
python scripts/fetch_epss.py
```

## 4) Run the API (FastAPI + Uvicorn)
```bash
uvicorn api.main:app --reload --port 8000
# Open http://127.0.0.1:8000/docs for Swagger UI
```

## 5) Run the dashboard (Streamlit)
```bash
streamlit run dashboard/app.py
```

## 6) Update on a schedule
### Windows (PowerShell script)
Edit `run-etl.ps1` if needed, then use Task Scheduler to run it every 4 hours.
```powershell
# manual run
. .venv\Scripts\Activate.ps1
./run-etl.ps1
```

### macOS/Linux (cron)
```bash
chmod +x run-etl.sh
./run-etl.sh   # manual run

# cron (every 4 hours)
# crontab -e
0 */4 * * * cd /path/to/vuln-dash && . .venv/bin/activate && python scripts/fetch_nvd.py && python scripts/fetch_kev.py && python scripts/fetch_exploitdb.py && python scripts/fetch_epss.py
```

## Notes
- **SQLite** is fine for an MVP. When you’re ready for Postgres, keep the same schema and switch the connection code.
- If `fetch_nvd.py` hits a rate limit, set `NVD_API_KEY` in `.env` and re-run.
- Exploit‑DB CSVs can be a bit messy. The parser is lenient on encoding/quoting and extracts CVEs via regex.
- KEV join powers the “actively exploited” flag and the ransomware field.
