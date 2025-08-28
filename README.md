
# 🛡️ Vulnerability Dashboard

A comprehensive vulnerability intelligence platform that aggregates data from multiple threat intelligence sources into a unified dashboard with powerful filtering and analysis capabilities.

![Python](https://img.shields.io/badge/python-v3.11+-blue.svg)
![FastAPI](https://img.shields.io/badge/FastAPI-005571?logo=fastapi)
![Streamlit](https://img.shields.io/badge/Streamlit-FF4B4B?logo=streamlit&logoColor=white)
![SQLite](https://img.shields.io/badge/sqlite-%2307405e.svg?logo=sqlite&logoColor=white)

## 🌟 Features

- **Multi-Source Data Aggregation**: NVD CVEs, CISA KEV, ExploitDB, and EPSS scores
- **Real-time API**: FastAPI backend with filtering and search capabilities  
- **Interactive Dashboard**: Streamlit frontend with advanced filtering
- **Exploit Intelligence**: Automatically links CVEs to known exploits
- **Risk Prioritization**: CVSS scores, KEV status, and EPSS probability scores
- **Easy Deployment**: SQLite database with simple setup

## 📊 Data Sources

- **[NVD (National Vulnerability Database)](https://nvd.nist.gov/)**: Complete CVE database with CVSS scores
- **[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)**: Known Exploited Vulnerabilities catalog
- **[ExploitDB](https://www.exploit-db.com/)**: Public exploit database
- **[EPSS](https://www.first.org/epss/)**: Exploit Prediction Scoring System

## ⚡ Quick Start

### Prerequisites
- Python 3.11+
- Git (for ExploitDB data)
- 4GB+ RAM (for full NVD dataset)

### 1️⃣ Environment Setup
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

### 2️⃣ Database Initialization
```bash
python scripts/init_db.py
```

### 3️⃣ Data Ingestion
```bash
# Fetch ALL CVEs from NVD (300k+ CVEs, takes ~30 minutes)
python scripts/fetch_all_cves.py

# Or fetch recent CVEs only (last 24h)
python scripts/fetch_nvd.py

# CISA Known Exploited Vulnerabilities
python scripts/fetch_kev.py

# ExploitDB data (clone repository first)
git clone https://gitlab.com/exploit-database/exploitdb.git data/exploitdb
python scripts/fetch_exploitdb.py

# EPSS scores (exploit prediction probabilities)
python scripts/fetch_epss.py
```

### 4️⃣ Launch Services

**API Server (Port 8000):**
```bash
uvicorn api.main:app --reload --port 8000
# Open http://127.0.0.1:8000/docs for Swagger UI
```

### 4️⃣ Launch Services

**API Server (Port 8000):**
```bash
uvicorn api.main:app --reload --port 8000
# Open http://127.0.0.1:8000/docs for Swagger UI
```

**Dashboard (Port 8501):**
```bash
streamlit run dashboard/app.py
# Open http://localhost:8501
```

## 🔧 API Endpoints

- `GET /cves` - List CVEs with filtering options
- `GET /cves/{cve_id}` - Get detailed CVE information
- `GET /docs` - Interactive API documentation

### Example API Queries:
```bash
# High severity CVEs with exploits
curl "http://127.0.0.1:8000/cves?severity=HIGH&has_exploit=true&limit=10"

# CISA KEV vulnerabilities
curl "http://127.0.0.1:8000/cves?is_kev=true"

# Search by vendor/product
curl "http://127.0.0.1:8000/cves?vendor=microsoft&limit=5"
```

## 📈 Dashboard Features

- **Multi-column filtering**: Severity, KEV status, exploit availability, vendor
- **Interactive tables**: Sortable columns with detailed CVE information  
- **Real-time statistics**: Live counts and metrics
- **Export capabilities**: Download filtered results

## 🏗️ Architecture

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   Data Sources  │    │   ETL Scripts   │    │    Database     │
│                 │    │                 │    │                 │
│  • NVD API      │───▶│  • fetch_*.py   │───▶│   SQLite        │
│  • CISA KEV     │    │  • Schedulers   │    │   • CVEs        │
│  • ExploitDB    │    │  • Parsers      │    │   • Exploits    │
│  • EPSS         │    │                 │    │   • KEV         │
└─────────────────┘    └─────────────────┘    └─────────────────┘
                                                        │
                       ┌─────────────────┐             │
                       │   API Layer     │◀────────────┘
                       │                 │
                       │  • FastAPI      │
                       │  • REST API     │
                       │  • Swagger UI   │
                       └─────────────────┘
                                │
                       ┌─────────────────┐
                       │   Frontend      │
                       │                 │
                       │  • Streamlit    │
                       │  • Dashboard    │
                       │  • Filtering    │
                       └─────────────────┘
```

## 🛠️ Development

### Project Structure
```
vuln-dash/
├── api/               # FastAPI backend
├── dashboard/         # Streamlit frontend  
├── db/               # Database schema & views
├── scripts/          # ETL data fetchers
├── data/             # SQLite database & temp files
├── requirements.txt  # Python dependencies
└── README.md
```

### Contributing
1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## 📝 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- [NIST NVD](https://nvd.nist.gov/) for comprehensive CVE data
- [CISA](https://www.cisa.gov/) for KEV intelligence  
- [Offensive Security](https://www.offensive-security.com/) for ExploitDB
- [FIRST.org](https://www.first.org/) for EPSS scoring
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
