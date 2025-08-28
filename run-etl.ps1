
# Run all ETL steps (Windows PowerShell)
# Assumes you're already in the repo folder and your venv is activated
python scripts\fetch_nvd.py
python scripts\fetch_kev.py
python scripts\fetch_exploitdb.py
# Optional:
# python scripts\fetch_epss.py
