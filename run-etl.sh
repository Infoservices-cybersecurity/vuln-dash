
#!/usr/bin/env bash
set -euo pipefail
python scripts/fetch_nvd.py
python scripts/fetch_kev.py
python scripts/fetch_exploitdb.py
# Optional:
# python scripts/fetch_epss.py
