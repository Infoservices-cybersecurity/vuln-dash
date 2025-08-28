
import os, requests, sqlite3, datetime as dt
from dotenv import load_dotenv
load_dotenv()

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
HEADERS = {"apiKey": os.getenv("NVD_API_KEY")} if os.getenv("NVD_API_KEY") else {}
DB = "data/vuln.db"

def get_window(hours=24):
    end = dt.datetime.utcnow()
    start = end - dt.timedelta(hours=hours)
    iso = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S") + "Z"
    return iso(start), iso(end)

def fetch_page(params):
    r = requests.get(NVD, params=params, headers=HEADERS, timeout=60)
    r.raise_for_status()
    return r.json()

def choose_metrics(metrics):
    # Prefer CVSS v3.1, then v3.0, then v4.0 (MVP choice)
    for key in ("cvssMetricV31","cvssMetricV30","cvssMetricV40"):
        arr = metrics.get(key)
        if arr:
            m = arr[0]
            d = m.get("cvssData", {})
            return (
                d.get("version"),
                d.get("baseScore"),
                d.get("baseSeverity"),
                d.get("vectorString"),
                m.get("exploitabilityScore"),
                m.get("impactScore"),
            )
    return (None, None, None, None, None, None)

def upsert(db, cve, cpes):
    cur = db.cursor()
    cur.execute(
        """INSERT INTO cve
      (cve_id,description,published,last_modified,cvss_version,cvss_base_score,cvss_base_severity,cvss_vector,cvss_exploitability,cvss_impact)
      VALUES (?,?,?,?,?,?,?,?,?,?)
      ON CONFLICT(cve_id) DO UPDATE SET
        description=excluded.description,
        published=excluded.published,
        last_modified=excluded.last_modified,
        cvss_version=excluded.cvss_version,
        cvss_base_score=excluded.cvss_base_score,
        cvss_base_severity=excluded.cvss_base_severity,
        cvss_vector=excluded.cvss_vector,
        cvss_exploitability=excluded.cvss_exploitability,
        cvss_impact=excluded.cvss_impact
    """, cve)
    for c in cpes:
        cur.execute("""INSERT OR REPLACE INTO cve_cpe (cve_id,cpe23uri,vulnerable) VALUES (?,?,?)""", c)
    db.commit()

def main():
    start, end = get_window(24)
    params = dict(lastModStartDate=start, lastModEndDate=end, resultsPerPage=2000, startIndex=0, noRejected=True)
    total = 0
    con = sqlite3.connect(DB)
    while True:
        data = fetch_page(params)
        vulns = data.get("vulnerabilities", [])
        if not vulns: break
        for item in vulns:
            c = item["cve"]
            cve_id = c["id"]
            desc = ""
            for d in c.get("descriptions", []):
                if d.get("lang") == "en":
                    desc = d.get("value",""); break
            if not desc and c.get("descriptions"):
                desc = c["descriptions"][0].get("value","")
            version, base, sev, vector, expl, imp = choose_metrics(c.get("metrics", {}))
            # CPEs
            cpes = []
            for cfg in c.get("configurations", []):
                for node in cfg.get("nodes", []):
                    for match in node.get("cpeMatch", []):
                        cpes.append((cve_id, match.get("criteria"), 1 if match.get("vulnerable") else 0))
            row = (cve_id, desc, c.get("published"), c.get("lastModified"), version, base, sev, vector, expl, imp)
            upsert(con, row, cpes)
            total += 1
        params["startIndex"] += data.get("resultsPerPage", 0)
        if params["startIndex"] >= data.get("totalResults", 0): break
    con.close()
    print(f"✓ NVD upserted {total} CVEs from {start} to {end}")

if __name__ == "__main__":
    main()
