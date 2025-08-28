import requests, sqlite3, datetime as dt

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DB = "data/vuln.db"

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

def upsert_cve(db, cve_data):
    cur = db.cursor()
    cve = cve_data["cve"]
    cve_id = cve["id"]
    desc = ""
    if "descriptions" in cve and cve["descriptions"]:
        desc = cve["descriptions"][0].get("value", "")
    
    published = cve.get("published", "")
    last_modified = cve.get("lastModified", "")
    
    metrics = cve.get("metrics", {})
    version, score, severity, vector, exploit, impact = choose_metrics(metrics)
    
    # Insert CVE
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
        """,
        (cve_id, desc, published, last_modified, version, score, severity, vector, exploit, impact)
    )
    
    # Handle CPEs
    configs = cve.get("configurations", [])
    cur.execute("DELETE FROM cve_cpe WHERE cve_id = ?", (cve_id,))
    for config in configs:
        for node in config.get("nodes", []):
            for cpe_match in node.get("cpeMatch", []):
                cpe = cpe_match.get("criteria", "")
                vulnerable = cpe_match.get("vulnerable", True)
                if cpe:
                    cur.execute("""INSERT INTO cve_cpe (cve_id, cpe23uri, vulnerable) VALUES (?,?,?)
                                   ON CONFLICT(cve_id, cpe23uri) DO UPDATE SET vulnerable=excluded.vulnerable""", 
                               (cve_id, cpe, 1 if vulnerable else 0))

def main():
    # Get recent CVEs (simplified - just get first page)
    params = {
        "resultsPerPage": 100,
        "startIndex": 0
    }
    
    try:
        r = requests.get(NVD, params=params, timeout=60)
        r.raise_for_status()
        data = r.json()
        
        vulnerabilities = data.get("vulnerabilities", [])
        
        con = sqlite3.connect(DB)
        
        for vuln in vulnerabilities:
            upsert_cve(con, vuln)
        
        con.commit()
        con.close()
        
        print(f"✓ NVD fetched and stored {len(vulnerabilities)} CVEs")
        
    except Exception as e:
        print(f"Error fetching NVD data: {e}")

if __name__ == "__main__":
    main()
