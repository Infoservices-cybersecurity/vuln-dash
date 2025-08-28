import requests, sqlite3, time, datetime as dt
from dotenv import load_dotenv
import os

load_dotenv()

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
HEADERS = {"apiKey": os.getenv("NVD_API_KEY")} if os.getenv("NVD_API_KEY") else {}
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

def fetch_page(start_index, results_per_page=2000):
    """Fetch a page of CVEs from NVD API"""
    params = {
        "resultsPerPage": results_per_page,
        "startIndex": start_index
    }
    
    try:
        r = requests.get(NVD, params=params, headers=HEADERS, timeout=60)
        r.raise_for_status()
        return r.json()
    except requests.exceptions.RequestException as e:
        print(f"Error fetching page at index {start_index}: {e}")
        return None

def main():
    print("🚀 Starting comprehensive CVE fetch from NVD...")
    
    con = sqlite3.connect(DB)
    total_fetched = 0
    start_index = 0
    results_per_page = 2000  # NVD max
    
    # First, get total count by making a small request
    initial_data = fetch_page(0, 1)
    if not initial_data:
        print("❌ Failed to get initial data from NVD")
        return
    
    total_results = initial_data.get("totalResults", 0)
    print(f"📊 Total CVEs available in NVD: {total_results:,}")
    
    # Fetch in chunks
    while start_index < total_results:
        print(f"📥 Fetching CVEs {start_index:,} - {min(start_index + results_per_page, total_results):,}")
        
        data = fetch_page(start_index, results_per_page)
        if not data:
            print(f"⚠️  Skipping batch starting at {start_index}")
            start_index += results_per_page
            continue
        
        vulnerabilities = data.get("vulnerabilities", [])
        
        # Process this batch
        batch_count = 0
        for vuln in vulnerabilities:
            try:
                upsert_cve(con, vuln)
                batch_count += 1
            except Exception as e:
                cve_id = vuln.get("cve", {}).get("id", "unknown")
                print(f"⚠️  Error processing {cve_id}: {e}")
        
        con.commit()
        total_fetched += batch_count
        print(f"✅ Processed {batch_count} CVEs from this batch. Total: {total_fetched:,}")
        
        start_index += results_per_page
        
        # Rate limiting - NVD recommends no more than 50 requests per 30 seconds without API key
        # With API key: 50 requests per 30 seconds
        if not os.getenv("NVD_API_KEY"):
            print("💤 Sleeping 6 seconds (rate limiting - consider getting an NVD API key)")
            time.sleep(6)
        else:
            time.sleep(0.6)  # With API key, can be more aggressive
    
    con.close()
    print(f"🎉 Fetch complete! Total CVEs processed: {total_fetched:,}")

if __name__ == "__main__":
    main()
