
import requests, sqlite3
URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
DB = "data/vuln.db"

def main():
    j = requests.get(URL, timeout=60).json()
    rows = []
    for v in j.get("vulnerabilities", []):
        rows.append((
            v.get("cveID"),
            v.get("dateAdded"),
            v.get("vendorProject"),
            v.get("product"),
            v.get("vulnerabilityName"),
            v.get("knownRansomwareCampaignUse"),
            v.get("requiredAction"),
            v.get("dueDate"),
        ))
    con = sqlite3.connect(DB); cur = con.cursor()
    for r in rows:
        cur.execute("""INSERT INTO cisa_kev
          (cve_id,date_added,vendor_project,product,vulnerability_name,known_ransomware_use,required_action,due_date)
          VALUES (?,?,?,?,?,?,?,?)
          ON CONFLICT(cve_id) DO UPDATE SET
            date_added=excluded.date_added,
            vendor_project=excluded.vendor_project,
            product=excluded.product,
            vulnerability_name=excluded.vulnerability_name,
            known_ransomware_use=excluded.known_ransomware_use,
            required_action=excluded.required_action,
            due_date=excluded.due_date
        """, r)
    con.commit(); con.close()
    print(f"✓ KEV upserted {len(rows)} rows")

if __name__ == "__main__":
    main()
