
import requests, sqlite3, itertools, datetime as dt
DB = "data/vuln.db"
API = "https://api.first.org/data/v1/epss"

def batched(lst, n):
    it = iter(lst)
    while True:
        chunk = list(itertools.islice(it, n))
        if not chunk: break
        yield chunk

def main():
    con = sqlite3.connect(DB); cur = con.cursor()
    cves = [r[0] for r in cur.execute("SELECT cve_id FROM cve").fetchall()]
    asof = dt.date.today().isoformat()
    total = 0
    for chunk in batched(cves, 100):
        r = requests.get(API, params={"cve": ",".join(chunk)}, timeout=60).json()
        for d in r.get("data", []):
            cur.execute("""INSERT INTO epss (cve_id, epss, percentile, asof)
                           VALUES (?,?,?,?)
                           ON CONFLICT(cve_id) DO UPDATE SET epss=excluded.epss, percentile=excluded.percentile, asof=excluded.asof
                        """, (d["cve"], float(d["epss"]), float(d["percentile"]), asof))
            total += 1
        con.commit()
    con.close()
    print(f"✓ EPSS updated {total} rows")

if __name__ == "__main__":
    main()
