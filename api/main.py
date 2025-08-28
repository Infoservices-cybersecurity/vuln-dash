
import sqlite3
from fastapi import FastAPI, Query
from typing import Optional

app = FastAPI(title="VulnDash API")
DB = "data/vuln.db"

def q(sql, params=()):
    con = sqlite3.connect(DB); con.row_factory = sqlite3.Row
    rows = con.execute(sql, params).fetchall()
    con.close()
    return [dict(r) for r in rows]

@app.get("/cves")
def list_cves(severity: Optional[str]=None, kev: Optional[bool]=None, exploit: Optional[bool]=None,
              limit: int=50, offset: int=0, vendor: Optional[str]=Query(default=None, description="substring in CPE")):
    where = []
    params = []
    if severity:
        where.append("cvss_base_severity = ?"); params.append(severity.upper())
    if kev is not None:
        where.append("is_kev = ?"); params.append(1 if kev else 0)
    if exploit is not None:
        where.append("has_exploit = ?"); params.append(1 if exploit else 0)
    if vendor:
        where.append("EXISTS (SELECT 1 FROM cve_cpe c2 WHERE c2.cve_id = v.cve_id AND c2.cpe23uri LIKE ?)")
        params.append(f"%{vendor}%")
    sql = "SELECT * FROM v_cve_summary v"
    if where: sql += " WHERE " + " AND ".join(where)
    sql += " ORDER BY last_modified DESC LIMIT ? OFFSET ?"
    params += [limit, offset]
    return q(sql, params)

@app.get("/cves/{cve_id}")
def get_cve(cve_id: str):
    rows = q("SELECT * FROM v_cve_summary WHERE cve_id = ?", (cve_id,))
    if not rows: return {}
    cve = rows[0]
    cpe = q("SELECT cpe23uri, vulnerable FROM cve_cpe WHERE cve_id = ?", (cve_id,))
    edb = q("""SELECT e.* FROM exploitdb e
               JOIN cve_exploitdb x ON x.edb_id=e.edb_id WHERE x.cve_id=?""", (cve_id,))
    epss = q("SELECT epss, percentile, asof FROM epss WHERE cve_id = ?", (cve_id,))
    cve["cpes"] = cpe; cve["exploits"] = edb; cve["epss"] = epss[0] if epss else None
    return cve
