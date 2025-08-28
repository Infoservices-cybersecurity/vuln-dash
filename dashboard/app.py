
import sqlite3, pandas as pd, streamlit as st
DB = "data/vuln.db"
con = sqlite3.connect(DB)

st.title("Threat & Vulnerability Dashboard (MVP)")

sev = st.multiselect("Severity", ["CRITICAL","HIGH","MEDIUM","LOW"])
kev_only = st.checkbox("KEV only (actively exploited)")
exploit_only = st.checkbox("Exploit-DB present")
vendor = st.text_input("Vendor/Product contains (CPE substring)")

base = "SELECT * FROM v_cve_summary WHERE 1=1"
params = []
if sev:
    base += " AND cvss_base_severity IN (%s)" % ",".join(["?"]*len(sev))
    params += [s for s in sev]
if kev_only:
    base += " AND is_kev = 1"
if exploit_only:
    base += " AND has_exploit = 1"
if vendor:
    base += " AND EXISTS (SELECT 1 FROM cve_cpe c2 WHERE c2.cve_id=v_cve_summary.cve_id AND c2.cpe23uri LIKE ?)"
    params.append(f"%{vendor}%")
base += " ORDER BY last_modified DESC LIMIT 500"

df = pd.read_sql_query(base, con, params=params)
st.dataframe(df, use_container_width=True)
st.caption("Tip: for full details, open the API at /cves/{CVE-ID}.")
