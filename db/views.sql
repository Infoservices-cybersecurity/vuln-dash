
CREATE VIEW IF NOT EXISTS v_cve_summary AS
SELECT
  c.cve_id,
  c.description,
  c.published,
  c.last_modified,
  c.cvss_base_score,
  c.cvss_base_severity,
  c.cvss_vector,
  c.cvss_exploitability,
  c.cvss_impact,
  CASE WHEN k.cve_id IS NOT NULL THEN 1 ELSE 0 END AS is_kev,
  k.date_added AS kev_date_added,
  k.known_ransomware_use AS kev_ransomware,
  EXISTS (SELECT 1 FROM cve_exploitdb x WHERE x.cve_id = c.cve_id) AS has_exploit
FROM cve c
LEFT JOIN cisa_kev k ON k.cve_id = c.cve_id;
