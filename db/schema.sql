
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS cve (
  cve_id TEXT PRIMARY KEY,
  description TEXT,
  published TEXT,
  last_modified TEXT,
  cvss_version TEXT,
  cvss_base_score REAL,
  cvss_base_severity TEXT,
  cvss_vector TEXT,
  cvss_exploitability REAL,
  cvss_impact REAL
);

CREATE TABLE IF NOT EXISTS cve_cpe (
  cve_id TEXT,
  cpe23uri TEXT,
  vulnerable INTEGER,
  PRIMARY KEY (cve_id, cpe23uri),
  FOREIGN KEY (cve_id) REFERENCES cve(cve_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS exploitdb (
  edb_id INTEGER PRIMARY KEY,
  title TEXT,
  type TEXT,
  platform TEXT,
  published TEXT,
  url TEXT
);

CREATE TABLE IF NOT EXISTS cve_exploitdb (
  cve_id TEXT,
  edb_id INTEGER,
  PRIMARY KEY (cve_id, edb_id),
  FOREIGN KEY (cve_id) REFERENCES cve(cve_id) ON DELETE CASCADE,
  FOREIGN KEY (edb_id) REFERENCES exploitdb(edb_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS cisa_kev (
  cve_id TEXT PRIMARY KEY,
  date_added TEXT,
  vendor_project TEXT,
  product TEXT,
  vulnerability_name TEXT,
  known_ransomware_use TEXT,
  required_action TEXT,
  due_date TEXT,
  FOREIGN KEY (cve_id) REFERENCES cve(cve_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS epss (
  cve_id TEXT PRIMARY KEY,
  epss REAL,
  percentile REAL,
  asof TEXT,
  FOREIGN KEY (cve_id) REFERENCES cve(cve_id) ON DELETE CASCADE
);
