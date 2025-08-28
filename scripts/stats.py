import sqlite3

con = sqlite3.connect('data/vuln.db')

print('📊 Database Statistics:')
print(f'Total CVEs: {con.execute("SELECT COUNT(*) FROM cve").fetchone()[0]:,}')
print(f'KEV CVEs: {con.execute("SELECT COUNT(*) FROM cisa_kev").fetchone()[0]:,}')
print(f'CVEs with KEV match: {con.execute("SELECT COUNT(*) FROM v_cve_summary WHERE is_kev=1").fetchone()[0]:,}')
print(f'ExploitDB entries: {con.execute("SELECT COUNT(*) FROM exploitdb").fetchone()[0]:,}')
print(f'CVEs with exploits: {con.execute("SELECT COUNT(*) FROM v_cve_summary WHERE has_exploit=1").fetchone()[0]:,}')
print(f'EPSS scores: {con.execute("SELECT COUNT(*) FROM epss").fetchone()[0]:,}')
print(f'CRITICAL CVEs: {con.execute("SELECT COUNT(*) FROM cve WHERE cvss_base_severity=\'CRITICAL\'").fetchone()[0]:,}')
print(f'HIGH CVEs: {con.execute("SELECT COUNT(*) FROM cve WHERE cvss_base_severity=\'HIGH\'").fetchone()[0]:,}')
print(f'MEDIUM CVEs: {con.execute("SELECT COUNT(*) FROM cve WHERE cvss_base_severity=\'MEDIUM\'").fetchone()[0]:,}')
print(f'LOW CVEs: {con.execute("SELECT COUNT(*) FROM cve WHERE cvss_base_severity=\'LOW\'").fetchone()[0]:,}')
print()
print('🎯 High Priority Combinations:')
print(f'KEV + CRITICAL: {con.execute("SELECT COUNT(*) FROM v_cve_summary WHERE is_kev=1 AND cvss_base_severity=\'CRITICAL\'").fetchone()[0]:,}')
print(f'KEV + HIGH: {con.execute("SELECT COUNT(*) FROM v_cve_summary WHERE is_kev=1 AND cvss_base_severity=\'HIGH\'").fetchone()[0]:,}')
print(f'Exploits + CRITICAL: {con.execute("SELECT COUNT(*) FROM v_cve_summary WHERE has_exploit=1 AND cvss_base_severity=\'CRITICAL\'").fetchone()[0]:,}')
print(f'Exploits + HIGH: {con.execute("SELECT COUNT(*) FROM v_cve_summary WHERE has_exploit=1 AND cvss_base_severity=\'HIGH\'").fetchone()[0]:,}')

con.close()
