
import sqlite3, pathlib
pathlib.Path("data").mkdir(exist_ok=True)
con = sqlite3.connect("data/vuln.db")
con.executescript(open("db/schema.sql","r",encoding="utf-8").read())
con.executescript(open("db/views.sql","r",encoding="utf-8").read())
con.close()
print("✓ DB initialized at data/vuln.db")
