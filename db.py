"""SQLite storage: summaries + findings only, never raw input/secrets."""
import json, sqlite3, datetime
def init_db(path):
    c=sqlite3.connect(path); c.row_factory=sqlite3.Row
    c.execute("""CREATE TABLE IF NOT EXISTS audits(
      id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, score INT, grade TEXT,
      findings TEXT, categories TEXT, summary TEXT, created_at TEXT)""")
    c.commit(); return c
def save_audit(c,result):
    cur=c.execute("INSERT INTO audits(name,score,grade,findings,categories,summary,created_at) VALUES(?,?,?,?,?,?,?)",
      (result["name"],result["score"],result["grade"],json.dumps(result["findings"]),
       json.dumps(result.get("categories",{})),json.dumps(result.get("summary",{})),
       datetime.datetime.now().isoformat(timespec="seconds")))
    c.commit(); return cur.lastrowid
def _row(r):
    if r is None: return None
    d=dict(r); d["findings"]=json.loads(d["findings"]); d["categories"]=json.loads(d["categories"] or "{}"); d["summary"]=json.loads(d["summary"] or "{}"); return d
def get_audit(c,aid): return _row(c.execute("SELECT * FROM audits WHERE id=?",(aid,)).fetchone())
def list_audits(c,limit=50): return [_row(r) for r in c.execute("SELECT * FROM audits ORDER BY id DESC LIMIT ?",(limit,))]
