import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import pytest
from checker import RULES, audit_text, parse, redact, canon
from demo_data import DEMO_CONFIGS, run_demo
from report import to_markdown
import db as dbmod

def ids(result): return {f["id"] for f in result["findings"]}

@pytest.mark.parametrize("rule", RULES, ids=[r["id"] for r in RULES])
def test_rule_metadata(rule):
    assert rule["title"] and rule["fix"] and rule["category"]
    assert rule["severity"] in ("critical","high","medium","low","info")

def test_rule_ids_unique():
    assert len({r["id"] for r in RULES}) == len(RULES)

@pytest.mark.parametrize("rule", RULES, ids=[r["id"] for r in RULES])
def test_good_demo_does_not_trigger(rule):
    # a rule may share a key with another rule; only assert for keys whose
    # good value is unambiguous in the good demo
    good_ids = ids(run_demo("good"))
    assert rule["id"] not in good_ids

@pytest.mark.parametrize("rule", RULES, ids=[r["id"] for r in RULES])
def test_rule_triggers_on_bad_example(rule):
    k, kind = rule["key"], rule["kind"]
    if kind in ("missing", "missing_or_empty"): text = ""
    elif kind == "present": text = f"{k} = yes\n"
    elif kind == "duplicate": text = f"{k} = one\n{k} = two\n"
    elif kind == "lt": text = f"{k} = {float(rule['values'][0]) - 1:.0f}\n"
    elif kind == "gt": text = f"{k} = {float(rule['values'][0]) + 1:.0f}\n"
    elif kind == "notin_contains": text = f"{k} = plainvalue\n"
    else: text = f"{k} = {rule['values'][0]}\n"
    assert rule["id"] in ids(audit_text(text))

def test_bad_demo_many_findings():
    assert len(run_demo("bad")["findings"]) >= len(RULES) // 2

def test_good_scores_high():
    r = run_demo("good"); assert r["score"] >= 90 and r["grade"] in ("A","B")

def test_bad_scores_low():
    r = run_demo("bad"); assert r["score"] < run_demo("good")["score"]

def test_mixed_between():
    assert run_demo("bad")["score"] <= run_demo("mixed")["score"] <= 100

def test_empty_input():
    r = audit_text(""); assert "empty-input" in ids(r) and 0 <= r["score"] <= 100

def test_none_input():
    assert audit_text(None)["summary"]["rules_checked"] == len(RULES)

def test_parse_equals_colon_space():
    d = parse("a=1\nb: 2\nc 3\n# comment\n[section]\nd = 4 # note\n")
    assert d["a"]==["1"] and d["b"]==["2"] and d["c"]==["3"] and d["d"]==["4"]

def test_parse_duplicate_keys():
    assert parse("x=1\nx=2\n")["x"] == ["1","2"]

def test_canon_dash_underscore():
    assert canon("Bind-Address") == "bind_address"

def test_redact_password():
    assert "hunter2" not in redact("password=hunter2")
    assert "REDACTED" in redact("privatekey = abc")

def test_no_secret_in_findings():
    r = audit_text("password = hunter2secret\nprivatekey = hunter2secret\n")
    assert "hunter2secret" not in str(r["findings"])

def test_categories_present():
    r = run_demo("bad")
    assert r["categories"] and all(0 <= v["score"] <= 100 for v in r["categories"].values())

def test_score_bounds_and_grade():
    for name in DEMO_CONFIGS:
        r = run_demo(name); assert 0 <= r["score"] <= 100 and r["grade"] in "ABCDF"

def test_findings_sorted_by_severity():
    order = {"critical":0,"high":1,"medium":2,"low":3,"info":4}
    sev = [order[f["severity"]] for f in run_demo("bad")["findings"]]
    assert sev == sorted(sev)

def test_report_markdown():
    md = to_markdown(run_demo("bad"))
    assert "KADIM Mohamed" in md and "Findings" in md and "/100" in md

def test_db_roundtrip(tmp_path):
    c = dbmod.init_db(str(tmp_path/"t.db"))
    aid = dbmod.save_audit(c, run_demo("good"))
    got = dbmod.get_audit(c, aid)
    assert got["score"] == run_demo("good")["score"] and dbmod.list_audits(c)
    assert dbmod.get_audit(c, 99999) is None

def test_cli_demo(capsys, tmp_path, monkeypatch):
    import cli
    monkeypatch.setattr(cli, "DB", str(tmp_path/"c.db"))
    assert cli.main(["--demo","good"]) == 0
    assert "/100" in capsys.readouterr().out
    assert cli.main(["--list-demos"]) == 0
    assert cli.main([]) == 2

def test_flask_routes(tmp_path):
    from app import create_app
    client = create_app(str(tmp_path/"a.db")).test_client()
    assert client.get("/").status_code == 200
    r = client.post("/audit", data={"demo":"bad"})
    assert r.status_code == 302
    page = client.get(r.headers["Location"])
    assert page.status_code == 200 and b"KADIM Mohamed" in page.data
    assert client.get(r.headers["Location"] + ".md").status_code == 200
    assert client.get("/audit/99999").status_code == 404
    r2 = client.post("/audit", data={"input": DEMO_CONFIGS["good"], "name":"mine"})
    assert r2.status_code == 302
