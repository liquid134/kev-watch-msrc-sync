#!/usr/bin/env python3
"""KEV Watch MSRC sync: runs on GitHub Actions (free), not in the Worker.
Downloads changed MSRC CVRF month/OOB documents (22-33 MB JSON each), compacts them to the
Microsoft-issued CVEs only, and pushes only new/changed records to the KEV Watch Worker in small
chunks (the free Worker can't parse a 30 MB document within its CPU/memory limits)."""
import hashlib, json, os, re, sys, time, urllib.request, urllib.error, resource
from datetime import datetime, timedelta, timezone

API = "https://api.msrc.microsoft.com/cvrf/v3.0"
WORKER = os.environ.get("KEV_WORKER_URL", "https://kev-watch.kevwatch.workers.dev").rstrip("/")
TOKEN = os.environ.get("MSRC_PUSH_TOKEN", "")
WINDOW_DAYS = int(os.environ.get("MSRC_WINDOW_DAYS", "75"))
CHUNK = 120
SEV_RANK = {"Critical": 4, "Important": 3, "Moderate": 2, "Low": 1}

def family_code(family, name):
    n = (name or "").lower(); f = family or ""
    if "exchange" in n: return "exchange"
    if "sharepoint" in n: return "sharepoint"
    if f == "SQL Server" or "sql server" in n: return "sql_server"
    if f in ("Windows", "ESU"): return "windows_server" if "server" in n else "windows_client"
    if f == "Microsoft Office" or "skype for business" in n or "lync" in n: return "office"
    if f == "Developer Tools" or ".net" in n or "visual studio" in n: return "dev_tools"
    if f == "Azure" or n.startswith("azure"): return "azure"
    if f == "Browser" or "edge" in n: return "edge"
    if f == "System Center" or "defender" in n: return "defender"
    if f == "Microsoft Dynamics" or "dynamics" in n or "dataverse" in n: return "dynamics"
    if f in ("Open Source Software", "Mariner") or n.startswith("azl") or "azure linux" in n or "cbl mariner" in n: return "azure_linux"
    return "apps"  # Apps, Other, Server Software leftovers

def product_map(doc):
    out = {}
    def walk(branches, fam):
        for b in branches or []:
            f = b.get("Name") if b.get("Type") == 1 or (fam is None and b.get("Type") not in (0,)) else fam
            if b.get("Type") == 0: f = None
            for it in b.get("Items", []) or []:
                if "ProductID" in it: out[it["ProductID"]] = (f, it.get("Value", ""))
                else: walk([it], f)
            if b.get("Branch"): walk(b["Branch"], f)
    walk(doc.get("ProductTree", {}).get("Branch", []), None)
    for p in doc.get("ProductTree", {}).get("FullProductName", []) or []:
        out.setdefault(p["ProductID"], (None, p.get("Value", "")))
    return out

def note(v, t): return [n.get("Value") for n in v.get("Notes", []) or [] if n.get("Type") == t]

def compact(doc):
    pm = product_map(doc)
    recs = []
    for v in doc.get("Vulnerability", []) or []:
        if "Microsoft" not in note(v, 8): continue
        cve = v.get("CVE")
        if not cve: continue
        fams = set()
        for ps in v.get("ProductStatuses", []) or []:
            for pid in ps.get("ProductID", []) or []:
                f, n = pm.get(pid, (None, ""))
                fams.add(family_code(f, n))
        sev = None
        for t in v.get("Threats", []) or []:
            if t.get("Type") == 3:
                s = (t.get("Description") or {}).get("Value")
                if SEV_RANK.get(s, 0) > SEV_RANK.get(sev, 0): sev = s
        t1 = next(((t.get("Description") or {}).get("Value", "") for t in v.get("Threats", []) or [] if t.get("Type") == 1), "")
        kv = dict(x.split(":", 1) for x in t1.split(";") if ":" in x)
        sets = v.get("CVSSScoreSets", []) or []
        top = max(sets, key=lambda s: s.get("BaseScore") or 0) if sets else {}
        cvss = top.get("BaseScore") or 0
        kbs = {}
        for r in v.get("Remediations", []) or []:
            if r.get("Type") != 2: continue
            kb = ((r.get("Description") or {}).get("Value") or "").strip()
            if not re.fullmatch(r"\d{6,8}", kb): continue
            fs = sorted({family_code(*pm.get(pid, (None, ""))) for pid in r.get("ProductID", []) or []})
            url = r.get("URL") or ""
            if url == f"https://catalog.update.microsoft.com/v7/site/Search.aspx?q=KB{kb}": url = ""  # Worker rebuilds the default catalog link
            e = kbs.setdefault(kb, [kb, url, []])
            e[2] = sorted(set(e[2]) | set(fs))
        revs = v.get("RevisionHistory", []) or []
        def rkey(r):
            try: return tuple(int(x) for x in str(r.get("Number", "0")).split("."))
            except ValueError: return (0,)
        latest = max(revs, key=rkey) if revs else {}
        first = min((r.get("Date") or "" for r in revs), default="")
        rec = {"c": cve, "t": (v.get("Title") or {}).get("Value", "")[:200], "s": sev or "", "b": round(float(cvss), 1),
               "x": 1 if kv.get("Exploited", "").strip() == "Yes" else 0, "p": 1 if kv.get("Publicly Disclosed", "").strip() == "Yes" else 0,
               "f": sorted(fams), "g": (note(v, 7) or [""])[0][:120], "k": sorted(kbs.values())[:40], "r": str(latest.get("Number", "")), "d": first[:10],
               "v": (top.get("Vector") or "")[:120], "e": kv.get("Latest Software Release", "").strip()[:40], "o": kv.get("Older Software Release", "").strip()[:40]}
        rec["h"] = hashlib.sha1(json.dumps(rec, sort_keys=True).encode()).hexdigest()[:16]
        recs.append(rec)
    return recs

def http(url, data=None, accept="application/json", timeout=300):
    h = {"accept": accept, "user-agent": "KEV-Watch-msrc-sync/1.0 (+https://kev.bitsnprints.com)"}
    if url.startswith(WORKER): h["authorization"] = "Bearer " + TOKEN
    body = None
    if data is not None: body = json.dumps(data).encode(); h["content-type"] = "application/json"
    for attempt in range(3):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, data=body, headers=h, method="POST" if body else "GET"), timeout=timeout) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            if e.code < 500 or attempt == 2: raise RuntimeError(f"{url.split('?')[0]} -> HTTP {e.code}: {e.read()[:300]!r}")
        except (urllib.error.URLError, TimeoutError) as e:
            if attempt == 2: raise
        time.sleep(5 * (attempt + 1))

def main():
    only = (sys.argv[1] if len(sys.argv) > 1 else "").strip() or None
    state = http(WORKER + "/admin/msrc/state")
    known = state.get("docs", {})
    ups = http(API + "/updates")["value"]
    cutoff = (datetime.now(timezone.utc) - timedelta(days=WINDOW_DAYS)).strftime("%Y-%m-%dT%H:%M:%S")
    todo = [u for u in ups if (u.get("InitialReleaseDate") or "") >= cutoff and (only is None or u["ID"] == only)]
    todo.sort(key=lambda u: u.get("InitialReleaseDate") or "")
    print(f"updates: {len(ups)} docs, {len(todo)} in window, worker knows {len(known)}")
    for u in todo:
        doc_id = u["ID"]; cur = u.get("CurrentReleaseDate") or ""
        if known.get(doc_id, {}).get("current_release") == cur and known[doc_id].get("finalized"):
            print(f"  {doc_id}: unchanged ({cur})"); continue
        t0 = time.time()
        doc = http(f"{API}/cvrf/{doc_id}", timeout=600)
        recs = compact(doc); del doc
        have = http(WORKER + "/admin/msrc/state?doc=" + urllib.parse.quote(doc_id)).get("hashes", {})
        changed = [r for r in recs if have.get(r["c"]) != r["h"]]
        for i in range(0, len(changed), CHUNK):
            res = http(WORKER + "/admin/msrc/ingest", {"doc": doc_id, "records": changed[i:i + CHUNK]})
            print(f"    chunk {i // CHUNK + 1}: {res}")
        kind = "oob" if re.fullmatch(r"[A-Z][a-z]{2}-\d{4}", doc_id) else "monthly"
        fin = http(WORKER + "/admin/msrc/finalize", {"doc": doc_id, "title": u.get("DocumentTitle", ""), "kind": kind,
                    "initial_release": u.get("InitialReleaseDate"), "current_release": cur, "count": len(recs)})
        print(f"  {doc_id}: {len(recs)} Microsoft CVEs, {len(changed)} new/changed, {time.time() - t0:.1f}s, finalize={fin}")
    print("peak RSS MB:", resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024)

if __name__ == "__main__":
    import urllib.parse
    if len(sys.argv) > 1 and sys.argv[1] == "--local":
        t = time.process_time(); d = json.load(open(sys.argv[2])); recs = compact(d)
        out = json.dumps(recs, separators=(",", ":"))
        import collections
        fc = collections.Counter(f for r in recs for f in r["f"])
        print(json.dumps({"records": len(recs), "compact_bytes": len(out), "cpu_s": round(time.process_time() - t, 2), "rss_mb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024,
              "exploited": sum(r["x"] for r in recs), "disclosed": sum(r["p"] for r in recs), "critical": sum(r["s"] == "Critical" for r in recs), "families": fc.most_common(), "nofam": sum(not r["f"] for r in recs)}))
        if len(sys.argv) > 3: open(sys.argv[3], "w").write(out)
    else:
        main()
