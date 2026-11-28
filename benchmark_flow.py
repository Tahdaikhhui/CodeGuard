"""Development fixtures, not an independent security benchmark."""
import json
import time
from pathlib import Path
from scanner import scan_text, VERSION, RULE_PACK_VERSION
def main():
    data=json.loads(Path("benchmarks/local-flow-cases.json").read_text(encoding="utf-8"))
    results=[]
    start=time.perf_counter()
    for case in data:
        r=scan_text(case["source"],case["id"]+".py")
        observed=any(x["method"]=="data-flow" and x["cwe_id"]==case["cwe"] for x in r["issues"])
        expected=case["expected"]
        outcome=("TP" if observed else "FN") if expected else ("FP" if observed else "TN")
        results.append({"id":case["id"],"cwe":case["cwe"],"expected":expected,"observed":observed,"outcome":outcome,"status":r["status"]})
    counts={k:sum(x["outcome"]==k for x in results) for k in ("TP","FP","TN","FN")}
    tp,fp,tn,fn=(counts[k] for k in ("TP","FP","TN","FN"))
    doc={"engine_version":VERSION,"rule_pack_version":RULE_PACK_VERSION,"scope":"Development fixtures for Python data-flow only; not independent validation or whole-engine accuracy.",
         "counts":counts,"precision":tp/(tp+fp) if tp+fp else None,"recall":tp/(tp+fn) if tp+fn else None,
         "f1":2*tp/(2*tp+fp+fn) if 2*tp+fp+fn else None,"duration_seconds":round(time.perf_counter()-start,4),"cases":results}
    Path("security-reports").mkdir(exist_ok=True)
    Path("security-reports/local-flow-benchmark.json").write_text(json.dumps(doc,indent=2),encoding="utf-8")
    print(json.dumps(doc,indent=2))
if __name__=="__main__": main()
