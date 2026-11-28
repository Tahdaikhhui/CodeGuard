"""Conservative exact-location comparisons, not proof of remediation."""
import argparse
import json
from collections import Counter
from pathlib import Path

def compare(before, after):
    def key(x):
        return (x["filename"],x["line"],x.get("cwe_id") or x["rule_id"])
    old=Counter(key(x) for x in before["issues"])
    new=Counter(key(x) for x in after["issues"])
    complete={x["filename"] for x in after["results"] if x["status"]=="complete"}
    gone=old-new
    comparable=before.get("engine_version")==after.get("engine_version") and before.get("rule_pack_version")==after.get("rule_pack_version")
    return {"comparison_method":"Exact filename, line and CWE/rule identity; line edits may change matches.",
            "same_engine_and_rule_pack":comparable,
            "previous_scan_id":before["scan_metadata"]["scan_id"],
            "current_scan_id":after["scan_metadata"]["scan_id"],
            "previous_count":sum(old.values()),"current_count":sum(new.values()),
            "newly_reported":sum((new-old).values()),"matched":sum((old&new).values()),
            "no_longer_reported":sum(v for k,v in gone.items() if k[0] in complete),
            "unassessed_previous":sum(v for k,v in gone.items() if k[0] not in complete),
            "limitations":["Disappearing findings do not establish remediation. Different versions, changed lines, missing files, and rule changes can affect counts."]}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("before"); p.add_argument("after"); p.add_argument("--output",default="comparison.json")
    args=p.parse_args()
    docs=[]
    for filename in (args.before,args.after):
        with Path(filename).open("rb") as f: raw=f.read(16*1024*1024+1)
        if len(raw)>16*1024*1024: p.error("Report exceeds 16 MiB")
        docs.append(json.loads(raw))
    data=compare(*docs)
    Path(args.output).write_text(json.dumps(data,indent=2),encoding="utf-8")
    print(json.dumps(data,indent=2))
if __name__=="__main__":
    main()
