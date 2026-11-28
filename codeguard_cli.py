"""Review local source files without executing them."""
import argparse
import json
import time
from pathlib import Path
from app import run_worker, failed
from scanner import MAX_BYTES, get_language
from reporting import make_report, sarif
def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("path",nargs="+")
    p.add_argument("--json",dest="output",default="codeguard-results.json")
    p.add_argument("--sarif")
    p.add_argument("--fail-on",choices=["high","medium","none"],default="none")
    p.add_argument("--max-files",type=int,default=100,choices=range(1,501),metavar="1..500")
    args=p.parse_args()
    files=[]
    excluded={".git","node_modules","venv",".venv","__pycache__","dist","build"}
    for value in args.path:
        root=Path(value)
        if root.is_symlink(): continue
        candidates=sorted(root.rglob("*")) if root.is_dir() else [root]
        for path in candidates:
            if path.is_file() and not path.is_symlink() and not any(part in excluded for part in path.parts) and get_language(path)!="unsupported":
                if path not in files: files.append(path)
    if not files:
        p.error("No supported source files found")
    start=time.monotonic()
    results=[]
    for i,path in enumerate(files[:args.max_files]):
        name=path.as_posix()
        try:
            with path.open("rb") as handle: raw=handle.read(MAX_BYTES+1)
            if len(raw)>MAX_BYTES or b"\x00" in raw: raise ValueError()
            result=run_worker(raw.decode("utf-8-sig"),name,6)
        except (OSError,UnicodeError,ValueError):
            result=failed(name,"skipped","Unreadable, non-UTF-8 or oversized source.")
        result["file_id"]=str(i+1)
        results.append(result)
    report=make_report(results,time.monotonic()-start)
    if len(files)>args.max_files:
        report["summary"]["coverage_complete"]=False
        report["limitations"].append("File-count cap reached; "+str(len(files)-args.max_files)+" eligible files not analyzed.")
    Path(args.output).write_text(json.dumps(report,indent=2),encoding="utf-8")
    if args.sarif: Path(args.sarif).write_text(json.dumps(sarif(report),indent=2),encoding="utf-8")
    print(json.dumps(report["summary"],indent=2))
    if not report["summary"]["coverage_complete"]: return 2
    levels=("Critical","High") if args.fail_on=="high" else ("Critical","High","Medium") if args.fail_on=="medium" else ()
    return int(any(x["severity"] in levels for x in report["issues"]))
if __name__=="__main__":
    raise SystemExit(main())
