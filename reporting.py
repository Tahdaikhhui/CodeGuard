"""Structured reports with explicit scope and no raw source excerpts."""
import json
from collections import Counter
from datetime import datetime, timezone
from uuid import uuid4
from urllib.parse import quote
from scanner import VERSION, SEVERITIES, RULE_PACK_VERSION
def make_report(files, duration):
    issues=[]
    for f in files:
        for item in f["issues"]:
            issues.append({**item,"filename":f["filename"],"file_id":f.get("file_id",f["filename"])})
    counts=Counter(x["severity"] for x in issues)
    statuses=Counter(f["status"] for f in files)
    return {"schema_version":1,"success":True,"engine_version":VERSION,"rule_pack_version":RULE_PACK_VERSION,"scan_metadata":{
        "scan_id":uuid4().hex,"timestamp":datetime.now(timezone.utc).isoformat(),"scan_time":round(duration,3),
        "files_processed":len(files),"languages_detected":sorted(set(f["language"] for f in files)),
        "lines_scanned":sum(f["lines"] for f in files if f["status"] in ("complete","partial"))},
        "summary":{"total_files":len(files),"total_findings":len(issues),
        "total_vulnerabilities":sum(counts[s] for s in SEVERITIES if s!="Info"),
        "severity_breakdown":{s.lower():counts[s] for s in SEVERITIES},"file_statuses":dict(statuses),
        "data_flow_findings":sum(x["method"]=="data-flow" for x in issues),
        "context_suppression_count":sum(len(f.get("context_suppressions",[])) for f in files),
        "highest_severity":next((s for s in SEVERITIES if counts[s]),"None"),
        "coverage_complete":bool(files) and all(f["status"]=="complete" for f in files)},
        "results":files,"issues":issues,
        "limitations":["Static heuristic, selected AST and bounded Python local may-flow checks; no interprocedural data flow, dependency CVE assessment, runtime testing or proof of exploitability.",
        "Complete means configured checks finished, not that the software is secure. Findings require human validation. Source excerpts are omitted."]}
def sarif(report):
    rules={}
    results=[]
    for item in report["issues"]:
        rid=item["rule_id"]
        rules[rid]={"id":rid,"name":rid,"shortDescription":{"text":item["issue"]},
                    "help":{"text":item["recommendation"]}}
        results.append({"ruleId":rid,"level":"error" if item["severity"] in ("Critical","High") else "warning" if item["severity"]=="Medium" else "note",
            "message":{"text":item["issue"]+" — "+item["recommendation"]},
            "locations":[{"physicalLocation":{"artifactLocation":{"uri":quote(item["filename"].replace("\\","/"),safe="/")},"region":{"startLine":item["line"]}}}]})
        if item.get("trace"):
            results[-1]["codeFlows"]=[{"threadFlows":[{"locations":[{"location":{"physicalLocation":{"artifactLocation":{"uri":quote(item["filename"].replace("\\","/"),safe="/")},"region":{"startLine":step["line"]}},"message":{"text":step["kind"]+": "+step["label"]}}} for step in item["trace"]]}]}]
    return {"$schema":"https://json.schemastore.org/sarif-2.1.0.json","version":"2.1.0","runs":[{"tool":{"driver":{"name":"CodeGuard","version":VERSION,"rules":list(rules.values())}},"results":results}]}
