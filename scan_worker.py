"""Isolated analysis subprocess; input is data, never executed."""
import json
import sys
from scanner import scan_text, MAX_BYTES
def main():
    try:
        data=json.loads(sys.stdin.buffer.read(MAX_BYTES*6+4096))
        print(json.dumps(scan_text(data["source"],data["filename"]),ensure_ascii=True))
    except Exception:
        print(json.dumps({"error":"Analysis worker failed"}))
        return 1
    return 0
if __name__=="__main__":
    raise SystemExit(main())
