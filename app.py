"""Local-first CodeGuard review workspace. Run on loopback only."""
import json
import subprocess
import sys
import threading
import time
from collections import deque
from pathlib import Path
from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import RequestEntityTooLarge
from scanner import VERSION, MAX_BYTES, EXTENSIONS, coverage, get_language
from reporting import make_report
app=Flask(__name__)
MAX_FILES=12
MAX_REQUEST=4*1024*1024
SCAN_SECONDS=25
FILE_SECONDS=6
app.config.update(MAX_CONTENT_LENGTH=MAX_REQUEST,MAX_FORM_MEMORY_SIZE=512*1024,MAX_FORM_PARTS=20,
                  TRUSTED_HOSTS=["localhost","127.0.0.1","[::1]"])
_gate=threading.BoundedSemaphore(2)
_rate=deque()
_lock=threading.Lock()
_worker=Path(__file__).resolve().with_name("scan_worker.py")
def error(message,status):
    return jsonify(success=False,error=message),status
@app.after_request
def headers(response):
    response.headers.update({"Content-Security-Policy":"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; connect-src 'self'",
        "X-Content-Type-Options":"nosniff","X-Frame-Options":"DENY","Referrer-Policy":"no-referrer","Cache-Control":"no-store","Permissions-Policy":"camera=(), microphone=(), geolocation=()"})
    return response
@app.errorhandler(413)
def oversized(_):
    return error("Request exceeds the upload limit.",413)
@app.errorhandler(400)
def invalid(_):
    return error("Invalid request.",400)
@app.errorhandler(500)
def internal(_):
    return error("Analysis service error.",500)
@app.get("/")
def index():
    return render_template("index.html")
@app.get("/api/health")
def health():
    return jsonify(status="ready",version=VERSION,coverage=coverage(),extensions=sorted(EXTENSIONS),
        max_files=MAX_FILES,max_file_bytes=MAX_BYTES,max_request_bytes=MAX_REQUEST,scan_timeout_seconds=SCAN_SECONDS)
def failed(filename,status,message):
    return {"filename":filename,"language":get_language(filename),"status":status,"analysis_mode":"none","lines":0,"issues":[],"warnings":[message],"truncated":False}
def run_worker(source,filename,timeout):
    try:
        proc=subprocess.run([sys.executable,str(_worker)],input=json.dumps({"source":source,"filename":filename}).encode(),
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,check=False)
        if proc.returncode or len(proc.stdout)>2*1024*1024: return failed(filename,"error","Analysis worker failed.")
        result=json.loads(proc.stdout)
        if not isinstance(result,dict) or "issues" not in result: return failed(filename,"error","Analysis worker returned invalid data.")
        return result
    except subprocess.TimeoutExpired:
        return failed(filename,"timeout","Analysis time limit reached.")
    except (OSError,ValueError):
        return failed(filename,"error","Analysis worker unavailable.")
@app.post("/api/scan")
def scan():
    origin=request.headers.get("Origin")
    if origin and origin!=request.host_url.rstrip("/"):
        return error("Cross-origin scan requests are not allowed.",403)
    if request.headers.get("Sec-Fetch-Site")=="cross-site":
        return error("Cross-site requests are not allowed.",403)
    with _lock:
        now=time.monotonic()
        while _rate and _rate[0]<now-60: _rate.popleft()
        if len(_rate)>=30: return error("Too many scan requests. Try again later.",429)
        _rate.append(now)
    if not _gate.acquire(blocking=False):
        return error("Analysis service is busy.",429)
    try:
        files=request.files.getlist("file")
        if not files or len(files)>MAX_FILES: return error("Select between 1 and 12 source files.",400)
        start=time.monotonic()
        results=[]
        for i,file in enumerate(files):
            # Use a display-only basename; never construct a path from upload metadata.
            name=(file.filename or "unnamed").replace("\\","/").rsplit("/",1)[-1]
            name="".join(c for c in name if c.isprintable())[:180] or "unnamed"
            if get_language(name)=="unsupported": result=failed(name,"unsupported","Unsupported source extension.")
            elif time.monotonic()-start>=SCAN_SECONDS: result=failed(name,"timeout","Batch time limit reached before analysis.")
            else:
                raw=file.stream.read(MAX_BYTES+1)
                if len(raw)>MAX_BYTES or b"\x00" in raw: result=failed(name,"skipped","Binary content or file exceeds 256 KiB.")
                else:
                    try: source=raw.decode("utf-8-sig")
                    except UnicodeError: result=failed(name,"skipped","Only UTF-8 source text is accepted.")
                    else:
                        remaining=SCAN_SECONDS-(time.monotonic()-start)
                        result=run_worker(source,name,min(FILE_SECONDS,remaining)) if remaining>0 else failed(name,"timeout","Batch time limit reached.")
            result["file_id"]=str(i+1)
            results.append(result)
        return jsonify(make_report(results,time.monotonic()-start))
    finally:
        _gate.release()
if __name__=="__main__":
    app.run(host="127.0.0.1",port=5000,debug=False,threaded=True)
