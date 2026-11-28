"""CodeGuard: bounded, source-only static review. Findings require human review."""
from __future__ import annotations
import ast
import bisect
import hashlib
import re
from pathlib import Path
from legacy_rules import legacy_patterns

VERSION = "3.0.0"
MAX_BYTES = 256 * 1024
MAX_FINDINGS = 250
EXTENSIONS = {
    ".py":"python", ".pyw":"python", ".js":"javascript", ".mjs":"javascript", ".cjs":"javascript",
    ".jsx":"javascript", ".ts":"typescript", ".tsx":"typescript", ".c":"c", ".h":"c",
    ".cpp":"cpp", ".cc":"cpp", ".cxx":"cpp", ".hpp":"cpp", ".java":"java", ".php":"php",
    ".phtml":"php", ".html":"html", ".htm":"html", ".go":"go", ".rb":"ruby",
    ".cs":"csharp", ".rs":"rust", ".kt":"kotlin", ".swift":"swift",
}
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
# Legacy rules retained selectively; broad indicators and a malformed backreference
# are excluded rather than advertised as precise vulnerabilities.
EXCLUDED = {"Double Delete", "Unchecked malloc()", "Type Safety Bypass", "External Script Loading",
            "Weak Random Number Generation", "Reflection Injection"}
RULES = {}
def slug(text):
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
for lang, specs in legacy_patterns().items():
    for spec in specs:
        if spec["issue"] in EXCLUDED:
            continue
        rid = lang + "-" + slug(spec["issue"])
        RULES[rid] = (lang, re.compile(spec["pattern"], re.IGNORECASE), spec)
def extra(lang, rid, pattern, title, severity, cwe, fix, category):
    RULES[rid] = (lang, re.compile(pattern), {"issue":title, "severity":severity, "cwe_id":cwe,
                 "recommendation":fix, "category":category, "description":"Review this security-sensitive construct."})
extra("python","py-tls-verify",r"\bverify\s*=\s*False\b","TLS verification disabled","High","CWE-295","Keep certificate verification enabled.","tls")
extra("python","py-unsafe-yaml",r"\byaml\.(?:unsafe_load|full_load)\s*\(","YAML deserialization requires review","Medium","CWE-502","Use safe_load for untrusted YAML and validate the resulting data.","deserialization")
extra("javascript","js-insecure-tls",r"\brejectUnauthorized\s*:\s*false\b","TLS verification disabled","High","CWE-295","Keep certificate validation enabled.","tls")
extra("typescript","ts-insecure-tls",r"\brejectUnauthorized\s*:\s*false\b","TLS verification disabled","High","CWE-295","Keep certificate validation enabled.","tls")
extra("typescript","ts-innerhtml",r"\.innerHTML\s*=","HTML insertion sink","Medium","CWE-79","Use textContent for text or sanitize HTML.","xss")
extra("go","go-tls-verify",r"\bInsecureSkipVerify\s*:\s*true\b","TLS verification disabled","High","CWE-295","Remove InsecureSkipVerify and verify the peer certificate.","tls")
extra("go","go-weak-md5",r"\bmd5\.(?:New|Sum)\s*\(","MD5 use","Low","CWE-328","For security-sensitive hashing, select an appropriate modern algorithm.","crypto")
extra("ruby","ruby-eval",r"\b(?:eval|class_eval|instance_eval)\s*\(","Dynamic evaluation","High","CWE-95","Avoid evaluating untrusted input; use fixed operations.","code_injection")
extra("ruby","ruby-marshal",r"\bMarshal\.load\s*\(","Unsafe deserialization sink","High","CWE-502","Do not deserialize untrusted Marshal data.","deserialization")
extra("csharp","cs-binaryformatter",r"\bBinaryFormatter\b","BinaryFormatter reference","High","CWE-502","Replace BinaryFormatter with a safe format and explicit schema.","deserialization")
extra("csharp","cs-cert-bypass",r"\bDangerousAcceptAnyServerCertificateValidator\b","Certificate validation bypass","High","CWE-295","Use normal certificate validation.","tls")
extra("rust","rust-danger-cert",r"\.danger_accept_invalid_certs\s*\(\s*true\s*\)","Certificate validation disabled","High","CWE-295","Do not accept invalid certificates.","tls")
extra("rust","rust-unsafe",r"\bunsafe\s*\{","Unsafe block needs review","Info","CWE-758","Review invariants and memory safety; unsafe alone is not a vulnerability.","memory_safety")
extra("kotlin","kt-webview-js",r"\bjavaScriptEnabled\s*=\s*true\b","WebView JavaScript enabled","Info","CWE-749","Review origins, loaded content and exposed native interfaces.","webview")
extra("swift","swift-insecure-http",r"\bNSAllowsArbitraryLoads\b","App Transport Security exception","Info","CWE-319","Review the effective configuration and restrict exceptions.","configuration")
SECRET_RULES = (
    ("secret-private-key",re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),"Private key marker"),
    ("secret-literal",re.compile(r"""(?i)\b(?:password|passwd|api[_-]?key|secret[_-]?key|access[_-]?token|client[_-]?secret)\b\s*[:=]\s*["'][^"'\r\n]{8,}["']"""),"Possible embedded credential"),
)
def get_language(filename):
    return EXTENSIONS.get(Path(filename).suffix.lower(), "unsupported")
def coverage():
    return {lang: {"mode":"AST + patterns" if lang in ("python","javascript") else "patterns only",
                   "rules":sum(1 for l,_,_ in RULES.values() if l==lang)}
            for lang in sorted(set(EXTENSIONS.values()))}
def finding(rid, line, title, severity, cwe, fix, category, method, description="Security-sensitive construct; review context and data flow."):
    return {"rule_id":rid,"line":max(1,int(line)),"issue":title,"severity":severity,"cwe_id":cwe,
            "recommendation":fix,"category":category,"method":method,"description":description,
            "confidence":"structural match" if method=="AST" else "heuristic match",
            "code":"[Source omitted from report]"}
def qualified(node, aliases):
    if isinstance(node, ast.Name): return aliases.get(node.id,node.id)
    if isinstance(node, ast.Attribute): return qualified(node.value,aliases)+"."+node.attr
    return ""
def python_analysis(source, add):
    tree=ast.parse(source)
    aliases={}
    for n in ast.walk(tree):
        if isinstance(n,ast.Import):
            for a in n.names: aliases[a.asname or a.name.split(".")[0]]=a.name if a.asname else a.name.split(".")[0]
        elif isinstance(n,ast.ImportFrom) and n.module:
            for a in n.names: aliases[a.asname or a.name]=n.module+"."+a.name
    for n in ast.walk(tree):
        if not isinstance(n,ast.Call): continue
        name=qualified(n.func,aliases)
        line=n.lineno
        def emit(rid,title,sev,cwe,fix,cat):
            add(finding(rid,line,title,sev,cwe,fix,cat,"AST"))
        if name in ("eval","exec","builtins.eval","builtins.exec"):
            emit("py-dynamic-execution","Dynamic code execution","High","CWE-95","Replace dynamic execution with explicit operations or a safe data parser.","code_injection")
        elif name=="os.system":
            emit("py-shell-command","Shell command execution","High","CWE-78","Use fixed executable and argument list; validate arguments.","command_injection")
        elif name in ("subprocess.run","subprocess.Popen","subprocess.call","subprocess.check_call","subprocess.check_output"):
            if any(k.arg=="shell" and isinstance(k.value,ast.Constant) and k.value.value is True for k in n.keywords):
                emit("py-shell-true","Shell execution enabled","High","CWE-78","Avoid shell=True and pass a fixed executable with separate arguments.","command_injection")
        elif name in ("pickle.load","pickle.loads","dill.load","dill.loads","marshal.loads"):
            emit("py-deserialize","Unsafe deserialization sink","High","CWE-502","Never deserialize untrusted data with this API; use a validated safe format.","deserialization")
        elif name=="yaml.load" and not any(k.arg=="Loader" and qualified(k.value,aliases) in ("yaml.SafeLoader","yaml.CSafeLoader") for k in n.keywords):
            emit("py-yaml-load","YAML loader requires review","Medium","CWE-502","Use yaml.safe_load for untrusted input.","deserialization")
        elif name.endswith((".execute",".executemany")) and n.args:
            q=n.args[0]
            if isinstance(q,ast.JoinedStr) or isinstance(q,ast.BinOp) or (isinstance(q,ast.Call) and isinstance(q.func,ast.Attribute) and q.func.attr=="format"):
                emit("py-sql-format","Dynamically constructed SQL query","High","CWE-89","Bind parameters separately from a fixed SQL query; allowlist identifiers.","sql_injection")
        if name.startswith(("requests.","httpx.")) and any(k.arg=="verify" and isinstance(k.value,ast.Constant) and k.value.value is False for k in n.keywords):
            emit("py-verify-false","TLS certificate validation disabled","High","CWE-295","Keep certificate validation enabled.","tls")
    return "AST parsed"
def javascript_analysis(source, add):
    import esprima
    try:
        tree=esprima.parseModule(source,{"loc":True,"jsx":True}).toDict()
    except Exception:
        tree=esprima.parseScript(source,{"loc":True,"jsx":True}).toDict()
    stack=[tree]
    while stack:
        n=stack.pop()
        if isinstance(n,list): stack.extend(n); continue
        if not isinstance(n,dict): continue
        stack.extend(v for v in n.values() if isinstance(v,(dict,list)))
        kind=n.get("type")
        line=n.get("loc",{}).get("start",{}).get("line",1)
        if kind in ("CallExpression","NewExpression"):
            callee=n.get("callee",{})
            if callee.get("type")=="Identifier" and callee.get("name") in ("eval","Function"):
                add(finding("js-dynamic-execution",line,"Dynamic code execution","High","CWE-95","Replace eval/Function with explicit operations or JSON.parse for JSON data.","code_injection","AST"))
        elif kind=="AssignmentExpression":
            left=n.get("left",{})
            prop=left.get("property",{})
            if left.get("type")=="MemberExpression" and (prop.get("name") or prop.get("value")) in ("innerHTML","outerHTML"):
                add(finding("js-html-sink",line,"HTML insertion sink","Medium","CWE-79","Use textContent for text; sanitize HTML if markup is required.","xss","AST"))
    return "AST parsed"
def scan_text(source, filename):
    lang=get_language(filename)
    result={"filename":filename,"language":lang,"status":"complete","analysis_mode":coverage().get(lang,{}).get("mode","unsupported"),
            "lines":len(source.splitlines()),"issues":[],"warnings":[],"truncated":False}
    if lang=="unsupported":
        result.update(status="unsupported",warnings=["No source-language rules for this extension."])
        return result
    if not source.strip():
        result.update(status="skipped",warnings=["Empty or whitespace-only source."])
        return result
    if len(source.encode("utf-8"))>MAX_BYTES or "\x00" in source:
        result.update(status="skipped",warnings=["Binary content or source exceeds file limit."])
        return result
    found={}
    def add(item):
        key=(item["line"],item["cwe_id"] or item["rule_id"])
        if key in found:
            if item["method"]=="AST" and found[key]["method"]!="AST": found[key]=item
            return
        if len(found)>=MAX_FINDINGS:
            result["truncated"]=True
            return
        found[key]=item
    if lang in ("python","javascript"):
        try:
            (python_analysis if lang=="python" else javascript_analysis)(source,add)
        except Exception:
            result["status"]="partial"
            result["warnings"].append("AST parsing failed or syntax not supported; pattern checks still ran.")
    # A per-line bound prevents pathological cross-file regex searches; AST handles
    # selected multiline structures. Full data-flow / reachability is not inferred.
    for num,line in enumerate(source.splitlines(),1):
        if len(line)>8192:
            result["status"]="partial"
            if "Some lines exceeded the pattern length limit." not in result["warnings"]:
                result["warnings"].append("Some lines exceeded the pattern length limit.")
            line=line[:8192]
        for rid,pattern,title in SECRET_RULES:
            if pattern.search(line):
                add(finding(rid,num,title,"High","CWE-798","Revoke exposed credentials if real; store secrets outside source control.","credentials","pattern"))
        if re.match(r"^\s*(?:#|//|/\*|\*)",line): continue
        for rid,(rule_lang,pattern,spec) in RULES.items():
            if lang!=rule_lang and not (lang=="cpp" and rule_lang=="c") and not (lang=="typescript" and rule_lang=="javascript"): continue
            if pattern.search(line):
                severity=spec["severity"]
                if severity=="Critical": severity="High" # heuristic does not establish exploitability
                add(finding(rid,num,spec["issue"],severity,spec.get("cwe_id",""),spec.get("recommendation","Review the construct."),spec.get("category","general"),"pattern"))
    result["issues"]=sorted(found.values(),key=lambda x:(SEVERITIES.index(x["severity"]),x["line"],x["rule_id"]))
    if result["truncated"]:
        result["status"]="partial"
        result["warnings"].append("Finding limit reached; additional matches may exist.")
    return result
def scan_file(file_path):
    """Compatibility API: findings only; prefer scan_path() for coverage status."""
    return scan_path(file_path)["issues"]
def scan_path(file_path):
    path=Path(file_path)
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size>MAX_BYTES:
            raise ValueError("Unsupported file or size")
        with path.open("rb") as handle: raw=handle.read(MAX_BYTES+1)
        if len(raw)>MAX_BYTES: raise ValueError("Oversize")
        return scan_text(raw.decode("utf-8-sig"),str(path))
    except (OSError,UnicodeError,ValueError):
        return {"filename":str(path),"language":get_language(path),"status":"skipped","analysis_mode":"none","lines":0,"issues":[],"warnings":["Unable to read supported UTF-8 text within file limit."],"truncated":False}
