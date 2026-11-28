import io
import json
import unittest
from pathlib import Path
from scanner import scan_text, coverage, MAX_BYTES
from reporting import make_report, sarif
from app import app, run_worker
class EngineTests(unittest.TestCase):
    def test_python_ast_alias_and_multiline(self):
        r=scan_text("import subprocess as sp\nsp.run(\n    cmd,\n    shell=True,\n)\n","test_example.py")
        self.assertEqual(r["status"],"complete")
        self.assertTrue(any(x["cwe_id"]=="CWE-78" and x["method"]=="AST" and x["line"]==2 for x in r["issues"]))
    def test_safe_parameterized_sql(self):
        r=scan_text('cursor.execute("SELECT * FROM records WHERE id = ?", (record_id,))\n',"safe.py")
        self.assertFalse(any(x["cwe_id"]=="CWE-89" for x in r["issues"]))
    def test_safe_yaml(self):
        self.assertFalse(any(x["cwe_id"]=="CWE-502" for x in scan_text("import yaml\nyaml.load(data, Loader=yaml.SafeLoader)\n","safe.py")["issues"]))
    def test_javascript_ast(self):
        r=scan_text("const output = document.querySelector('p');\noutput.innerHTML = input;\n","example.js")
        self.assertEqual(r["status"],"complete")
        self.assertTrue(any(x["method"]=="AST" and x["cwe_id"]=="CWE-79" for x in r["issues"]))
    def test_js_module(self):
        r=scan_text("import thing from 'thing';\nexport const x = eval(thing);\n","module.mjs")
        self.assertEqual(r["status"],"complete")
        self.assertTrue(any(x["method"]=="AST" and x["cwe_id"]=="CWE-95" for x in r["issues"]))
    def test_syntax_error(self):
        r=scan_text("def invalid(:\n    eval(data)\n","broken.py")
        self.assertEqual(r["status"],"partial")
        self.assertTrue(r["warnings"])
    def test_cpp_rule_compiles(self):
        self.assertTrue(any(x["cwe_id"]=="CWE-120" or "strcpy" in x["issue"].lower() for x in scan_text("strcpy(dest, src);","copy.cpp")["issues"]))
    def test_go_and_csharp_coverage(self):
        self.assertTrue(scan_text("cfg := tls.Config{InsecureSkipVerify: true}","client.go")["issues"])
        self.assertTrue(scan_text("var formatter = new BinaryFormatter();","source.cs")["issues"])
        self.assertGreaterEqual(len(coverage()),14)
    def test_no_raw_source_in_results(self):
        sample_value="synthetic-local-test-value"
        r=scan_text('password = "'+sample_value+'-redaction"\n',"config.py")
        self.assertTrue(r["issues"])
        self.assertNotIn(sample_value,json.dumps(r))
    def test_unsupported_empty_and_binary(self):
        for filename,source,status in [("file.txt","hi","unsupported"),("empty.py","","skipped"),("binary.py","a\x00b","skipped"),("big.py","x"*(MAX_BYTES+1),"skipped")]:
            self.assertEqual(scan_text(source,filename)["status"],status)
    def test_no_false_clear_for_partial(self):
        r=make_report([scan_text("def bad(:","bad.py")],0)
        self.assertFalse(r["summary"]["coverage_complete"])
        self.assertEqual(r["summary"]["total_findings"],0)
    def test_sarif(self):
        r=make_report([scan_text("eval(user_input)\n","source file.py")],0)
        doc=sarif(r)
        self.assertEqual(doc["version"],"2.1.0")
        self.assertTrue(doc["runs"][0]["results"])
        self.assertEqual(doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],"source%20file.py")
    def test_worker(self):
        r=run_worker("print('hello')\n","safe.py",6)
        self.assertEqual(r["status"],"complete")
        self.assertEqual(r["issues"],[])
class ApiTests(unittest.TestCase):
    def setUp(self):
        self.c=app.test_client()
    def test_index_and_csp(self):
        r=self.c.get("/")
        self.assertEqual(r.status_code,200)
        self.assertIn(b"Source files",r.data)
        self.assertIn("script-src 'self'",r.headers["Content-Security-Policy"])
        self.assertEqual(r.headers["Cache-Control"],"no-store")
    def test_multi_file_scan(self):
        r=self.c.post("/api/scan",data={"file":[(io.BytesIO(b"eval(data)\n"),"one.py"),(io.BytesIO(b"print('hello')\n"),"two.py")]})
        self.assertEqual(r.status_code,200)
        x=r.get_json()
        self.assertEqual(x["summary"]["total_files"],2)
        self.assertEqual(x["results"][0]["file_id"],"1")
        self.assertEqual(x["results"][1]["file_id"],"2")
        self.assertTrue(x["summary"]["coverage_complete"])
        self.assertGreater(x["summary"]["total_findings"],0)
    def test_upload_filename_is_display_only(self):
        x=self.c.post("/api/scan",data={"file":(io.BytesIO(b"print(1)"),"../../unsafe.py")}).get_json()
        self.assertEqual(x["results"][0]["filename"],"unsafe.py")
    def test_origin_rejected(self):
        r=self.c.post("/api/scan",headers={"Origin":"https://other.example"},data={"file":(io.BytesIO(b"print(1)"),"a.py")})
        self.assertEqual(r.status_code,403)
    def test_file_limit_and_binary(self):
        r=self.c.post("/api/scan",data={"file":[(io.BytesIO(b"x"*(MAX_BYTES+1)),"large.py"),(io.BytesIO(b"a\x00b"),"binary.py")]})
        self.assertEqual(r.status_code,200)
        self.assertFalse(r.get_json()["summary"]["coverage_complete"])
        self.assertEqual([f["status"] for f in r.get_json()["results"]],["skipped","skipped"])
    def test_no_files(self):
        self.assertEqual(self.c.post("/api/scan").status_code,400)
    def test_no_old_download_or_reset(self):
        self.assertEqual(self.c.get("/download/json/file.py").status_code,404)
        self.assertEqual(self.c.post("/api/reset-stats").status_code,404)
class ContextTests(unittest.TestCase):
    def test_python_string_is_not_execution(self):
        r=scan_text('fixture = "eval(data); os.system(command)"\n','tests/test_fixture.py')
        self.assertEqual(r["issues"],[])
    def test_python_real_test_call(self):
        r=scan_text("def test_real():\n    return eval(data)\n","tests/test_real.py")
        self.assertTrue(any(x["cwe_id"]=="CWE-95" for x in r["issues"]))
    def test_python_docstring(self):
        self.assertEqual(scan_text('"""eval(data)"""\nprint(1)\n',"doc.py")["issues"],[])
    def test_python_actual_credential(self):
        r=scan_text('secret = "a-real-looking-value"\n',"tests/config.py")
        self.assertTrue(any(x["cwe_id"]=="CWE-798" for x in r["issues"]))
    def test_exact_fixture_suppression(self):
        r=scan_text('secret = "synthetic-local-test-value"\n',"fixture.py")
        self.assertEqual(r["issues"],[])
        self.assertEqual(len(r["context_suppressions"]),1)
    def test_python_interpolated_call(self):
        r=scan_text('text = f"{eval(data)}"\n',"example.py")
        self.assertTrue(any(x["cwe_id"]=="CWE-95" for x in r["issues"]))
    def test_modern_javascript(self):
        r=scan_text("const obj = globalThis?.config ?? {};\nconst n = obj?.count ?? 0;\n","modern.js")
        self.assertEqual(r["status"],"complete")
        self.assertEqual(r["issues"],[])
    def test_js_literal_and_comment(self):
        r=scan_text('const sample = "eval(x)"; // document.write(input)\n',"example.js")
        self.assertEqual(r["issues"],[])
    def test_js_template_expression(self):
        r=scan_text('const a = '+chr(96)+'value 
    unittest.main()
+'{eval(input)}'+chr(96)+';\n',"template.js")
        self.assertTrue(any(x["cwe_id"]=="CWE-95" for x in r["issues"]))
    def test_typescript_ast(self):
        r=scan_text("const x: string = input;\nnode.innerHTML = x;\n","typed.ts")
        self.assertEqual(r["status"],"complete")
        self.assertTrue(any(x["method"]=="AST" and x["cwe_id"]=="CWE-79" for x in r["issues"]))
    def test_tsx(self):
        r=scan_text("const A = () => <div>{value}</div>;\n","component.tsx")
        self.assertEqual(r["status"],"complete")
    def test_js_credential(self):
        r=scan_text('const apiKey = "synthetic-credential-123";\n',"config.js")
        self.assertTrue(any(x["cwe_id"]=="CWE-798" for x in r["issues"]))
    def test_invalid_js_is_partial(self):
        r=scan_text("const = ;\n","bad.js")
        self.assertEqual(r["status"],"partial")
    def test_rule_pack_metadata(self):
        r=make_report([scan_text("print(1)\n","safe.py")],0)
        self.assertTrue(r["rule_pack_version"])

if __name__=="__main__":
    unittest.main()
