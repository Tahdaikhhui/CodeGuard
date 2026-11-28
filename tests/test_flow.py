import unittest
from scanner import scan_text
from reporting import make_report, sarif
from comparison import compare

def flows(source):
    return [x for x in scan_text(source,"review.py")["issues"] if x["method"]=="data-flow"]

class FlowTests(unittest.TestCase):
    def test_console_assignment(self):
        r=flows("value = input()\nquery = 'SELECT '+value\ncursor.execute(query)\n")
        self.assertEqual(len(r),1)
        self.assertEqual(r[0]["cwe_id"],"CWE-89")
        self.assertEqual(r[0]["trace"][0]["line"],1)
        self.assertEqual(r[0]["trace"][-1]["line"],3)
    def test_request_alias(self):
        r=flows("from flask import request as req\nimport os as operating\n def_placeholder = 1\n".replace(" def_","def_")+"def review():\n    value = req.args.get('q')\n    operating.system(value.strip())\n")
        self.assertTrue(any(x["cwe_id"]=="CWE-78" for x in r))
    def test_bound_sql(self):
        self.assertFalse(flows("value = input()\ncursor.execute('SELECT * FROM t WHERE id=?',(value,))\n"))
    def test_reassignment(self):
        self.assertFalse(flows("value = input()\nvalue = 'fixed'\neval(value)\n"))
    def test_if_join(self):
        self.assertTrue(flows("value = 'fixed'\nif condition:\n    value = input()\neval(value)\n"))
    def test_no_cross_function_flow(self):
        self.assertFalse(flows("def a():\n    value = input()\ndef b():\n    eval(value)\n"))
    def test_unknown_call_no_claim(self):
        self.assertFalse(flows("value = input()\nx = unknown(value)\neval(x)\n"))
    def test_shell_flag(self):
        self.assertTrue(flows("import subprocess as sp\nx = input()\nsp.run(x,shell=True)\n"))
    def test_no_shell_flag(self):
        self.assertFalse(flows("import subprocess\nx = input()\nsubprocess.run(['echo', x])\n"))
    def test_fstring(self):
        self.assertTrue(flows('x = input()\nq = f"SELECT {x}"\ncursor.execute(q)\n'))
    def test_http_destination(self):
        self.assertTrue(any(x["cwe_id"]=="CWE-918" for x in flows("import requests\nurl = input()\nrequests.get(url)\n")))
    def test_synthetic_source_not_executed(self):
        self.assertFalse(flows('sample = "value = input(); eval(value)"\n'))
    def test_sarif_trace(self):
        r=make_report([scan_text("value = input()\neval(value)\n","review.py")],0)
        self.assertTrue(sarif(r)["runs"][0]["results"][0]["codeFlows"])
    def test_comparison_does_not_claim_fix(self):
        before=make_report([scan_text("eval(input())\n","review.py")],0)
        after=make_report([scan_text("print(1)\n","review.py")],0)
        self.assertEqual(compare(before,after)["no_longer_reported"],1)
    def test_incomplete_comparison(self):
        before=make_report([scan_text("eval(input())\n","review.py")],0)
        after=make_report([scan_text("def broken(:","review.py")],0)
        self.assertEqual(compare(before,after)["unassessed_previous"],1)
