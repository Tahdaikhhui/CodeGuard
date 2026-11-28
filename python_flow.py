"""Bounded Python intraprocedural may-flow review. No target code execution."""
import ast

MAX_STEPS = 20000
MAX_DEPTH = 64
MAX_TRACE = 24

class BudgetExceeded(Exception):
    pass

def analyze(tree, emit):
    """Recognized sources, simple assignments and if-joins only.
    Unknown calls, containers, loops and exception paths are not modeled.
    A trace is syntactic evidence of a possible flow, not exploitability.
    """
    steps=0
    def tick(depth):
        nonlocal steps
        steps+=1
        if steps>MAX_STEPS or depth>MAX_DEPTH:
            raise BudgetExceeded()
    def name(n, aliases):
        if isinstance(n,ast.Name): return aliases.get(n.id,n.id)
        if isinstance(n,ast.Attribute): return name(n.value,aliases)+"."+n.attr
        return ""
    def step(node,kind,label):
        return {"line":node.lineno,"kind":kind,"label":label}
    def extend(trace,node,kind,label):
        if not trace: return ()
        if len(trace)>=MAX_TRACE: raise BudgetExceeded()
        return (*trace,step(node,kind,label))
    def first(*paths):
        return next((p for p in paths if p),())
    def expr(n, env, aliases, depth):
        tick(depth)
        if n is None: return ()
        if isinstance(n,ast.Name): return env.get(n.id,())
        if isinstance(n,ast.Call):
            fn=name(n.func,aliases)
            if fn=="input" and "input" not in env and "input" not in aliases:
                return (step(n,"source","Console input"),)
            if fn in ("flask.request.args.get","flask.request.form.get","flask.request.values.get","flask.request.cookies.get","flask.request.headers.get","flask.request.get_json","flask.request.get_data"):
                return (step(n,"source","HTTP request input"),)
            # Only selected, non-sanitizing string transformations. Unknown calls
            # terminate this limited trace; they are NOT considered safe.
            if isinstance(n.func,ast.Attribute) and n.func.attr in ("strip","lstrip","rstrip","lower","upper","replace","format","join"):
                paths=[expr(n.func.value,env,aliases,depth+1)]
                paths.extend(expr(x,env,aliases,depth+1) for x in n.args)
                return extend(first(*paths),n,"propagation","String transformation")
            return ()
        if isinstance(n,ast.Subscript):
            if name(n.value,aliases) in ("flask.request.args","flask.request.form","flask.request.values","flask.request.cookies","flask.request.headers","flask.request.json"):
                return (step(n,"source","HTTP request input"),)
            return extend(expr(n.value,env,aliases,depth+1),n,"propagation","Subscript access")
        if isinstance(n,ast.Attribute):
            if name(n,aliases) in ("flask.request.data","flask.request.json","flask.request.query_string"):
                return (step(n,"source","HTTP request input"),)
            return ()
        if isinstance(n,ast.BinOp) and isinstance(n.op,(ast.Add,ast.Mod)):
            return extend(first(expr(n.left,env,aliases,depth+1),expr(n.right,env,aliases,depth+1)),n,"propagation","Expression composition")
        if isinstance(n,ast.JoinedStr):
            return extend(first(*(expr(x.value,env,aliases,depth+1) for x in n.values if isinstance(x,ast.FormattedValue))),n,"propagation","Formatted string")
        if isinstance(n,ast.IfExp):
            return first(expr(n.body,env,aliases,depth+1),expr(n.orelse,env,aliases,depth+1))
        return ()
    sinks={
        "eval":("CWE-95","Dynamic code evaluation","Do not evaluate externally supplied text; use a validated data format.","code_injection"),
        "exec":("CWE-95","Dynamic code execution","Replace dynamic execution with explicit operations.","code_injection"),
        "os.system":("CWE-78","Shell execution","Avoid shell interpretation; use an allowlisted executable and separated arguments.","command_injection"),
        "pickle.loads":("CWE-502","Deserialization","Use a safe data format and validate its schema.","deserialization"),
        "pickle.load":("CWE-502","Deserialization","Do not deserialize untrusted data with this API.","deserialization"),
        "flask.render_template_string":("CWE-1336","Template source","Use fixed templates and pass user data as template variables.","template_injection"),
        "requests.get":("CWE-918","Outbound request URL","Restrict destinations with a verified allowlist and network controls.","ssrf"),
        "requests.post":("CWE-918","Outbound request URL","Restrict destinations with a verified allowlist and network controls.","ssrf"),
    }
    def inspect(n,env,aliases,depth):
        tick(depth)
        if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef,ast.Lambda)): return
        if isinstance(n,ast.Call):
            fn=name(n.func,aliases)
            spec=sinks.get(fn)
            if fn in ("eval","exec") and (fn in env or fn in aliases): spec=None
            if fn in ("subprocess.run","subprocess.Popen","subprocess.call","subprocess.check_output","subprocess.check_call") and any(k.arg=="shell" and isinstance(k.value,ast.Constant) and k.value.value is True for k in n.keywords):
                spec=("CWE-78","Shell execution","Use a fixed executable and separate arguments without a shell.","command_injection")
            if fn.endswith((".execute",".executemany")):
                spec=("CWE-89","SQL query text","Use a fixed SQL statement with separately bound parameters.","sql_injection")
            if spec and n.args:
                trace=expr(n.args[0],env,aliases,depth+1)
                if trace:
                    cwe,title,fix,cat=spec
                    emit(cwe,title,fix,cat,n,extend(trace,n,"sink",title))
        for child in ast.iter_child_nodes(n): inspect(child,env,aliases,depth+1)
    def imports(stmt,aliases,env):
        if isinstance(stmt,ast.Import):
            for a in stmt.names:
                k=a.asname or a.name.split(".")[0]; aliases[k]=a.name if a.asname else k; env.pop(k,None)
        elif isinstance(stmt,ast.ImportFrom) and stmt.module and stmt.level==0:
            for a in stmt.names:
                if a.name=="*": continue
                k=a.asname or a.name; aliases[k]=stmt.module+"."+a.name; env.pop(k,None)
    def bind(target,trace,env,aliases):
        if isinstance(target,ast.Name):
            aliases.pop(target.id,None)
            env[target.id]=trace
        elif isinstance(target,(ast.Tuple,ast.List)):
            for child in target.elts: bind(child,(),env,aliases)
    def block(body,env,aliases,depth):
        for n in body:
            tick(depth)
            if isinstance(n,(ast.Import,ast.ImportFrom)):
                imports(n,aliases,env)
            elif isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)):
                # New local scope; parameters shadow imports/builtins. No caller
                # arguments or global variable values propagated into this scope.
                local={a.arg:() for a in (*n.args.posonlyargs,*n.args.args,*n.args.kwonlyargs)}
                for a in (n.args.vararg,n.args.kwarg):
                    if a: local[a.arg]=()
                scope={k:v for k,v in aliases.items() if k not in local}
                for descendant in ast.walk(n):
                    if isinstance(descendant,ast.Name) and isinstance(descendant.ctx,ast.Store):
                        scope.pop(descendant.id,None)
                block(n.body,local,scope,depth+1)
                env[n.name]=(); aliases.pop(n.name,None)
            elif isinstance(n,ast.If):
                inspect(n.test,env,aliases,depth+1)
                left,right=dict(env),dict(env)
                la,ra=dict(aliases),dict(aliases)
                block(n.body,left,la,depth+1); block(n.orelse,right,ra,depth+1)
                for k in left.keys()|right.keys(): env[k]=first(left.get(k,()),right.get(k,()))
                aliases.clear(); aliases.update({k:v for k,v in la.items() if ra.get(k)==v})
            elif isinstance(n,(ast.Assign,ast.AnnAssign)):
                if n.value is None: continue
                inspect(n.value,env,aliases,depth+1)
                trace=extend(expr(n.value,env,aliases,depth+1),n,"propagation","Assignment")
                for t in n.targets if isinstance(n,ast.Assign) else [n.target]: bind(t,trace,env,aliases)
            elif isinstance(n,ast.Expr):
                inspect(n.value,env,aliases,depth+1)
            elif isinstance(n,(ast.Return,ast.Raise)):
                inspect(n,env,aliases,depth+1); break
            else:
                # Do not manufacture traces across unmodeled control flow.
                # Drop state for possibly modified names; ordinary AST rules
                # independently inspect dangerous constructs in these regions.
                for child in ast.walk(n):
                    if isinstance(child,ast.Name) and isinstance(child.ctx,(ast.Store,ast.Del)):
                        env[child.id]=(); aliases.pop(child.id,None)
        return env
    try:
        block(tree.body,{}, {},0)
        return True
    except BudgetExceeded:
        return False
