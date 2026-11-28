"""Syntax-aware masking for source-only analysis."""
import io
import token
import tokenize
from pathlib import Path
from tree_sitter import Language, Parser
import tree_sitter_javascript
import tree_sitter_typescript

def mask_python(source):
    lines=[list(x) for x in source.splitlines(keepends=True)]
    try:
        for t in tokenize.generate_tokens(io.StringIO(source).readline):
            if t.type not in (tokenize.STRING,tokenize.COMMENT) and token.tok_name.get(t.type) not in ("FSTRING_START","FSTRING_MIDDLE","FSTRING_END"):
                continue
            for row in range(t.start[0]-1,min(t.end[0],len(lines))):
                left=t.start[1] if row==t.start[0]-1 else 0
                right=t.end[1] if row==t.end[0]-1 else len(lines[row])
                for col in range(left,min(right,len(lines[row]))):
                    if lines[row][col] not in "\r\n": lines[row][col]=" "
    except (tokenize.TokenError,IndentationError,SyntaxError):
        return "".join("".join(x) for x in lines),False
    return "".join("".join(x) for x in lines),True

def parse_web(source,filename):
    raw=source.encode("utf-8")
    ext=Path(filename).suffix.lower()
    grammar=(tree_sitter_typescript.language_tsx() if ext==".tsx" else
             tree_sitter_typescript.language_typescript() if ext==".ts" else tree_sitter_javascript.language())
    tree=Parser(Language(grammar)).parse(raw)
    masked=bytearray(raw)
    nodes=[]
    stack=[tree.root_node]
    while stack:
        n=stack.pop()
        if n.type in ("comment","string","regex","string_fragment","escape_sequence","jsx_text"):
            for i in range(n.start_byte,n.end_byte):
                if masked[i] not in (10,13): masked[i]=32
            continue
        nodes.append(n)
        stack.extend(reversed(n.named_children))
    return raw,tree,nodes,masked.decode("utf-8")
