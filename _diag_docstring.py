import inspect

from agents.function_schema import _detect_docstring_style, _ensure_blank_line_before_google_sections
from griffe import Docstring, DocstringSectionKind

import sys
from typing import Any

from agents import RunContextWrapper
import ast

source = open("metis/tools/reporting/tool.py", encoding="utf-8").read()
tree = ast.parse(source)
fn_node = next(
    node
    for node in tree.body
    if isinstance(node, ast.AsyncFunctionDef) and node.name == "create_vulnerability_report"
)
ns: dict[str, Any] = {
    "RunContextWrapper": RunContextWrapper,
    "Any": Any,
    "list": list,
    "dict": dict,
    "str": str,
    "int": int,
    "float": float,
    "bool": bool,
    "function_tool": lambda **_k: (lambda f: f),
}
exec(compile(ast.Module(body=[fn_node], type_ignores=[]), "reconstructed", "exec"), ns)  # noqa: S102
raw_fn = ns["create_vulnerability_report"]

doc = inspect.getdoc(raw_fn)
lines = doc.splitlines()
style = _detect_docstring_style(doc)
print("style:", style, "| getdoc lines:", len(lines))

args_idx = next((i for i, l in enumerate(lines) if l.strip().startswith("Args:")), None)
print("Args: at getdoc line:", args_idx, "| line:", repr(lines[args_idx][:40]) if args_idx else None)

transformed = _ensure_blank_line_before_google_sections(doc)
print("transform changed doc:", transformed != doc)

ds = Docstring(transformed, lineno=1, parser=style)
parsed = ds.parse()
for s in parsed:
    print("section:", s.kind.name, "| entries:", (len(s.value) if s.kind == DocstringSectionKind.parameters else "-"))

# Compare against a raw-source docstring parse (my earlier working case).
src_lines = open("metis/tools/reporting/tool.py", encoding="utf-8").read().splitlines()
start = next(i for i, l in enumerate(src_lines) if '"""File a vulnerability report' in l)
end = next(i for i in range(start + 1, len(src_lines)) if src_lines[i].strip() == '"""')
raw_doc = "\n".join(src_lines[start:end]).replace('"""File a vulnerability report', "File a vulnerability report", 1)
ds2 = Docstring(raw_doc, lineno=1, parser="google")
params2 = [p.name for s in ds2.parse() if s.kind == DocstringSectionKind.parameters for p in s.value]
print("source-indent parse params:", len(params2))

# And the SAME raw doc cleandoc'd:
import inspect as _i

clean = _i.cleandoc(raw_doc)
ds3 = Docstring(clean, lineno=1, parser="google")
params3 = [p.name for s in ds3.parse() if s.kind == DocstringSectionKind.parameters for p in s.value]
print("cleandoc parse params:", len(params3))
