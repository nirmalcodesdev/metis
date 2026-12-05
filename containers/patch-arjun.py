"""Patch arjun's installed sources so a scan cannot crash or stall on it.

Arjun divides by ``chunks`` without guarding against zero, assumes the
requester always returns a response object, and prompts on stdin when it wants
headers — all three abort a non-interactive scan. This rewrites the installed
package in place after ``pipx install arjun``.

It lives in its own file because the shell-quoted multi-line heredoc it used to
be inside could not be parsed as a Dockerfile RUN instruction: Docker treats
every newline as a new instruction, so the image was effectively unbuildable.

Must run as root, after arjun is installed: ``python3 patch-arjun.py``.
"""

import glob
from pathlib import Path

q = chr(39)
for d in glob.glob("/home/*/.local/*/pipx/venvs/arjun/lib/python*/site-packages/arjun"):
    r = Path(d)
    m = r / "__main__.py"
    if m.is_file():
        t = m.read_text(encoding="utf-8", errors="replace")
        t = t.replace(f"mem.var[{q}chunks{q}] = int(len(wordlist)/2)", f"mem.var[{q}chunks{q}] = max(1, int(len(wordlist)/2))")
        t = t.replace(
            f"        response_1 = requester(request, {{fuzz[:-1]: fuzz[::-1][:-1]}})\n"
            f"        mem.var[{q}healthy_url{q}] = response_1.status_code not in (400, 413, 418, 429, 503)\n"
            f"        if not mem.var[{q}healthy_url{q}]:\n"
            f"            print({q}%s Target returned HTTP %i, this may cause problems.{q} % (bad, request.status_code))\n"
            f"        if single_url:\n"
            f"            print({q}%s Analysing HTTP response for anomalies{q} % run)\n"
            f"        response_2 = requester(request, {{fuzz[:-1]: fuzz[::-1][:-1]}})\n"
            f"        if type(response_1) == str or type(response_2) == str:\n"
            f"            return {q}skipped{q}",
            f"        response_1 = requester(request, {{fuzz[:-1]: fuzz[::-1][:-1]}})\n"
            f"        if type(response_1) == str or not hasattr(response_1, {q}status_code{q}):\n"
            f"            return {q}skipped{q}\n"
            f"        mem.var[{q}healthy_url{q}] = response_1.status_code not in (400, 413, 418, 429, 503)\n"
            f"        if not mem.var[{q}healthy_url{q}]:\n"
            f"            print({q}%s Target returned HTTP %i, this may cause problems.{q} % (bad, response_1.status_code))\n"
            f"        if single_url:\n"
            f"            print({q}%s Analysing HTTP response for anomalies{q} % run)\n"
            f"        response_2 = requester(request, {{fuzz[:-1]: fuzz[::-1][:-1]}})\n"
            f"        if type(response_2) == str or not hasattr(response_2, {q}status_code{q}):\n"
            f"            return {q}skipped{q}",
        )
        t = t.replace(f"slicer(populated, int(len(wordlist)/mem.var[{q}chunks{q}]))", f"slicer(populated, max(1, int(len(wordlist)/max(1, mem.var[{q}chunks{q}]))))")
        m.write_text(t, encoding="utf-8")
    req = r / "core/requester.py"
    if req.is_file():
        t = req.read_text(encoding="utf-8", errors="replace")
        t = t.replace(
            f"        elif request[{q}method{q}] == {q}XML{q}:\n"
            f"            request[{q}headers{q}][{q}Content-Type{q}] = {q}application/xml{q}\n"
            f"            payload = mem.var[{q}include{q}].replace({q}$arjun${q},\n"
            f"                dict_to_xml(payload))",
            f"        elif request[{q}method{q}] == {q}XML{q}:\n"
            f"            request[{q}headers{q}][{q}Content-Type{q}] = {q}application/xml{q}\n"
            f"            inc = mem.var.get({q}include{q})\n"
            f"            payload = inc.replace({q}$arjun${q}, dict_to_xml(payload)) if isinstance(inc, str) and {q}$arjun${q} in inc else {q}<root>{q} + dict_to_xml(payload) + {q}</root>{q}",
        )
        req.write_text(t, encoding="utf-8")
    u = r / "core/utils.py"
    if u.is_file():
        t = u.read_text(encoding="utf-8", errors="replace")
        t = t.replace(
            f"    scheme, host, path = parsed.scheme, parsed.netloc, parsed.path\n"
            f"    schemes = ([{q}https{q}, {q}http{q}] if scheme == {q}https{q} else [{q}http{q}, {q}https{q}])\n"
            f"    for scheme in schemes:\n"
            f"        try:\n"
            f"            response = requests.get(\n"
            f"                scheme + {q}://{q} + host + path,\n"
            f"                headers=headers,\n"
            f"                verify=False,\n"
            f"                timeout=10,\n"
            f"                allow_redirects=redirects_allowed)\n"
            f"            content = response.headers.get({q}Content-Type{q}, {q}{q})\n"
            f"            if not ({q}text{q} in content or {q}html{q} in content or {q}json{q} in content or {q}xml{q} in content):\n"
            f"                print({q}%s URL doesn\\{q}t seem to be a webpage. Skipping.{q} % info)\n"
            f"                return None\n"
            f"            return response.url\n"
            f"        except Exception as e:\n"
            f"            if {q}ConnectionError{q} not in str(e):\n"
            f"                continue\n"
            f"        return None",
            f"    scheme, host, path = parsed.scheme, parsed.netloc, parsed.path\n"
            f"    path_q = path + ({q}?{q} + parsed.query if parsed.query else {q}{q})\n"
            f"    schemes = [{q}https{q}, {q}http{q}] if scheme == {q}https{q} else [{q}http{q}, {q}https{q}]\n"
            f"    for scheme in schemes:\n"
            f"        try:\n"
            f"            response = requests.get(scheme + {q}://{q} + host + path_q, headers=headers, verify=False, timeout=10, allow_redirects=redirects_allowed)\n"
            f"            if response.headers.get({q}Content-Type{q}, {q}{q}).lower().startswith(({q}image/{q}, {q}video/{q}, {q}audio/{q}, {q}font/{q}, {q}application/octet-stream{q}, {q}application/pdf{q}, {q}application/zip{q})):\n"
            f"                print({q}%s URL does not seem to be a webpage. Skipping.{q} % info)\n"
            f"                return None\n"
            f"            return response.url\n"
            f"        except Exception:\n"
            f"            continue\n"
            f"    return None",
        )
        t = t.replace(f"    elif args.headers:\n        headers = extract_headers(prompt())", f"    elif args.headers and sys.stdin.isatty():\n        headers = extract_headers(prompt())")
        u.write_text(t, encoding="utf-8")
    (r / "plugins/otx.py").write_text(
        "from urllib.parse import urlparse\nimport requests\n"
        "def otx(host, page):\n    these_params = set()\n    try:\n"
        "        resp = requests.get(\"https://otx.alienvault.com/api/v1/indicators/hostname/%s/url_list?limit=50&page=%d\" % (host, page + 1), timeout=10, verify=False)\n"
        "        if resp.status_code != 200: return (these_params, False, \"otx\")\n"
        "        data = resp.json()\n    except Exception:\n        return (these_params, False, \"otx\")\n"
        "    if not isinstance(data, dict) or \"url_list\" not in data: return (these_params, False, \"otx\")\n"
        "    for obj in data[\"url_list\"]:\n"
        "        if isinstance(obj, dict) and obj.get(\"url\"):\n"
        "            for param in urlparse(obj[\"url\"]).query.split(\"&\"):\n"
        "                k = param.split(\"=\", 1)[0]\n                if k: these_params.add(k)\n"
        "    return (these_params, bool(data.get(\"has_next\")) and page < 2, \"otx\")\n",
        encoding="utf-8",
    )
    (r / "plugins/wayback.py").write_text(
        "from urllib.parse import urlparse\nimport requests\n"
        "def wayback(host, page):\n    these_params = set()\n    try:\n"
        "        resp = requests.get(\"https://web.archive.org/cdx/search?filter=mimetype:text/html&filter=statuscode:200\", params={\"url\": host, \"matchType\": \"host\", \"collapse\": \"urlkey\", \"fl\": \"original\", \"page\": page, \"limit\": 10000}, headers={\"User-Agent\": \"Mozilla/5.0\"}, timeout=10, verify=False)\n"
        "        if resp.status_code != 200 or not resp.text: return (these_params, False, \"wayback\")\n"
        "        urls = list(filter(None, resp.text.splitlines()))\n"
        "        for url in urls:\n            for param in urlparse(url).query.split(\"&\"):\n"
        "                k = param.split(\"=\", 1)[0]\n                if k: these_params.add(k)\n"
        "        return (these_params, len(urls) >= 10000 and page < 2, \"wayback\")\n"
        "    except Exception:\n        return (these_params, False, \"wayback\")\n",
        encoding="utf-8",
    )
    (r / "plugins/commoncrawl.py").write_text(
        "from urllib.parse import urlparse\nimport requests\n"
        "def commoncrawl(host, page=0):\n    these_params = set()\n    try:\n"
        "        resp = requests.get(\"https://index.commoncrawl.org/CC-MAIN-2024-42-index?url=*.%s&fl=url&page=%s&limit=10000\" % (host, page), timeout=10, verify=False)\n"
        "        if resp.status_code != 200 or not resp.text or resp.text.lstrip().startswith(\"<!DOCTYPE html\"): return (these_params, False, \"commoncrawl\")\n"
        "        urls = list(filter(None, resp.text.splitlines()))\n"
        "        for url in urls:\n            for param in urlparse(url).query.split(\"&\"):\n"
        "                k = param.split(\"=\", 1)[0]\n                if k: these_params.add(k)\n"
        "        return (these_params, len(urls) >= 10000 and page < 2, \"commoncrawl\")\n"
        "    except Exception:\n        return (these_params, False, \"commoncrawl\")\n",
        encoding="utf-8",
    )
