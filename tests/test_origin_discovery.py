"""Tests for origin IP discovery, browser telemetry harvesting, and CLI bypass flags."""

from __future__ import annotations

import ast
import importlib.util
import json
from typing import TYPE_CHECKING, Any
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from agents.tool_context import ToolContext

from metis.core.inputs import build_root_task
from metis.interface.cli_args import (
    parse_cli_cookies,
    parse_cli_headers,
)
from metis.runtime.backends import (
    _ARJUN_PATCH_SCRIPT,
    _patch_sandbox_arjun,
    apply_arjun_patches_to_dir,
)
from metis.tools.primitives.tools import (
    clear_primitives,
    get_primitives_snapshot,
)
from metis.tools.principals.tools import (
    clear_principals,
    get_principal_record,
)
from metis.tools.proxy.origin_discovery import (
    _clean_domain,
    _detect_cdn_markers,
    _extract_title,
    _fetch_crtsh_subdomains,
    discover_origin_ip,
    harvest_browser_telemetry_cookies,
)


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture(autouse=True)
def _reset_stores():
    clear_primitives()
    clear_principals()
    yield
    clear_primitives()
    clear_principals()


def _tctx(
    tool_name: str,
    args: dict[str, Any],
    ctx_dict: dict[str, Any] | None = None,
) -> ToolContext[Any]:
    return ToolContext(
        context=ctx_dict or {},
        tool_name=tool_name,
        tool_call_id="call-test-1",
        tool_arguments=json.dumps(args),
    )


def test_parse_cli_headers():
    assert parse_cli_headers(None) == {}
    assert parse_cli_headers([]) == {}

    headers = [
        "X-Akamai-Bypass: secret123",
        "Authorization: Bearer my-token",
        "X-Custom-Header: value-with:colons",
    ]
    parsed = parse_cli_headers(headers)
    assert parsed == {
        "X-Akamai-Bypass": "secret123",
        "Authorization": "Bearer my-token",
        "X-Custom-Header": "value-with:colons",
    }

    with pytest.raises(ValueError, match="invalid header format"):
        parse_cli_headers(["MalformedHeaderNoColon"])

    with pytest.raises(ValueError, match="empty header name"):
        parse_cli_headers([": only-value"])


def test_parse_cli_cookies():
    assert parse_cli_cookies(None) == {}
    assert parse_cli_cookies([]) == {}

    cookies = [
        "_abck=token123~0~",
        "bm_sz=bmsz123; sessionid=xyz",
        "csrftoken=abc=",
    ]
    parsed = parse_cli_cookies(cookies)
    assert parsed == {
        "_abck": "token123~0~",
        "bm_sz": "bmsz123",
        "sessionid": "xyz",
        "csrftoken": "abc=",
    }

    with pytest.raises(ValueError, match="invalid cookie format"):
        parse_cli_cookies(["MalformedCookieNoEqual"])

    with pytest.raises(ValueError, match="empty cookie name"):
        parse_cli_cookies(["=only-value"])


def test_clean_domain():
    assert _clean_domain("https://example.com/api/v1") == "example.com"
    assert _clean_domain("http://sub.domain.org:8080/path?query=1") == "sub.domain.org"
    assert _clean_domain("TARGET.COM") == "target.com"
    assert _clean_domain("  api.test.com/  ") == "api.test.com"
    assert _clean_domain("") == ""


def test_extract_title():
    html = "<html><head><title>My Enterprise Portal</title></head><body>Hello</body></html>"
    assert _extract_title(html) == "My Enterprise Portal"

    html_newlines = "<title>\n  Internal Login\n</title>"
    assert _extract_title(html_newlines) == "Internal Login"

    assert _extract_title("<body>No title here</body>") == ""


def test_detect_cdn_markers():
    # Akamai header
    cdn, indicators = _detect_cdn_markers({"server": "AkamaiGHost"})
    assert cdn == "akamai"
    assert any("AkamaiGHost" in ind for ind in indicators)

    # Cloudflare header
    cdn, indicators = _detect_cdn_markers({"cf-ray": "12345678-SJC"})
    assert cdn == "cloudflare"

    # Akamai CNAME
    cdn, indicators = _detect_cdn_markers({}, cnames=["example.com.edgekey.net"])
    assert cdn == "akamai"

    # Akamai error body
    cdn, indicators = _detect_cdn_markers({}, body="Reference #18.abcd Access Denied")
    assert cdn == "akamai"

    # Clean origin without CDN markers
    cdn, indicators = _detect_cdn_markers({"server": "Apache/2.4.41"})
    assert cdn is None
    assert indicators == []


def test_build_root_task_with_origin_and_bypass():
    scan_config = {
        "targets": [{"type": "web_application", "details": {"target_url": "https://target.com"}}],
        "origin_ip": "198.51.100.25",
        "custom_headers": {"X-Bypass": "secret"},
        "custom_cookies": {"_abck": "valid~0~"},
    }
    task = build_root_task(scan_config)
    assert "Direct Origin IP: 198.51.100.25" in task
    assert "https://198.51.100.25/" in task
    assert "Pre-seeded Authentication & Bypass Tokens" in task
    assert "X-Bypass" in task
    assert "_abck" in task


@pytest.mark.asyncio
async def test_discover_origin_ip_match():
    baseline_data = {
        "reachable": True,
        "url": "https://target.com/",
        "status_code": 200,
        "title": "Corporate Secure Portal",
        "headers": {"server": "AkamaiGHost", "x-akamai-transformed": "9"},
        "content_length": 5000,
        "body_snippet": "<html><title>Corporate Secure Portal</title>...",
        "cdn_name": "akamai",
        "cdn_indicators": ["Header server: AkamaiGHost"],
    }

    candidate_probe_match = {
        "ip": "198.51.100.42",
        "scheme": "https",
        "url": "https://198.51.100.42/",
        "status_code": 200,
        "title": "Corporate Secure Portal",
        "content_length": 4980,
        "headers": {"server": "nginx/1.18.0"},
        "cdn_name": None,
        "matched_title": True,
        "cdn_bypassed": True,
        "is_hosting_default": False,
        "confidence": "high",
        "is_confirmed_origin": True,
    }

    with (
        patch("metis.tools.proxy.origin_discovery._fetch_baseline", return_value=baseline_data),
        patch("metis.tools.proxy.origin_discovery._resolve_ips", return_value=["23.0.0.1"]),
        patch(
            "metis.tools.proxy.origin_discovery._fetch_crtsh_subdomains",
            return_value=["origin.target.com"],
        ),
        patch(
            "metis.tools.proxy.origin_discovery._probe_candidate_ip",
            return_value=candidate_probe_match,
        ),
    ):
        args = {
            "target_domain": "https://target.com",
            "candidate_ips": ["198.51.100.42"],
        }
        raw_res = await discover_origin_ip.on_invoke_tool(
            _tctx("discover_origin_ip", args),
            json.dumps(args),
        )
        result = json.loads(raw_res)

        assert result["success"] is True
        assert result["target_domain"] == "target.com"
        assert result["confirmed_origin_count"] == 1
        assert result["confirmed_origins"][0]["ip"] == "198.51.100.42"
        expected_curl = "curl -k -H 'Host: target.com' https://198.51.100.42/"
        assert expected_curl in result["bypass_curl_command"]
        assert "--origin-ip 198.51.100.42" in result["bypass_metis_command"]

        # Verify primitive was automatically recorded
        primitives = get_primitives_snapshot()
        assert len(primitives) == 1
        prim = next(iter(primitives.values()))
        assert prim["primitive_type"] == "origin_ip_discovered"
        assert prim["value"] == "198.51.100.42"


@pytest.mark.asyncio
async def test_harvest_browser_telemetry_cookies_sandbox_success():
    mock_sandbox = MagicMock()
    mock_exec_res = MagicMock()
    mock_exec_res.ok.return_value = True
    payload = {
        "ok": True,
        "cookies": [
            {"name": "_abck", "value": "telemetry_hash~0~challenge_cleared"},
            {"name": "bm_sz", "value": "bmsz_sample_token"},
            {"name": "session", "value": "normal_session"},
        ],
    }
    mock_exec_res.stdout = json.dumps(payload).encode("utf-8")
    mock_sandbox.exec = AsyncMock(return_value=mock_exec_res)
    ctx_dict = {"sandbox_session": mock_sandbox}

    args = {
        "target_url": "https://target.com/login",
        "principal_name": "akamai_test_session",
    }
    raw_res = await harvest_browser_telemetry_cookies.on_invoke_tool(
        _tctx("harvest_browser_telemetry_cookies", args, ctx_dict),
        json.dumps(args),
    )
    result = json.loads(raw_res)

    assert result["success"] is True
    assert result["is_abck_valid"] is True
    assert result["principal_registered"] is True
    assert "_abck" in result["telemetry_cookies"]
    assert "bm_sz" in result["telemetry_cookies"]

    # Verify PrincipalVault has the registered principal
    rec = get_principal_record("akamai_test_session")
    assert rec is not None
    assert rec["cookies"]["_abck"] == "telemetry_hash~0~challenge_cleared"
    assert rec["cookies"]["bm_sz"] == "bmsz_sample_token"


@pytest.mark.asyncio
async def test_harvest_browser_telemetry_cookies_pending_abck():
    mock_sandbox = MagicMock()
    mock_exec_res = MagicMock()
    mock_exec_res.ok.return_value = True
    payload = {
        "ok": True,
        "cookies": [
            {"name": "_abck", "value": "unsolved_token~-1~pending"},
        ],
    }
    mock_exec_res.stdout = json.dumps(payload).encode("utf-8")
    mock_sandbox.exec = AsyncMock(return_value=mock_exec_res)
    ctx_dict = {"sandbox_session": mock_sandbox}

    args = {
        "target_url": "https://target.com/",
    }
    raw_res = await harvest_browser_telemetry_cookies.on_invoke_tool(
        _tctx("harvest_browser_telemetry_cookies", args, ctx_dict),
        json.dumps(args),
    )
    result = json.loads(raw_res)

    assert result["success"] is True
    assert result["is_abck_valid"] is False
    assert "pending (~-1~)" in result["guidance"]


@pytest.mark.asyncio
async def test_fetch_crtsh_subdomains_failover_across_sources() -> None:
    """When crt.sh returns 502 and urlscan times out, fallback CT sources populate subdomains."""

    class _FakeResp:
        def __init__(self, status_code: int, text: str = "", json_data: object = None) -> None:
            self.status_code = status_code
            self.text = text
            self._json_data = json_data

        def json(self) -> object:
            if isinstance(self._json_data, Exception):
                raise self._json_data
            return self._json_data

    async def _fake_get(url: str, **_kwargs: object) -> _FakeResp:
        if "crt.sh" in url:
            return _FakeResp(
                502,
                text="<html><title>502 Bad Gateway</title></html>",
                json_data=ValueError("invalid json"),
            )
        if "api.certspotter.com" in url:
            return _FakeResp(
                200,
                json_data=[
                    {"dns_names": ["*.api.example.com", "unrelated.org"]},
                    {"dns_names": ["AUTH.EXAMPLE.COM"]},
                ],
            )
        if "api.hackertarget.com" in url:
            return _FakeResp(
                200,
                text="dev.example.com,1.2.3.4\nbad.other.com,5.6.7.8\n",
            )
        if "urlscan.io" in url:
            raise httpx.ReadTimeout("urlscan timeout")
        if "rapiddns.io" in url:
            return _FakeResp(
                200,
                text=(
                    "<tr><td>cdn.example.com</td></tr>"
                    "<tr><td>*.api.example.com</td></tr>"
                    "<tr><td>evil-example.com</td></tr>"
                ),
            )
        raise AssertionError(f"Unexpected URL queried: {url}")

    fake_client = MagicMock()
    fake_client.__aenter__ = AsyncMock(return_value=fake_client)
    fake_client.__aexit__ = AsyncMock(return_value=False)
    fake_client.get = AsyncMock(side_effect=_fake_get)

    with (
        patch("metis.tools.proxy.origin_discovery.httpx.AsyncClient", return_value=fake_client),
        patch("metis.tools.proxy.origin_discovery.asyncio.sleep", new=AsyncMock()),
    ):
        subdomains = await _fetch_crtsh_subdomains("example.com")

    assert subdomains == [
        "api.example.com",
        "auth.example.com",
        "cdn.example.com",
        "dev.example.com",
    ]


def _seed_vulnerable_arjun_tree(root: Path) -> None:
    (root / "core").mkdir(parents=True)
    (root / "plugins").mkdir(parents=True)

    (root / "__main__.py").write_text(
        "mem = type('M', (), {'var': {'chunks': 5}})()\n"
        "wordlist = ['a', 'b']\n"
        "if len(wordlist) < mem.var['chunks']:\n"
        "    mem.var['chunks'] = int(len(wordlist)/2)\n"
        "\n"
        "def init_probe(request, single_url=False, fuzz='abcdef'):\n"
        "    bad, run = '[!]', '[~]'\n"
        "    populated = wordlist\n"
        "    def slicer(items, n):\n"
        "        return [items[i:i+n] for i in range(0, len(items), n)]\n"
        "    if len(wordlist) > mem.var['chunks']:\n"
        "        param_groups = slicer(populated, int(len(wordlist)/mem.var['chunks']))\n"
        "    else:\n"
        "        param_groups = [populated]\n"
        "    if True:\n"
        "        response_1 = requester(request, {fuzz[:-1]: fuzz[::-1][:-1]})\n"
        "        mem.var['healthy_url'] = response_1.status_code not in (400, 413, 418, 429, 503)\n"
        "        if not mem.var['healthy_url']:\n"
        "            print('%s Target returned HTTP %i, this may cause problems.' "
        "% (bad, request.status_code))\n"
        "        if single_url:\n"
        "            print('%s Analysing HTTP response for anomalies' % run)\n"
        "        response_2 = requester(request, {fuzz[:-1]: fuzz[::-1][:-1]})\n"
        "        if type(response_1) == str or type(response_2) == str:\n"
        "            return 'skipped'\n"
        "    return param_groups\n",
        encoding="utf-8",
    )

    (root / "core" / "requester.py").write_text(
        "mem = type('M', (), {'var': {'include': {}}})()\n"
        "def dict_to_xml(d):\n"
        "    return ''.join(f'<{k}>{v}</{k}>' for k, v in d.items())\n"
        "\n"
        "def build_payload(request, payload):\n"
        "    if request['method'] == 'GET':\n"
        "        return ''\n"
        "    elif True:\n"
        "        if False:\n"
        "            pass\n"
        "        elif request['method'] == 'XML':\n"
        "            request['headers']['Content-Type'] = 'application/xml'\n"
        "            payload = mem.var['include'].replace('$arjun$',\n"
        "                dict_to_xml(payload))\n"
        "    return payload\n",
        encoding="utf-8",
    )

    (root / "core" / "utils.py").write_text(
        "import sys\n"
        "from urllib.parse import urlparse\n"
        "import requests\n"
        "info = '[i]'\n"
        "\n"
        "def stable_request(url, headers, redirects_allowed=True):\n"
        "    parsed = urlparse(url)\n"
        "    scheme, host, path = parsed.scheme, parsed.netloc, parsed.path\n"
        "    schemes = (['https', 'http'] if scheme == 'https' else ['http', 'https'])\n"
        "    for scheme in schemes:\n"
        "        try:\n"
        "            response = requests.get(\n"
        "                scheme + '://' + host + path,\n"
        "                headers=headers,\n"
        "                verify=False,\n"
        "                timeout=10,\n"
        "                allow_redirects=redirects_allowed)\n"
        "            content = response.headers.get('Content-Type', '')\n"
        "            if not ('text' in content or 'html' in content "
        "or 'json' in content or 'xml' in content):\n"
        "                print('%s URL doesn\\'t seem to be a webpage. Skipping.' % info)\n"
        "                return None\n"
        "            return response.url\n"
        "        except Exception as e:\n"
        "            if 'ConnectionError' not in str(e):\n"
        "                continue\n"
        "        return None\n"
        "\n"
        "def check_headers(args, prompt, extract_headers):\n"
        "    headers = {}\n"
        "    if False:\n"
        "        pass\n"
        "    elif args.headers:\n"
        "        headers = extract_headers(prompt())\n"
        "    return headers\n",
        encoding="utf-8",
    )

    for pname in ("otx.py", "wayback.py", "commoncrawl.py"):
        (root / "plugins" / pname).write_text("def placeholder():\n    pass\n", encoding="utf-8")


def _load_module_from_path(name: str, path: Path) -> Any:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_apply_arjun_patches_to_dir_fixes_bugs_and_is_idempotent(tmp_path: Path) -> None:
    """Patches resolve Arjun v2.2.7 HTTP-400/XML/stable_request/plugin bugs idempotently."""
    _seed_vulnerable_arjun_tree(tmp_path)

    assert apply_arjun_patches_to_dir(tmp_path) is True
    # Running a second time must be a complete no-op.
    assert apply_arjun_patches_to_dir(tmp_path) is False

    for py_file in tmp_path.rglob("*.py"):
        ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))

    # 1. __main__.py: HTTP 400 and string requester errors no longer crash with AttributeError.
    main_mod = _load_module_from_path("test_arjun_main", tmp_path / "__main__.py")
    main_mod.requester = lambda _req, _param: type("Resp", (), {"status_code": 400})()
    groups = main_mod.init_probe({"url": "https://example.com", "headers": {}})
    assert groups == [["a", "b"]]
    assert main_mod.mem.var["healthy_url"] is False

    main_mod.requester = lambda _req, _param: "Request timed out"
    assert main_mod.init_probe({"url": "https://example.com", "headers": {}}) == "skipped"

    # 2. core/requester.py: XML method works even when mem.var['include'] defaults to {}.
    req_mod = _load_module_from_path("test_arjun_requester", tmp_path / "core" / "requester.py")
    req_obj = {"method": "XML", "headers": {}}
    xml_body = req_mod.build_payload(req_obj, {"id": "1"})
    assert xml_body == "<root><id>1</id></root>"
    assert req_obj["headers"]["Content-Type"] == "application/xml"

    # 3. core/utils.py: keeps query strings, falls back HTTPS->HTTP on ConnectionError,
    #    allows empty Content-Type, skips binary media, and skips prompt() when non-TTY.
    utils_mod = _load_module_from_path("test_arjun_utils", tmp_path / "core" / "utils.py")
    seen_urls: list[str] = []

    def _fake_requests_get(url: str, **_kwargs: object) -> object:
        seen_urls.append(url)
        if url.startswith("https://"):
            raise ConnectionError("https down")
        return type("Resp", (), {"headers": {}, "url": url})()

    with patch.object(utils_mod.requests, "get", side_effect=_fake_requests_get):
        resolved = utils_mod.stable_request("https://example.com/api?k=1", {})
    assert seen_urls == ["https://example.com/api?k=1", "http://example.com/api?k=1"]
    assert resolved == "http://example.com/api?k=1"

    with patch.object(
        utils_mod.requests,
        "get",
        return_value=type("Resp", (), {"headers": {"Content-Type": "image/png"}, "url": "x"})(),
    ):
        assert utils_mod.stable_request("https://example.com/logo.png", {}) is None

    prompt_mock = MagicMock()
    with patch.object(utils_mod.sys.stdin, "isatty", return_value=False):
        utils_mod.check_headers(
            type("Args", (), {"headers": True})(),
            prompt_mock,
            lambda raw: {"X-Test": raw},
        )
    prompt_mock.assert_not_called()

    # 4. Passive plugins enforce timeouts and never hang on non-200 / partial pages / HTML errors.
    otx_mod = _load_module_from_path("test_arjun_otx", tmp_path / "plugins" / "otx.py")
    wayback_mod = _load_module_from_path("test_arjun_wayback", tmp_path / "plugins" / "wayback.py")
    cc_mod = _load_module_from_path("test_arjun_cc", tmp_path / "plugins" / "commoncrawl.py")

    with patch.object(
        otx_mod.requests,
        "get",
        return_value=type("Resp", (), {"status_code": 429, "json": lambda _self: {}})(),
    ) as otx_get:
        params, has_more, name = otx_mod.otx("example.com", 0)
        assert (params, has_more, name) == (set(), False, "otx")
        assert otx_get.call_args.kwargs["timeout"] == 10

    with patch.object(
        wayback_mod.requests,
        "get",
        return_value=type(
            "Resp",
            (),
            {"status_code": 200, "text": "https://example.com/search?q=1&page=2\n"},
        )(),
    ) as wb_get:
        params, has_more, name = wayback_mod.wayback("example.com", 0)
        assert params == {"q", "page"}
        assert has_more is False
        assert name == "wayback"
        assert wb_get.call_args.kwargs["timeout"] == 10

    with patch.object(
        cc_mod.requests,
        "get",
        return_value=type("Resp", (), {"status_code": 200, "text": "<!DOCTYPE html><html>"})(),
    ) as cc_get:
        params, has_more, name = cc_mod.commoncrawl("example.com", 0)
        assert (params, has_more, name) == (set(), False, "commoncrawl")
        assert cc_get.call_args.kwargs["timeout"] == 10


@pytest.mark.asyncio
async def test_patch_sandbox_arjun_executes_patch_script() -> None:
    """_patch_sandbox_arjun invokes the idempotent Arjun patcher inside the sandbox."""
    fake_session = MagicMock()
    fake_session.exec = AsyncMock(return_value=MagicMock(exit_code=0, stdout="", stderr=""))

    await _patch_sandbox_arjun(fake_session)

    fake_session.exec.assert_awaited_once_with(
        "python3",
        "-c",
        _ARJUN_PATCH_SCRIPT,
        timeout=15,
    )

    # Also verifies container patching failures degrade gracefully without raising.
    failing_session = MagicMock()
    failing_session.exec = AsyncMock(side_effect=RuntimeError("container exited"))
    await _patch_sandbox_arjun(failing_session)
