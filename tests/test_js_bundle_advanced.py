"""Tests for advanced JavaScript bundle handling and Next.js manifest mining."""

from metis.tools.primitives.tools import get_primitives_snapshot
from metis.tools.proxy.caido_api import parse_raw_response
from metis.tools.proxy.source_maps import (
    _scan_routes_and_secrets,
    _scan_source_client_vulnerabilities,
)
from metis.tools.proxy.tools import (
    _format_text_page,
    _scan_js_endpoints,
    _scan_nextjs_manifest,
)


def test_parse_raw_response_custom_and_zero_limits():
    """Verify parse_raw_response respects max_chars <= 0 (unlimited) and large custom limits."""
    # Create an 800 KB body (larger than the legacy 512 KB cutoff)
    large_payload = "A" * (800 * 1024)
    raw_http = (
        f"HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\n\r\n{large_payload}".encode()
    )

    # 1. Default should truncate at 524,288 chars
    default_parsed = parse_raw_response(raw_http)
    assert default_parsed is not None
    assert len(default_parsed["body"]) == 524_288
    assert default_parsed["body_truncated"] is True

    # 2. max_chars=0 should NOT truncate (unlimited)
    unlimited_parsed = parse_raw_response(raw_http, max_chars=0)
    assert unlimited_parsed is not None
    assert len(unlimited_parsed["body"]) == 800 * 1024
    assert unlimited_parsed["body_truncated"] is False

    # 3. max_chars=10_485_760 (10 MB) should NOT truncate 800 KB
    high_cap_parsed = parse_raw_response(raw_http, max_chars=10_485_760)
    assert high_cap_parsed is not None
    assert len(high_cap_parsed["body"]) == 800 * 1024
    assert high_cap_parsed["body_truncated"] is False


def test_scan_js_endpoints_template_literals():
    """Verify template literal endpoints are normalized with {param} placeholders."""
    js_content = """
    const profileUrl = `/api/v1/users/${user.id}/settings`;
    const billingUrl = `/api/teams/${teamId}/billing/invoices?year=${year}`;
    const internalHook = `/webhook/integrations/${hookId}/execute`;
    """
    endpoints = _scan_js_endpoints(js_content, base_url="https://app.example.com")

    assert "https://app.example.com/api/v1/users/{param}/settings" in endpoints
    assert "https://app.example.com/api/teams/{param}/billing/invoices?year={param}" in endpoints
    assert "https://app.example.com/webhook/integrations/{param}/execute" in endpoints


def test_scan_js_endpoints_concatenations():
    """Verify string concatenations are resolved to {param} path segments."""
    js_content = """
    fetch("/api/v1/organizations/" + orgId + "/members");
    axios.get('/api/users/' + id);
    const itemPath = "/api/v2/catalog/" + this.itemId + "?details=true";
    """
    endpoints = _scan_js_endpoints(js_content, base_url=None)

    assert "/api/v1/organizations/{param}/members" in endpoints
    assert "/api/users/{param}" in endpoints
    assert "/api/v2/catalog/{param}?details=true" in endpoints


def test_scan_js_endpoints_bracket_parameters_preserved():
    """Verify Next.js style bracket parameters [id] are not stripped or broken."""
    js_content = """
    const routeA = "/api/v1/workspaces/[workspaceId]/audit-logs";
    const routeB = "/admin/users/[userId]";
    """
    endpoints = _scan_js_endpoints(js_content, base_url=None)

    assert "/api/v1/workspaces/[workspaceId]/audit-logs" in endpoints
    assert "/admin/users/[userId]" in endpoints


def test_scan_nextjs_manifest_build_manifest():
    """Verify extraction of routes from self.__BUILD_MANIFEST and sortedPages."""
    manifest_js = """
    self.__BUILD_MANIFEST = function(s, a, c) {
        return {
            __rewrites: { beforeFiles: [], afterFiles: [], fallback: [] },
            "/": [s, "static/chunks/pages/index-123.js"],
            "/_error": [s, "static/chunks/pages/_error-456.js"],
            "/admin/console": [s, "static/chunks/pages/admin/console-789.js"],
            "/admin/users/[id]": [s, "static/chunks/pages/admin/users/[id]-def.js"],
            "/api/internal/health": [s, "static/chunks/pages/api/internal/health.js"],
            "sortedPages": [
                "/", "/_app", "/_error", "/admin/console",
                "/admin/users/[id]", "/api/internal/health", "/dashboard/overview"
            ]
        };
    }(...);
    self.__BUILD_MANIFEST_CB && self.__BUILD_MANIFEST_CB();
    """
    routes = _scan_nextjs_manifest(manifest_js, base_url="https://saas.target.com")

    # Verify standard and sensitive routes are uncovered
    assert "https://saas.target.com/admin/console" in routes
    assert "https://saas.target.com/admin/users/[id]" in routes
    assert "https://saas.target.com/api/internal/health" in routes
    assert "https://saas.target.com/dashboard/overview" in routes

    # Verify Next internal routes are excluded
    assert not any(r.endswith(("/_app", "/_error")) for r in routes)


def test_scan_nextjs_manifest_ssg_and_next_data():
    """Verify SSG manifest and __NEXT_DATA__ JSON script route extraction."""
    ssg_content = 'self.__SSG_MANIFEST = new Set(["/posts/[slug]", "/products/[id]"]);'
    ssg_routes = _scan_nextjs_manifest(ssg_content)
    assert "/posts/[slug]" in ssg_routes
    assert "/products/[id]" in ssg_routes

    next_data_html = """
    <html>
      <head>
        <script id="__NEXT_DATA__" type="application/json">
          {"props":{"pageProps":{"user":123}},"page":"/account/security/tokens","query":{}}
        </script>
      </head>
    </html>
    """
    nd_routes = _scan_nextjs_manifest(next_data_html, base_url="https://target.com")
    assert "https://target.com/account/security/tokens" in nd_routes


def test_manifest_shadow_primitives_recording():
    """Verify that privileged routes discovered in manifests are logged to blackboard."""
    js_content = """
    self.__BUILD_MANIFEST = {
        "/admin/system/metrics": ["chunk1.js"],
        "/internal/debug/cache": ["chunk2.js"],
        "/public/about": ["chunk3.js"]
    };
    """
    # Scanning endpoints triggers shadow primitive registration
    endpoints = _scan_js_endpoints(js_content, base_url="https://target.com")
    assert "https://target.com/admin/system/metrics" in endpoints

    # Check blackboard snapshot
    snapshot = get_primitives_snapshot()
    values = [prim.get("value") for prim in snapshot.values()]
    assert any("admin" in str(v) for v in values)


def test_source_map_third_party_filtering():
    """Verify source map scanner skips node_modules when first-party code exists."""
    sources = [
        "webpack:///node_modules/react/index.js",
        "webpack:///node_modules/lodash/lodash.js",
        "webpack:///src/components/AdminPanel.tsx",
        "webpack:///src/api/client.ts",
    ]
    contents = [
        'var apiKey = "AKIA1111111111111111";',  # inside node_modules
        "eval(untrusted);",  # inside node_modules
        (
            'const adminEndpoint = "/admin/audit-logs"; '
            'const token = "sk_live_123456789012345678901234";'
        ),
        'export const fetchUser = () => fetch("/api/v1/user/me");',
    ]

    routes, admin_routes, secrets = _scan_routes_and_secrets(sources, contents)
    assert "/admin/audit-logs" in admin_routes
    assert "/api/v1/user/me" in routes
    # Third party secret should not be harvested since first party exists
    assert any(s["type"] == "Stripe API Key" for s in secrets)
    assert not any("AKIA1111111111111111" in s.get("match", "") for s in secrets)

    # Client-side sinks should only scan first-party
    dom_sinks, _ = _scan_source_client_vulnerabilities(sources, contents)
    assert not any("lodash" in s.get("file", "") for s in dom_sinks)


def test_format_text_page_minified_pagination():
    """Verify safe character-window pagination prevents context blowup on minified bundles."""
    # Simulate a 100 KB single-line minified JavaScript bundle
    minified_js = "var a=1;" + "console.log('chunk');" * 5000
    assert len(minified_js) > 50_000
    assert len(minified_js.splitlines()) == 1

    # Page 1
    page1 = _format_text_page(minified_js, page=1, page_size=50)
    assert page1["success"] is True
    assert page1["minified_content"] is True
    assert len(page1["content"]) == 4000
    assert page1["has_more"] is True
    assert "warning" in page1

    # Page 2
    page2 = _format_text_page(minified_js, page=2, page_size=50)
    assert page2["success"] is True
    assert len(page2["content"]) == 4000
    assert page2["content"] != page1["content"]

    # Verify standard multi-line text uses normal line pagination
    normal_text = "line1\nline2\nline3\nline4\nline5\n"
    normal_page = _format_text_page(normal_text, page=1, page_size=2)
    assert normal_page.get("minified_content") is None
    assert normal_page["content"] == "line1\nline2"
    assert normal_page["total_lines"] == 5
