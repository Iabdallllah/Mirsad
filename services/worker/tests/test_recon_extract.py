"""Pure recon extraction tests (no network)."""

from __future__ import annotations

import pytest

from mirsad_worker.recon import (
    DestructivePath,
    classify_destructive_path,
    extract_links_from_html,
    extract_links_from_javascript,
    extract_openapi_endpoints,
    is_discovery_file,
    is_static_asset,
    normalize_same_host_link,
    parse_manual_endpoints,
    parse_openapi_json,
    parse_sitemap,
)

BASE = "https://app.example.com/"


def test_html_extraction_keeps_same_host_links_forms_and_scripts() -> None:
    html = """
    <html>
      <head>
        <base href="https://app.example.com/app/">
        <script src="/static/app.js"></script>
        <script>fetch('/api/inline');</script>
      </head>
      <body>
        <a href="/about">About</a>
        <a href="https://evil.example.net/steal">Evil</a>
        <a href="javascript:alert(1)">No</a>
        <a href="/users/1">User</a>
        <form action="/search" method="get">
          <input name="q"><input name="page">
        </form>
        <form action="/login" method="post">
          <input name="username"><input name="password">
        </form>
        <meta http-equiv="refresh" content="0; url='/refresh'">
      </body>
    </html>
    """
    result = extract_links_from_html(html, BASE)
    urls = {link.url for link in result.links}

    assert "https://app.example.com/about" in urls
    assert "https://app.example.com/users/1" in urls
    assert "https://app.example.com/refresh" in urls
    assert all("evil.example.net" not in url for url in urls)
    assert all(not url.startswith("javascript:") for url in urls)

    search = next(link for link in result.links if link.url.startswith("https://app.example.com/search"))
    assert search.method == "GET"
    assert search.query_params == ("page", "q")

    login = next(link for link in result.links if link.url.startswith("https://app.example.com/login"))
    assert login.method == "POST"
    assert login.body_params == ("password", "username")
    assert login.content_type == "application/x-www-form-urlencoded"

    assert result.script_urls == ("https://app.example.com/static/app.js",)
    assert any("/api/inline" in script for script in result.inline_scripts)


def test_javascript_extraction_handles_fetch_axios_and_xhr() -> None:
    javascript = """
    fetch('/api/fetch');
    axios.post('/api/axios', {ok: true});
    const xhr = new XMLHttpRequest();
    xhr.open('GET', '/api/xhr');
    const other = "/api/quoted";
    const ignored = "not-an-endpoint";
    const template = fetch(`/api/users/${id}`);
    """
    links = extract_links_from_javascript(javascript, BASE)
    by_url = {link.url: link for link in links}

    assert by_url["https://app.example.com/api/fetch"].method == "GET"
    assert by_url["https://app.example.com/api/axios"].method == "POST"
    assert by_url["https://app.example.com/api/xhr"].method == "GET"
    assert "https://app.example.com/api/quoted" in by_url
    assert "https://app.example.com/api/users/1" in by_url
    assert all("not-an-endpoint" not in url for url in by_url)


def test_sitemap_index_and_urlset() -> None:
    index = parse_sitemap(
        '<?xml version="1.0"?><sitemapindex>'
        "<sitemap><loc>https://app.example.com/sitemap-1.xml</loc></sitemap>"
        "</sitemapindex>"
    )
    assert index.is_index is True
    assert index.locations == ("https://app.example.com/sitemap-1.xml",)

    urlset = parse_sitemap(
        '<?xml version="1.0"?><urlset>'
        "<url><loc>https://app.example.com/about</loc></url>"
        "</urlset>"
    )
    assert urlset.is_index is False
    assert urlset.locations == ("https://app.example.com/about",)


def test_sitemap_rejects_entity_declarations() -> None:
    with pytest.raises(ValueError):
        parse_sitemap(
            '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY y SYSTEM "file:///etc/passwd">]>'
            "<urlset><url><loc>&y;</loc></url></urlset>"
        )


def test_openapi_3_extraction_includes_path_query_and_body_parameters() -> None:
    document = parse_openapi_json(
        """
        {
          "openapi": "3.0.0",
          "servers": [{"url": "/api/v1"}],
          "paths": {
            "/users/{id}": {
              "get": {
                "parameters": [
                  {"name": "id", "in": "path"},
                  {"name": "expand", "in": "query"}
                ],
                "requestBody": {
                  "content": {
                    "application/json": {
                      "schema": {"properties": {"name": {}, "age": {}}}
                    }
                  }
                }
              }
            }
          }
        }
        """
    )
    links = extract_openapi_endpoints(document, BASE)
    assert len(links) == 1
    link = links[0]
    assert link.method == "GET"
    assert link.url == "https://app.example.com/api/v1/users/1?expand=1"
    assert link.path_param_names == ("id",)
    assert link.path_param_positions == (3,)
    assert link.body_params == ("age", "name")
    assert link.content_type == "application/json"


def test_swagger_2_extraction_uses_base_path() -> None:
    document = parse_openapi_json(
        """
        {
          "swagger": "2.0",
          "basePath": "/api",
          "paths": {
            "/health": {"get": {}}
          }
        }
        """
    )
    links = extract_openapi_endpoints(document, BASE)
    assert [link.url for link in links] == ["https://app.example.com/api/health"]


def test_openapi_rejects_non_openapi_json() -> None:
    with pytest.raises(ValueError):
        parse_openapi_json('{"hello": "world"}')


def test_manual_endpoints_accept_method_prefix_and_reject_foreign_hosts() -> None:
    result = parse_manual_endpoints(
        ["GET /health", "/api/users?x=1", "https://evil.example.net/x", "# comment"],
        BASE,
    )
    urls = {link.url for link in result.links}
    assert "https://app.example.com/health" in urls
    assert "https://app.example.com/api/users?x=1" in urls
    assert result.invalid_count == 1


def test_same_host_normalization_discards_query_values() -> None:
    link = normalize_same_host_link(
        BASE,
        "/search?token=secret&q=hello",
        method="GET",
        source="html",
    )
    assert link is not None
    assert link.url == "https://app.example.com/search?q=1&token=1"
    assert "secret" not in link.url
    assert "hello" not in link.url


def test_static_assets_and_discovery_files_are_classified() -> None:
    assert is_static_asset("/assets/app.css") is True
    assert is_static_asset("/api/users") is False
    assert is_discovery_file("/openapi.json") is True
    assert is_discovery_file("/sitemap.xml") is True
    assert is_discovery_file("/api/users") is False


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/users/delete", DestructivePath.ALWAYS),
        ("/account/logout", DestructivePath.ALWAYS),
        ("/users/create", DestructivePath.MUTATING),
        ("/admin/update", DestructivePath.MUTATING),
        ("/api/users/1", DestructivePath.NONE),
        ("/api/v1/users", DestructivePath.NONE),
    ],
)
def test_destructive_path_classification(path: str, expected: DestructivePath) -> None:
    assert classify_destructive_path(path) is expected
