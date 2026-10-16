"""TC-22: /posture/inventory — schema conformance, cursor pagination, ETag/304.

Auth branches (401/403) for all three endpoints live in test_auth_branches.py.
"""

from __future__ import annotations

from agentspm.validate import DocumentValidator

from .conftest import SINCE_ALL
from .openapi_adapter import assert_request_conformant, assert_response_conformant


def test_inventory_page_conforms_and_items_validate(client, openapi, reader_headers):
    response = client.get(
        "/posture/inventory", params={"limit": 3}, headers=reader_headers
    )
    assert response.status_code == 200
    assert_request_conformant(openapi, response)
    assert_response_conformant(openapi, response)

    body = response.json()
    assert set(body) == {"items", "next_cursor"}
    # Items must validate against the AUTHORITATIVE asset schema, not just
    # the envelope repeated in the OpenAPI contract.
    validator = DocumentValidator()
    for item in body["items"]:
        assert validator.validate_asset(
            item, collector="contract-test", raw_ref="inventory"
        ) is not None
    assert validator.dropped_total == 0


def test_inventory_cursor_pagination_walks_every_item(client, openapi, reader_headers):
    collected_ids: list[str] = []
    cursor: str | None = None
    pages = 0
    while True:
        params: dict[str, str | int] = {"limit": 3}
        if cursor is not None:
            params["cursor"] = cursor
        response = client.get(
            "/posture/inventory", params=params, headers=reader_headers
        )
        assert response.status_code == 200
        assert_response_conformant(openapi, response)
        body = response.json()
        collected_ids.extend(item["id"] for item in body["items"])
        pages += 1
        cursor = body["next_cursor"]
        if cursor is None:
            break
    assert pages > 1, "fixture set must actually exercise pagination"
    assert len(collected_ids) == len(set(collected_ids))
    # Full, duplicate-free walk of the fixture inventory.
    unpaged = client.get("/posture/inventory", headers=reader_headers).json()
    assert sorted(collected_ids) == sorted(item["id"] for item in unpaged["items"])


def test_inventory_etag_304_roundtrip(client, openapi, reader_headers):
    first = client.get("/posture/inventory", params={"limit": 3}, headers=reader_headers)
    etag = first.headers["ETag"]
    assert etag.startswith('"') and etag.endswith('"')

    conditional = client.get(
        "/posture/inventory",
        params={"limit": 3},
        headers={**reader_headers, "If-None-Match": etag},
    )
    assert conditional.status_code == 304
    assert conditional.headers["ETag"] == etag
    assert conditional.content == b""
    assert_response_conformant(openapi, conditional)

    # A different page has a different ETag (strong validator per response).
    other = client.get("/posture/inventory", params={"limit": 5}, headers=reader_headers)
    assert other.headers["ETag"] != etag


def test_inventory_undecodable_cursor_is_400(client, openapi, reader_headers):
    response = client.get(
        "/posture/inventory",
        params={"cursor": "not-a-cursor"},
        headers=reader_headers,
    )
    assert response.status_code == 400
    assert response.json()["error"] == "bad_request"
    assert_response_conformant(openapi, response)


def test_events_request_is_contract_valid(client, openapi, reader_headers):
    """The positive events request itself conforms (required ``since``)."""
    response = client.get(
        "/posture/events", params={"since": SINCE_ALL}, headers=reader_headers
    )
    assert response.status_code == 200
    assert_request_conformant(openapi, response)
