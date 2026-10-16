"""httpx <-> openapi-core protocol adapters (ASSUM-07 fallback tooling).

openapi-core validates requests/responses through structural protocols
(``openapi_core.protocols``); these small adapters map ``httpx`` objects
(as produced by ``starlette.testclient.TestClient``) onto them without any
framework-specific contrib dependency.
"""

from __future__ import annotations

from urllib.parse import parse_qsl

import httpx
from openapi_core import OpenAPI
from openapi_core.datatypes import RequestParameters
from werkzeug.datastructures import Headers, ImmutableMultiDict


class HttpxOpenAPIRequest:
    def __init__(self, request: httpx.Request) -> None:
        self._request = request
        url = request.url
        self.parameters = RequestParameters(
            query=ImmutableMultiDict(parse_qsl(url.query.decode("utf-8"))),
            header=Headers(dict(request.headers)),
            cookie=ImmutableMultiDict(),
        )

    @property
    def host_url(self) -> str:
        url = self._request.url
        return f"{url.scheme}://{url.netloc.decode('utf-8')}"

    @property
    def path(self) -> str:
        return self._request.url.path

    @property
    def method(self) -> str:
        return self._request.method.lower()

    @property
    def content_type(self) -> str:
        return self._request.headers.get("content-type", "")

    @property
    def body(self) -> bytes | None:
        return self._request.content or None


class HttpxOpenAPIResponse:
    def __init__(self, response: httpx.Response) -> None:
        self._response = response

    @property
    def status_code(self) -> int:
        return self._response.status_code

    @property
    def content_type(self) -> str:
        return self._response.headers.get("content-type", "")

    @property
    def headers(self) -> Headers:
        return Headers(dict(self._response.headers))

    @property
    def data(self) -> bytes | None:
        return self._response.content or None


def assert_response_conformant(openapi: OpenAPI, response: httpx.Response) -> None:
    """Validate one exchanged response against the OpenAPI 3.1 contract."""
    openapi.validate_response(
        HttpxOpenAPIRequest(response.request), HttpxOpenAPIResponse(response)
    )


def assert_request_conformant(openapi: OpenAPI, response: httpx.Response) -> None:
    """Validate the request of a positive-path exchange against the contract."""
    openapi.validate_request(HttpxOpenAPIRequest(response.request))
