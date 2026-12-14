import http.client

import pytest

from aegis.diagnostics.transport import https_probe


@pytest.mark.parametrize("proxy", [None, "http://127.0.0.1:8080"])
def test_https_explicit_transport_and_redirect_refusal(monkeypatch, proxy):
    seen = []

    class Connection:
        sock = None

        def __init__(self, host, port, **kwargs):
            seen.append(("connect", host, port))

        def set_tunnel(self, host, port):
            seen.append(("tunnel", host, port))

        def request(self, method, path, **kwargs):
            seen.append((method, path))

        def getresponse(self):
            class Response:
                status = 302

            return Response()

        def close(self):
            seen.append(("closed",))

    monkeypatch.setattr(http.client, "HTTPSConnection", Connection)
    monkeypatch.setenv("HTTPS_PROXY", "http://unwanted.invalid")
    result = https_probe("https://api.example.com/", proxy, 1, None)
    assert result["status"] == "warning" and result["actual_outbound"] == "unknown"
    assert len([s for s in seen if s[0] == "GET"]) == 1
    if proxy:
        assert seen[:2] == [("connect", "127.0.0.1", 8080), ("tunnel", "api.example.com", 443)]
    else:
        assert seen[0] == ("connect", "api.example.com", 443)


def test_ip_endpoint_must_return_expected_family(monkeypatch):
    class Connection:
        sock = None

        def __init__(self, *args, **kwargs):
            pass

        def request(self, *args, **kwargs):
            pass

        def close(self):
            pass

        def getresponse(self):
            class Response:
                status = 200

                def read(self, size):
                    return b"203.0.113.1"

            return Response()

    monkeypatch.setattr(http.client, "HTTPSConnection", Connection)
    with pytest.raises(ValueError):
        https_probe("https://api.example.com/", None, 1, 6)
