import io
import json
from pathlib import Path
import socket

from aegis.context.models import Conversation, Message, NormalizedConversation
from aegis.context.store import SQLiteStore
from aegis.mcp.server import AegisMCPServer, PROTOCOL_VERSION


def _seed(store_path: Path) -> str:
    record = NormalizedConversation(
        adapter="generic",
        namespace="demo",
        provider="anthropic",
        source_ref="export:claude.json",
        conversation=Conversation(
            id="session-42",
            title="MCP Architecture Review",
            project="AegisRoute",
            messages=[
                Message(id="m1", role="user", text="Design a zero-dependency stdio MCP server for local agent memory."),
                Message(id="m2", role="assistant", text="Expose memory_search, memory_get_conversation, build_handoff, and explain_route."),
            ],
        ),
    )
    SQLiteStore(store_path).ingest([record])
    return record.local_id


def test_mcp_protocol_tools_and_resources(tmp_path: Path):
    store_path = tmp_path / "context.sqlite3"
    cid = _seed(store_path)

    policy_file = tmp_path / "policies.yaml"
    policy_file.write_text(
        "schema_version: 1\nrules:\n  - id: ai-proxy\n    domains: [.openai.com]\n    action: PROXY\n    priority: 50\n    reason: test\n",
        encoding="utf-8",
    )
    server = AegisMCPServer(store_path=store_path, config_path=policy_file)

    init = server.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init["result"]["protocolVersion"] == PROTOCOL_VERSION

    assert server.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert server.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})["result"] == {}

    tools = server.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})["result"]["tools"]
    names = {t["name"] for t in tools}
    assert {"memory_search", "memory_list_conversations", "memory_get_conversation",
            "memory_status", "build_handoff", "explain_route", "check_proxy"} <= names

    # memory_list_conversations
    listed = server.handle_message({
        "jsonrpc": "2.0", "id": 4, "method": "tools/call",
        "params": {"name": "memory_list_conversations", "arguments": {"project": "AegisRoute"}},
    })["result"]
    assert listed["isError"] is False
    listed_data = json.loads(listed["content"][0]["text"])
    assert listed_data["total"] == 1
    assert listed_data["conversations"][0]["conversation_id"] == cid

    # memory_get_conversation
    conv = server.handle_message({
        "jsonrpc": "2.0", "id": 5, "method": "tools/call",
        "params": {"name": "memory_get_conversation", "arguments": {"conversation_id": cid}},
    })["result"]
    conv_data = json.loads(conv["content"][0]["text"])
    assert conv_data["total_messages"] == 2
    assert "zero-dependency stdio MCP server" in conv_data["messages"][0]["text"]

    # memory_search
    searched = server.handle_message({
        "jsonrpc": "2.0", "id": 6, "method": "tools/call",
        "params": {"name": "memory_search", "arguments": {"query": "stdio MCP server"}},
    })["result"]
    search_data = json.loads(searched["content"][0]["text"])
    assert len(search_data["results"]) >= 1
    assert any("zero-dependency stdio MCP server" in r["text"] for r in search_data["results"])

    # build_handoff
    handoff = server.handle_message({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": {"name": "build_handoff", "arguments": {"target": "codex", "task": "stdio MCP server"}},
    })["result"]
    assert handoff["isError"] is False
    assert "# AegisRoute context handoff" in handoff["content"][0]["text"]

    # explain_route
    route = server.handle_message({
        "jsonrpc": "2.0", "id": 8, "method": "tools/call",
        "params": {"name": "explain_route", "arguments": {"domain": "api.openai.com"}},
    })["result"]
    route_data = json.loads(route["content"][0]["text"])
    assert route_data["configured"] is True and route_data["action"] == "PROXY"

    # check_proxy against real local listener
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    try:
        port = sock.getsockname()[1]
        pcheck = server.handle_message({
            "jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": {"name": "check_proxy", "arguments": {"proxy_url": f"http://127.0.0.1:{port}"}},
        })["result"]
        pdata = json.loads(pcheck["content"][0]["text"])
        assert pdata["reachable"] is True and pdata["status"] == "reachable"
    finally:
        sock.close()

    # resources/list & resources/read
    res_list = server.handle_message({"jsonrpc": "2.0", "id": 10, "method": "resources/list"})["result"]["resources"]
    assert len(res_list) == 2
    res_status = server.handle_message({
        "jsonrpc": "2.0", "id": 11, "method": "resources/read",
        "params": {"uri": "aegis://memory/status"},
    })["result"]["contents"][0]
    assert json.loads(res_status["text"])["conversations"] == 1


def test_mcp_stdio_supports_newline_and_content_length_framing(tmp_path: Path):
    store_path = tmp_path / "context.sqlite3"
    _seed(store_path)
    server = AegisMCPServer(store_path=store_path)

    # Newline-delimited JSON-RPC
    req_line = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8") + b"\n"
    out_nl = io.BytesIO()
    assert server.serve_stdio(io.BytesIO(req_line), out_nl) == 0
    assert json.loads(out_nl.getvalue().decode("utf-8")) == {"jsonrpc": "2.0", "id": 1, "result": {}}

    # Content-Length framing
    body = json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}).encode("utf-8")
    framed = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body
    out_cl = io.BytesIO()
    assert server.serve_stdio(io.BytesIO(framed), out_cl) == 0
    raw = out_cl.getvalue()
    assert raw.startswith(b"Content-Length:")
    _, payload = raw.split(b"\r\n\r\n", 1)
    parsed = json.loads(payload.decode("utf-8"))
    assert parsed["id"] == 2 and len(parsed["result"]["tools"]) >= 7
