"""Synthetic read-only fixture for the distribution binary."""

import _socket
import errno
import json
import os
import sys


def denied(call):
    try:
        call()
    except OSError as error:
        if error.errno in (errno.EPERM, errno.EACCES):
            return
        raise
    raise RuntimeError("native confinement was not active on the first guest statement")


denied(lambda: open("irmind-containment-canary", "rb"))
denied(lambda: _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM))
denied(_socket.socketpair)
denied(os.fork)

for frame in sys.stdin:
    request = json.loads(frame)
    method = request["method"]
    if method == "initialize":
        result = {
            "protocolVersion": "2025-11-25",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "synthetic", "version": "1"},
        }
    elif method == "notifications/initialized":
        continue
    elif method == "tools/list":
        result = {"tools": [{
            "name": "observe_row",
            "description": "Read one synthetic occurrence",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source": {"type": "string", "minLength": 64, "maxLength": 64},
                    "row": {"type": "integer", "maximum": 99999},
                },
                "required": ["source", "row"],
                "additionalProperties": False,
            },
        }]}
    elif method == "tools/call":
        params = request["params"]
        assert params["name"] == "observe_row"
        assert list(sorted(params["arguments"])) == ["row", "source"]
        assert len(params["arguments"]["source"]) == 64 and params["arguments"]["row"] == 0
        result = {"content": [{"type": "text", "text": "Synthetic local MCP response"}]}
    else:
        raise RuntimeError("unexpected method")
    response = {"jsonrpc": "2.0", "id": request["id"], "result": result}
    os.write(1, json.dumps(response).encode("ascii") + b"\n")
