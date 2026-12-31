"""A tiny stand-in for the Ollama HTTP API, so tests need no model."""
import contextlib
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def answer(summary, next_action="none"):
    """The body Ollama returns when the model produced a JSON answer."""
    return {"response": json.dumps({"summary": summary, "next_action": next_action})}


class FakeOllama:
    def __init__(self, *, status=200, body=None, raw=None, delay=0.0):
        self.status, self.body, self.raw, self.delay = status, body, raw, delay
        self.requests = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                data = json.loads(self.rfile.read(length) or b"{}")
                owner.requests.append({"path": self.path, "json": data})
                if owner.delay:
                    time.sleep(owner.delay)
                payload = owner.raw if owner.raw is not None else json.dumps(owner.body or {}).encode()
                self.send_response(owner.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                with contextlib.suppress(BrokenPipeError, ConnectionResetError):
                    self.wfile.write(payload)  # the client may have given up (timeout tests)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(
            target=lambda: self.server.serve_forever(poll_interval=0.01), daemon=True
        )

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server.server_address[1]}"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
