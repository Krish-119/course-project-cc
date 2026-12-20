"""Narrowly scoped, bearer-authenticated loopback proxy for local host Ollama qwen3.5:4b inference."""

from __future__ import annotations

from datetime import datetime, timezone
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import subprocess
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_TOKEN_PATH = ROOT / "tmp" / "aiops-course-local" / "ollama-proxy-token"
ALLOWED_MODEL = "qwen3.5:4b"
MAX_BODY_BYTES = 32768
UPSTREAM_BASE_URL = "http://127.0.0.1:11434"
UPSTREAM_URL = f"{UPSTREAM_BASE_URL}/api/chat"


def get_upstream_timeout_s() -> float:
    raw = os.getenv("AIOPS_OLLAMA_PROXY_TIMEOUT_S", "65").strip()
    try:
        return max(5.0, min(float(raw), 180.0))
    except ValueError:
        return 65.0


def load_proxy_token() -> str:
    env_tok = os.getenv("AIOPS_OLLAMA_PROXY_TOKEN", "").strip()
    if env_tok:
        return env_tok
    if DEFAULT_TOKEN_PATH.is_file():
        return DEFAULT_TOKEN_PATH.read_text(encoding="utf-8").strip()
    raise RuntimeError("Missing AIOPS_OLLAMA_PROXY_TOKEN or tmp/aiops-course-local/ollama-proxy-token")


def validate_and_sanitize_chat_request(raw_body: bytes) -> bytes:
    if len(raw_body) > MAX_BODY_BYTES:
        raise ValueError("PAYLOAD_TOO_LARGE")
    data = json.loads(raw_body.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("INVALID_JSON_OBJECT")
    if data.get("model") != ALLOWED_MODEL:
        raise PermissionError("MODEL_NOT_ALLOWED")
    if "tools" in data and data["tools"] is not None:
        raise PermissionError("TOOLS_FORBIDDEN")

    opts = dict(data.get("options") or {}) if isinstance(data.get("options"), dict) else {}
    opts["num_ctx"] = min(int(opts.get("num_ctx", 4096)), 4096)
    opts["num_predict"] = min(int(opts.get("num_predict", 768)), 1024)

    sanitized = {
        "model": ALLOWED_MODEL,
        "messages": data.get("messages") or [],
        "stream": False,
        "think": False,
        "options": opts,
    }
    if isinstance(data.get("keep_alive"), (str, int, float)):
        sanitized["keep_alive"] = data["keep_alive"]
    if "format" in data:
        sanitized["format"] = data["format"]
    return json.dumps(sanitized, separators=(",", ":")).encode("utf-8")


def _parse_optional_float(raw: str) -> float | None:
    val_str = raw.strip()
    if not val_str or val_str.upper() in ("[N/A]", "N/A", "NA", "[NOT SUPPORTED]"):
        return None
    try:
        val = float(val_str)
    except ValueError:
        return None
    return round(val, 2)


def _query_ollama_loaded_models(upstream_base_url: str = UPSTREAM_BASE_URL) -> list[dict[str, object]]:
    req = urllib.request.Request(f"{upstream_base_url.rstrip('/')}/api/ps", method="GET")
    try:
        with urllib.request.urlopen(req, timeout=1.5) as resp:
            parsed = json.loads(resp.read().decode("utf-8"))
            models: list[dict[str, object]] = []
            for m in parsed.get("models") or []:
                if not isinstance(m, dict) or not m.get("name"):
                    continue
                size_vram = m.get("size_vram")
                vram_mb = (
                    round(float(size_vram) / (1024 * 1024), 1)
                    if isinstance(size_vram, (int, float))
                    else None
                )
                models.append({"name": str(m["name"]), "size_vram_mb": vram_mb})
            return models
    except Exception:
        return []


def query_gpu_telemetry(upstream_base_url: str = UPSTREAM_BASE_URL) -> dict[str, object]:
    """Query host GPU/VRAM via nvidia-smi and loaded Ollama models via /api/ps; never fabricates values."""
    observed_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    loaded_models = _query_ollama_loaded_models(upstream_base_url)
    try:
        proc = subprocess.run(
            [
                "nvidia-smi",
                "--query-gpu=name,memory.used,memory.total,utilization.gpu",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
    except Exception:
        return {
            "available": False,
            "status": "UNAVAILABLE",
            "gpu_name": None,
            "vram_used_mb": None,
            "vram_total_mb": None,
            "gpu_util_pct": None,
            "loaded_models": loaded_models,
            "observed_at_utc": observed_at,
        }

    if proc.returncode != 0 or not proc.stdout.strip():
        return {
            "available": False,
            "status": "UNAVAILABLE",
            "gpu_name": None,
            "vram_used_mb": None,
            "vram_total_mb": None,
            "gpu_util_pct": None,
            "loaded_models": loaded_models,
            "observed_at_utc": observed_at,
        }

    first_line = proc.stdout.strip().splitlines()[0]
    parts = [p.strip() for p in first_line.split(",")]
    if len(parts) < 4 or not parts[0]:
        return {
            "available": False,
            "status": "UNAVAILABLE",
            "gpu_name": None,
            "vram_used_mb": None,
            "vram_total_mb": None,
            "gpu_util_pct": None,
            "loaded_models": loaded_models,
            "observed_at_utc": observed_at,
        }

    return {
        "available": True,
        "status": "AVAILABLE",
        "gpu_name": parts[0],
        "vram_used_mb": _parse_optional_float(parts[1]),
        "vram_total_mb": _parse_optional_float(parts[2]),
        "gpu_util_pct": _parse_optional_float(parts[3]),
        "loaded_models": loaded_models,
        "observed_at_utc": observed_at,
    }


class _ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def make_handler(expected_token: str) -> type[BaseHTTPRequestHandler]:
    class _Handler(BaseHTTPRequestHandler):
        def _is_authorized(self) -> bool:
            auth = self.headers.get("Authorization", "")
            prefix = "Bearer "
            return auth.startswith(prefix) and hmac.compare_digest(auth[len(prefix) :], expected_token)

        def _send_json(self, status: int, payload: dict[str, object]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path not in ("/health", "/api/tags", "/gpu"):
                self._send_json(403, {"error": "METHOD_NOT_ALLOWED"})
                return
            if not self._is_authorized():
                self._send_json(401, {"error": "UNAUTHORIZED"})
                return
            if path == "/health":
                self._send_json(200, {"status": "ok", "model": ALLOWED_MODEL, "upstream": UPSTREAM_BASE_URL})
                return
            if path == "/gpu":
                self._send_json(200, query_gpu_telemetry(UPSTREAM_BASE_URL))
                return
            req = urllib.request.Request(f"{UPSTREAM_BASE_URL}/api/tags", method="GET")
            try:
                with urllib.request.urlopen(req, timeout=min(get_upstream_timeout_s(), 10.0)) as resp:
                    raw = resp.read()
                    parsed = json.loads(raw.decode("utf-8"))
                    models = [
                        m for m in (parsed.get("models") or [])
                        if isinstance(m, dict) and str(m.get("name", "")) == ALLOWED_MODEL
                    ]
                    self._send_json(200, {"models": models})
            except urllib.error.HTTPError as exc:
                self._send_json(exc.code, {"error": "UPSTREAM_HTTP_ERROR"})
            except Exception:
                self._send_json(503, {"error": "UPSTREAM_UNAVAILABLE"})

        def do_POST(self) -> None:
            if self.path != "/api/chat":
                self._send_json(403, {"error": "ENDPOINT_NOT_ALLOWED"})
                return
            if not self._is_authorized():
                self._send_json(401, {"error": "UNAUTHORIZED"})
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "INVALID_CONTENT_LENGTH"})
                return
            if length <= 0 or length > MAX_BODY_BYTES:
                self._send_json(413, {"error": "PAYLOAD_TOO_LARGE"})
                return
            raw_body = self.rfile.read(length)
            try:
                upstream_body = validate_and_sanitize_chat_request(raw_body)
            except PermissionError as exc:
                self._send_json(403, {"error": str(exc)})
                return
            except Exception as exc:
                self._send_json(400, {"error": str(exc)})
                return

            req = urllib.request.Request(
                UPSTREAM_URL,
                data=upstream_body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=get_upstream_timeout_s()) as resp:
                    resp_bytes = resp.read()
                    self.send_response(resp.status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(resp_bytes)))
                    self.end_headers()
                    try:
                        self.wfile.write(resp_bytes)
                    except (BrokenPipeError, ConnectionResetError):
                        pass
            except urllib.error.HTTPError as exc:
                self._send_json(exc.code, {"error": "UPSTREAM_HTTP_ERROR"})
            except Exception:
                self._send_json(503, {"error": "UPSTREAM_UNAVAILABLE"})

        def log_message(self, format: str, *args: object) -> None:
            return

    return _Handler


def main() -> int:
    port = int(os.getenv("AIOPS_OLLAMA_PROXY_PORT", "11435"))
    token = load_proxy_token()
    server = _ReusableThreadingHTTPServer(("127.0.0.1", port), make_handler(token))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
