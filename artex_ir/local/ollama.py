"""Minimal Ollama chat client (standard library only).

Talks to a local Ollama server over HTTP. By default it refuses any host that is not this
machine, so evidence cannot be sent elsewhere by a mistyped setting.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from urllib.parse import urlparse

from ..vault import ArtexError

DEFAULTS = {"host": "http://127.0.0.1:11434", "model": "qwen3:8b", "num_ctx": 8192, "temperature": 0.1,
            "timeout_seconds": 240, "max_output_tokens": 2048, "allow_remote": False, "think": False}
LOOPBACK = {"127.0.0.1", "localhost", "::1"}


class Ollama:
    def __init__(self, settings: dict | None = None, model: str = ""):
        s = {**DEFAULTS, **(settings or {})}
        self.host = str(s["host"]).rstrip("/")
        parsed = urlparse(self.host)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ArtexError("local_mode.host must look like http://127.0.0.1:11434")
        if parsed.hostname not in LOOPBACK and not s["allow_remote"]:
            raise ArtexError("local_mode.host is not this machine. The local engine only talks to an Ollama "
                             "server on localhost unless local_mode.allow_remote is set to true.")
        self.model = model or s["model"]
        self.num_ctx = int(s["num_ctx"])
        self.temperature = float(s["temperature"])
        self.timeout = int(s["timeout_seconds"])
        self.think = bool(s["think"])
        self.max_output = int(s["max_output_tokens"])
        self.calls = 0
        self.tokens = {"prompt": 0, "generated": 0}
        # No proxy: requests to localhost must never be routed through a system proxy.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _request(self, path: str, payload: dict | None = None, timeout: int | None = None) -> dict:
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(self.host + path, data=data,
                                     headers={"Content-Type": "application/json"} if data else {})
        try:
            with self._opener.open(req, timeout=timeout or self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = json.loads(exc.read().decode("utf-8")).get("error", "")
            except Exception:
                pass
            if exc.code == 404:
                raise ArtexError(f"Ollama does not have the model '{self.model}'. "
                                 f"Download it with: ollama pull {self.model}") from None
            raise ArtexError(f"Ollama returned HTTP {exc.code}. {detail}".strip()) from None
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            raise ArtexError(f"Cannot reach Ollama at {self.host}. Start it (the Ollama app, or "
                             "'ollama serve') and try again.") from None
        except ValueError:
            raise ArtexError("Ollama returned a response that is not JSON.") from None

    def version(self) -> str:
        return str(self._request("/api/version", timeout=5).get("version", ""))

    def models(self) -> list[str]:
        return [m.get("name", "") for m in self._request("/api/tags", timeout=10).get("models", [])]

    def has_model(self) -> bool:
        names = self.models()
        return self.model in names or f"{self.model}:latest" in names

    def chat(self, system: str, user: str, schema: dict | None = None) -> str:
        payload = {"model": self.model, "stream": False,
                   "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
                   "options": {"num_ctx": self.num_ctx, "temperature": self.temperature,
                               "num_predict": self.max_output}}   # cap: a runaway answer must end
        if schema is not None:
            payload["format"] = schema
        if not self.think:
            payload["think"] = False
        try:
            out = self._request("/api/chat", payload)
        except ArtexError as exc:
            if "think" in payload and "think" in str(exc).lower():   # model without thinking support
                payload.pop("think")
                out = self._request("/api/chat", payload)
            else:
                raise
        self.calls += 1
        self.tokens["prompt"] += int(out.get("prompt_eval_count") or 0)
        self.tokens["generated"] += int(out.get("eval_count") or 0)
        self.last_prompt_tokens = int(out.get("prompt_eval_count") or 0)
        return str((out.get("message") or {}).get("content") or "")

    def chat_json(self, system: str, user: str, schema: dict) -> dict:
        """Structured answer. One retry if the model returns something that is not a JSON object."""
        for attempt in range(2):
            text = self.chat(system, user, schema)
            try:
                value = json.loads(text)
                if isinstance(value, dict):
                    return value
            except ValueError:
                pass
            user = user + "\n\nYour previous answer was not a valid JSON object. Return only the JSON object."
        raise ArtexError("The local model did not return valid JSON after two attempts.")
