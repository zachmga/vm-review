"""Non-streaming, text-only model requests. Credentials stay on the controller."""

import http.client
import json
import os
import urllib.error
import urllib.request
from dataclasses import dataclass


ENDPOINTS = {
    "openrouter": ("OPENROUTER_API_KEY", "https://openrouter.ai/api/v1/chat/completions"),
    "opencode": ("OPENCODE_API_KEY", "https://opencode.ai/inference/openai/v1/chat/completions"),
    "anthropic": ("ANTHROPIC_API_KEY", "https://api.anthropic.com/v1/messages"),
    "openai": ("OPENAI_API_KEY", "https://api.openai.com/v1/chat/completions"),
}
DEFAULT_WORKER = "openrouter:thinkingmachines/inkling-2-mini"


class ReviewError(Exception):
    pass


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass
class Model:
    provider: str
    name: str
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    metered_calls: int = 0
    reported_model: str | None = None

    @classmethod
    def from_spec(cls, spec):
        provider, _, name = spec.partition(":")
        if provider not in ENDPOINTS or not name.strip() or len(name) > 160:
            raise ReviewError("Expected provider:model with a supported provider and model ID.")
        if not os.environ.get(ENDPOINTS[provider][0]):
            raise ReviewError(f"Set {ENDPOINTS[provider][0]} on the controller.")
        return cls(provider, name)

    def usage(self):
        return {"model": f"{self.provider}:{self.name}", "reported_model": self.reported_model, "calls": self.calls,
                "metered_calls": self.metered_calls, "input_tokens": self.input_tokens,
                "output_tokens": self.output_tokens}

    def ask(self, instructions, data, limit):
        key_name, endpoint = ENDPOINTS[self.provider]
        key = os.environ[key_name]
        headers = {"Content-Type": "application/json"}
        messages = [{"role": "user", "content": json.dumps(data, separators=(",", ":"))}]
        body = {"model": self.name, "messages": messages}
        if self.provider == "anthropic":
            headers.update({"x-api-key": key, "anthropic-version": "2023-06-01"})
            body.update(system=instructions, max_tokens=limit)
        else:
            headers["Authorization"] = f"Bearer {key}"
            messages.insert(0, {"role": "system", "content": instructions})
            cap = "max_completion_tokens" if self.provider == "openai" else "max_tokens"
            body[cap] = limit
            if self.provider == "openrouter" and self.name == "thinkingmachines/inkling-2-mini":
                body["response_format"] = {"type": "json_object"}
        request = urllib.request.Request(endpoint, json.dumps(body).encode(), headers)
        self.calls += 1
        try:
            with urllib.request.build_opener(NoRedirect()).open(request, timeout=45) as reply:
                raw = reply.read(65537)
            if len(raw) > 65536:
                raise ReviewError("Provider reply exceeded 64 KiB.")
            reply = json.loads(raw)
            reported = reply.get("model")
            self.reported_model = reported[:160] if isinstance(reported, str) else None
            usage = reply.get("usage") or {}
            if self.provider == "anthropic":
                content = "".join(b["text"] for b in reply["content"] if b["type"] == "text")
                keys = ("input_tokens", "output_tokens")
            else:
                content = reply["choices"][0]["message"]["content"]
                keys = ("prompt_tokens", "completion_tokens")
            if all(type(usage.get(k)) is int and usage[k] >= 0 for k in keys):
                self.input_tokens += usage[keys[0]]
                self.output_tokens += usage[keys[1]]
                self.metered_calls += 1
            if not isinstance(content, str):
                raise ValueError
            return json.loads(content)
        except urllib.error.HTTPError as exc:
            raise ReviewError(f"{self.provider} returned HTTP {exc.code}. Check the key, model access and quota.") from None
        except (OSError, http.client.HTTPException) as exc:
            raise ReviewError(f"{self.provider} connection failed ({type(exc).__name__}).") from None
        except (KeyError, AttributeError, IndexError, TypeError, ValueError, RecursionError):
            raise ReviewError(f"{self.provider} returned an invalid JSON answer. Check the model and output cap.") from None
