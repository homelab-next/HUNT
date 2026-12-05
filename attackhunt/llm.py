"""The one way a model is called: one POST to an OpenAI-compatible <base>/chat/completions.

No proxy is taken from the environment and no redirect is followed, so the prompt goes to the given address only. A
bearer token, when one is wanted, is read from the environment variable --token-env names; it is sent in the
Authorization header and nowhere else: it is not printed or written, and is taken out of whatever the endpoint says.
"""

import http.client
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

ANSWER_CAP = 4_000_000     # bytes read of one answer
RETRIES = 2


class ModelError(Exception):
    """The endpoint gave no usable answer. The message holds no token."""


@dataclass(frozen=True)
class Endpoint:
    base_url: str
    model: str
    timeout: float = 600
    max_tokens: int | None = None
    token: str | None = field(default=None, repr=False)
    reasoning_effort: str | None = None

    def hide(self, text):
        return text.replace(self.token, "[token]") if self.token and isinstance(text, str) else text


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def chat(endpoint, messages):
    """(the answer's text, usage, finish reason)."""
    body = {"model": endpoint.model, "messages": messages, "temperature": 0.2, "stream": False}
    if endpoint.max_tokens:
        body["max_tokens"] = endpoint.max_tokens
    if endpoint.reasoning_effort:
        body["reasoning_effort"] = endpoint.reasoning_effort
    headers = {"Content-Type": "application/json"}
    if endpoint.token:
        headers["Authorization"] = f"Bearer {endpoint.token}"
    try:
        request = urllib.request.Request(endpoint.base_url.rstrip("/") + "/chat/completions",
                                         data=json.dumps(body).encode("utf-8"), headers=headers, method="POST")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
        with opener.open(request, timeout=endpoint.timeout) as response:
            data = response.read(ANSWER_CAP + 1)
    except urllib.error.HTTPError as error:
        error.close()
        raise ModelError(endpoint.hide(f"the endpoint answered {error.code} {error.reason}")) from None
    except (OSError, ValueError, http.client.HTTPException) as error:
        raise ModelError(f"no answer: {endpoint.hide(str(error))[:300]}") from None
    if len(data) > ANSWER_CAP:
        raise ModelError("the answer is too large")
    try:
        answer = json.loads(data)
        choice = answer["choices"][0]
        content = choice["message"].get("content") or ""
        if not isinstance(content, str):
            raise TypeError
        usage = answer.get("usage")
        finish = choice.get("finish_reason")
        return endpoint.hide(content), usage if isinstance(usage, dict) else {}, \
            endpoint.hide(finish) if isinstance(finish, str) else None
    except (ValueError, KeyError, IndexError, TypeError, AttributeError, RecursionError):
        raise ModelError("the answer is not a chat completion") from None


# -- asking until the checks pass ------------------------------------------------------------------------------------

def new_log():
    """What converse() records of one conversation."""
    return {"retries": 0, "tokens": {"prompt": 0, "completion": 0, "total": 0}, "check_failures": [],
            "finish_reasons": [], "error": None, "server_error": False}


def converse(endpoint, messages, judge, log, again="TOML document", retries=RETRIES):
    """Ask until judge(content) -> (the reply to quote back, problems, value) has no problem; returns the value, or
    None when the retries are used up or the endpoint failed (log says which)."""
    for attempt in range(retries + 1):
        log["retries"] = attempt
        try:
            content, usage, finish = chat(endpoint, messages)
        except ModelError as error:
            log["error"], log["server_error"] = str(error), True
            return None
        for key in log["tokens"]:
            count = usage.get(f"{key}_tokens")
            log["tokens"][key] += count if isinstance(count, int) else 0
        log["finish_reasons"].append(finish)
        reply, problems, value = judge(content)
        log["check_failures"].append(problems)
        if not problems:
            return value
        messages = [*messages, {"role": "assistant", "content": reply},
                    {"role": "user", "content": "The checks refused this answer:\n- " + "\n- ".join(problems[:40])
                     + f"\nAnswer with the whole corrected {again} and nothing else."}]
    return None


# -- the command line ------------------------------------------------------------------------------------------------

def add_arguments(parser):
    parser.add_argument("--base-url", required=True, help="an OpenAI-compatible endpoint, up to and including /v1")
    parser.add_argument("--model", required=True, help="the model's id; it becomes the author of what it writes")
    parser.add_argument("--token-env", help="the environment variable that holds a bearer token for the endpoint")
    parser.add_argument("--timeout", type=float, default=600, help="seconds for one answer (default 600)")
    parser.add_argument("--reasoning-effort", choices=("low", "high", "xhigh"), help="how long a thinking model may reason")
    parser.add_argument("--max-tokens", type=int, help="the answer's token limit, when the server's own is too low")


def _model_name(name, option):
    if not 0 < len(name) <= 100 or not name.isprintable():
        raise ValueError(f"{option} must be a printable name of at most 100 characters")
    return name


def _token(variable):
    """The token, or None when none is asked for. No message names the variable: a token given in its place would be
    printed."""
    if variable is None:
        return None
    value = os.environ.get(variable, "").strip()
    if not value:
        raise ValueError("the environment variable --token-env names is not set")
    if not re.fullmatch(r"[\x21-\x7e]+", value):
        raise ValueError("the environment variable --token-env names does not hold a token")
    return value


def endpoint(args, model=None, option="--model"):
    """The Endpoint the arguments of add_arguments() say; model: another than --model."""
    if urllib.parse.urlsplit(args.base_url).scheme not in ("http", "https"):
        raise ValueError("--base-url must be an http or https address")
    return Endpoint(args.base_url, _model_name(args.model if model is None else model, option), args.timeout,
                    args.max_tokens, _token(args.token_env), args.reasoning_effort)
