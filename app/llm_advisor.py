"""LLM advisor: the same contract as every advisor, egress opt-in.

Without BOTH a provider and an endpoint this class does nothing and says so.
It never constructs a prompt from the store directly; it consumes an
`advisors.Snapshot`, which is the platform's scoped, bounded read API -- so the
window honesty and the caps apply to an LLM exactly as they do to the reference
advisor.

THE API KEY IS A CREDENTIAL. It is held for the provider client below and is
never written to an insight, an advisor run's detail, a log line or the config
summary. A traceback from this module must not carry it either, which is why the
error below names the missing transport and nothing else in the configuration.

TRANSPORT: `advise_views` IS THE ONE ENTRY POINT. The intelligence cycle packs
every granted module's view into ONE request and calls `advise_views` once;
`OpenAIClient` is that request and there is no retry -- the next cycle is the
retry. `advise()` is not the path: the per-epoch advisor runner hands an advisor
a single snapshot, and a model that saw one module at a time would be N calls
and N leaks instead of one bounded pack.
"""

import http.client
import json
import re
import urllib.error
import urllib.request

import advisors
import commands as command_lib

# A RESPONSE IS MODEL-CONTROLLED INPUT. The endpoint can stream for as long as
# it likes inside the request timeout, so the read is capped rather than
# accumulated: a 1 MB reply is already far past the largest valid pack of
# twenty insights and ten proposals, and everything beyond it is bytes nobody
# will parse. Refused before `json.loads` rather than after.
MAX_RESPONSE_BYTES = 1024 * 1024


class ModelError(RuntimeError):
    """A model call failed. The message never contains the key."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A 3xx is a second request to a host nobody configured, and urllib
    replays the request headers there -- `Authorization` included. Refuse."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused",
                                     headers, fp)


# The opener is stateless and holds the single policy a client may have.
_OPENER = urllib.request.build_opener(_NoRedirect)


def _http_error(exc):
    """TURN AN HTTP STATUS INTO A MODEL ERROR, KEEPING THE PROVIDER'S REASON.

    A provider body often names the fix ("max_tokens above the model limit")
    where the bare code does not. Read a small slice of it, keep only an
    error.message string, scrub any URLs it carries and cap its length.
    """
    reason = ""
    try:
        raw = exc.read(2048)
    except Exception:                          # noqa: BLE001 - body optional
        raw = b""
    if raw:
        try:
            payload = json.loads(raw.decode())
            text = None
            if isinstance(payload, dict):
                error = payload.get("error")
                if isinstance(error, dict):
                    text = error.get("message")
        except (ValueError, AttributeError, TypeError):
            # Not the expected JSON shape: no reason, the bare code stands.
            text = None
        if isinstance(text, str) and text.strip():
            text = re.sub(r"https?://\S+", "<url>", text)
            reason = " ".join(text.split())[:200]
    if reason:
        return ModelError("the model endpoint answered HTTP %s: %s"
                          % (exc.code, reason))
    return ModelError("the model endpoint answered HTTP %s" % exc.code)


class OpenAIClient:
    """One OpenAI-compatible chat-completions request. No retry: the next
    intelligence cycle is the retry."""

    def __init__(self, endpoint, key="", model="", timeout_s=30):
        self.endpoint = str(endpoint or "").rstrip("/")
        self.key = key or ""
        self.model = model or ""
        self.timeout_s = timeout_s

    def complete(self, system, user, max_tokens=32000):
        if not self.endpoint or not self.model:
            raise ModelError(
                "the model backend needs an endpoint and a model") from None
        url = self.endpoint + "/v1/chat/completions"
        body = json.dumps({
            "model": self.model,
            "temperature": 0,
            # The answer is one small JSON object, but a REASONING model spends
            # this budget on its chain of thought before the answer. 2,000 and
            # then 8,000 both starved deepseek-v4-flash into content=null; the
            # caller supplies the configured completion budget.
            "max_tokens": int(max_tokens),
            "messages": [{"role": "system", "content": system},
                         {"role": "user", "content": user}],
        }).encode()
        headers = {"Content-Type": "application/json"}
        if self.key:
            headers["Authorization"] = "Bearer %s" % self.key
        req = urllib.request.Request(url, data=body, headers=headers,
                                     method="POST")
        try:
            with _OPENER.open(req, timeout=self.timeout_s) as resp:
                raw = resp.read(MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            raise _http_error(exc) from None
        except http.client.HTTPException:
            # Includes IncompleteRead and BadStatusLine: the peer controlled
            # the bytes, so its text must not reach a traceback.
            raise ModelError(
                "the model endpoint returned a malformed response") from None
        except OSError:
            # URLError and TimeoutError are OSErrors. urllib's text can name
            # the URL, so build a fresh message anyway: the key lives only in
            # a header, and no client stack should leak.
            raise ModelError(
                "the model endpoint timed out or was unreachable") from None
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ModelError("response too large")
        try:
            payload = json.loads(raw.decode())
            choice = payload["choices"][0]
            content = choice["message"]["content"]
            finish = choice.get("finish_reason") if isinstance(choice, dict) \
                else None
            usage = payload.get("usage")
            if not isinstance(usage, dict):
                usage = {}
        except (ValueError, KeyError, IndexError, TypeError):
            raise ModelError(
                "the model endpoint returned a malformed body") from None
        if not isinstance(content, str):
            raise ModelError(
                "the model returned no message content%s; a reasoning model "
                "may have spent its completion budget before the answer -- "
                "raise max_tokens or use a chat model"
                % ((" (finish_reason=%s)" % finish) if finish else "")) \
                from None
        return (content, usage.get("prompt_tokens"),
                usage.get("completion_tokens"))

    def probe(self):
        """ONE CHEAP COMPLETION AS A LIVENESS TEST. The reply is thrown away;
        the status is the answer. A cycle that follows a model failure uses it
        to decide in seconds whether the endpoint is still down."""
        if not self.endpoint or not self.model:
            raise ModelError(
                "the model backend needs an endpoint and a model") from None
        url = self.endpoint + "/v1/chat/completions"
        body = json.dumps({
            "model": self.model,
            "max_tokens": 16,
            "temperature": 0,
            "messages": [{"role": "user", "content": "ping"}],
        }).encode()
        headers = {"Content-Type": "application/json"}
        if self.key:
            headers["Authorization"] = "Bearer %s" % self.key
        req = urllib.request.Request(url, data=body, headers=headers,
                                     method="POST")
        try:
            # The status is the whole answer; the body is never read or parsed.
            with _OPENER.open(req, timeout=self.timeout_s) as resp:
                pass
        except urllib.error.HTTPError as exc:
            raise _http_error(exc) from None
        except http.client.HTTPException:
            raise ModelError(
                "the model endpoint returned a malformed response") from None
        except OSError:
            # URLError and TimeoutError are OSErrors; the key lives only in a
            # header, so a fresh message is built rather than urllib's text.
            raise ModelError(
                "the model endpoint timed out or was unreachable") from None
        return None


class LlmAdvisor(advisors.Advisor):
    id = "llm"
    title = "LLM diagnosis and summaries"
    # Platform-owned: the advice spans every module.
    module = "platform"
    history_days = 7

    def __init__(self, provider="", endpoint="", api_key="", model=""):
        self.provider = provider
        self.endpoint = endpoint
        self.api_key = api_key
        self.model = model

    @property
    def configured(self):
        # Both are required: a provider with no endpoint cannot be called, and
        # an endpoint with no provider names no protocol.
        return bool(self.provider and self.endpoint)

    def advise(self, ctx, snapshot):
        if not self.configured:
            return []                    # unconfigured is not an insight
        raise RuntimeError(
            "the LLM advisor runs through the intelligence cycle's single "
            "advise_views call, which packs every granted module into one "
            "request; this per-snapshot entry point has no fleet-wide pack to "
            "send")

    def advise_views(self, ctx, views, cfg):
        """The cycle's ONE model call. Returns validated insights and proposals.

        A failure RAISES `ModelError` (or lets a `ModelError` through) so the
        cycle can record an error row; an empty result here always means the
        model answered, never that it could not be asked.
        """
        if not self.configured:
            return {"insights": [], "proposals": [], "tokens_in": None,
                    "tokens_out": None, "dropped": {}, "usage": {}}
        if self.provider != "openai":
            raise ModelError(
                "provider %r is not supported; this delivery speaks the "
                "OpenAI-compatible wire format" % (self.provider,))
        import intelligence_layer
        grants = {}
        for mid, view in views.items():
            mod = getattr(view, "mod", None)
            if mod is None:
                mod = next((m for m in getattr(ctx, "modules", ())
                            if m.id == mid), None)
            supported = (tuple(mod.intelligence) if mod is not None
                         else ("observe",))
            grants[mid] = cfg.intelligence_grant(mid, supported)[0]
        system, user, usage = intelligence_layer.pack_views(
            views, grants, cfg.intelligence_model_max_tokens)  # secretscan:ignore -- identifier
        # The pack redacts where it is built; this is the second pass, on the
        # exact text that leaves the box, because that is where the promise is.
        user = intelligence_layer.redact(
            user, intelligence_layer._secret_values(cfg))
        budget_s = max(1, cfg.intelligence_budget_ms // 1000)
        client = OpenAIClient(
            self.endpoint, self.api_key, self.model, timeout_s=budget_s)
        # A REQUEST TIMEOUT IS PER SOCKET OPERATION, NOT A TOTAL DEADLINE. A
        # slow-drip endpoint can hold the call far past `timeout_s`, so the
        # cycle gets a hard wall-clock bound and then moves on. The abandoned
        # thread is the platform's documented `call_bounded` behaviour.
        limit = int(getattr(cfg, "intelligence_max_output_tokens", 32000))
        state, value = command_lib.call_bounded(
            lambda: client.complete(system, user, limit), budget_s)
        if state == "timeout":
            raise ModelError(
                "the model call exceeded its %ss budget" % budget_s) from None
        if state == "error":
            if isinstance(value, ModelError):
                raise value
            raise ModelError(
                "the model call failed (%s)" % type(value).__name__) from None
        content, tin, tout = value
        # A model may wrap the JSON in a Markdown fence even when told not to.
        # Strip exactly one leading/trailing fence; do not repair anything else,
        # so malformed content still reads as malformed.
        content = (content or "").strip()
        if content.startswith("```"):
            lines = content.splitlines()[1:]
            if lines and lines[-1].strip().startswith("```"):
                lines = lines[:-1]
            content = "\n".join(lines).strip()
        try:
            payload = json.loads(content)
        except ValueError:
            raise ModelError(
                "the model returned content that is not JSON") from None
        kept, proposals, dropped = intelligence_layer.validate_model_output(
            payload, views, grants,
            conn=intelligence_layer._conn_from_views(views))
        return {"insights": kept, "proposals": proposals,
                "tokens_in": tin, "tokens_out": tout,
                "dropped": dropped, "usage": usage}
