# TESTS FOR THE FLEET CHECK ON THE ANALYSIS ENGINE ITSELF. It runs with the
# offline harness only: build a Context by hand, plant cycle rows, and grade
# what the check says about a dying engine, a single failure and silence.
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import checks  # noqa: E402
import config as config_mod  # noqa: E402
from checks.meta import IntelligenceEngine  # noqa: E402


def test_repeated_failures_are_an_incident(results):
    ctx = checks.Context(config_mod.Config(env={}), {}, {}, modules=())
    ctx.intelligence_cycles = [
        {"status": "error", "detail": "model call failed: unreachable"},
        {"status": "error", "detail": "view build died"},
        {"status": "error", "detail": "store locked"},
    ]
    res = IntelligenceEngine().run(ctx)
    results.check("three failing cycles raise a fleet incident",
                  res.status == "fail", "expected fail, got %s" % res.status)


def test_one_failure_is_a_warning(results):
    ctx = checks.Context(config_mod.Config(env={}), {}, {}, modules=())
    ctx.intelligence_cycles = [
        {"status": "error", "detail": "model call failed: probe"},
        {"status": "ok", "detail": ""},
        {"status": "ok", "detail": ""},
    ]
    res = IntelligenceEngine().run(ctx)
    results.check("a single failing cycle only warns",
                  res.status == "warn", "expected warn, got %s" % res.status)


def test_healthy_and_unread_cycles(results):
    ctx = checks.Context(config_mod.Config(env={}), {}, {}, modules=())
    ctx.intelligence_cycles = [{"status": "ok", "detail": ""}]
    res = IntelligenceEngine().run(ctx)
    results.check("a healthy latest cycle stays green",
                  res.status == "ok", "expected ok, got %s" % res.status)
    ctx = checks.Context(config_mod.Config(env={}), {}, {}, modules=())
    ctx.intelligence_cycles = None
    res = IntelligenceEngine().run(ctx)
    results.check("unread cycles are unknown, never green",
                  res.status == "unknown",
                  "expected unknown, got %s" % res.status)


TESTS = (
    test_repeated_failures_are_an_incident,
    test_one_failure_is_a_warning,
    test_healthy_and_unread_cycles,
)


def test_http_error_keeps_the_providers_reason(results):
    import io
    import urllib.error
    import llm_advisor
    body = (b'{"error":{"message":"Key limit exceeded (monthly limit). '
            b'Manage it using https://openrouter.ai/keys/abc123 now"}}')
    exc = urllib.error.HTTPError("u", 403, "Forbidden", {}, io.BytesIO(body))
    msg = str(llm_advisor._http_error(exc))
    results.check("a 403 carries the provider's reason, with its URL scrubbed",
                  "Key limit exceeded" in msg and "abc123" not in msg
                  and msg.startswith("the model endpoint answered HTTP 403: "),
                  "got %r" % msg)
    bare = urllib.error.HTTPError("u", 500, "x", {}, io.BytesIO(b"not json"))
    results.check("an unparseable body keeps the bare status",
                  str(llm_advisor._http_error(bare))
                  == "the model endpoint answered HTTP 500", "")


TESTS = TESTS + (test_http_error_keeps_the_providers_reason,)
