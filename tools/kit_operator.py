"""./kit operator: bind LyftData Operator (the embedded AI) to a provider key you supply.

The key lives in secrets/operator.env (0600; secrets/ is gitignored), never in .env:

    OPENAI_API_KEY=...
    # optional
    OPERATOR_MODEL=gpt-6.1-sol
    OPERATOR_REASONING=low

`setup` sends the key only to the Server (a provider account in its Credential Manager), checks the model is
selectable, saves the Operator configuration at the expected revision and verifies the provider connection until
it is ready. It is idempotent. `./kit up` runs it when secrets/operator.env exists. The in-product first-use consent
is not given here: the first person to ask Operator a question confirms it in the UI.
`rotate` does the same even when Operator is already ready (after you change the key). `status` prints the phase
and model. `off` switches the runtime off and keeps the account. Provider errors report the HTTP status only.
"""
import copy
import json
import pathlib
import time
import urllib.parse

from kitapi import Api, ApiError

ENV = pathlib.Path("/kit/secrets/operator.env")
PROFILE = "kit_operator"
LABEL = "Demo kit Operator"
PROVIDER_KEYS = {"openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY"}
DEFAULT_MODEL = {"openai": "gpt-6.1-sol", "anthropic": None}


def read_env(path=None):
    path = path or ENV
    if not path.exists():
        return None
    out = {}
    for line in path.read_text().splitlines():
        line = line.strip().removeprefix("export ")
        if line and not line.startswith("#") and "=" in line:
            k, _, v = line.partition("=")
            out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def choose(env):
    """(provider_id, key, model, reasoning) from the env file; OpenAI first."""
    for provider, name in PROVIDER_KEYS.items():
        if env.get(name):
            model = env.get("OPERATOR_MODEL") or DEFAULT_MODEL[provider]
            if not model:
                raise SystemExit(f"[kit] {name} is set: also set OPERATOR_MODEL in secrets/operator.env")
            return provider, env[name], model, env.get("OPERATOR_REASONING") or "low"
    raise SystemExit("[kit] secrets/operator.env has no OPENAI_API_KEY (or ANTHROPIC_API_KEY)")


def state(api):
    """Phase, readiness and the bound model, or None for the model when Operator is not bound."""
    conf = api.get("/api/embedded-ai/configuration")
    status = api.get("/api/embedded-ai/status")
    c = conf["configuration"]
    bound = (c.get("assistant_bindings") or {}).get("default")
    prof = (c.get("provider_profiles") or {}).get(bound) or {}
    observed = status.get("observed") or {}
    return {"runtime_enabled": c.get("runtime_enabled"), "phase": observed.get("phase"),
            "ready": (observed.get("readiness") or {}).get("ready"),
            "reasons": (observed.get("readiness") or {}).get("reason_codes"),
            "provider": prof.get("provider_id"), "model": prof.get("model_id"),
            "reasoning": prof.get("reasoning_effort"), "profile": bound, "revision": conf.get("revision")}


def _quiet(step, fn):
    """Run one provider call; on failure report the step and HTTP status only, never the response body."""
    try:
        return fn()
    except ApiError as exc:
        raise SystemExit(f"[kit] Operator {step} failed (HTTP {exc.status}); configuration unchanged") from None


def configure(api, provider, key, model, reasoning):
    catalog = api.get("/api/embedded-ai/configuration")["provider_catalog"]
    entries = [e for e in catalog if e["provider_id"] == provider]
    if not entries:
        raise SystemExit(f"[kit] this Server's Operator catalog has no {provider} profile")
    entry = entries[0]
    query = urllib.parse.urlencode({"tenant_id": "default", "profile_id": entry["profile_id"]})
    accounts = [a for a in api.get("/api/embedded-ai/provider-accounts?" + query)["accounts"]
                if a.get("label") == LABEL]
    # With an existing account, setup re-activates that credential with the key in the file, so a fixed or
    # rotated key takes effect instead of the first one staying stored.
    account = _quiet("provider account setup", lambda: api.post("/api/embedded-ai/provider-accounts/setup", {
        "schema_version": 1, "tenant_id": "default", "profile_id": entry["profile_id"], "label": LABEL,
        "method": "api_key", "credential_id": accounts[0]["credential_id"] if accounts else None,
        "api_key": key})["account"])
    credential = account["credential_id"]
    models = _quiet("model probe", lambda: api.post("/api/embedded-ai/provider-models/probe", {
        "schema_version": 1, "tenant_id": "default", "provider_id": provider, "credential_id": credential}))
    if not any(m["model_id"] == model and m.get("selectable") for m in models.get("models", [])):
        raise SystemExit(f"[kit] model {model} is not selectable with this key; configuration unchanged")
    # Read the configuration again right before saving: the account setup and the probe can move the revision.
    response = api.get("/api/embedded-ai/configuration")
    draft = copy.deepcopy(response["configuration"])
    draft.pop("provider_registry", None)
    for profile in draft["provider_profiles"].values():
        profile.pop("credential_health", None)
        profile.pop("ready", None)
    draft["provider_profiles"][PROFILE] = {
        "tenant_id": "default", "provider_id": provider, "credential_id": credential,
        "credential_audience": entry["credential_audience"], "model_id": model, "reasoning_effort": reasoning,
        "service_tier": None, "allowed_egress_hosts": entry["allowed_egress_hosts"]}
    draft["assistant_bindings"]["default"] = PROFILE
    host = draft["host_settings"]
    for field, values in [("provider_profile_ids", [PROFILE]), ("product_feature_ids", ["embedded-agenta"]),
                          ("allowed_egress_hosts", entry["allowed_egress_hosts"]),
                          ("credential_audiences", [entry["credential_audience"]])]:
        host[field] = sorted(set(host.get(field) or []) | set(values))
    draft["runtime_enabled"] = True
    _quiet("configuration save", lambda: api.call("PUT", "/api/embedded-ai/configuration", {
        "schema_version": 1, "expected_revision": response["revision"], "configuration": draft}))
    return credential


def verify(api, attempts=12, pause=5):
    """Right after a save the reconcile is still moving; verify answers 400 until it settles."""
    last = None
    for _ in range(attempts):
        conf = api.get("/api/embedded-ai/configuration")
        status = api.get("/api/embedded-ai/status")
        prof = conf["configuration"]["provider_profiles"][PROFILE]
        try:
            last = api.post("/api/embedded-ai/provider-connection/verify", {
                "schema_version": 1, "tenant_id": "default", "provider_profile_id": PROFILE,
                "credential_id": prof["credential_id"], "expected_revision": conf["revision"],
                "expected_transition_generation": status["observed"]["transition_generation"]})
            if last.get("state") == "ready":
                return last
        except ApiError as exc:
            last = {"state": f"HTTP {exc.status}"}
        time.sleep(pause)
    return last


def cmd_setup(args):
    env = read_env()
    if env is None:
        raise SystemExit("[kit] no secrets/operator.env: put OPENAI_API_KEY=... in it (chmod 600), then re-run")
    provider, key, model, reasoning = choose(env)
    api = Api()
    now = state(api)
    if (not getattr(args, "rotate", False) and now["ready"] and now["profile"] == PROFILE
            and now["provider"] == provider and now["model"] == model and now["reasoning"] == reasoning):
        print(f"[kit] Operator already ready: {provider} {model}, reasoning {reasoning} "
              "(changed the key? ./kit operator rotate)")
        return
    configure(api, provider, key, model, reasoning)
    result = verify(api)
    now = state(api)
    if (result or {}).get("state") != "ready" or not now["ready"]:
        raise SystemExit(f"[kit] Operator saved but not ready: {(result or {}).get('state')} {now['reasons']}")
    print(f"[kit] Operator ready: {provider} {model}, reasoning {reasoning}. The first question in the UI asks "
          "for a one-time consent: confirm it yourself.")


def cmd_status(args):
    print(json.dumps(state(Api())))


def cmd_off(args):
    api = Api()
    response = api.get("/api/embedded-ai/configuration")
    draft = copy.deepcopy(response["configuration"])
    draft.pop("provider_registry", None)
    for profile in draft["provider_profiles"].values():
        profile.pop("credential_health", None)
        profile.pop("ready", None)
    draft["runtime_enabled"] = False
    api.call("PUT", "/api/embedded-ai/configuration",
             {"schema_version": 1, "expected_revision": response["revision"], "configuration": draft})
    print("[kit] Operator runtime switched off (provider account kept)")


def cmd_rotate(args):
    args.rotate = True
    cmd_setup(args)


def add_operator_commands(sub):
    p = sub.add_parser("operator", help="setup | rotate | status | off")
    p.add_argument("action", choices=["setup", "rotate", "status", "off"])
    p.set_defaults(fn=lambda a: {"setup": cmd_setup, "rotate": cmd_rotate, "status": cmd_status,
                                 "off": cmd_off}[a.action](a))
