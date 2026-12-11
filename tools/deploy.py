"""Deployment, flow-counter and readiness helpers shared by the runner and the gate."""
import sys
import time

from kitapi import ApiError, wait_for

GROUP = "kit-builtin"
WORKER = "built-in-worker"


def ensure_group(api):
    groups = api.get("/api/deployments/groups").get("groups", [])
    if not any((g.get("group") or g).get("name") == GROUP for g in groups):
        api.post("/api/deployments/groups", {"name": GROUP, "kind": "static", "members": [WORKER],
                                             "desired_replicas_default": 1})


def deployments_named(api, name):
    return [d for d in api.get("/api/deployments").get("deployments", []) if d.get("name") == name]


def stop(api, dep_id):
    """Stop a deployment's jobs but keep its record and job metrics."""
    api.post(f"/api/deployments/{dep_id}/reset", {"dry_run": False, "purge_job_artifacts": False})


def remove(api, dep_id):
    """Reset and delete one kit-owned deployment."""
    try:
        api.post(f"/api/deployments/{dep_id}/reset", {"dry_run": False, "purge_job_artifacts": True})
    except ApiError as exc:
        if exc.status != 404:
            raise
    try:
        api.call("DELETE", f"/api/deployments/{dep_id}")
    except ApiError as exc:
        if exc.status != 404:
            raise


def remove_named(api, name):
    for dep in deployments_named(api, name):
        remove(api, dep["id"])
    wait_for(lambda: not deployments_named(api, name), 120, what=f"removal of deployment {name}")


def _say(msg):
    print(f"[kit] {msg}", file=sys.stderr, flush=True)


def _slots(details):
    p, lim = details.get("projected") or {}, details
    return (f"{p.get('sources', '?')} of {lim.get('source_limit', '?')} source and "
            f"{p.get('destinations', '?')} of {lim.get('destination_limit', '?')} destination slots")


def create_plan_apply(api, name, workflow_ref):
    """Create + plan + apply. Returns (deployment_id, plan, apply_report).

    The licence caps active sources and destinations (Community 3/2, Community+ 7/5). If this apply would exceed
    them because another kit scenario's deployment is still holding slots, that kit deployment is removed and the
    apply retried (for up to 3 minutes while admission catches up); if it would still exceed them, this unapplied deployment is removed and the run stops with
    the slot counts. Other refusals raise ApiError unchanged so callers can read license_feature_unsupported.
    """
    dep = api.post("/api/deployments", {"name": name, "workflow_ref": workflow_ref,
                                        "target_group_name": GROUP, "desired_state": {}})

    def plan_apply():
        plan = api.post("/api/deployments/plan", {"deployment_id": dep["id"]})
        return plan, api.post("/api/deployments/apply", {"deployment_id": dep["id"], "plan_hash": plan["plan_hash"]})

    try:
        plan, report = plan_apply()
    except ApiError as exc:
        if exc.json().get("code") != "connector_scope_limit_exceeded":
            raise
        others = [d for d in api.get("/api/deployments").get("deployments", [])
                  if str(d.get("name", "")).startswith("kit-") and d.get("name") != name]
        details = exc.json().get("details") or {}
        if others:
            _say(f"{name} would use {_slots(details)}: the licence's connector ceiling. Removing the other kit "
                 f"scenario deployment(s) holding slots: {', '.join(d['name'] for d in others)}.")
            for d in others:
                remove_named(api, d["name"])
            # Admission can take a minute or more to see the freed slots after a removal: retry for up to 3 minutes.
            for attempt in range(36):
                try:
                    plan, report = plan_apply()
                    break
                except ApiError as again:
                    if again.json().get("code") != "connector_scope_limit_exceeded":
                        raise
                    details = again.json().get("details") or {}
                    time.sleep(5)
            else:
                others = []
        if not others:
            remove(api, dep["id"])
            raise SystemExit(f"[kit] {name} needs {_slots(details)}, more than this licence allows. Other Jobs or "
                             "deployments are using connector slots: stop or remove them (Workloads), then run again.")
    return dep["id"], plan, report


def wait_ready(api, dep_id, timeout=180):
    def ready():
        status = api.get(f"/api/deployments/{dep_id}/status")
        lr = status.get("listener_readiness") or {}
        return status if lr.get("status") == "satisfied" else None
    return wait_for(ready, timeout, what=f"deployment {dep_id} listener readiness")


def job_names(plan):
    return [j["target_job_name"] for j in plan.get("jobs", [])]


def flow_counts(api, jobs, since):
    """Per-job boundary totals from Product metrics: first-step input and terminal-step output events."""
    rows = api.post("/api/workers/metrics", {"jobs": jobs, "not_complete": True, "split_by_steps": True,
                                             "start_time": int(since) - 120, "end_time": int(time.time()) + 120}) or []
    out = {j: {"input_events": 0, "output_events": 0, "errors": 0} for j in jobs}
    for row in rows:
        job = row.get("job")
        if job not in out:
            continue
        if row.get("kind") == "Input":
            out[job]["input_events"] += row.get("events_in") or 0
        elif row.get("kind") == "Output":
            out[job]["output_events"] += row.get("events_out") or 0
    for status in api.get("/api/jobs/status") or []:
        if status.get("job_name") in out:
            out[status["job_name"]]["errors"] += status.get("errors") or 0
            out[status["job_name"]]["status"] = status.get("status")
    return out


def by_step(counts, step):
    """Counts for the job(s) whose name starts with '<step>-'."""
    jobs = {k: v for k, v in counts.items() if k.startswith(step + "-")}
    return {"input_events": sum(v["input_events"] for v in jobs.values()),
            "output_events": sum(v["output_events"] for v in jobs.values()),
            "errors": sum(v["errors"] for v in jobs.values()), "jobs": sorted(jobs)}
