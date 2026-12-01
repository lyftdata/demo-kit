"""Deployment, flow-counter and readiness helpers shared by the runner and the gate."""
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


def create_plan_apply(api, name, workflow_ref):
    """Create + plan + apply. Returns (deployment_id, plan, apply_report).

    Raises ApiError unchanged so callers can read license_feature_unsupported.
    """
    dep = api.post("/api/deployments", {"name": name, "workflow_ref": workflow_ref,
                                        "target_group_name": GROUP, "desired_state": {}})
    plan = api.post("/api/deployments/plan", {"deployment_id": dep["id"]})
    report = api.post("/api/deployments/apply", {"deployment_id": dep["id"], "plan_hash": plan["plan_hash"]})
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
