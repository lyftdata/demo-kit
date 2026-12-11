# gitops/: a Workflow managed as code

The `day2-gitops-quarantine` scenario keeps its Workflow here instead of publishing it from the kit's code:

| File | What it is |
|---|---|
| `lyftdata-gitops.yaml` | The GitOps manifest: provenance (`source`), scope and the files to include. `./kit gitops` adds `commit_sha` from this repository's current commit. |
| `workflows/contract-check-quarantine.workflow.yaml` | The Workflow spec: `name`, `version`, `status`, `published` and the Workflow `manifest` (imports and steps). It is JSON, which is valid YAML, so the kit's own tools can read it without a YAML library. |

LyftData does not pull from Git. The `lyftdata git-ops` CLI reads these files and asks the Server to validate, plan
or apply them:

```sh
./kit gitops validate
./kit gitops plan      # first time: one Workflow to create
./kit gitops apply
./kit gitops plan      # again: no-op
```

The Workflow imports two kit blueprints that `./kit run day2-gitops-quarantine` publishes first
(`kit-day2-file-feed@1` and `kit-contract-gate@1`), and the built-in log blueprint for both lanes.

**Edition.** Plain GitOps (validate, plan, apply, environments, drift, history, rollback) is included in Community+
and above; approval-gated promotion needs Standard or Enterprise. The 3.0.2 CLI has an edition-check bug (fixed in
3.0.3): on Community+ it answers "GitOps is not available in Community Edition". There `./kit run
day2-gitops-quarantine` says so, publishes the same spec through the Workflows API instead, and still proves the
quarantine lane; its receipt records that the GitOps beat did not run because of the CLI bug.
