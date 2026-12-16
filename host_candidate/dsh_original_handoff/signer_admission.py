"""Offline policy predicate for the original v139 signer proposal.

No CLI, HTTP, environment access, key handling, or signing. Only pass snapshots
created by the reviewed launcher from authenticated GitHub API responses.
"""
import re

REPO_ID = 1437863462
OWNER_ID = 250471453
ENVIRONMENT = "dsh-browser-release"
APK_SIZE = 245_048_498
BUILDER_SHA = "ffd7a138621c64fea16189b9ef4c4d39f3b11444"
BUILDER_TREE = "0c2df14518d2fa7b91295e118967ebf044f388d9"
UNSIGNED_SHA = "68eb54c2d9bb9d00d6a7f415170f95c376687829c94bc7fb867247bb28ed3072"
CERT_SHA = "90072b7de43e96999be92d99869ce5e5b7639b5f2449417b99a1790831b60ff8"
SHA40 = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


class Denied(ValueError):
    pass


def need(condition, label):
    if not condition:
        raise Denied(label)


def good_id(value):
    return type(value) is int and value > 0


def check_run(run, pin, *, stage, expected_status, expected_conclusion):
    # Actor and repository comparisons use GitHub numeric IDs, not labels.
    need(type(run.get("run_attempt")) is int and run["run_attempt"] == 1
         and run.get("repository_id") == REPO_ID and run.get("head_repository_id") == REPO_ID
         and run.get("actor_id") == OWNER_ID and run.get("triggering_actor_id") == OWNER_ID
         and run.get("event") == "workflow_dispatch" and run.get("head_branch") == "main"
         and run.get("workflow_id") == pin["workflow_id"] and run.get("head_sha") == pin["sha"]
         and run.get("status") == expected_status and run.get("conclusion") == expected_conclusion,
         stage + "_RUN")
    if "run_id" in pin:
        need(run.get("id") == pin["run_id"], stage + "_RUN_ID")


def evaluate(pins, readback):
    """Return None on admissible evidence, otherwise raise Denied.

    Pins must come from the reviewed protected-main workflow, not a dispatch
    input, candidate repository, APK, artifact receipt or cache.
    """
    try:
        build, verify, sign = (pins[k] for k in ("build", "verify", "sign"))
        reviewer = pins["reviewer_id"]
        artifact = pins["build_artifact"]
        need(good_id(reviewer) and reviewer != OWNER_ID
             and all(good_id(p.get("workflow_id")) and SHA40.fullmatch(p.get("sha", ""))
                     for p in (build, verify, sign))
             and good_id(build.get("run_id")) and good_id(verify.get("run_id"))
             and len({p["workflow_id"] for p in (build, verify, sign)}) == 3
             and build["run_id"] != verify["run_id"]
             and good_id(artifact.get("id")) and DIGEST.fullmatch(artifact.get("digest", "")),
             "PINS_INCOMPLETE")

        sign_run = readback["sign"]
        check_run(sign_run, sign, stage="SIGN", expected_status="in_progress",
                  expected_conclusion=None)
        need(good_id(sign_run.get("id")) and sign_run["id"] == readback["runner_run_id"]
             and readback["runner_workflow_sha"] == sign["sha"]
             and readback["runner_ref"] == "refs/heads/main", "SIGN_CONTEXT")
        main, env = readback["main"], readback["environment"]
        need(main.get("protected") is True and main.get("commit", {}).get("sha") == sign["sha"],
             "PROTECTED_MAIN")
        need(env.get("name") == ENVIRONMENT and good_id(env.get("id"))
             and env.get("can_admins_bypass") is False
             and env.get("deployment_branch_policy") ==
                 {"protected_branches": False, "custom_branch_policies": True}, "ENVIRONMENT_POLICY")
        rules = [r for r in env["protection_rules"] if r.get("type") == "required_reviewers"]
        need(len(rules) == 1 and rules[0].get("prevent_self_review") is True
             and [(r.get("type"), r.get("reviewer", {}).get("id")) for r in rules[0]["reviewers"]]
                 == [("User", reviewer)], "REVIEWER_POLICY")
        branches = readback["deployment_branches"]
        need(type(branches.get("total_count")) is int and branches["total_count"] == 1
             and [(r.get("type"), r.get("name")) for r in branches["branch_policies"]]
                 == [("branch", "main")], "MAIN_ONLY")
        approvals = [
            (row.get("state"), row.get("user", {}).get("id"))
            for row in readback["approvals"]
            if any(e.get("id") == env["id"] and e.get("name") == ENVIRONMENT
                   for e in row.get("environments", []))
        ]
        need(approvals == [("approved", reviewer)], "SIGN_APPROVAL")

        build_run, verify_run = readback["build"], readback["verify"]
        check_run(build_run, build, stage="BUILD", expected_status="completed",
                  expected_conclusion="success")
        check_run(verify_run, verify, stage="MATERIAL", expected_status="completed",
                  expected_conclusion="success")
        # Skipped verify job/step is not success. The launcher independently
        # reads jobs/steps for attempt 1 from this exact authenticated run.
        need(readback["material_check"] ==
             {"run_id": verify["run_id"], "policy": "success", "verify": "success",
              "material_verify_step": "success"}, "MATERIAL_NOT_VERIFIED")
        found = readback["artifact"]
        need(found.get("id") == artifact["id"] and found.get("digest") == artifact["digest"]
             and found.get("expired") is False
             and found.get("workflow_run", {}).get("id") == build["run_id"]
             and found["workflow_run"].get("repository_id") == REPO_ID
             and found["workflow_run"].get("head_sha") == build["sha"]
             and readback["download_digest"] == artifact["digest"], "ARTIFACT_ORIGIN")
        need(readback["unsigned"] ==
             {"source_sha": BUILDER_SHA, "git_tree": BUILDER_TREE, "sha256": UNSIGNED_SHA,
              "bytes": APK_SIZE}, "UNSIGNED_INPUT")
    except (KeyError, AttributeError, TypeError):
        raise Denied("INCOMPLETE_READBACK") from None
