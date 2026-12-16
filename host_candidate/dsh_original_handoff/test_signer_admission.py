"""Only synthetic public-metadata snapshots; no automation, key or APK creation."""
import unittest

import signer_admission as gate


def fixture():
    owner = gate.OWNER_ID
    repo = gate.REPO_ID
    env = gate.ENVIRONMENT
    signer_sha = "3" * 40
    digest = "sha256:" + "4" * 64
    pins = dict(
        reviewer_id=42,
        build=dict(workflow_id=100, run_id=10, sha="1" * 40),
        verify=dict(workflow_id=101, run_id=11, sha="2" * 40),
        sign=dict(workflow_id=102, sha=signer_sha),
        build_artifact=dict(id=500, digest=digest),
    )

    def run(k, **extra):
        result = dict(run_attempt=1, repository_id=repo, head_repository_id=repo,
                      actor_id=owner, triggering_actor_id=owner, event="workflow_dispatch",
                      head_branch="main", workflow_id=pins[k]["workflow_id"], head_sha=pins[k]["sha"],
                      id=pins[k].get("run_id", 12), status="completed", conclusion="success")
        result.update(extra)
        return result

    readback = dict(
        runner_run_id=12,
        runner_workflow_sha=signer_sha,
        runner_ref="refs/heads/main",
        sign=run("sign", status="in_progress", conclusion=None),
        build=run("build"), verify=run("verify"),
        main=dict(protected=True, commit=dict(sha=signer_sha)),
        environment=dict(name=env, id=200, can_admins_bypass=False,
                         deployment_branch_policy=dict(protected_branches=False, custom_branch_policies=True),
                         protection_rules=[dict(type="required_reviewers", prevent_self_review=True,
                                                reviewers=[dict(type="User", reviewer=dict(id=42))])]),
        deployment_branches=dict(total_count=1, branch_policies=[dict(type="branch", name="main")]),
        approvals=[dict(state="approved", user=dict(id=42), environments=[dict(id=200, name=env)])],
        material_check=dict(run_id=11, policy="success", verify="success", material_verify_step="success"),
        artifact=dict(id=500, digest=digest, expired=False,
                      workflow_run=dict(id=10, repository_id=repo, head_sha="1" * 40)),
        download_digest=digest,
        unsigned=dict(source_sha=gate.BUILDER_SHA, git_tree=gate.BUILDER_TREE,
                      sha256=gate.UNSIGNED_SHA, bytes=gate.APK_SIZE),
    )
    return pins, readback


def set_at(data, path, value):
    *keys, last = path
    for key in keys:
        data = data[key]
    data[last] = value


class TestAdmission(unittest.TestCase):
    def test_complete_hypothetical_readback(self):
        self.assertIsNone(gate.evaluate(*fixture()))

    def test_fail_closed_matrix(self):
        for section, path, value, expected in (
            (0, ("reviewer_id",), gate.OWNER_ID, "PINS_INCOMPLETE"),
            (0, ("build_artifact", "id"), None, "PINS_INCOMPLETE"),
            (1, ("sign", "run_attempt"), 2, "SIGN_RUN"),
            (1, ("sign", "head_repository_id"), 1, "SIGN_RUN"),
            (1, ("runner_ref",), "refs/tags/main", "SIGN_CONTEXT"),
            (1, ("main", "protected"), False, "PROTECTED_MAIN"),
            (1, ("main", "commit", "sha"), "6" * 40, "PROTECTED_MAIN"),
            (1, ("environment", "can_admins_bypass"), True, "ENVIRONMENT_POLICY"),
            (1, ("environment", "protection_rules"), [], "REVIEWER_POLICY"),
            (1, ("deployment_branches", "branch_policies", 0, "type"), "tag", "MAIN_ONLY"),
            (1, ("approvals", 0, "user", "id"), gate.OWNER_ID, "SIGN_APPROVAL"),
            (1, ("approvals", 0, "environments", 0, "id"), 201, "SIGN_APPROVAL"),
            (1, ("material_check", "material_verify_step"), "skipped", "MATERIAL_NOT_VERIFIED"),
            (1, ("build", "workflow_id"), 777, "BUILD_RUN"),
            (1, ("build", "id"), 100, "BUILD_RUN_ID"),
            (1, ("artifact", "expired"), True, "ARTIFACT_ORIGIN"),
            (1, ("artifact", "workflow_run", "id"), 1001, "ARTIFACT_ORIGIN"),
            (1, ("download_digest",), "sha256:" + "5" * 64, "ARTIFACT_ORIGIN"),
            (1, ("unsigned", "git_tree"), "8" * 40, "UNSIGNED_INPUT"),
            (1, ("unsigned", "bytes"), 182_590_000, "UNSIGNED_INPUT"),
            (1, ("unsigned", "sha256"), "9" * 64, "UNSIGNED_INPUT"),
        ):
            with self.subTest(path=path):
                values = fixture()
                set_at(values[section], path, value)
                with self.assertRaisesRegex(gate.Denied, "^" + expected + "$"):
                    gate.evaluate(*values)

    def test_missing_api_fields_denied(self):
        pins, readback = fixture()
        del readback["artifact"]
        with self.assertRaisesRegex(gate.Denied, "^INCOMPLETE_READBACK$"):
            gate.evaluate(pins, readback)


if __name__ == "__main__":
    unittest.main()
