# Original DSH v139 handoff (review only; not a workflow)

Package `com.dsh.android`, versionCode `139`, ARM64 only. This is the unchanged
packaging track: unsigned size **245,048,498 bytes** and SHA-256
`68eb54c2d9bb9d00d6a7f415170f95c376687829c94bc7fb867247bb28ed3072`.
Do not substitute the compression experiment or DSH Next. Do not treat this
handoff as a signed APK, an authorization, or permission to release.

## Review in this order

1. Owner opens [Branches](https://github.com/u2584604327-a11y/dshe/settings/branches)
   and [Environments](https://github.com/u2584604327-a11y/dshe/settings/environments).
   Protect `main`: require reviewed PRs, disallow direct/force push and bypass.
   In `dsh-browser-release` select only the **branch** `main` (no tags), require
   a named independent user reviewer, prevent self-review and disable admin
   bypass. No independent reviewer means stop. See [GitHub's protection docs](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments).
2. Keep the existing five environment secrets. If absent, the owner adds only
   `DSH_SIGNING_P12_SHA256` from the original locally verified PKCS#12. Do not
   re-upload the key or send any value in chat. Review [verify-only #82](https://github.com/u2584604327-a11y/dshe/pull/82) separately before any merge
   or dispatch. Its policy job currently grants `contents: read` only even
   though it uses an authenticated token to get the environment and list its
   rollout branches. Add just `actions: read` to that non-secret job on review,
   as documented for [Get an environment](https://docs.github.com/en/rest/deployments/environments#get-an-environment)
   and [List deployment branch policies](https://docs.github.com/en/rest/deployments/branch-policies#list-deployment-branch-policies).
   First exercise the approved workflow's non-secret policy reads; treat access
   denied, a missing field or any unconfirmed rule as a stop, not a fallback.
   Only the separately authorized protected run with an observed independent
   approval and `MATERIAL_VERIFY_ONLY=PASS` can verify current key material.
   The policy or historical certificate alone cannot do that.
3. Future build job: ephemeral GitHub-hosted runner, no environment or signing
   secrets. Build the fixed [builder revision ffd7a138](https://github.com/u2584604327-a11y/dshe/commit/ffd7a138621c64fea16189b9ef4c4d39f3b11444)
   from its pinned v138 APK and toolchain. Verify the exact receipt and input
   bytes below. Pin real build run/attempt, artifact ID, archive transport
   digest and inner APK SHA before review. Never pass an artifact name alone.
4. Future signing job (not implemented here): owner-only protected-main
   dispatch at the reviewed workflow SHA, first attempt only, separate observed
   independent environment approval of the run, reviewed build and exact APK
   SHA. Deny if protections, run lineage, receipt or hash differ. Use a fresh
   GitHub-hosted runner. Use only approved main-resident signing/verifier code
   and pinned official tools; never check out or run candidate code in the key
   job. No cross-run caches, candidate executables or broad artifact upload.
   Material is present only in the protected signing step, any transient
   keystore is private and removed before leaving that job, and no secret or
   sensitive temporary output is included in logs or artifacts. Pass only the
   signed APK and non-sensitive receipt onward through the approved intermediate
   handoff; this job must not publish or upload the final delivery artifact.
5. Future no-secret verification: compare with the exact unsigned APK and
   run [#82's original identity gate](https://github.com/u2584604327-a11y/dshe/blob/2705c6e0b670a7e831a99bae89bf01333a73a9d1/host_candidate/dsh_original_release/verify_original_upgrade_identity.py)
   at its reviewed immutable revision. Require both results before any approved
   candidate delivery: identical member payload and compression method, exact
   original single certificate SHA-256
   `90072b7de43e96999be92d99869ce5e5b7639b5f2449417b99a1790831b60ff8`,
   package/version/ARM64, v2 and v3, and 16 KiB alignment. Require explicit
   approval for where the resulting test candidate may be stored, especially
   if the repository or artifact is public. Do not publish a release. Only
   after the same-signature vivo in-place upgrade preserves v138 data should
   anyone consider a formal release; no uninstall or data clearing.

If using GitHub-hosted jobs for the protected-to-unprotected handoff, use a
separately approved immutable Actions **intermediate** artifact (short
retention, exact signed APK + public receipt only) only if its audience is
acceptable. A separately approved restricted store is needed otherwise.
An intermediate is not a release or a download the user should install.
No uploads or transports are provided by this draft.

## Local read-only checks

From a trusted checkout of this verifier, use Linux and Python 3.11+.
Preflight the fixed builder output without verifying or reading any key:

```sh
python3 -B host_candidate/dsh_original_handoff/verify_handoff.py \
  --unsigned "$EXACT_UNSIGNED_APK" --receipt "$BUILD_SOURCE_TXT"
```

After an authorized signing run, repeat the same command with
`--signed "$SIGNED_APK" --reviewed-signed-sha256 "$SIGNER_RECEIPT_SHA256"`
to also check output payload parity. Feed the signed digest from the
authenticated signer run, not from an arbitrary download. This tool does
not establish build provenance or trust from `SOURCE.txt`; pass such an
artifact to the job only after independent approval. The tool treats
non-member ZIP metadata (including the v2/v3 block) separately; this is
why the exact certificate and alignment gate remains mandatory. This track
uses v2+v3, no legacy v1 ZIP signature sidecars.

Offline fixtures:

```sh
(cd host_candidate/dsh_original_handoff && python3 -B -m unittest -v)
```

No live workflows, merge, approvals, APK upload or signing are present here.
