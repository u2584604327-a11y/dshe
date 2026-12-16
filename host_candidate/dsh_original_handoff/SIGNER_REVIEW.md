# Original v139 isolated signer: review contract, not an active workflow

**Disabled.** This branch adds no Actions workflow and handles no signing key.
It neither replaces #82 nor implements the approved-data transport. Do not
activate it with missing protections, unknown pins, or a self-reviewed run.
No inputs refer to DSH Next or the compressed experimental APK.

## 1. Immutable review pins

| Input | Required value |
| --- | --- |
| Repository | `u2584604327-a11y/dshe` (numeric ID `1437863462`) |
| Package/version | `com.dsh.android` / 139 / 0.4.1 / `arm64-v8a` only |
| Builder source | `ffd7a138621c64fea16189b9ef4c4d39f3b11444` |
| Builder source tree | `0c2df14518d2fa7b91295e118967ebf044f388d9` |
| Trusted original input | v138 APK SHA-256 `3ca56655d79afc57431636e340823e7071bc830615ca615c485b0b9a30b6e3e5` |
| Exact unsigned input | 245,048,498 bytes, SHA-256 `68eb54c2d9bb9d00d6a7f415170f95c376687829c94bc7fb867247bb28ed3072` |
| Original sole certificate | SHA-256 `90072b7de43e96999be92d99869ce5e5b7639b5f2449417b99a1790831b60ff8` |
| Authorized environment | `dsh-browser-release`, branch `main` only, no admin bypass or self-review, one named independent reviewer |
| Workflow instances | Reviewed build, material-check and signer workflow IDs and launcher commits, exact prior build/material run IDs (attempt 1); approved immutable build artifact ID and GitHub ZIP digest |

The final row and actual reviewer ID are **not provided here**. Supply them
by independent review of a future protected-main configuration, never from a
dispatch form, working tree, artifact name or environment secret. Bind the
signer launcher SHA to its actual protected HEAD at dispatch; a commit SHA
cannot be hardcoded inside its own commit. Put reviewed non-secret run and
artifact pins in the reviewed signer configuration. Keep the authentic review
evidence separate from public artifacts and any user-supplied build receipt.

## 2. Pre-key admission and data isolation

1. Provision a fresh GitHub-hosted runner. Pin official Android Build Tools
   35.0.0, including the launcher/JARs and JDK, before any key step. Start with
   no workflow permissions by default. The secret-free admission job needs
   `contents: read` and `actions: read` only. Accept dispatch only by the
   repository owner on protected main, first attempt, exact reviewed workflow
   SHA; validate the protected main tip and environment via the API. Check the
   real review rules (not just the `protected` boolean), restrict direct and
   force push and bypass, and require independent review of signer changes.
2. The blank-secret builder independently compiles the immutable source above.
   Obtain the artifact by its reviewed numeric ID; use the official artifact
   metadata and compare downloaded ZIP SHA-256 to the pinned digest. Validate
   unexpired artifact, repo, workflow ID, repository and head SHA of its
   exact successful attempt-1 run. Read the expected artifact members by
   fixed name into exclusive files in private scratch; reject duplicates,
   unexpected files, links and oversize data. Never blindly extract paths.
   Never execute candidate APKs or builder files. Before admission, check the
   inner APK with `verify_handoff.py` and read provenance as data, never `source`
   it. Pass only that APK and its public receipt onward.
3. Prior material verification must be the approved #82 workflow on main at
   the reviewed launcher commit, successful attempt 1 with its `policy` job,
   `verify` job and actual **Verify key material in memory, without signing or
   uploading** step all successful (a skipped job does not pass). The
   `p82-policy-actions-read.patch` enables API reads in its secret-free policy
   job only after review. Wrap #82 receipt status in the authenticated run
   evidence; never trust a caller-supplied log or an artifact claiming PASS.
4. Before the key step in the **same** sign run, query environment rules,
   allowed branches, main tip, and `/actions/runs/{run_id}/approvals` again.
   Obtain all rows, never only the first page. Require the sole approved voter
   to be the pinned independent person, bound to this environment ID and
   attempt-1 sign run (no reruns, bypass or self-approval). If the API omits a
   required field, fails, or changes before use, stop. The read-only
   `signer_admission.evaluate()` tests the relationships offline. It accepts
   only normalizations built by a reviewed launcher directly from those API
   responses. It does not read or authenticate GitHub by itself.

Trusted normalization: run `id`, `workflow_id`, `head_sha`, `head_branch`,
`event`, `run_attempt`, `status`, `conclusion`, numeric `repository.id`,
`head_repository.id`, `actor.id`, `triggering_actor.id`; branch `commit.sha`
and protection; environment and approval rows with numeric IDs; current runner
context for ref/run/workflow SHA. Read the GitHub archive digest from artifact
metadata, not from a step or ZIP sidecar, and independently hash the exact
downloaded bytes. Compute the inner digest and size after receipt checks. The
current runner starts its key step only with successful non-secret preflight
and successful protected-job gates. Do not put signing secrets in job-level
environment defaults or outputs.

## 3. Single protected key step (commands are not deployed here)

- Scoped access: only this step gets the six existing/expected environment
  variables (PKCS#12 base64, store/key passwords, alias, expected PKCS#12
  SHA-256, expected certificate SHA-256). Do not print them, write workflow
  outputs, pass them as argument literals, reuse caches, or make network calls
  in this step. No candidate file supplies settings, shell text, JVM options,
  commands or passwords. Use absolute pinned executable/input/output paths and
  an allowlisted process environment, without shell interpolation of values.
- Recheck the input hash on the exact private copy to be signed. Reuse the
  #82 material validation in the same step: bounded strict base64 decode,
  constant-time PKCS#12 hash match, one entry at the expected original alias,
  correct store/key unlock, exact pinned original leaf certificate, and
  matching RSA public/private modulus. Discard on any difference. Treat file
  metadata from the local private copy as part of the record, not the receipt.
- Build a 0700 fresh scratch on runner-private tmpfs and a 0600 exclusive
  keystore only after successful validation; fail if that protection is not
  available. Use pinned `apksigner sign` with explicit PKCS12 type, constant
  approved alias, input and an exclusive temporary output. Supply passwords
  via `env:` variables set directly in the signer subprocess rather than a
  shell expansion or password file. Enable v2 and v3, disable v1 and v4.
  Never modify the unsigned input or align after signing. No external actions,
  checkout, user-controlled tools, logging, or artifact upload with key access.
  Remove temporary material and abandon staged output in guaranteed cleanup
  on all failure paths. `/dev/shm` is for transient key data only. Do not rely
  on secret masking or cleanup alone; use a disposable non-shared runner.

## 4. No-key output verification and evidence

In a fresh secret-free job, use an approved restricted transport for the
signed intermediate, or a GitHub artifact only if the owner has explicitly
approved its audience. Compare signed and unsigned APK members with
`verify_handoff.py`, then run #82's separately trusted
`verify_original_upgrade_identity.py` on the independently computed signed
digest. Require sole pinned certificate, v2 and v3, original package/version,
ARM64 only and 16 KiB zip alignment. The reported 4 KiB page size of the vivo device is not a reason to relax the compatible APK alignment.

Persist a non-sensitive receipt linking repo ID, reviewed workflow SHA,
run IDs/attempts/approved artifact IDs, input tree and unsigned digest,
signed digest/cert/scheme/alignment/payload checks, and explicit `vivo: pending`.
Read the uploaded result back by immutable ID, pin and check the transport
digest, then recompute the signed APK SHA and independent identity from its
bytes before delivery. No GitHub Release, tag, or deployment. A signed
candidate is not a release and does not establish data retention until a real
vivo same-signature in-place update is completed without uninstall/clear.

Pinned references: [Android apksigner](https://developer.android.com/tools/apksigner)
and [GitHub Actions artifacts REST](https://docs.github.com/en/rest/actions/artifacts).
