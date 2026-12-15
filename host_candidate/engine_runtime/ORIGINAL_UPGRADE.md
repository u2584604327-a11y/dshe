# Original-package v139 | unsigned upgrade candidate

This opt-in build keeps the original package, application class, component
permissions, provider authorities, resources and second DEX. It adds only a
private settings activity and a private isolated service to the manifest.
The original EngineService specialUse bit must survive decoding by Apktool 2.7;
the final aapt tree is compared to the pinned v138 input, including that bit.

## Build from a clean checkout, without network or secrets

Use a trusted Linux x86-64 environment with Git, Bash, coreutils, unzip, Python
3.12, Temurin JDK 17, Android Platform 35 (revision 2) and Build Tools 35.0.0.
Use a venv outside the checkout with the dependencies in
`host_candidate/requirements.txt`. To compare bytes, use the same tool builds,
Python/zlib versions and dependency resolution. Provision inputs before
building and do not supply any signing credentials to this host.

- Input APK: `DSH-vc138-P0-OFFLINE-TEST-fixed-signature.apk`, from the
  [official historical GitHub release](https://github.com/u2584604327-a11y/dshe/releases/tag/dsh-baseline-v135dsh-baseline-v135).
  Require SHA-256
  `3ca56655d79afc57431636e340823e7071bc830615ca615c485b0b9a30b6e3e5`
  and original v2 certificate; the wrapper checks both.
- Apktool 2.7.0: [upstream jar](https://github.com/iBotPeaches/Apktool/releases/download/v2.7.0/apktool_2.7.0.jar),
  SHA-256 `c11b5eb518d9ac2ab18e959cbe087499079072b04d567cdcae5ceb447f9a7e7d`.
- Android SDK package archives used for the Linux build:
  `platform-35_r02.zip` SHA-256
  `0988cacad01b38a18a47bac14a0695f246bc76c1b06c0eeb8eb0dc825ab0c8e0`,
  and `build-tools_r35_linux.zip` SHA-256
  `bd3a4966912eb8b30ed0d00b0cda6b6543b949d5ffe00bea54c04c81e1561d88`.
  Obtain the packages through the official Android SDK distribution.

```sh
git checkout --detach "$REVIEWED_SHA"     # the full, independently reviewed commit
export ANDROID_HOME=/absolute/path/to/sdk
export NEXT_APKTOOL=/absolute/path/to/apktool_2.7.0.jar
# Use a trusted JDK/venv on PATH. OUT must not exist, but its private parent must.
OUT=/absolute/path/outside/checkout/v139-unsigned
bash host_candidate/engine_runtime/build_original_upgrade.sh "$REVIEWED_SHA" "$V138_APK" "$OUT"
(cd "$OUT" && sha256sum -c SHA256SUMS && cat SOURCE.txt)
```

The wrapper does not install dependencies or fetch inputs. It refuses dirty
checkouts and existing destinations. Apktool's framework starts from the
pinned jar in a fresh per-run directory rather than the user's cached
framework. The output is **not** a signing workflow, an installable app or
a release. `SOURCE.txt` binds the commit and Git tree, pinned input APK, APK
output digest, and selected toolchain inputs. It is a build receipt, not an
approval or a cryptographic attestation of who ran the build.

For independent reproduction, run the same command in a new reviewed
checkout with a second private output directory. Check both receipts and use
`cmp` on the two APKs. Do not waive a difference or approve a new digest
without diagnosing it. Only the inspected APK and separately approved
commit/digest are eligible for the signing handoff. Never use the unsigned
APK as a device upgrade.

The default and Next targets do not select this source set. The upgrade
compiles WorkspaceBuild from upgrade/, not src/. Both host and isolated
process enforce that compile-time workspace identity **and** the existing
package-specific signature and application checks. An unconfigured Next
pin remains unusable. The original worker uses the sealed model-enabled
runtime, not a copied independent APK. The enabled configuration and probe
claims require the same one-use ownership checks as the Next workspace;
there is no host ProcessBuilder fallback. The pre-existing test application
is not the upgrade target.

The settings import action opens the private workspace UI. Account login
and restore use the verified Platform identity and an upgrade-only Android
Keystore alias and authenticated record domain. Snapshot roots and origin
records also use a new namespace. No v138 credential or preferences are
automatically copied into the workspace. Only a user-selected export, explicit
preview and confirmation can populate an empty local snapshot. This is
**not evidence that pre-existing v138 sessions, settings or logged-in state
are available after an actual Android upgrade**. Keep the original install
and its data intact; do not clear or uninstall it for a test.

## Protected handoff (not executed here)

1. Keep [#80](https://github.com/u2584604327-a11y/dshe/pull/80) and the
   [material-verification proposal #82](https://github.com/u2584604327-a11y/dshe/pull/82)
   as drafts until independently reviewed and separately authorized. The repo
   owner must first protect main and configure the original signing environment
   to admit only main, with a required independent reviewer and no self-approval
   or admin bypass. Do not infer a pass from secret names, a public key or a
   historical APK. The verification workflow must actually pass before a
   signing request is considered.
2. Approve the exact reviewed commit, trusted build identity, receipt and
   unsigned bytes SHA-256 separately. The protected signing job must not run
   candidate code or consume candidate executables/dependency caches. Retain
   the original-package SHA-256 certificate pin, and keep the Next package and
   its credentials out of the job. This branch adds no workflow that can sign,
   deploy or publish.
3. An independent no-secret reviewer must check the signed APK's approved
   digest, original package and v139, exact original certificate, v2 and v3,
   16 KiB alignment, and byte-for-byte unchanged member payloads against the
   authenticated unsigned input. Do not approve a receipt that only compares
   package/version/certificate.
4. Complete a non-destructive vivo upgrade and compare the existing data
   before/after. Then verify the real-device engine, profile diagnostics,
   accounts, streaming, provider/proxy, browser and plugin paths. Never
   uninstall the original app to pass the test.

Until these gates pass, the package is blocked, not a release, regardless of
static or host-side test results.
