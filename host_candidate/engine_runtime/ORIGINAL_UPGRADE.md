# Original-package v139 | unsigned upgrade candidate

This opt-in build keeps the original package, application class, component
permissions, provider authorities, resources and second DEX. It adds only a
private settings activity and a private isolated service to the manifest.
The original EngineService specialUse bit must survive decoding by Apktool 2.7;
the final aapt tree is compared to the pinned v138 input, including that bit.

Use a clean, independently reviewed checkout. The command is **not a signing
workflow**. It does not use release credentials, publish or install anything.
Use the pinned Python dependencies in host_candidate/requirements.txt,
Python 3.12, JDK 17 and Android SDK 35 (build-tools 35.0.0). Optionally point
NEXT_APKTOOL at the pinned Apktool 2.7.0 jar for a fully offline build.

```sh
bash host_candidate/engine_runtime/build_original_upgrade.sh \
  "$REVIEWED_SHA" "$V138_APK" "$NEW_DIR_OUTSIDE_CHECKOUT"
```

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

Before any delivery: real protected material verification, reviewed source
and payload approval, original signature and post-sign verification, then a
non-destructive device upgrade and preservation test are still required.
Also require the real-device engine, profile diagnostics, accounts, streaming,
provider/proxy, browser and plugin checks. This candidate is blocked, not a
release, regardless of static or host-side test results.
