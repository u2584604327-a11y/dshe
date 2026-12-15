#!/usr/bin/env python3
"""Original v138 web renderer: scoped home/profile diagnostics, host only.

Supplies synthetic patches to the pinned original v138 resources. Reads no
profile or account from a real device, makes no upstream calls and never
exposes rendered YAML. This is not production Android launch evidence.
"""
import argparse
import pathlib
import re
import shutil
import struct
import subprocess
import tempfile

from assemble_standalone import active_config_bootstrap
from verify_original_http import ROOT, reference

CORE = ROOT.parent / "p50_original_arm64_node" / "original_modules.mjs"
WEB = b'{"private":true,"dependencies":{},"dsh":{"profile":{"bundles":["@deepseek-ai/dsh-base","@deepseek-ai/dsh-web-app"]}}}'

def require(ok, label):
    if not ok:
        raise RuntimeError(label)

def overlay(plugin, marker):
    return (f"- insert:\n    - id: {plugin}\n      name: 'control'\n"
            f"      config:\n        marker: {marker}\n").encode("utf-8")

def measure(node, bootstrap, resources, work, profile=None, home=None):
    with tempfile.TemporaryFile(dir=work) as wire:
        wire.write(b"DSHACT01")
        for item in (WEB, profile, home):
            wire.write(struct.pack(">i", -1 if item is None else len(item)))
            if item is not None:
                wire.write(item)
        resources.seek(0)
        shutil.copyfileobj(resources, wire, 1024 * 1024)
        wire.seek(0)
        result = subprocess.run(
            [node, "--openssl-config=/dev/null", "--no-warnings", "--permission",
             "--input-type=module", "--eval", bootstrap],
            stdin=wire, capture_output=True,
            env={"HOME": "/dsh-home", "DSH_HOME": "/dsh-home", "DSH_ORIGINAL_CONFIG_MODE": "active-config"},
            cwd=work, timeout=30,
        )
    require(result.returncode == 0 and not result.stderr, "ACTIVE_CONFIG_ORIGINAL_RENDER")
    match = re.fullmatch(rb"NEXT_ACTIVE_CONFIG ([1-9]\d*) ([1-9]\d*)\n", result.stdout)
    require(match is not None, "ACTIVE_CONFIG_REDACTED_STDOUT_ONLY")
    return tuple(map(int, match.groups()))

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("original_apk", type=pathlib.Path)
    p.add_argument("--node", required=True)
    p.add_argument("--scratch", type=pathlib.Path)
    args = p.parse_args()
    node = str(pathlib.Path(args.node).resolve(strict=True))
    require(subprocess.check_output([node, "--version"], text=True).strip() == "v26.4.0", "ORIGINAL_NODE_VERSION")
    bootstrap = active_config_bootstrap(CORE.read_bytes()).decode("utf-8")
    # These deliberately dissimilar synthetic lengths distinguish the two inputs.
    home_short = overlay("dsh-test-synthetic-home", "synthetic-home-count")
    home_long = overlay("dsh-test-synthetic-home", "synthetic-home-count" + "H" * 19)
    profile_short = overlay("dsh-test-synthetic-profile", "synthetic-profile-count")
    profile_long = overlay("dsh-test-synthetic-profile", "synthetic-profile-count" + "P" * 29)
    with tempfile.TemporaryDirectory(prefix="dsh-v138-profile-scope-", dir=args.scratch) as temp:
        work = pathlib.Path(temp)
        with tempfile.TemporaryFile(dir=work) as resources:
            reference(args.original_apk.resolve(strict=True), work / "resources", resources)
            # The original config entry uses the same sealed tree with v1
            # framing and EOF after the terminator, not the HTTP v2 prefix.
            resources.seek(0)
            require(resources.read(8) == b"DSHMOD02", "ORIGINAL_HTTP_RESOURCE_PREFIX")
            resources.seek(0)
            resources.write(b"DSHMOD01")
            resources.flush()
            baseline = measure(node, bootstrap, resources, work, profile_short, home_short)
            changed_home = measure(node, bootstrap, resources, work, profile_short, home_long)
            changed_profile = measure(node, bootstrap, resources, work, profile_long, home_short)
            repeated = measure(node, bootstrap, resources, work, profile_short, home_short)
    require(repeated == baseline, "ACTIVE_CONFIG_HOST_REPEAT")
    require(changed_home == (baseline[0]+19, baseline[1]), "ACTIVE_CONFIG_HOME_PATCH_SCOPE")
    require(changed_profile == (baseline[0]+29, baseline[1]), "ACTIVE_CONFIG_PROFILE_PATCH_SCOPE")
    print("ORIGINAL_V138_HOME_AND_WEB_PROFILE_DIAGNOSTIC_COUNTS_AND_REDACTION=PASS_HOST runs=4")
    print("ORIGINAL_V139_ANDROID_ACTIVE_CONFIG_UI_AND_OWNER=NOT_ATTESTED")

if __name__ == "__main__":
    main()
