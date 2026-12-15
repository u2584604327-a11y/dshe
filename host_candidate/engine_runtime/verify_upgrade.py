#!/usr/bin/env python3
"""Unsigned, original-package upgrade gate. Never signs, installs or deploys."""
import json
import re
import subprocess
import sys
import zipfile
from pathlib import Path

from verify_http_apk import DexView, index, method_references, require
from original_native_bundle import ALIAS, MEMBERS, NATIVE
import p49_original_node_stage as stage

VERSION = '    A: android:versionCode(0x0101021b)=(type 0x10)0x8a'
ADDITIONS = '''      E: service
        A: android:name(0x01010003)="com.dsh.android.engine.OriginalMainIsolatedService" (Raw: "com.dsh.android.engine.OriginalMainIsolatedService")
        A: android:exported(0x01010010)=(type 0x12)0x0
        A: android:process(0x01010011)=":main_isolated" (Raw: ":main_isolated")
        A: android:isolatedProcess(0x010103a9)=(type 0x12)0xffffffff
        A: android:directBootAware(0x01010505)=(type 0x12)0x0
      E: activity
        A: android:name(0x01010003)="com.dsh.android.engine.StandaloneSettingsActivity" (Raw: "com.dsh.android.engine.StandaloneSettingsActivity")
        A: android:exported(0x01010010)=(type 0x12)0x0
        A: android:directBootAware(0x01010505)=(type 0x12)0x0'''


def normalized(tree):
    # aapt records line number differences and raw forms of two typed build
    # fields. Do not strip resource IDs, typed values, permissions or flags.
    tree = re.sub(r' \(line=\d+\)$', '', tree, flags=re.M)
    for name, value, raw in [('Code', '0x23', '35'), ('Name', '0xf', '15')]:
        line = f'    A: platformBuildVersion{name}=(type 0x10){value}'
        tree = tree.replace(line + f' (Raw: "{raw}")\n', line + '\n')
    return tree.rstrip('\n')


def verify_manifest(old, new):
    before, after = normalized(old), normalized(new)
    require(before.count(VERSION) == 1, 'UPGRADE_BASE_VERSION')
    require('android:foregroundServiceType(0x01010599)=(type 0x11)0x40000000' in before,
            'UPGRADE_SERVICE_TYPE')
    expected = before.replace(VERSION, VERSION[:-1] + 'b') + '\n' + ADDITIONS
    require(after == expected, 'UPGRADE_MANIFEST_DRIFT')


def verify_worker(data):
    view = DexView(data)
    methods = index(view.dex)
    prefix = 'Lcom/dsh/android/engine/'
    present = set(view.dex.get_classes_names())
    for name in ('WorkspaceBuild', 'StandaloneSettingsActivity', 'NextLocalEngine',
                 'NextAccountVault', 'NextPlatformAccount', 'NextGrantEnvelope',
                 'NextWorkspaceDiagnostic', 'NextConfigDiagnostic', 'NextModelEndpoint',
                 'OriginalMainIsolatedService', 'OriginalMainOwnerHandoff', 'OriginalMainSession',
                 'OriginalAndroidWebLaunch', 'HttpProcessTransport', 'StandaloneBackupImport',
                 'OriginalAccountModelEgress', 'DurableSessionSnapshot'):
        require(prefix + name + ';' in present, 'UPGRADE_WORKER_MISSING_' + name)
    require(prefix + 'OriginalMainProbeActivity;' not in present, 'UPGRADE_TEST_ACTIVITY')
    p50 = 'Lcom/dsh/android/p50/P50OriginalNodeFixedChild;'

    def refs(owner, method):
        return method_references(view, methods, owner, method)

    def call(owner, method, target, function):
        require(any(isinstance(item, tuple) and item[:2] == (target.encode(), function.encode())
                    for item in refs(owner, method)), 'UPGRADE_CHAIN_' + method + '_' + function)

    identity = refs(p50, 'workspaceIdentityProvisioned')
    require(b'com.dsh.android' in identity and b'com.dsh.android.next' not in identity, 'UPGRADE_WORKER_FLAVOR')
    call(p50, 'workspaceIdentityProvisioned', p50, 'releaseIdentityProvisioned')
    for factory in ('originalWebMain', 'nextFreshDiagnostic'):
        call(p50, factory, p50, 'verifyReleaseArchive')
        call(p50, factory, p50, 'workspaceIdentityProvisioned')
    call(p50, 'verifyReleaseArchive', p50, 'releaseSignerMatches')
    call(prefix+'NextLocalEngine;', 'requireHost', prefix+'OriginalMainSession;', 'verifyHost')
    call(prefix+'OriginalRuntimeSource;', 'installedBase', p50, 'releaseSignerMatches')
    call(prefix+'NextPlatformAccount;', 'restore', prefix+'NextLocalEngine;', 'requireHost')
    call(prefix+'StandaloneSettingsActivity;', 'open', prefix+'NextLocalEngine;', 'requireHost')
    call(prefix+'StandaloneBackupDocument;', 'prepare', prefix+'NextLocalEngine;', 'requireHost')
    call(prefix+'OriginalMainOwnerHandoff;', 'claimOrDeny',
         'Lcom/dsh/android/p47/P47LaunchGate;', 'startOrDeny')
    strings = set(view.dex.get_strings())
    for marker in ('dsh-dsh139-platform-grant-v1', 'dsh139-platform-grant-v1',
                   'dsh_dsh139_workspace_origins',
                   '90072b7de43e96999be92d99869ce5e5b7639b5f2449417b99a1790831b60ff8'):
        require(marker in strings, 'UPGRADE_STORAGE_OR_SIGNER_DRIFT')
    require('dsh-next-platform-grant-v1' not in strings, 'UPGRADE_CROSS_FLAVOR_VAULT')
    require(b'--permission' in refs(p50, 'runFixedOriginalNode'), 'UPGRADE_WORKER_PERMISSIONS')
    print('ORIGINAL_UPGRADE_WORKER_AND_RELEASE_IDENTITY_LINKS=PASS_STATIC')


def verify_unsigned(original, apk, tools):
    require(stage.hash_file(original) == stage.ORIGINAL_APK_SHA, 'UPGRADE_BASELINE_HASH')

    def dump(path, *args):
        return subprocess.check_output([tools / 'aapt', 'dump', args[0], path, *args[1:]], text=True)

    verify_manifest(dump(original, 'xmltree', 'AndroidManifest.xml'), dump(apk, 'xmltree', 'AndroidManifest.xml'))
    badging = dump(apk, 'badging')
    require(re.findall(r"^package: name='([^']+)' versionCode='(\d+)' versionName='([^']+)'", badging, re.M)
            == [('com.dsh.android', '139', '0.4.1')], 'UPGRADE_BADGING')
    require(re.findall(r'^native-code:\s*(.+)$', badging, re.M) == ["'arm64-v8a'"], 'UPGRADE_ABI')
    print('ORIGINAL_UPGRADE_FULL_MANIFEST_AND_ARM64=PASS_STATIC')
    with zipfile.ZipFile(apk) as archive:
        lock = json.loads(archive.read(stage.LOCK_PATH))
        members = {stage.NODE: stage.NODE_SHA, ALIAS: MEMBERS[NATIVE][1],
                   **{item['alias']: item['sha256'] for item in lock['libs']}}
        names = {name for name in archive.namelist() if name.startswith('lib/')}
        require(len(members) == 12 and names == {'lib/arm64-v8a/' + n for n in members}, 'UPGRADE_NATIVE_SET')
        for name, digest in members.items():
            path = 'lib/arm64-v8a/' + name
            require(archive.getinfo(path).compress_type == zipfile.ZIP_STORED
                    and stage.hash_bytes(archive.read(path)) == digest, 'UPGRADE_NATIVE_PAYLOAD')
        verify_worker(archive.read('classes3.dex'))
    # Check the actual final APK, not only the intermediate smali or JAR.
    checker = Path(__file__).resolve().parents[1] / 'p50_original_arm64_node/verify_config_dex.py'
    subprocess.run([sys.executable, '-B', checker, original, apk, '--owner-bound', '--next-settings'], check=True)
    print('ORIGINAL_UPGRADE_UNSIGNED_ONLY=YES')
    print('ORIGINAL_UPGRADE_INSTALL_AND_USER_DATA=NOT_TESTED')
