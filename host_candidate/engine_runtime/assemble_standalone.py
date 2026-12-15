#!/usr/bin/env python3
"""Assemble the unsigned Next source candidate using the staged strict DEX.

This local/CI command has no signing or release capability.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import shutil
import tarfile
import tempfile
import zipfile

from build_original_main_bootstrap import build
from prepare_native_http import embed as embed_native

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import p49_original_node_stage as node_stage

ORIGINAL_CERTIFICATE = '90072b7de43e96999be92d99869ce5e5b7639b5f2449417b99a1790831b60ff8'
SUPERVISOR = (Path(__file__).resolve().parents[1] /
              'p50_original_arm64_node/android/com/dsh/android/p50/P50OriginalNodeFixedChild.java')


def release_certificate():
    pins = re.findall(r'^\s*private static final String STANDALONE_CERTIFICATE="([a-f0-9]{64})";$',
                      SUPERVISOR.read_text(), re.MULTILINE)
    if len(pins) != 1 or pins[0] == ORIGINAL_CERTIFICATE or pins[0] == '0' * 64:
        raise ValueError('NEXT_RELEASE_CERTIFICATE_PIN_REQUIRED')
    return pins[0]

def verify_payload(original, candidate, replacements):
    with zipfile.ZipFile(original) as base, zipfile.ZipFile(candidate) as output:
        names = output.namelist()
        if len(names) != len(set(names)):
            raise ValueError('STANDALONE_DUPLICATE_APK_ENTRY')
        for entry in base.infolist():
            name = entry.filename
            if name not in replacements and not signature_entry(name) and base.read(entry) != output.read(name):
                raise ValueError('STANDALONE_ORIGINAL_ASSET_DRIFT')
        if any(signature_entry(name) for name in names):
            raise ValueError('STANDALONE_REUSED_SIGNATURE')


def signature_entry(name):
    return re.fullmatch(r'META-INF/(MANIFEST\.MF|[^/]+\.(SF|RSA|DSA|EC))', name, re.IGNORECASE) is not None


def verify_signed(unsigned, signed, build_tools, expected):
    # The release owner supplies the public fingerprint from their protected
    # signing configuration. This verifier never accepts signing material.
    if not re.fullmatch(r'[a-f0-9]{64}', expected) or expected == ORIGINAL_CERTIFICATE:
        raise ValueError('STANDALONE_INDEPENDENT_CERTIFICATE_REQUIRED')
    signatures = subprocess.check_output([build_tools / 'apksigner', 'verify', '--verbose', '--print-certs', signed], text=True)
    signers = re.findall(r'^Signer #\d+ certificate SHA-256 digest: ([a-f0-9]{64})$', signatures, re.MULTILINE)
    if signers != [expected] or not all(re.search(rf'^Verified using v{scheme} scheme .*: true$', signatures,
                                                re.MULTILINE) for scheme in (2, 3)):
        raise ValueError('STANDALONE_CERTIFICATE_OR_SIGNATURE_SCHEME')
    with zipfile.ZipFile(unsigned) as source, zipfile.ZipFile(signed) as result:
        before = {entry for entry in source.namelist() if not signature_entry(entry)}
        after = {entry for entry in result.namelist() if not signature_entry(entry)}
        if len(set(result.namelist())) != len(result.namelist()) or before != after or any(
                source.read(name) != result.read(name) for name in before):
            raise ValueError('STANDALONE_SIGNED_PAYLOAD_CHANGED')
    subprocess.run([build_tools / 'zipalign', '-c', '-P', '16', '4', signed], check=True)
    require_package(signed, build_tools)
    print('STANDALONE_V139_SIGNED_PAYLOAD_AND_CERTIFICATE=VERIFIED')
    print('STANDALONE_V139_SIGNED_APK_SHA256=' + node_stage.hash_file(signed))


def require_package(path, build_tools):
    badging = subprocess.check_output([build_tools / 'aapt', 'dump', 'badging', path], text=True)
    if (not re.search(r"^package: name='com\.dsh\.android\.next' versionCode='139' versionName='0\.4\.1'", badging,
                      re.MULTILINE)
            or not re.search(r"^native-code:\s+'arm64-v8a'\s*$", badging, re.MULTILINE)):
        raise ValueError('STANDALONE_APK_IDENTITY')


def canonical_zip(source, output):
    # An unsigned APK is a ZIP. Preserve Android's stored/deflated decisions
    # while discarding workstation timestamps, permissions and old padding.
    with zipfile.ZipFile(source) as src, zipfile.ZipFile(output, 'x') as dst:
        for member in sorted(src.infolist(), key=lambda item: item.filename):
            entry = zipfile.ZipInfo(member.filename, (1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = (0o40755 if member.is_dir() else 0o100644) << 16
            entry.compress_type = member.compress_type
            with src.open(member) as reader, dst.open(entry, 'w') as writer:
                shutil.copyfileobj(reader, writer, 1024 * 1024)


def original_entry(base):
    with base.open('assets/engine.bin') as compressed, tarfile.open(fileobj=compressed, mode='r|gz') as archive:
        for member in archive:
            if member.name == 'node_modules/@deepseek-ai/dsh/lib/bin.js':
                if member.isfile() and member.size == 11772:
                    content = archive.extractfile(member).read()
                    if hashlib.sha256(content).hexdigest() == '80112efe368efb1a39720c7ada0af00442e5131fb2744edaaff8a3e8bb499e6f':
                        return content
                break
    raise ValueError('STANDALONE_ORIGINAL_ENTRY')


def active_config_bootstrap(original):
    source = original.decode()
    additions = (Path(__file__).parent / 'active_config.mjs').read_text()
    changes = {
        'async function run() {\n  receiveModules();': additions + '\nasync function run() {\n  receiveActiveProfile();\n  receiveModules();',
        "if (mode !== 'default' && mode !== 'fresh-config')": "if (mode !== 'active-config')",
        '  await entry.runCli();': '  await reportActiveConfig(entry.runCli);',
        # Failure details from arbitrary config must not reach either pipe.
        "process.stderr.write('DSH_ORIGINAL_CONFIG_ERROR=' + code + '\\n');": "process.stderr.write('NEXT_ACTIVE_CONFIG_DENIED\\n');",
    }
    for before, after in changes.items():
        if source.count(before) != 1:
            raise ValueError('NEXT_ACTIVE_CONFIG_SOURCE_DRIFT')
        source = source.replace(before, after)
    return source.encode()


def assemble(original, staged, output, build_tools, *, upgrade=False):
    # Never feed this opt-in target to Next's signing or certificate checks.
    prefix = 'ORIGINAL_UPGRADE' if upgrade else 'STANDALONE'
    if node_stage.hash_file(original) != node_stage.ORIGINAL_APK_SHA:
        raise ValueError('STANDALONE_V138_SOURCE_HASH')
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    worker = staged / ('upgrade-worker' if upgrade else 'standalone-worker')
    manifest = (worker / 'AndroidManifest.axml').read_bytes()
    bootstrap=build(original,model=True)
    supervisor=SUPERVISOR.read_text()
    if f'STANDALONE_BOOTSTRAP_SHA="{hashlib.sha256(bootstrap).hexdigest()}"' not in supervisor:
        raise ValueError('STANDALONE_BOOTSTRAP_PIN')
    config_bootstrap = (SUPERVISOR.parents[5] / 'original_modules.mjs').read_bytes()
    if f'MODULE_BOOTSTRAP_SHA="{hashlib.sha256(config_bootstrap).hexdigest()}"' not in supervisor:
        raise ValueError('STANDALONE_CONFIG_BOOTSTRAP_PIN')
    backup_codec = (Path(__file__).parent / 'backup_sessions.mjs').read_bytes()
    if f'BACKUP_SHA="{hashlib.sha256(backup_codec).hexdigest()}"' not in supervisor:
        raise ValueError('NEXT_BACKUP_CODEC_SHA')
    active_config = active_config_bootstrap(config_bootstrap)
    if f'ACTIVE_CONFIG_SHA="{hashlib.sha256(active_config).hexdigest()}"' not in supervisor:
        raise ValueError('STANDALONE_ACTIVE_CONFIG_PIN')
    with zipfile.ZipFile(staged / 'owned-runtime.jar') as compiled, zipfile.ZipFile(original) as base:
        if compiled.read('classes2.dex') != base.read('classes2.dex'):
            raise ValueError('STANDALONE_SECONDARY_DEX_DRIFT')
        replacements = {'AndroidManifest.xml': manifest, 'classes.dex': compiled.read('classes.dex')}
        extras = {'classes3.dex': (worker / 'dex/classes.dex').read_bytes(),
                  'assets/engine-next-main.mjs': bootstrap,
                  'assets/next-backup-sessions.mjs': backup_codec,
                  'assets/next-original-entry.js': original_entry(base),
                  'assets/p50-original-modules.mjs': config_bootstrap, 'assets/next-active-config.mjs': active_config}
        if extras.keys() & set(base.namelist()):
            raise ValueError('STANDALONE_APK_ENTRY_COLLISION')
        with tempfile.TemporaryDirectory(dir=output.parent, prefix='standalone-apk-') as directory:
            scratch = Path(directory)
            raw = scratch / 'unsigned.apk'
            with zipfile.ZipFile(raw, 'x') as dest:
                for entry in base.infolist():
                    if not signature_entry(entry.filename):
                        content = replacements.get(entry.filename)
                        dest.writestr(entry, base.read(entry) if content is None else content)
                for name, payload in extras.items():
                    dest.writestr(name, payload, compress_type=zipfile.ZIP_DEFLATED)
            node_stage.prepare(original, scratch / 'node')
            node_stage.embed(raw, scratch / 'node')
            embed_native(original, raw)
            canonical = scratch / 'canonical.apk'
            canonical_zip(raw, canonical)
            raw.unlink()
            aligned = scratch / 'aligned.apk'
            subprocess.run([build_tools / 'zipalign', '-f', '-P', '16', '4', canonical, aligned], check=True)
            subprocess.run([build_tools / 'zipalign', '-c', '-P', '16', '4', aligned], check=True)
            verify_payload(original, aligned, replacements)
            with zipfile.ZipFile(aligned) as apk:
                node_lock = json.loads(apk.read(node_stage.LOCK_PATH))
                for member, expected in {node_stage.NODE: node_stage.NODE_SHA,
                        **{lib['alias']: lib['sha256'] for lib in node_lock['libs']}}.items():
                    if node_stage.hash_bytes(apk.read('lib/arm64-v8a/' + member)) != expected:
                        raise ValueError('STANDALONE_ADDED_ELF_DRIFT')
            if upgrade:
                from verify_upgrade import verify_unsigned
                verify_unsigned(original, aligned, build_tools)
            else:
                require_package(aligned, build_tools)
            # Atomic publish without overwriting another staged artifact.
            output.hardlink_to(aligned)
    print(prefix + '_V139_UNSIGNED_APK_SHA256=' + node_stage.hash_file(output))
    print(prefix + '_V139_MODEL_BOOTSTRAP_SHA256=' + hashlib.sha256(extras['assets/engine-next-main.mjs']).hexdigest())
    print(prefix + '_V139=BLOCKED')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest='mode', required=True)
    build_parser = modes.add_parser('assemble')
    for name in ('original','staged','output','build_tools'):
        build_parser.add_argument(name, type=Path)
    upgrade_parser = modes.add_parser('assemble-upgrade')
    for name in ('original','staged','output','build_tools'):
        upgrade_parser.add_argument(name, type=Path)
    verify_parser = modes.add_parser('verify-signed')
    for name in ('unsigned','signed','build_tools'):
        verify_parser.add_argument(name, type=Path)
    verify_parser.add_argument('certificate_sha256')
    modes.add_parser('release-certificate')
    args = parser.parse_args()
    if args.mode == 'assemble':
        assemble(args.original, args.staged, args.output, args.build_tools)
    elif args.mode == 'assemble-upgrade':
        assemble(args.original, args.staged, args.output, args.build_tools, upgrade=True)
    elif args.mode == 'verify-signed':
        verify_signed(args.unsigned, args.signed, args.build_tools, args.certificate_sha256)
    else:
        print(release_certificate())
