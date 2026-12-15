#!/usr/bin/env python3
"""Stage the Next settings entry and its fresh-config gate."""
import argparse
from pathlib import Path
import re

METHOD = ('Lcom/dsh/android/MainActivity;', 'onCreate$lambda$17',
          '(Lcom/dsh/android/MainActivity;Landroid/view/View;)V')
PC = 20  # Byte offset inside the signed method's instruction stream.
BEFORE = (bytes.fromhex('6e300301'),
          (b'Lcom/dsh/android/backup/BackupDialog;', b'showImport',
           (b'Landroid/content/Context;', b'Lkotlin/jvm/functions/Function1;'), b'V'))
AFTER = (bytes.fromhex('71300301'),
         (b'Lcom/dsh/android/engine/StandaloneSettingsActivity;', b'open',
          (b'Ljava/lang/Object;', b'Landroid/content/Context;', b'Ljava/lang/Object;'), b'V'))
CONFIG_CLAIM = (b'Lcom/dsh/android/engine/NextConfigDiagnostic;', b'claimOrDeny',
                (b'Ljava/lang/ProcessBuilder;',), b'Ljava/lang/Process;')


PROBE_OWNER = b'Lcom/dsh/android/engine/NextWorkspaceDiagnostic;'
PROBE_CLAIM = (PROBE_OWNER, b'claimOrDeny', (b'Ljava/lang/ProcessBuilder;',), b'Ljava/lang/Process;')
ENGINE = b'Lcom/dsh/android/EngineManager;'
BOOTSTRAP = b'Lcom/dsh/android/termux/TermuxBootstrap;'
OBJ = b'Ljava/lang/Object;'
FILE = b'Ljava/io/File;'
PROBE_RESOURCES = {
    16: ((bytes.fromhex('6e100000'), (BOOTSTRAP, b'getNodeBinary', (), FILE)),
         (bytes.fromhex('71207000'), (PROBE_OWNER, b'node', (OBJ, OBJ), FILE))),
    28: ((bytes.fromhex('76011400'), (ENGINE, b'getEngineDir', (), FILE)),
         (bytes.fromhex('77011400'), (PROBE_OWNER, b'engineDirectory', (OBJ,), FILE))),
    264: ((bytes.fromhex('76011400'), (ENGINE, b'getWorkspaceDir', (), FILE)),
          (bytes.fromhex('77011400'), (PROBE_OWNER, b'workspaceDirectory', (OBJ,), FILE))),
}

def patch_probe(root):
    engine = root / 'smali/com/dsh/android/EngineManager.smali'
    source = engine.read_text()
    match = re.search(r'^\.method private final probeBoot\(Ljava/lang/String;Ljava/util/List;J\).*?^\.end method$', source, re.M | re.S)
    if not match:
        raise ValueError('NEXT_PROBE_METHOD')
    body = match[0]
    for pc, ((_, old), (_, new)) in PROBE_RESOURCES.items():
        before = 'invoke-virtual {v0}' if pc == 16 else 'invoke-direct/range {p0 .. p0}'
        after = 'invoke-static {v0, v7}' if pc == 16 else 'invoke-static/range {p0 .. p0}'
        def ref(method):
            owner, name, params, result = method
            return (owner + b'->' + name + b'(' + b''.join(params) + b')' + result).decode()
        anchor = before + ', ' + ref(old)
        if body.count(anchor) != 1:
            raise ValueError('NEXT_PROBE_ORIGINAL_RESOURCE')
        body = body.replace(anchor, after + ', ' + ref(new))
    engine.write_text(source[:match.start()] + body + source[match.end():])

def patch(root):
    patch_probe(root)
    side = root / 'smali/com/dsh/android/MainActivity.smali'
    source = side.read_text()
    header = re.escape('.method private static final ' + METHOD[1] + METHOD[2])
    matches = list(re.finditer(r'^' + header + r'\n.*?^\.end method$', source, re.M | re.S))
    if len(matches) != 1:
        raise ValueError('NEXT_SETTINGS_METHOD_MISSING')
    method = matches[0]
    previous = ('    invoke-virtual {p1, v0, v1}, Lcom/dsh/android/backup/BackupDialog;'
                '->showImport(Landroid/content/Context;Lkotlin/jvm/functions/Function1;)V\n')
    current = ('    invoke-static {p1, v0, v1}, Lcom/dsh/android/engine/StandaloneSettingsActivity;'
               '->open(Ljava/lang/Object;Landroid/content/Context;Ljava/lang/Object;)V\n')
    if method[0].count(previous) != 1:
        raise ValueError('NEXT_SETTINGS_ORIGINAL_CALL_MISSING')
    side.write_text(source[:method.start()] + method[0].replace(previous, current) + source[method.end():])
    bridge = root / 'smali/com/dsh/android/p40/P40ProcessBridge.smali'
    text = bridge.read_text()
    previous = 'Lcom/dsh/android/p47/P47LaunchGate;->configOrDeny(Ljava/lang/ProcessBuilder;)Ljava/lang/Process;'
    current = 'Lcom/dsh/android/engine/NextConfigDiagnostic;->claimOrDeny(Ljava/lang/ProcessBuilder;)Ljava/lang/Process;'
    if text.count(previous) != 1:
        raise ValueError('NEXT_CONFIG_BRIDGE_MISSING')
    text = text.replace(previous, current)
    previous = 'Lcom/dsh/android/p47/P47LaunchGate;->probeOrDeny(Ljava/lang/ProcessBuilder;)Ljava/lang/Process;'
    if text.count(previous) != 1:
        raise ValueError('NEXT_PROBE_BRIDGE_MISSING')
    bridge.write_text(text.replace(previous, 'Lcom/dsh/android/engine/NextWorkspaceDiagnostic;->claimOrDeny(Ljava/lang/ProcessBuilder;)Ljava/lang/Process;'))


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('root', type=Path)
    patch(cli.parse_args().root)
