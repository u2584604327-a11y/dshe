#!/usr/bin/env python3
"""Real original HTTP/auth/frontend over a host listener and Process pipes.
Host validation only. Never installs an APK or claims Android/full DSH READY.
"""
import argparse
import base64
import hashlib
from pathlib import Path
import os
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent
APK_SHA = '3ca56655d79afc57431636e340823e7071bc830615ca615c485b0b9a30b6e3e5'
TREE_SHA = 'b2c7e52890351c4d1a3200c67ccb9be6154389a20da0b0b590d16676ce47b1e1'


def require(value, code):
    if not value:
        raise RuntimeError(code)


def verify_active_config(node, original, stream, work):
    from assemble_standalone import active_config_bootstrap
    bootstrap = active_config_bootstrap(original.read_bytes()).decode()
    # Use the v138 web bundle selection. Only the optional home patch changes.
    manifest = b'{"private":true,"dependencies":{},"dsh":{"profile":{"bundles":["@deepseek-ai/dsh-base","@deepseek-ai/dsh-web-app"]}}}'
    def render(patch):
        with tempfile.TemporaryFile(dir=work) as wire:
            wire.write(b'DSHACT01')
            for item in (manifest, None, patch):
                wire.write(struct.pack('>i', -1 if item is None else len(item)))
                if item is not None:
                    wire.write(item)
            stream.seek(0)
            shutil.copyfileobj(stream, wire, 1024 * 1024)
            wire.seek(0)
            return subprocess.run([node, '--openssl-config=/dev/null', '--no-warnings', '--permission',
                                   '--input-type=module', '--eval', bootstrap], stdin=wire, capture_output=True,
                                  env={'HOME':'/dsh-home','DSH_HOME':'/dsh-home','DSH_ORIGINAL_CONFIG_MODE':'active-config'},
                                  timeout=30)
    canary = b'private-diagnostic-value'
    def patched(value):
        return b"- insert:\n    - id: active-config-control\n      name: 'control'\n      config:\n        marker: " + value + b"\n"
    def counts(value):
        result = render(patched(value))
        match = re.fullmatch(rb'NEXT_ACTIVE_CONFIG ([1-9]\d*) ([1-9]\d*)\n', result.stdout)
        require(result.returncode == 0 and not result.stderr and match is not None, 'NEXT_ACTIVE_REDACTED_OUTPUT')
        return tuple(map(int, match.groups()))
    before = counts(canary)
    after = counts(canary + b'1234567')
    require(after[0] > before[0] and after[1] == before[1], 'NEXT_ACTIVE_HOME_PATCH_NOT_RENDERED')
    bad = render(b'- [' + canary)
    require(bad.returncode != 0 and not bad.stdout and canary not in bad.stderr, 'NEXT_ACTIVE_BAD_CONFIG_LEAK')
    print('NEXT_ACTIVE_ORIGINAL_CONFIG_HOME_PATCH_REDACTION_AND_INVALID_YAML=PASS_HOST')


def reference(apk, destination, wire):
    with apk.open('rb') as source:
        require(hashlib.file_digest(source, 'sha256').hexdigest() == APK_SHA, 'ORIGINAL_APK_SHA')
    tree = hashlib.sha256(b'P54_IMMUTABLE_ENGINE_TREE_V1\0')
    names = set()
    total = addons = 0
    wire.write(b'DSHMOD02')
    with zipfile.ZipFile(apk) as archive:
        with tarfile.open(fileobj=archive.open('assets/engine.bin'), mode='r|gz') as tar:
            for member in tar:
                name = member.name.rstrip('/')
                require(name and not any(x in ('', '.', '..') for x in name.split('/')) and
                        '\\' not in name and not any(ord(x) < 32 or ord(x) == 127 for x in name) and
                        name not in names and member.type in (b'0', b'\0', b'5') and
                        0 <= member.size <= 128 * 1024 * 1024, 'ORIGINAL_MEMBER_TYPE_PATH_BOUND')
                names.add(name)
                require(len(names) <= 30411, 'ORIGINAL_MEMBER_COUNT')
                directory = member.isdir()
                require(not directory or member.size == 0, 'ORIGINAL_DIRECTORY_SIZE')
                encoded = name.encode('utf-8')
                metadata=struct.pack('>I',len(encoded))+encoded+bytes([directory])+struct.pack('>Q',member.size)
                tree.update(metadata)
                wire.write(metadata)
                digest = hashlib.sha256()
                target = destination / name
                require(target.resolve().is_relative_to(destination.resolve()), 'ORIGINAL_EXTRACTION_PATH')
                if directory:
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with tar.extractfile(member) as source, target.open('xb') as out:
                        copied = 0
                        while block := source.read(65536):
                            copied += len(block)
                            require(copied <= member.size, 'ORIGINAL_FILE_OVERRUN')
                            digest.update(block)
                            out.write(block)
                            wire.write(block)
                        require(copied == member.size, 'ORIGINAL_FILE_LENGTH')
                    total += member.size
                    addons += name.endswith('.node')
                tree.update(digest.digest())
    require(len(names) == 30411 and total == 262498938 and addons == 9 and
            tree.hexdigest() == TREE_SHA, 'ORIGINAL_COMPLETE_CLOSURE_SHA')
    wire.write(bytes(4));wire.flush()
    print('HTTP_TEST_ORIGINAL_COMPLETE_RESOURCE_CLOSURE=PASS members=30411 bytes=262498938')


def pinned_source_blob(object_id, error):
    cached=subprocess.run(['git','-C',str(ROOT),'cat-file','blob',object_id],capture_output=True)
    if cached.returncode==0:
        blob=cached.stdout
    else:
        # A shallow Actions checkout can still retrieve the original public blob.
        encoded=subprocess.check_output(['gh','api',f'/repos/u2584604327-a11y/dshe/git/blobs/{object_id}',
                                         '--jq','.content'],timeout=15)
        blob=base64.b64decode(b''.join(encoded.split()),validate=True)
    require(hashlib.sha1(b'blob '+str(len(blob)).encode()+b'\0'+blob).hexdigest()==object_id,error)
    return blob


def verify_snapshot_lock_reproduction(work):
    blob=pinned_source_blob('7bcfffd5ff7b66d1a7f8e5d41ffa002c09807a96','STORE_ORIGINAL_FAILURE_BLOB')
    folder=work/'legacy-store';folder.mkdir();(folder/'DurableSessionSnapshot.java').write_bytes(blob)
    subprocess.run(['javac','--release','8','-d',str(folder),str(folder/'DurableSessionSnapshot.java'),
                    str(ROOT/'src/com/dsh/android/engine/SessionSnapshotCodec.java'),
                    str(ROOT/'test/com/dsh/android/engine/DurableSessionSnapshotTest.java')],check=True)
    control=subprocess.run(['java','-cp',str(folder),'com.dsh.android.engine.DurableSessionSnapshotTest'],
                           capture_output=True,text=True,timeout=20)
    require(control.returncode!=0 and 'same_vm_duplicate_did_not_release_kernel_lock' in control.stderr,'STORE_LEGACY_KERNEL_LOCK_LOSS_NOT_REPRODUCED')
    print('OWNER_SNAPSHOT_OLD_DUPLICATE_CLOSE_RELEASES_KERNEL_LOCK=REPRODUCED')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apk', type=Path, required=True)
    parser.add_argument('--node', type=Path, required=True)
    parser.add_argument('--android-jar', type=Path, required=True,
                        help='existing Android35 SDK stubs to compile the actual P68 stdin pump')
    parser.add_argument('--long-lifecycle', action='store_true',
                        help='check signed-module HTTP on the same Node child at 120, 180 and 195 seconds')
    args = parser.parse_args()
    require(args.android_jar.is_file(),'EXISTING_ANDROID_JAR_REQUIRED')
    node = str(args.node.resolve())
    require(subprocess.check_output([node, '--version'], text=True).strip() == 'v26.4.0', 'EXACT_NODE_VERSION')
    # This child has no network permission. The control must fail at a real
    # native bind, before the IPC adapter can legitimately serve HTTP.
    denied = subprocess.run([node, '--permission', '--eval',
                             "require('node:net').createServer().listen(0,'127.0.0.1')"],
                            capture_output=True, timeout=10)
    require(denied.returncode != 0 and b'ERR_ACCESS_DENIED' in denied.stderr, 'NATIVE_NODE_LISTEN_NOT_DENIED')
    print('HTTP_TEST_NATIVE_NODE_TCP_BIND=DENY_PERMISSION')
    with tempfile.TemporaryDirectory(prefix='dsh-original-http-') as folder:
        work = Path(folder)
        original = work / 'original'
        original.mkdir()
        module_stream=work/'original.modules'
        with module_stream.open('wb') as stream:reference(args.apk.resolve(),original,stream)
        config_module = ROOT.parent/'p50_original_arm64_node'
        diagnostic = config_module/'original_modules.mjs'
        # DSHMOD01 has the same sealed members, with EOF after the footer.
        # Restore the main protocol prefix before exercising HTTP below.
        with module_stream.open('r+b', buffering=0) as stream:
            require(stream.read(8)==b'DSHMOD02','NEXT_CONFIG_STREAM_PREFIX')
            stream.seek(0)
            stream.write(b'DSHMOD01')
            stream.seek(0)
            try:
                config = subprocess.run([node,'--openssl-config=/dev/null','--no-warnings','--permission',
                                         '--input-type=module','--eval',diagnostic.read_text()],
                                        stdin=stream, capture_output=True, timeout=30,
                                        env={'HOME':'/dsh-home','DSH_HOME':'/dsh-home',
                                             'DSH_ORIGINAL_CONFIG_MODE':'fresh-config'}, cwd=work)
                verify_active_config(node,diagnostic,stream,work)
            finally:
                stream.seek(0)
                stream.write(b'DSHMOD02')
            require(config.returncode==0 and config.stderr==b'DSH_ORIGINAL_CONFIG_MODULES=69\n' and
                    hashlib.sha256(config.stdout).hexdigest()=='87eec7a72bd7a19225983090ee7f595f4a0c645259598b64f8d072879fa159b5',
                    'NEXT_CONFIG_OUTPUT_OR_MODULES')
        print('NEXT_FRESH_CONFIG_FIXED_ARGV_ORIGINAL_OUTPUT=PASS_HOST')
        from test_original_native_bundle import verify_runtime_adapter
        verify_runtime_adapter(args.apk.resolve(), args.node.resolve(), module_stream)
        classes = work / 'classes'
        home = work / 'fresh-home'
        home.mkdir(mode=0o700)
        sources = list((ROOT / 'src').rglob('*.java')) + list((ROOT / 'test').rglob('*.java'))
        host_root=ROOT.parent
        roots=[str(p) for pattern in ('*/src','*/android') for p in host_root.glob(pattern) if p.is_dir()]
        stdin_test=host_root/'p68_android_binder/test/com/dsh/android/p68/P68StdinLifecycleTest.java'
        sources.append(stdin_test)
        subprocess.run(['javac','--release','8','-cp',str(args.android_jar.resolve()),'-sourcepath',os.pathsep.join(roots),
                        '-d',str(classes),*map(str,sources)],check=True)
        classpath=str(classes)+os.pathsep+str(args.android_jar.resolve())
        tls_fixture = work / 'model-tls-fixture.p12'
        subprocess.run(['keytool', '-genkeypair', '-alias', 'local-model-transport-fixture', '-keyalg', 'RSA',
                        '-validity', '1', '-storetype', 'PKCS12', '-keystore', str(tls_fixture),
                        '-storepass', 'disposable-egress-fixture', '-keypass', 'disposable-egress-fixture',
                        '-dname', 'CN=local model transport fixture', '-ext', 'SAN=dns:api.deepseek.com,dns:provider.example',
                        '-noprompt'], check=True, capture_output=True, timeout=15)
        custom_clients=work/'original-provider-clients.mjs'
        custom_clients.write_text((ROOT/'account_model_wire.mjs').read_text()+'\n'+
                                  (ROOT/'test/custom_provider_clients.mjs').read_text())
        subprocess.run([node,'--permission','--allow-fs-read='+str(work),str(custom_clients),str(original)],
                       check=True,timeout=15)
        model_peer=work/'model-wire-peer.mjs'
        model_peer.write_text((ROOT/'account_model_wire.mjs').read_text()+'\n'+
                              (ROOT/'test/account_model_wire_peer.mjs').read_text())
        subprocess.run(['java', '-cp', classpath, 'com.dsh.android.engine.OriginalAccountModelEgressTest',
                        str(tls_fixture),node,str(model_peer)], check=True, timeout=40)
        subprocess.run(['java','-cp',classpath,'com.dsh.android.engine.NextAccountProtocolTest'],
                       check=True,timeout=10)
        config_classes=work/'config-handoff-classes'
        subprocess.run(['javac','--release','8','-cp',classpath,'-sourcepath',os.pathsep.join(roots),
                        '-d',str(config_classes),str(config_module/'test/fixtures/EngineManager.java'),
                        str(config_module/'test/com/dsh/android/p68/ConfigHandoffTest.java')],check=True)
        subprocess.run(['java','-cp',str(config_classes)+os.pathsep+classpath,
                        'com.dsh.android.p68.ConfigHandoffTest'],check=True,timeout=12)
        subprocess.run(['java','-cp',classpath,'com.dsh.android.p50.MainStartupDeadlineTest',node],
                       check=True,timeout=15)
        # Independent old-order counterfactual: keep the current implementation
        # and remove only the EOF producer release. This is not a historical
        # byte-identical source claim. Real OS exit stays required in both.
        fixed=(ROOT/'src/com/dsh/android/engine/HttpProcessTransport.java').read_text()
        eof=('      // EOF releases this exact producer before waiting for the authenticated\n'
             '      // supervisor\'s EXIT. Otherwise its pipe drain can wait on this writer.\n'
             '      try{output.close();}catch(IOException ignored){}\n')
        require(fixed.count(eof)==1,'EOF_DRAIN_REPRODUCTION_ANCHOR')
        counter=work/'old-eof-order';counter.mkdir();source=counter/'HttpProcessTransport.java';source.write_text(fixed.replace(eof,''))
        subprocess.run(['javac','--release','8','-cp',classpath,'-d',str(counter),str(source)],check=True)
        refusal=subprocess.run(['java','-cp',str(counter)+os.pathsep+classpath,'com.dsh.android.engine.HttpProtocolNegativeTest',
                                node,str(ROOT/'test/malformed_peer.mjs'),'EXIT_DRAIN_ONLY'],capture_output=True,text=True,timeout=12)
        require(refusal.returncode!=0 and 'clean_unframed_exit_not_false_supervisor_failure_PREMATURE_EOF' in refusal.stderr,
                'EOF_DRAIN_OLD_ORDER_NOT_REPRODUCED')
        print('HTTP_EOF_WAIT_BEFORE_STDIN_CLOSE_FALSE_DENY=REPRODUCED_COUNTERFACTUAL')
        verify_snapshot_lock_reproduction(work)
        subprocess.run(['java','-cp',classpath,'com.dsh.android.engine.DurableSessionSnapshotTest'],check=True,timeout=25)
        subprocess.run(['java','-cp',classpath,'com.dsh.android.engine.StandaloneBackupImportTest',node,str(ROOT/'backup_sessions.mjs')],check=True,timeout=15)
        # Main-profile-only extension; approved HTTP/native bootstraps below
        # remain byte-identical. These are real host pipes and durable files,
        # synthetic snapshots, never Android/original-main acceptance.
        from build_profile_transport import build as profile_transport
        extended=work/'profile-transport.mjs';extended.write_bytes(profile_transport())
        subprocess.run(['java','-cp',classpath,'com.dsh.android.engine.ProfileSnapshotWireTest',node,
                        str(extended),str(ROOT/'test/owned_snapshot_peer.mjs'),
                        str(ROOT/'test/snapshot_attack_peer.mjs'),str(ROOT/'test/malformed_peer.mjs')],check=True,timeout=45)
        from build_profile_storage_bootstrap import build as storage_bootstrap, wrapped
        codec=wrapped('session_snapshot.mjs',['decodeSessionSnapshot','encodeSessionSnapshot'],["import path from 'node:path';"])
        owner=wrapped('session_filesystem.mjs',['installSessionFilesystem'],[
            "import fs from 'node:fs';","import path from 'node:path';","import {randomBytes} from 'node:crypto';",
            "import {syncBuiltinESMExports} from 'node:module';",
            "import {decodeSessionSnapshot,encodeSessionSnapshot} from './session_snapshot.mjs';"])
        from build_http_bootstrap import CORE
        unit=CORE.read_text().split('async function run() {\n')[0]
        unit+="\nimport {randomBytes} from 'node:crypto';\nimport assert from 'node:assert/strict';\n"+codec+owner
        unit+=(ROOT/'test/session_filesystem.test.mjs').read_text()
        for memory in (False,True):
            subprocess.run([node,'--permission','--input-type=module','--eval',unit],cwd='/',
                           env={'DSH_FS_TEST_MEMORY':'1'} if memory else {},check=True,timeout=10)
        # Independent native Node oracle for the original JSONL scanner and
        # crash-tail repair API shapes. Full JSONL/flock remains unaccepted.
        handle_control=(ROOT/'test/session_filehandle.test.mjs').read_text()
        native_root=work/'native-filehandle';native_root.mkdir(mode=0o700)
        native_source="import fs from 'node:fs';\n"+handle_control+"\nconsole.log(JSON.stringify(await exerciseFileHandles(process.argv[1])));\n"
        oracle=subprocess.check_output([node,'--input-type=module','--eval',native_source,str(native_root)],text=True,timeout=10)
        virtual=CORE.read_text().split('async function run() {\n')[0]
        virtual+="\nimport {randomBytes} from 'node:crypto';\nimport assert from 'node:assert/strict';\n"+codec+owner
        virtual+="\ninstallReadonlyFilesystem();let testVersion=0n;const testRoot=encodeSessionSnapshot(new Map(['/dsh-home','/dsh-workspace'].map(name=>[name,{directory:true,mode:0o700,mtime:0}])));"
        virtual+="\nconst filehandleOwner=installSessionFilesystem({files,directories,privateFiles:profileFiles,resolve:filenameOf,maxBytes:64,snapshotCapability:{bytes:testRoot,version:0n,commit(){return ++testVersion;}}});\n"
        virtual+=handle_control+"\nconst actual=await exerciseFileHandles('/dsh-home');assert.deepEqual(actual,"+oracle.strip()+");\n"
        virtual+="const saved=await fs.promises.readFile('/dsh-home/session.jsonl');const held=await fs.promises.open('/dsh-home/session.jsonl','r+');const before=testVersion;await assert.rejects(()=>held.truncate(65),{code:'ENOSPC'});assert.equal(testVersion,before);assert.deepEqual(await fs.promises.readFile('/dsh-home/session.jsonl'),saved);await assert.rejects(()=>held.read(Buffer.alloc(1),0,1,-1),{code:'EINVAL'});await held.close();const revoked=await fs.promises.open('/dsh-home/session.jsonl','r');filehandleOwner.close();await assert.rejects(()=>revoked.read(Buffer.alloc(1),0,1,null),{code:'E_DSH_SESSION_FS_REVOKED'});await assert.rejects(()=>fs.promises.open('/dsh-home/session.jsonl','r+'),{code:'E_DSH_SESSION_FS_REVOKED'});\n"
        virtual+="console.log('OWNER_FILEHANDLE_JSONL_READ_TRUNCATE_OFFSET_ZERO_FILL_AND_NATIVE_NODE_PARITY=PASS_HOST_CONTROL');console.log('ORIGINAL_JSONL_NATIVE_FLOCK_AND_COMPLETE_SESSION_PERSISTENCE=NOT_ATTESTED');\n"
        subprocess.run([node,'--permission','--input-type=module','--eval',virtual],cwd='/',env={},check=True,timeout=10)
        watchers=wrapped('virtual_watch.mjs',['installVirtualWatchers'],[
            "import fs from 'node:fs';","import path from 'node:path';","import {EventEmitter} from 'node:events';",
            "import {syncBuiltinESMExports} from 'node:module';"])
        watch_unit=CORE.read_text().split('async function run() {\n')[0]
        watch_unit+="\nimport {randomBytes} from 'node:crypto';\nimport {EventEmitter} from 'node:events';\nimport assert from 'node:assert/strict';\n"
        watch_unit+=codec+owner+watchers+(ROOT/'test/virtual_watch.test.mjs').read_text()
        subprocess.run([node,'--permission','--input-type=module','--eval',watch_unit],cwd='/',env={},check=True,timeout=10)
        storage=work/'profile-storage.mjs';storage.write_bytes(storage_bootstrap())
        subprocess.run(['java','-cp',classpath,'com.dsh.android.engine.OriginalProfileStorageTest',node,
                        str(storage),str(module_stream)],check=True,timeout=70)
        # Execute the full original runCli and actual workspace RPC/WebSocket,
        # with an explicit HOST-ONLY dlopen spy. The real bootstrap gets none
        # of these process overrides or --expose-internals permissions.
        from build_original_main_bootstrap import build as original_main
        from build_http_bootstrap import once
        main_source=original_main(args.apk.resolve()).decode()
        from prepare_main_runtime import MAIN_SHA,MAIN_LENGTH
        require(len(main_source.encode())==MAIN_LENGTH and hashlib.sha256(main_source.encode()).hexdigest()==MAIN_SHA,
                'MAIN_TEST_FACTORY_BOOTSTRAP_PIN')
        factory=(ROOT.parent/'p50_original_arm64_node/android/com/dsh/android/p50/P50OriginalNodeFixedChild.java').read_text()
        require('MAIN_TEST_BOOTSTRAP_SHA="'+MAIN_SHA+'"' in factory,'MAIN_TEST_WORKER_BOOTSTRAP_PIN')
        require('host-control-spy' not in main_source and '--expose-internals' not in main_source and
                'process.dlopen=' not in main_source,'MAIN_BOOTSTRAP_CONTAINS_HOST_TEST_ESCAPE')
        main_file=work/'original-main.mjs';main_file.write_text(main_source)
        subprocess.run([node,'--check',str(main_file)],check=True,timeout=10)
        next_file=work/'standalone-main.mjs';next_file.write_bytes(original_main(args.apk.resolve(),model=True))
        subprocess.run([node,'--check',str(next_file)],check=True,timeout=10)
        spy=(ROOT/'test/host_main_native_control.mjs').read_text()
        control=work/'original-main-host-control.mjs'
        control_source=once(main_source,'  const pageSize=4096;',spy+'\n  const pageSize=4096;')
        control.write_text(once(control_source,'  const {Service}=await import(',
                                '  await exerciseOriginalJsonl(Number(process.argv[3]));\n  const {Service}=await import('))
        import original_native_bundle as native_bundle
        native_files=native_bundle.verified_bundle(args.apk.resolve())
        native_home=work/'main-native-control';native_home.mkdir(mode=0o700)
        native_file=native_home/'libdsh_original_require_builtin.so'
        native_file.write_bytes(native_files[native_bundle.NATIVE]);native_file.chmod(0o444)
        browser_asset=work/'browser-pane.zip'
        mobile_asset=work/'mobile-ui.zip'
        with zipfile.ZipFile(args.apk.resolve()) as package:
            browser_asset.write_bytes(package.read('assets/browser-pane.zip'))
            mobile_asset.write_bytes(package.read('assets/mobile-ui.zip'))
        subprocess.run(['java','-cp',classpath,'com.dsh.android.engine.OriginalMainHostControlTest',node,
                        str(control),str(module_stream),str(native_home),str(original),str(browser_asset),
                        str(mobile_asset),*(['--long-lifecycle'] if args.long_lifecycle else [])],
                       check=True,timeout=300 if args.long_lifecycle else 90)
        subprocess.run(['java','-cp',classpath,'com.dsh.android.engine.ImportedHistoryControl',node,
                        str(control),str(module_stream),str(native_home),str(original),str(browser_asset),
                        str(mobile_asset),str(ROOT/'backup_sessions.mjs')],check=True,timeout=50)
        # Recompile the byte-identified pre-fix source as an independent legacy
        # control. No original/baseline source or production gate is changed.
        blob=pinned_source_blob('65f69172ee029cb0566a8bf523e4d19d11382ced','LEGACY_STDIN_SOURCE_BLOB')
        legacy_source=work/'legacy-source/com/dsh/android/p68/P68AndroidBinderIntake.java'
        legacy_source.parent.mkdir(parents=True);legacy_source.write_bytes(blob)
        legacy_classes=work/'legacy-classes'
        subprocess.run(['javac','--release','8','-cp',str(args.android_jar.resolve()),'-sourcepath',os.pathsep.join(roots),
                        '-d',str(legacy_classes),str(legacy_source),str(stdin_test)],check=True)
        subprocess.run(['java','-cp',str(legacy_classes)+os.pathsep+str(args.android_jar.resolve()),
                        'com.dsh.android.p68.P68StdinLifecycleTest','--legacy-buffered'],check=True,timeout=15)
        subprocess.run(['java','-cp',classpath,'com.dsh.android.p68.P68StdinLifecycleTest'],check=True,timeout=30)
        ordinary = subprocess.run(['java', '-cp', classpath, 'com.dsh.android.engine.HttpProcessTransportTest', node,
                        str(ROOT / 'test/original_http_services.mjs'), str(original),
                        str(ROOT / 'http_transport.mjs'), str(home)], check=True, timeout=90, capture_output=True, text=True)
        print(ordinary.stdout, end='')
        matches=re.findall(r'^ORIGINAL_RENDERED_FRONTEND_SHA256=([a-f0-9]{64})$',ordinary.stdout,re.M)
        require(len(matches)==1,'INDEPENDENT_ORIGINAL_FRONTEND_SHA')
        require(not Path('/dsh-runtime').exists() and not Path('/dsh-home').exists(),'VIRTUAL_NAMESPACE_HAS_NATIVE_FILES')
        from build_http_bootstrap import build, _compose, CORE
        legacy=work/'legacy-unproxied-directory.mjs'
        legacy.write_bytes(_compose(False))
        require(hashlib.sha256(legacy.read_bytes()).hexdigest()==
                '14d9e696e0705e5ce8ed2ca25054a9926bf1028bbb151cf4905e730c6be13315','LEGACY_BOOTSTRAP_REPRODUCTION_SHA')
        directory=CORE.read_text().split('async function run() {\n')[0]
        directory+=(ROOT/'readonly_directory.mjs').read_text().replace('export function installVirtualDirectories','function installVirtualDirectories')
        directory+="\nimport assert from 'node:assert/strict';\n"+(ROOT/'test/readonly_directory.test.mjs').read_text()
        subprocess.run([node,'--permission','--input-type=module','--eval',directory],cwd='/',env={},check=True,timeout=15)
        bootstrap=work/'sealed-original-http.mjs'
        bootstrap.write_bytes(build())
        command=['java','-cp',classpath,'com.dsh.android.engine.ClosedResourceHttpTest',node,str(bootstrap)]
        subprocess.run(command[:5]+[str(legacy),str(module_stream),matches[0],'LEGACY_UNPROXIED_DIRECTORY'],check=True,timeout=90)
        subprocess.run(command+[str(module_stream),matches[0]],check=True,timeout=90)
        negative=work/'negative.modules'
        for kind,code in [('LEGACY','E_DSH_MODULE_STREAM_VERSION'),('HASH','E_DSH_MODULE_TREE_SEAL'),('CONTINUATION','E_DSH_IPC_HELLO')]:
            shutil.copyfile(module_stream,negative)
            with negative.open('r+b') as changed:
                if kind=='LEGACY':changed.write(b'DSHMOD01')
                elif kind=='CONTINUATION':changed.seek(0,os.SEEK_END);changed.write(bytes(88))
                else:
                    changed.seek(-5,os.SEEK_END);value=changed.read(1);changed.seek(-1,os.SEEK_CUR);changed.write(bytes([value[0]^1]))
            subprocess.run(command+[str(negative),matches[0],code],check=True,timeout=60)

        subprocess.run(['java', '-cp', classpath, 'com.dsh.android.engine.HttpProtocolNegativeTest', node,
                        str(ROOT / 'test/malformed_peer.mjs'), str(ROOT / 'test/malformed_host.mjs'),
                        str(ROOT / 'http_transport.mjs')], check=True, timeout=60)
    print('HTTP_TRANSPORT_ANDROID_BINDER_ARM64_MAIN_PROFILE=NOT_TESTED')
    print('DSH_PRODUCTION_ENGINE_HTTP_READY=NOT_ATTESTED')


if __name__ == '__main__':
    main()
