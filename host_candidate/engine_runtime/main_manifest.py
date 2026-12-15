#!/usr/bin/env python3
"""Separate main TEST identity and narrowly staged original worker declaration."""
import argparse
import copy
import xml.etree.ElementTree as ET
from pathlib import Path
if __package__:
    from . import http_manifest as previous
else:
    import http_manifest as previous
A=previous.A
PACKAGE=previous.PACKAGE
ACTIVITY='com.dsh.android.engine.OriginalMainProbeActivity'
SERVICE='com.dsh.android.engine.OriginalMainIsolatedService'
LABEL='DSH Original Main TEST'
VERSION='original-main-storage-test-3'
ORIGINAL_PACKAGE='com.dsh.android'
STANDALONE_PACKAGE='com.dsh.android.next'
STANDALONE_SETTINGS='com.dsh.android.engine.StandaloneSettingsActivity'
ORIGINAL_APPLICATION='com.dsh.android.DshApplication'
WORKER_PROCESS=':main_isolated'
WORKER_ATTRIBUTES={A+'name':SERVICE,A+'process':WORKER_PROCESS,
                   A+'exported':'false',A+'isolatedProcess':'true',
                   A+'directBootAware':'false'}


def require(value,code):
    if not value:raise RuntimeError('MAIN_TEST_MANIFEST_'+code)

def original_worker_manifest(source):
    root=ET.fromstring(source)
    app=root.find('application')
    require(root.tag=='manifest' and root.get('package')==ORIGINAL_PACKAGE
            and A+'sharedUserId' not in root.attrib
            and len(root.findall('application'))==1
            and app.get(A+'name')==ORIGINAL_APPLICATION,'ORIGINAL_APPLICATION')
    for component in app:
        name=component.get(A+'name','')
        if name.startswith('.'):
            name=ORIGINAL_PACKAGE+name
        elif '.' not in name:
            name=ORIGINAL_PACKAGE+'.'+name
        require(name!=SERVICE and component.get(A+'process') not in
                (WORKER_PROCESS,ORIGINAL_PACKAGE+WORKER_PROCESS),'ORIGINAL_WORKER_COLLISION')
    ET.SubElement(app,'service',WORKER_ATTRIBUTES)
    return ET.tostring(root,encoding='utf-8',xml_declaration=True)


def upgrade_worker_manifest(source):
    """Preserve original UID scope, components and authorities. Never rename a Next manifest."""
    root = ET.fromstring(original_worker_manifest(source))
    app = root.find('application')
    require(app.get(A+'allowBackup') == 'false' and app.get(A+'extractNativeLibs') == 'true'
            and A+'process' not in app.attrib and A+'taskAffinity' not in app.attrib,
            'UPGRADE_APPLICATION_SCOPE')
    for component in app:
        name = component.get(A+'name', '')
        if name.startswith('.'):
            name = ORIGINAL_PACKAGE + name
        require(name != STANDALONE_SETTINGS, 'UPGRADE_SETTINGS_COLLISION')
    # Apktool 2.7.0 uses an older framework table and decodes the original
    # 0x40000000 flag as "". Only the exact v138 service has that value.
    engine = [s for s in app.findall('service') if s.get(A+'name') == 'com.dsh.android.EngineService']
    require(len(engine) == 1 and engine[0].get(A+'foregroundServiceType') in ('', 'specialUse'),
            'UPGRADE_ENGINE_FOREGROUND_SERVICE')
    engine[0].set(A+'foregroundServiceType', 'specialUse')
    ET.SubElement(app,'activity',{A+'name':STANDALONE_SETTINGS,A+'exported':'false',
                                  A+'directBootAware':'false'})
    return ET.tostring(root,encoding='utf-8',xml_declaration=True)


def standalone_worker_manifest(source):
    root=ET.fromstring(original_worker_manifest(source))
    app=root.find('application')
    # AAPT still resolves references in the v138 resource package. Its
    # --rename-manifest-package option changes the installed application ID.
    # Fully qualified app classes remain in their original Java namespace.
    permission=ORIGINAL_PACKAGE+'.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION'
    for tag in ('permission','uses-permission'):
        entries=[entry for entry in root.findall(tag) if entry.get(A+'name')==permission]
        require(len(entries)==1,'STANDALONE_RECEIVER_PERMISSION')
        require(tag!='permission' or entries[0].get(A+'protectionLevel')=='signature',
                'STANDALONE_RECEIVER_PERMISSION_LEVEL')
        entries[0].set(A+'name',STANDALONE_PACKAGE+'.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION')
    authorities={'rikka.shizuku.ShizukuProvider':'.shizuku',
                 'androidx.startup.InitializationProvider':'.androidx-startup'}
    for provider in app.findall('provider'):
        suffix=authorities.pop(provider.get(A+'name'),None)
        require(suffix is not None and provider.get(A+'authorities')==ORIGINAL_PACKAGE+suffix,
                'STANDALONE_PROVIDER_AUTHORITY')
        provider.set(A+'authorities',STANDALONE_PACKAGE+suffix)
    require(not authorities,'STANDALONE_PROVIDER_SET')
    for component in app:
        if component.tag in ('activity','activity-alias','provider','receiver','service'):
            require('.' in component.get(A+'name','').strip('.') and not component.get(A+'name','').startswith('.'),
                    'STANDALONE_COMPONENT_CLASS')
            require(component.get(A+'process','').startswith(':') or A+'process' not in component.attrib,
                    'STANDALONE_GLOBAL_PROCESS')
            require(A+'taskAffinity' not in component.attrib and A+'targetActivity' not in component.attrib,
                    'STANDALONE_COMPONENT_SCOPE')
    require(A+'taskAffinity' not in app.attrib and A+'process' not in app.attrib,'STANDALONE_APPLICATION_SCOPE')
    require(not any(component.get(A+'name')==STANDALONE_SETTINGS for component in app),
            'STANDALONE_SETTINGS_COLLISION')
    ET.SubElement(app,'activity',{A+'name':STANDALONE_SETTINGS,A+'exported':'false',
                                 A+'directBootAware':'false'})
    app.set(A+'label','DSH Next')
    return ET.tostring(root,encoding='utf-8',xml_declaration=True)


def transform(source):
    root=ET.fromstring(previous.transform(source));root.set(A+'versionName',VERSION)
    app=root.find('application');app.set(A+'label',LABEL)
    app.find('activity').set(A+'name',ACTIVITY);app.find('activity').set(A+'label',LABEL)
    app.find('service').set(A+'name',SERVICE);app.find('service').set(A+'process',':main_isolated')
    data=ET.tostring(root,encoding='utf-8',xml_declaration=True);verify_bytes(data);return data


def verify_bytes(data):
    root=ET.fromstring(data);app=root.find('application')
    require(root.get('package')==PACKAGE and root.get(A+'versionName')==VERSION,'IDENTITY')
    require(app is not None and app.get(A+'label')==LABEL,'APP')
    require(app.find('activity').get(A+'name')==ACTIVITY and app.find('activity').get(A+'label')==LABEL and
            app.find('service').get(A+'name')==SERVICE and app.find('service').get(A+'process')==':main_isolated','COMPONENTS')
    normal=copy.deepcopy(root);normal.set(A+'versionName','http-native-prerequisite-test-2')
    app=normal.find('application');app.set(A+'label',previous.LABEL)
    app.find('activity').set(A+'name',previous.ACTIVITY);app.find('activity').set(A+'label',previous.LABEL)
    app.find('service').set(A+'name',previous.SERVICE);app.find('service').set(A+'process',':http_isolated')
    previous.verify_bytes(ET.tostring(normal))


def verify_apk(path):
    from androguard.core.apk import APK
    from lxml import etree
    apk=APK(str(path))
    require(apk.get_package()==PACKAGE and apk.get_permissions()==['android.permission.INTERNET'],'APK_PERMISSIONS')
    require(int(apk.get_min_sdk_version() or 0)==26 and int(apk.get_target_sdk_version() or 0)==28,'APK_SDK')
    verify_bytes(etree.tostring(apk.get_android_manifest_xml()))
    print('MAIN_TEST_SEPARATE_IDENTITY_HOST_INTERNET_ONLY_AND_ISOLATED_SERVICE=PASS')
    print('MAIN_TEST_ORIGINAL_ENGINE_MANAGER_AND_FORMAL_V139=NOT_WIRED')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode',choices=['inject','verify','stage-original-worker','stage-standalone-worker','stage-upgrade-worker'])
    parser.add_argument('target',type=Path)
    parser.add_argument('--output',type=Path)
    args=parser.parse_args()
    if args.mode=='inject':args.target.write_bytes(transform(args.target.read_bytes()))
    elif args.mode=='verify':verify_apk(args.target)
    else:
        if args.output is None:parser.error('--output is required to stage the original worker')
        transform_worker=standalone_worker_manifest if args.mode=='stage-standalone-worker' else original_worker_manifest
        if args.mode=='stage-upgrade-worker':transform_worker=upgrade_worker_manifest
        contents=transform_worker(args.target.read_bytes())
        with args.output.open('xb') as target:
            target.write(contents)
