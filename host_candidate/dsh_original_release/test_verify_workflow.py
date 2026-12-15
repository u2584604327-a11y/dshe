import base64, hashlib, json, os, pathlib, re, shlex, subprocess, tempfile
import yaml
root=pathlib.Path(__file__).resolve().parent
workflow=pathlib.Path(os.environ.get("DSH_VERIFY_WORKFLOW",root.parents[1]/".github/workflows/dsh-original-sign-verify.yml"))
source=workflow.read_text()
doc=yaml.load(source, Loader=yaml.BaseLoader)
assert list(doc['on'])==['workflow_dispatch']
assert 'pull_request_target' not in source
assert 'upload-artifact' not in source and 'uses:' not in source
assert '139.apk' not in source and 'apksigner' not in source
assert len(re.findall(r'\$\{\{ secrets\.',source))==6
assert len(re.findall('environment: dsh-browser-release',source))==1
jobs=doc['jobs']
policy=jobs['policy']['steps'][0]['run']
approval, material=[s['run'] for s in jobs['verify']['steps']]
assert 'secrets.' not in policy+approval and 'environment' not in jobs['policy']
tests=0
jdk=pathlib.Path(os.environ.get("JAVA_HOME_17_X64") or os.environ.get("JAVA_HOME") or "/usr/lib/jvm/java-17-openjdk-amd64").resolve()
with tempfile.TemporaryDirectory(dir=root) as tmp:
 t=pathlib.Path(tmp);
 for name,script in [('policy',policy),('approval',approval),('material',material)]:
  q=subprocess.run(['bash','-n','-c',script],capture_output=True,text=True)
  assert q.returncode==0,q.stderr
  tests+=1
 fake=t/'gh'
 fake.write_text('#!/usr/bin/env python3\nimport os,sys\nimport json\nx=json.loads(os.environ["MOCK_GH"]); v=x.get(sys.argv[2]); print(json.dumps(v)); sys.exit(0 if v is not None else 1)\n')
 fake.chmod(0o755)
 repo='repos/u2584604327-a11y/dshe'
 sha='a'*40
 branch=repo+'/branches/main';env=repo+'/environments/dsh-browser-release';refs=env+'/deployment-branch-policies'; reviews=repo+'/actions/runs/123/approvals'
 good={branch:{'protected':True,'commit':{'sha':sha}},
       env:{'can_admins_bypass':False,'deployment_branch_policy':{'custom_branch_policies':True},'protection_rules':[{'type':'required_reviewers','prevent_self_review':True,'reviewers':[{'type':'User','reviewer':{'id':2}}]}]},
       refs:{'total_count':1,'branch_policies':[{'type':'branch','name':'main'}]},
       reviews:[{'state':'approved','user':{'id':2},'environments':[{'name':'dsh-browser-release'}]}]}
 clean={'PATH':str(t)+':'+os.environ['PATH'],'GITHUB_REPOSITORY':'u2584604327-a11y/dshe','GITHUB_SHA':sha,'REVIEWED_SHA':sha,'GITHUB_ACTOR_ID':'1','GITHUB_RUN_ID':'123'}
 def run_policy(script, override, want):
  global tests
  e=clean|{'MOCK_GH':json.dumps(good|override)}
  p=subprocess.run(['bash','-c',script],env=e,capture_output=True,text=True)
  assert p.returncode==want,(p.stdout,p.stderr,want)
  assert not p.stderr, p.stderr
  tests+=1
 run_policy(policy,{},0)
 run_policy(policy,{branch:{'protected':False,'commit':{'sha':sha}}},1)
 run_policy(policy,{branch:{'protected':True,'commit':{'sha':'c'*40}}},1)
 run_policy(policy,{env:good[env]|{'can_admins_bypass':True}},1)
 run_policy(policy,{env:good[env]|{'protection_rules':[]}},1)
 run_policy(policy,{refs:{'total_count':1,'branch_policies':[{'type':'tag','name':'main'}]}},1)
 run_policy(approval,{},0)
 run_policy(approval,{reviews:[]},1)
 run_policy(approval,{reviews:[{'state':'approved','user':{'id':1},'environments':[{'name':'dsh-browser-release'}]}]},1)
 run_policy(approval,{reviews:[{'state':'approved','user':{'id':2},'environments':[{'name':'other'}]}]},1)
 p12=t/'synthetic.p12'
 password='temporary-fixture-password-only'
 alias='dsh-browser-fixed'
 subprocess.run([str(jdk/'bin/keytool'),'-genkeypair','-storetype','PKCS12','-keystore',str(p12),'-alias',alias,'-keyalg','RSA','-keysize','2048','-validity','5','-dname','CN=Local Synthetic Test Only','-storepass',password,'-keypass',password],check=True,capture_output=True)
 cert=subprocess.check_output([str(jdk/'bin/keytool'),'-exportcert','-keystore',str(p12),'-alias',alias,'-storepass',password])
 fingerprint=hashlib.sha256(cert).hexdigest()
 actual='90072b7de43e96999be92d99869ce5e5b7639b5f2449417b99a1790831b60ff8'
 fixture=material.replace(actual,fingerprint)
 assert fixture!=material and fixture.count(fingerprint)==1
 envj=clean|{'JAVA_HOME_17_X64':str(jdk),'RUNNER_TEMP':str(t),'MATERIAL_P12':base64.b64encode(p12.read_bytes()).decode(),
              'MATERIAL_STORE_PASSWORD':password,'MATERIAL_KEY_ALIAS':alias,'MATERIAL_KEY_PASSWORD':password,
              'MATERIAL_FILE_HASH':hashlib.sha256(p12.read_bytes()).hexdigest(),'MATERIAL_CERT_HASH':fingerprint}
 def run_material(script,overrides,status,expected):
  global tests
  p=subprocess.run(['bash','-c',script],env=envj|overrides,capture_output=True,text=True)
  assert p.returncode==status and expected in p.stdout,(p.stdout,p.stderr,status,expected)
  assert not p.stderr and password not in p.stdout and fingerprint not in p.stdout
  assert not list(t.glob('dsh-verify.*')),'cleanup incomplete'
  tests+=1
 run_material(fixture,{},0,'MATERIAL_VERIFY_ONLY=PASS')
 run_material(material,{},1,'INPUTS=FAIL') # untouched production pin must not accept a synthetic key
 run_material(fixture,{'MATERIAL_P12':'!'},1,'BASE64=FAIL')
 run_material(fixture,{'MATERIAL_FILE_HASH':'b'*64},1,'P12_SHA256=FAIL')
 run_material(fixture,{'MATERIAL_STORE_PASSWORD':'incorrect'},1,'STORE_UNLOCK=FAIL')
 run_material(fixture,{'MATERIAL_KEY_PASSWORD':'incorrect'},1,'KEY_UNLOCK_MATCH=FAIL')
 run_material(fixture,{'MATERIAL_KEY_ALIAS':'not-this-alias'},1,'INPUTS=FAIL')
print(f'DSH_ORIGINAL_VERIFY_OFFLINE={tests}/{tests}_PASS')
