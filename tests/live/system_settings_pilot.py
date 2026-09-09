"""Opt-in stage/commit-check/cleanup loop, never deploys or globally reverts.

APSTRA_LIVE_TEST=1 APSTRA_URL=... APSTRA_USERNAME=... APSTRA_PASSWORD=...
APSTRA_BLUEPRINT=... python tests/live/system_settings_pilot.py
"""
import json
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from apstra_client import ApstraSession
from services.system_settings import Manager, Store, normalize, redact_config


def main():
    if os.environ.get("APSTRA_LIVE_TEST") != "1":
        raise RuntimeError("Set APSTRA_LIVE_TEST=1 explicitly")
    session = ApstraSession({"id":"pilot", "name":"System Settings pilot", "host":os.environ["APSTRA_URL"],
        "username":os.environ.get("APSTRA_USERNAME","admin"), "password":os.environ["APSTRA_PASSWORD"]}, verify=True)
    blueprint=os.environ["APSTRA_BLUEPRINT"];base="/blueprints/"+blueprint
    baseline=session.get(base+'/diff')['digest']
    if any(v for d in baseline.values() for v in d.values()):
        raise RuntimeError("Pilot requires a clean staging diff")
    with tempfile.TemporaryDirectory(prefix='alm-live-pilot-') as directory:
        store=Store(directory);manager=Manager(store,session);state=store.load('pilot');owned=set()
        switches=manager.switches(base)
        if not switches: raise RuntimeError("No switches found")
        ntp=normalize({"name":"codex-test-NTP", "service":"ntp", "scope":"default", "values":{"servers":["10.0.0.10"]}})
        snmp=normalize({"name":"codex-test-SNMP", "service":"snmp", "scope":"default", "values":{"version":"v2c","community":"codex-test-monitor","clients":["10.0.0.0/24"]}})
        v3=normalize({"name":"codex-test-SNMP-override", "service":"snmp", "scope":"specific", "switch_ids":[switches[0]['id']],
            "values":{"version":"v3","username":"codex-test-monitor","auth_password":"PilotAuth12345","privacy_password":"PilotPriv12345"}})
        state['templates']=[ntp,snmp,v3]
        try:
            for template in state['templates']:
                plan=manager.plan('pilot',state,blueprint,template['id'])
                owned.update(o['label'] for o in plan['operations'])
                if plan['conflicts']: raise RuntimeError('Preview conflict: '+str(plan['conflicts']))
                print('PREVIEW',template['name'],'affected',len(plan['affected']),flush=True)
                manager.apply('pilot',state,blueprint,plan)
                print('APPLY/readback',template['name'],'staged',flush=True)
                again=manager.plan('pilot',state,blueprint,template['id'])
                if any(o['action']!='unchanged' for o in again['operations']): raise RuntimeError('Repeat Apply was not idempotent')
            version=session.get(base+'/diff-status')['staging_version']
            for _ in range(30):
                errors=session.get(base+'/errors')
                meta=session.get(base+'/meta/errors')
                if errors.get('version')==meta.get('version') and session.get(base+'/diff-status').get('status')=='completed':break
                time.sleep(1)
            if errors.get('version')!=meta.get('version') or errors.get('errors_count') or errors.get('warnings_count'):
                raise RuntimeError('Validation: '+json.dumps(redact_config(errors)))
            print('VALIDATION clean',version,flush=True)
            session.post(base+'/commit-check',{})
            for _ in range(90):
                result=session.get(base+'/commit-check-result')
                b=result.get('blueprint',{})
                if b.get('blueprint_version')==version and b.get('state')!='pending' and b.get('validity')=='fresh':break
                time.sleep(2)
            print('COMMIT-CHECK',json.dumps(redact_config(result)),flush=True)
            if b.get('state')!='success' or b.get('blueprint_version')!=version or b.get('validity')!='fresh':
                raise RuntimeError('Device commit-check did not succeed')
            removal=manager.plan('pilot',state,blueprint,v3['id'],remove=True)
            if removal['conflicts']:raise RuntimeError('Override removal conflict')
            manager.apply('pilot',state,blueprint,removal)
            if removal['effective'][switches[0]['id']]['snmp']['id']!=snmp['id']:raise RuntimeError('Default fallback failed')
            for _ in range(20):
                rendered=session.get(base+'/nodes/'+switches[0]['id']+'/config-rendering')['config']
                if state['managed'][v3['id']]['group'] not in rendered:break
                time.sleep(1)
            if state['managed'][v3['id']]['group'] in rendered:raise RuntimeError('Removed override still appears in rendered configuration')
            if state['managed'][snmp['id']]['group'] not in rendered:raise RuntimeError('Default missing from rendered fallback')
            print('REMOVE override/default fallback verified',flush=True)
        finally:
            # Exact unique names created in this run only. No blueprint-wide revert.
            for node in session.get(base+'/configlets').get('items',[]):
                if node.get('label') in owned:
                    session._write('DELETE',base+'/configlets/'+node['id'],None)
            catalog=session.get('/design/configlets').get('items',[])
            for item in catalog:
                if item.get('display_name') in owned:
                    session._write('DELETE','/design/configlets/'+item['id'],None)
            for _ in range(30):
                after=session.get(base+'/diff')['digest']
                if after==baseline:break
                time.sleep(1)
            print('CLEANUP diff',after,flush=True)
            if after!=baseline:raise RuntimeError('Cleanup diff differs from baseline; inspect test objects')
    print('PASS: stage-only pilot; no device deployment performed',flush=True)


if __name__=='__main__':
    try: main()
    except Exception as error:
        print('FAIL:',redact_config(str(error)),flush=True)
        if error.__context__:
            print('CAUSE:',redact_config(str(error.__context__)),flush=True)
        sys.exit(1)
