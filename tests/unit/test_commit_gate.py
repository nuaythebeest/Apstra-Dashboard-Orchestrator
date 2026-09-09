import copy

import pytest

import app as monitor
from services.system_settings import Store


class CommitSession:
    def __init__(self):
        self.version = 42
        self.warnings = 0
        self.validity = "fresh"
        self.state = "success"
        self.writes = []
        self.has_changes = True

    def get(self, path):
        if path.endswith('/configlets'): return {'items':[]}
        if path.endswith('/diff-status'): return {'staging_version': self.version, 'status':'completed'}
        if path.endswith('/diff'): return {'digest':{'node':{'added':int(self.has_changes)},'relationship':{}}}
        if path.endswith('/meta/errors'): return {'version':7}
        if path.endswith('/errors'): return {'version': 7, 'errors_count':0, 'warnings_count':self.warnings}
        if path.endswith('/commit-check-result'):
            summary={'state':self.state,'validity':self.validity,'blueprint_version':42}
            return {'blueprint':summary,'systems':{'SER1':copy.deepcopy(summary)}}
        raise AssertionError(path)

    def put(self, path, body):
        self.writes.append((path,body));return {}


@pytest.fixture
def setup(monkeypatch,tmp_path):
    session=CommitSession()
    monkeypatch.setattr(monitor,'get_session',lambda pod:session)
    monkeypatch.setattr(monitor,'settings_store',Store(tmp_path/'settings'))
    monkeypatch.setattr(monitor,'microseg_store',Store(tmp_path/'microseg'))
    return monitor.app.test_client(),session


@pytest.mark.parametrize('attribute,value',[('warnings',1),('validity','stale'),('state','failure'),('version',43),('has_changes',False)])
def test_commit_refuses_failed_or_stale_checks(setup,attribute,value):
    client,session=setup;setattr(session,attribute,value)
    response=client.put('/api/pods/p/blueprints/b/commit',json={})
    assert response.status_code==409
    assert session.writes==[]


def test_commit_only_deploys_checked_version(setup):
    client,session=setup
    response=client.put('/api/pods/p/blueprints/b/commit',json={})
    assert response.status_code==200
    assert session.writes[0][1]['version']==42


def test_partial_apply_blocks_commit(setup):
    client,session=setup
    monitor.settings_store.save('["p", "b"]', {'last_error':'Interrupted apply'})
    assert client.put('/api/pods/p/blueprints/b/commit',json={}).status_code==409
    assert not session.writes


def test_partial_microsegmentation_apply_blocks_commit(setup):
    client,session=setup
    monitor.microseg_store.save('microseg:["p", "b"]', {
        'draft': {}, 'last_error':'Interrupted MicroSegmentation apply'
    })
    response=client.put('/api/pods/p/blueprints/b/commit',json={})
    assert response.status_code==409
    assert 'MicroSegmentation' in response.json['error']
    assert not session.writes


def test_microsegmentation_drift_blocks_commit(setup):
    client,session=setup
    monitor.microseg_store.save('microseg:["p", "b"]', {
        'draft': {}, 'managed': {'policy:policy': {
            'label':'alm-mseg-owned',
            'payload': {'label':'alm-mseg-owned','condition':'system_id in ["SER1"]',
                        'configlet':{'display_name':'alm-mseg-owned','generators':[]}},
        }},
    })
    response=client.put('/api/pods/p/blueprints/b/commit',json={})
    assert response.status_code==409
    assert 'drift' in response.json['error'].lower()
    assert not session.writes
