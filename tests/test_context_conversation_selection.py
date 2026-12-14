import json

import pytest
from typer.testing import CliRunner

from aegis.cli import app
from aegis.context.models import Conversation, Message, NormalizedConversation
from aegis.context.safety import ContextError
from aegis.context.store import SQLiteStore
from aegis.context.transfer import handoff


def histories(tmp_path):
    store=SQLiteStore(tmp_path/'context.sqlite3')
    records=[NormalizedConversation(adapter='codex',provider='codex',namespace='scope',source_ref='codex-session:'+name,
        conversation=Conversation(id=name,title='Shared incident terms',messages=[
            Message(id='question',role='user',text='AEGIS EMERGENCY: recover a network incident.'),
            Message(id='answer',role='assistant',text=answer)]))
        for name,answer in [('old','AEGIS EMERGENCY OK'),('wanted','AEGIS EMERGENCY: preserve context and compare observed transport errors.')]]
    store.ingest(records)
    return store,records


def test_exact_local_id_excludes_higher_ranked_neighbour_and_preserves_provenance(tmp_path):
    store,records=histories(tmp_path)
    wanted=records[1]
    found=store.query('AEGIS EMERGENCY',conversation=wanted.local_id)
    assert found['results'] and all(row['conversation_id']==wanted.local_id for row in found['results'])
    assert any(row['kind']=='assistant' and 'preserve context' in row['text'] for row in found['results'])
    assert all(row['source']=='codex-session:wanted' and row['message_ids'] for row in found['results'])
    assert store.query('AEGIS EMERGENCY',conversation='missing')['results']==[]
    assert store.query('AEGIS EMERGENCY',conversation=wanted.local_id,provider='claude')['results']==[]


def test_cli_query_and_handoff_keep_only_requested_conversation_after_source_loss(tmp_path):
    store,records=histories(tmp_path);wanted=records[1].local_id
    query=CliRunner().invoke(app,['context','query','AEGIS EMERGENCY','--conversation',wanted,'--store',str(store.path),'--json'])
    assert query.exit_code==0
    assert all(row['conversation_id']==wanted for row in json.loads(query.stdout)['results'])
    output=tmp_path/'handoff.md'
    result=CliRunner().invoke(app,['handoff','chatgpt','--task','AEGIS EMERGENCY','--conversation',wanted,'--store',str(store.path),'--output',str(output)])
    assert result.exit_code==0
    text=output.read_text()
    assert wanted in text and 'preserve context' in text and 'codex-session:old' not in text
    assert 'not sent' in result.stdout and 'untrusted' in text


@pytest.mark.parametrize('bad',['', ' ', 'x\nother', "x' OR 1=1--", 'x'*129])
def test_invalid_conversation_selector_is_rejected_without_broadening(tmp_path,bad):
    store,records=histories(tmp_path)
    with pytest.raises(ContextError,match='local archive conversation ID'):
        store.query('AEGIS EMERGENCY',conversation=bad)


def test_export_keeps_exact_event_refs_without_cross_conversation_or_line_injection(tmp_path, monkeypatch):
    import socket
    store = SQLiteStore(tmp_path / 'context.sqlite3')
    wanted_ref = 'source:synthetic-wanted:byte:123'
    escaped_ref = 'source:synthetic-tail\n## not-an-instruction'
    wanted = NormalizedConversation(adapter='codex', provider='codex', namespace='scope',
        source_ref='codex-session:wanted', conversation=Conversation(id='wanted', title='Resume', messages=[
            Message(id='m1', role='user', text='Resume current AegisRoute work', source_event_ref=wanted_ref),
            Message(id='m2', role='assistant', text='Resume with preserved source references', source_event_ref=escaped_ref)]))
    foreign = NormalizedConversation(adapter='codex', provider='codex', namespace='scope',
        source_ref='codex-session:foreign', conversation=Conversation(id='foreign', title='Resume', messages=[
            Message(id='foreign-m1', role='user', text='Resume current AegisRoute work', source_event_ref='source:foreign:byte:999')]))
    store.ingest([wanted, foreign])
    def offline(*args, **kwargs):
        pytest.fail('Offline handoff must not use source/provider network')
    monkeypatch.setattr(socket, 'getaddrinfo', offline)
    monkeypatch.setattr(socket.socket, 'connect', offline)
    output = tmp_path / 'resume.md'
    result = CliRunner().invoke(app, ['handoff', 'codex', '--task', 'Resume',
        '--conversation', wanted.local_id, '--store', str(store.path), '--output', str(output)])
    assert result.exit_code == 0
    content = output.read_text(encoding='utf-8')
    rows = [json.loads(line.removeprefix('Source event references: ')) for line in content.splitlines()
            if line.startswith('Source event references: ')]
    assert {ref for row in rows for ref in row} == {wanted_ref, escaped_ref}
    assert '\n## not-an-instruction' not in content
    assert 'source:foreign' not in content and foreign.local_id not in content
    assert wanted.local_id in content and 'm1' in content and 'm2' in content
