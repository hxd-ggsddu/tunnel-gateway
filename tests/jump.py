"""Exercise a private reverse SSH listener and independent host pins in integration.sh."""
import os
from pathlib import Path
import subprocess as sp


def check(api, start, wait, ready, getrule, backend, sid, srv, multiple):
    jump = os.environ['TG_JUMP_NS']
    assert len({os.readlink(f'/proc/{p}/ns/net') for p in ('self', jump, backend)}) == 3
    prefix = ['nsenter', '-t', jump, '-n']
    start(prefix + ['/usr/sbin/sshd', '-D', '-e', '-f', os.path.abspath('jump.conf')], start_new_session=True)

    def listening(port):
        return sp.check_output(prefix + ['ss', '-Hln4t', f'sport = :{port}'], text=True).strip()

    def reverse():
        proc = start(['nsenter', '-t', backend, '-n', 'ssh', '-F', '/dev/null', '-NT',
                      '-o', 'BatchMode=yes', '-o', 'ExitOnForwardFailure=yes',
                      '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile=secrets/known_hosts',
                      '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none',
                      '-i', 'secrets/jump-key', '-p', '2222',
                      '-R', '127.0.0.1:42222:10.72.0.2:2222', 'nobody@10.76.0.1'])
        wait(lambda: listening(42222))
        assert '127.0.0.1:42222' in listening(42222) and proc.poll() is None
        return proc

    wait(lambda: all(ip in listening(2222) for ip in ('10.75.0.2:2222', '10.76.0.1:2222')))
    addr = dict(host='10.75.0.2', port=2222)
    fp = api('fingerprint', 'POST', addr)['fingerprint']
    assert fp != srv['fingerprint']
    assert fp == sp.check_output(['ssh-keygen', '-lf', 'secrets/jump-host.pub'], text=True).split()[1]
    parent = dict(**addr, name='云跳板机', username='nobody', authType='privateKey',
                  privateKey=Path('secrets/jump-key').read_text(), fingerprint=fp)
    pid = api('servers', 'POST', parent)['id']
    api('servers/'+pid+'/test', 'POST')
    target = dict(host='127.0.0.1', port=42222, jumpServerId=pid)
    error = api('fingerprint', 'POST', target, want=502)['error']
    assert '反向隧道' in error and '云跳板机' in error, error
    error = api('fingerprint', 'POST', dict(target, port=42223), want=502)['error']
    assert '禁止转发' in error, error
    proc = reverse()
    api('fingerprint', 'POST', dict(target, jumpServerId=''), want=502)
    assert api('fingerprint', 'POST', target)['fingerprint'] == srv['fingerprint']
    leaf = dict(srv, **target, name='内网 SSH')
    api('servers/'+sid, 'PUT', dict(leaf, fingerprint=fp))
    assert '指纹不匹配' in api('servers/'+sid+'/test', 'POST', want=502)['error']
    api('servers/'+sid, 'PUT', leaf)
    api('servers/'+sid+'/test', 'POST')
    api('servers/'+pid, 'DELETE', want=409)
    api('servers/'+pid, 'PUT', dict(parent, jumpServerId=sid), want=400)
    print('PASS reverse SSH loopback, independent credentials, host pins, ACL and parent references')
    rule = dict(name='跳板机验证', serverId=sid, listenHost='127.0.0.1', listenPort=63305,
                targetHost='10.81.0.11' if multiple else '127.0.0.1',
                targetPort=3306, sources='127.0.0.1', enabled=True)
    tid = api('tunnels', 'POST', rule)['id']
    ready(tid)
    listeners = sp.check_output(['ss', '-Hln4t'], text=True)
    assert ':63305 ' in listeners and ':60018 ' not in listeners and ':42222 ' not in listeners
    proc.terminate()
    proc.wait(5)
    wait(lambda: not listening(42222))
    wait(lambda: '反向隧道' in getrule(tid)['message'])
    reverse()
    ready(tid)
    api('servers/'+pid, 'PUT', dict(parent, fingerprint=srv['fingerprint']))
    wait(lambda: getrule(tid)['state'] == 'error')
    assert '云跳板机' in getrule(tid)['message'] and '指纹不匹配' in getrule(tid)['message']
    api('servers/'+pid, 'PUT', parent)
    ready(tid)
    api('tunnels/'+tid, 'DELETE')
    print('PASS no local relay listener, reverse link recovery and dependent tunnel reconciliation')
    return sid
