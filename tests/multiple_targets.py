"""An isolated regression test for single-port rules sharing one SSH profile.
Run through tests/integration.sh with TG_MULTIPLE=1. All networks are private test namespaces.
"""
from concurrent.futures import ThreadPoolExecutor
import os, socket
from pathlib import Path

ECHO = """
import socketserver,sys
class Endpoint(socketserver.BaseRequestHandler):
 def handle(self):
  request=self.request.recv(512)
  self.request.sendall(('%s:%s/'%self.server.server_address).encode()+request)
class Echo(socketserver.ThreadingTCPServer):
 allow_reuse_address=True
with Echo((sys.argv[1],int(sys.argv[2])),Endpoint) as s:
 print("listening",flush=True)
 s.serve_forever()
"""

def check(api, sid, start, connect, ready, gateway, targets, restart):
    assert gateway == '10.80.0.10'
    assert len(targets)==2
    assert 'wholeAvailable' not in api('state')
    for host, pid in zip(('10.81.0.11','10.81.0.12'),targets):
        assert os.readlink(f'/proc/{pid}/ns/net')!=os.readlink('/proc/self/ns/net')
        for port in [3306,6379]:
            p=start(['nsenter','-t',pid,'-n','python3','-u','-c',ECHO,host,str(port)],stdout=-1,text=True)
            assert p.stdout.readline().strip()=='listening'

    def batch_data(entries):
        return dict(serverId=sid,listenHost='',sources='10.80.0.31,10.80.0.32',enabled=True,
                    rows='\n'.join(f'{gateway}:{listen}\t{host}:{port}' for listen,host,port in entries))

    def run_case(entries):
        body=batch_data(entries)
        preview=api('tunnels/batch','POST',body)
        assert not preview['saved'] and len(preview['rules'])==len(entries)
        assert not api('state')['tunnels']
        assert [(r['listenPort'],r['targetHost'],r['targetPort']) for r in preview['rules']]==entries
        assert all(r['listenHost']==gateway and r['mode']=='single' for r in preview['rules'])
        saved=api('tunnels/batch','POST',dict(body,commit=True))
        assert saved['saved'] and saved['rules']==preview['rules']
        rules=api('state')['tunnels']
        assert len(rules)==4
        by_port={r['listenPort']:r for r in rules}
        cases=[(by_port[listen]['id'],listen,dest,port) for listen,dest,port in entries]
        for tid, *_ in cases:
            ready(tid)
        api('tunnels/batch','POST',dict(body,commit=True),want=409)
        assert len(api('state')['tunnels'])==4
        print('PASS batch preview, atomic commit and duplicate submission rejection')
        def request(j):
            tid, listen, destination, port=cases[j%4]
            source='10.80.0.31' if j<4 else '10.80.0.32'
            tag='test-'+str(j)
            reply=connect(listen,host=gateway,source=source,payload=tag)
            assert reply==f'{destination}:{port}/{tag}', (listen,reply)
        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(request,range(8)))
        for tid,listen,dest,port in cases:
            print(f'PASS {gateway}:{listen} -> {dest}:{port} (two clients)')
            assert connect(listen,host=gateway,source='10.80.0.33') in ('refused','')
        assert connect(49123,host=gateway,source='10.80.0.31')=='refused'
        restart()
        for tid,*_ in cases:
            ready(tid)
        for j in range(4):
            request(j)
        print('PASS all four rules and SSH credentials restored on gateway restart')
        if entries[0][0]==13306:
            local=dict(body,sources='127.0.0.1',rows=Path('loopback.txt').read_text(),commit=True)
            saved=api('tunnels/batch','POST',local)
            assert len(saved['rules'])==4
            local_rules=[r for r in api('state')['tunnels'] if r['listenHost']=='127.0.0.1']
            assert len(local_rules)==4
            for r in local_rules:
                ready(r['id'])
            for j,(listen,destination,port) in enumerate(entries):
                with socket.create_connection(('127.0.0.1',listen),timeout=5) as sock:
                    sock.sendall(b'host')
                    sock.shutdown(socket.SHUT_WR)
                    assert sock.makefile('rb').read()==f'{destination}:{port}/host'.encode()
                request(j)
            for r in local_rules:
                api('tunnels/'+r['id'],'DELETE')
            print('PASS 4 same-port loopback rules plus 4 LAN rules, matching eight destinations')
        for tid,*_ in cases:
            api('tunnels/'+tid,'DELETE')
        assert not api('state')['tunnels']
        print('PASS unauthorized source denied, unconfigured port closed, rules removed')

    orig=[(3306,'10.81.0.11',3306),(6379,'10.81.0.11',6379),
          (23306,'10.81.0.12',3306),(26379,'10.81.0.12',6379)]
    run_case(orig)
    before=batch_data(orig)
    assert not api('tunnels/batch','POST',before)['saved']
    with socket.socket() as mysql, socket.socket() as redis:
        for sock,port in [(mysql,3306),(redis,6379)]:
            sock.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
            sock.bind(('0.0.0.0',port));sock.listen()
            conflict=dict(name='occupied',serverId=sid,mode='single',listenHost=gateway,listenPort=port,
                          targetHost='10.81.0.11',targetPort=port,enabled=True,sources='10.80.0.31')
            api('tunnels','POST',conflict,want=409)
        assert not api('state')['tunnels']
        for commit in [False,True]:
            err=api('tunnels/batch','POST',dict(before,commit=commit),want=409)
            assert '3306' in err['error'] and '6379' in err['error'] and err['field']=='rows'
            assert not api('state')['tunnels']
        print('PASS port conflicts after preview, both errors reported, neither free rule saved')
        run_case([(13306,'10.81.0.11',3306),(16379,'10.81.0.11',6379),*orig[2:]])
    api('servers/'+sid,'DELETE')
    api('logout','POST')
    print('MULTIPLE_TARGETS_PASS')

