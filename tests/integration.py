"""Black-box Linux integration suite for the compiled release. Uses only local fixtures."""
import json, os, secrets, signal, socket, ssl, subprocess as sp, sys, time, urllib.error, urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

client, backend = sys.argv[1:]
assert Path("/proc/1/comm").read_text().strip()=="bash" and os.getppid()==1, "use integration.sh"
assert os.readlink("/proc/self/ns/net")!=os.readlink(f"/proc/{backend}/ns/net")
multiple = os.environ.get('TG_MULTIPLE') == '1'
gw = "10.80.0.10" if multiple else "10.71.0.10"
local_admin = multiple and os.environ.get('TG_LOCAL_ADMIN') == '1'
web = '127.0.0.1:18443' if local_admin else gw + (":18443" if multiple else ":18080")
db = Path("db")
unix = str(Path("control.sock").absolute())
token = ""
procs = []

def start(args, **kwargs):
    p = sp.Popen(args, **kwargs)
    procs.append(p)
    return p

def wait(pred, timeout=12):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            value = pred()
            if value:
                return value
        except (OSError, urllib.error.URLError, FileNotFoundError) as e:
            last = e
        time.sleep(.08)
    raise AssertionError("Timed out waiting for " + str(pred) + " " + str(last))

def api(path,method='GET',body=None,want=200,origin=None):
    context = ssl.create_default_context(cafile=str(db/'gateway.crt'))
    headers = {'Authorization':'Bearer '+token,'Content-Type':'application/json','X-TG-Request':'1'}
    if origin:
        headers['Origin'] = origin
    req = urllib.request.Request('https://'+web+'/api/'+path,method=method,headers=headers,
        data=json.dumps(body or {}).encode() if method!='GET' else None)
    try:
        with urllib.request.urlopen(req,context=context,timeout=17) as r:
            status,data=r.status,r.read()
    except urllib.error.HTTPError as ex:
        status,data=ex.code,ex.read()
    if status!=want:
        raise AssertionError((path,method,want,status,data[:160]))
    return json.loads(data)

echo = """
import socketserver, sys
class H(socketserver.BaseRequestHandler):
 def handle(self):
  b=b''
  while True:
   chunk=self.request.recv(8192)
   if not chunk: break
   b+=chunk
  self.request.sendall((str(self.server.server_address[1])+':').encode()+b)
class Test(socketserver.ThreadingTCPServer):
 allow_reuse_address=True
Test(('127.0.0.1',int(sys.argv[1])),H).serve_forever()
"""
sender = """
import socket, sys
host,port,ip,payload=sys.argv[1:]
try:
 s=socket.create_connection((host,int(port)),2,source_address=(ip,0))
 s.settimeout(3)
 s.sendall(payload.encode())
 s.shutdown(socket.SHUT_WR)
 data=b''
 while True:
  chunk=s.recv(8192)
  if not chunk: break
  data+=chunk
 print(data.decode())
except OSError: print('refused')
"""
def connect(port,host=gw,source='10.71.0.12',payload='ok'):
    return sp.check_output(['nsenter','-t',client,'-n','python3','-c',sender,host,str(port),source,payload],text=True,timeout=7).strip()
def expect(port,response,**kw):
    result=connect(port,**kw)
    assert result==response,(port,result,response)
def sshd():
    return start(['nsenter','-t',backend,'-n','/usr/sbin/sshd','-D','-e','-f',os.path.abspath('sshd.conf')],start_new_session=True)
def service():
    p=start(['setpriv','--reuid=nobody','--regid='+str(os.stat('.').st_gid),'--clear-groups','./gw','-listen',web,'-data-dir','db','-socket',unix])
    wait(lambda: (db/'gateway.crt').exists() and api('status'))
    return p
def getrule(id):
    return next((t for t in api('state')['tunnels'] if t['id']==id),{})
def ready(id):
    return wait(lambda:getrule(id).get("state")=="ready")
def ssh_target(port):
    return start(['nsenter','-t',backend,'-n','python3','-c',echo,str(port)])
def router():
    # The service account is separate and only has CAP_NET_ADMIN.
    gid=str(os.stat('.').st_gid)
    p=start(['setpriv','--reuid=daemon','--regid='+gid,'--clear-groups','--inh-caps=+net_admin','--ambient-caps=+net_admin','./gw','-router','-socket',unix,'-reserve','18080,2223'])
    wait(lambda:os.path.exists(unix))
    return p

try:
    os.chmod('.',0o775)
    if not multiple:
        loopback_only=socket.socket()
        loopback_only.bind(('127.0.0.1',3306))
        loopback_only.listen()
        on_lan=socket.socket()
        on_lan.bind((gw,8999))
        on_lan.listen()
        for n in (3306,6379,4444,2223):
            ssh_target(n)
    ssh = sshd()
    if not multiple:
        routing=router()
    main=service()
    assert not api('status')['initialized']
    api('state',want=401)
    admin={'username':'labadmin','password':secrets.token_hex(24)}
    api('setup','POST',admin,want=403)
    admin['token']=(db/'bootstrap.token').read_text().strip()
    api('setup','POST',admin,want=403,origin='https://unknown.invalid')
    token=api('setup','POST',admin)['token']
    assert not (db/'bootstrap.token').exists()
    api('setup','POST',admin,want=409)
    print('PASS unique administrator, TLS, token and cross-origin policy')
    fp=api('fingerprint','POST',{'host':'10.72.0.2','port':2222})['fingerprint']
    expected=sp.check_output(['ssh-keygen','-lf','secrets/host.pub'],text=True).split()[1]
    assert fp==expected
    srv={'name':'Ubuntu 测试跳板机' if multiple else 'fixture','host':'10.72.0.2','port':2222,'username':'nobody','authType':'privateKey',
         'privateKey':Path('secrets/client').read_text(),'passphrase':Path('secrets/passphrase').read_text().strip(),'fingerprint':'SHA256:'+'A'*43}
    sid=api('servers','POST',srv)['id']
    mismatch=api('servers/'+sid+'/test','POST',want=502)
    assert '指纹' in mismatch['error'],mismatch
    srv['fingerprint']=fp
    api('servers/'+sid,'PUT',srv)
    api('servers/'+sid+'/test','POST')
    for secret in (admin['password'],srv['passphrase'],'BEGIN OPENSSH PRIVATE KEY'):
        assert secret not in (db/'config.json').read_text() and secret not in str(api('state'))
    print('PASS real OpenSSH, verified host pin, encrypted Ed25519 key and credential redaction')
    if multiple:
        import multiple_targets
        def restart():
            global main, token
            main.terminate()
            main.wait(10)
            main=service()
            api('state',want=401)
            token=api('login','POST',admin)['token']
        if local_admin:
            assert api('state')['gateway']=='127.0.0.1'
            assert gw in api('state')['hosts']
            assert connect(18443,host=gw,source='10.80.0.31')=='refused'
            print('PASS localhost-only administration, management port closed to LAN')
        targets=os.environ['TG_TARGET_NS'].split(',')
        if os.environ.get('TG_DATABASES')=='1':
            import business
            business.check(api,sid,start,wait,ready,gw,targets,restart,client,connect,admin['password'])
        else:
            multiple_targets.check(api,sid,start,connect,ready,gw,targets,restart)
        sys.exit(0)
    rule={'name':'host','serverId':sid,'targetHost':'127.0.0.1','listenHost':gw,'sources':'10.71.0.12','exclude':'4444','mode':'host','enabled':True}
    api('tunnels','POST',dict(rule,sources='0.0.0.0/0'),want=409)
    tid=api('tunnels','POST',rule)['id']
    api('tunnels','POST',rule,want=409)
    api('servers/'+sid,'DELETE',want=409)
    ready(tid)
    wait(lambda:8999 in getrule(tid).get('reserved',[]))
    assert 3306 not in getrule(tid)['reserved']
    expect(3306,'3306:ok')
    expect(6379,'6379:ok')
    expect(4444,'refused')
    expect(2223,'refused')
    expect(3306,'refused',source='10.71.0.13')
    assert connect(18081) in ('','refused')
    ssh_target(8091)
    wait(lambda:connect(8091)=='8091:ok')
    print('PASS whole-host original ports, new service, source ACL, direct-relay denial, reserved ports')
    with ThreadPoolExecutor(8) as pool:
        out=list(pool.map(lambda i:connect(3306,payload='stream'+str(i)),range(24)))
        assert out==['3306:stream'+str(i) for i in range(24)]
    print('PASS 24 client requests, concurrent channels and TCP half-close')
    other=dict(rule,mode='single',listenHost='10.71.0.11',listenPort=33306,targetPort=3306,name='single')
    stid=api('tunnels','POST',other)['id']
    ready(stid)
    expect(33306,'3306:ok',host='10.71.0.11')
    api('tunnels/'+stid+'/stop','POST')
    expect(33306,'refused',host='10.71.0.11')
    api('tunnels/'+stid+'/start','POST')
    ready(stid)
    expect(33306,'3306:ok',host='10.71.0.11')
    print('PASS single port, start/stop, socket release')
    alias=dict(other,name='exception',listenHost=gw,listenPort=4444,targetPort=6379)
    api('tunnels','POST',dict(alias,listenPort=4011),want=409)
    exception=api('tunnels','POST',alias)['id']
    ready(exception)
    expect(4444,'6379:ok')
    api('tunnels/'+tid,'PUT',dict(rule,exclude=''),want=409)
    api('tunnels/'+exception,'DELETE')
    expect(4444,'refused')
    print('PASS address-specific reservations, explicit single-port exception on the same IP')
    main.terminate();main.wait(10)
    wait(lambda:'tgw_v1_' not in sp.check_output(['nft','list','tables'],text=True))
    main=service()
    api('state',want=401)
    token=api('login','POST',admin)['token']
    ready(tid);ready(stid)
    expect(3306,'3306:ok')
    expect(33306,'3306:ok',host='10.71.0.11')
    print('PASS process restart, session invalidation, startup restore')
    routing.terminate();routing.wait(10)
    wait(lambda:getrule(tid)['state']!='ready')
    routing=router()
    ready(tid);expect(3306,'3306:ok')
    print('PASS independent routing component failure and recovery')
    previous_retries=getrule(tid)['retries']
    sp.run(['ip','link','set','b0','down'],check=True)
    for item in Path('/proc').glob('[0-9]*/comm'):
        try:
            if item.read_text().strip().startswith('sshd') and os.readlink(item.parent/"ns/net")==os.readlink(f"/proc/{backend}/ns/net"):
                os.kill(int(item.parent.name),signal.SIGKILL)
        except (FileNotFoundError,ProcessLookupError):
            pass
    ssh.wait(5)
    sp.run(['ip','link','set','b0','up'],check=True)
    ssh=sshd()
    wait(lambda:getrule(tid).get('retries',0)>previous_retries)
    ready(tid)
    expect(6379,'6379:ok')
    print('PASS SSH drop and automatic reconnect')
    # A route table removed by a firewall reload is recreated on the next check.
    if os.environ.get('TG_EXTENDED') == '1':
        sp.run(['nft','flush','chain','ip','tgw_v1_0a47000a','ingress'],check=True)
        wait(lambda:connect(3306)=='3306:ok',timeout=14)
        print('PASS reconciliation after firewall rule reload')
        time.sleep(23)
        expect(6379,'6379:ok')
        print('PASS SSH keepalive and route lease renewal')
    api('tunnels/'+tid+'/stop','POST')
    wait(lambda:connect(3306)=='refused')
    api('tunnels/'+tid,'DELETE')
    api('tunnels/'+stid,'DELETE')
    api('servers/'+sid,'DELETE')
    api('logout','POST')
    api('state',want=401)
    print('PASS delete and logout')
finally:
    for p in reversed(procs):
        if p.poll() is None:
            p.terminate()
            try:p.wait(timeout=4)
            except sp.TimeoutExpired:p.kill()

