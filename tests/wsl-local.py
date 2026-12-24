"""Windows-only local smoke test. No service installation, CLI secrets or firewall changes."""
from pathlib import Path
import base64, json, socket, ssl, subprocess as sp, sys, urllib.request

probe = r"""
from pathlib import Path
import base64, ipaddress, json, os, select, socket, subprocess as sp, tempfile, time, urllib.request
from contextlib import closing
# Accept an explicit WSL interface address, or select a private LAN address.
links=json.loads(sp.check_output(["ip","-j","-4","addr","show","scope","global"]))
addresses=[a["local"] for link in links for a in link["addr_info"]
           if ipaddress.ip_address(a["local"]).is_private]
lan_ip=sys.argv[1] if len(sys.argv)>1 else next(iter(addresses),None)
if lan_ip not in addresses:
    sys.exit("Usage: python tests/wsl-local.py [WSL private IPv4 address]")
with tempfile.TemporaryDirectory(prefix="tg-local-") as tmp:
    for p in [3306,6379,23306,26379,13306,16379,18443]:
        with closing(socket.socket()) as s:
            try:
                s.bind((lan_ip,p))
                print("LAN bind",p,"available",flush=True)
            except OSError as e:
                print("LAN bind",p,e.strerror,flush=True)
    checks=[]
    for port in (23306,26379,13306,16379):
        lan=socket.socket()
        lan.bind((lan_ip,port))
        loop=socket.socket()
        loop.bind(("127.0.0.1",port))
        loop.settimeout(8)
        loop.listen(1)
        checks.append((lan,loop))
    print("LOCAL READY",flush=True)
    for lan,loop in checks:
        with closing(lan),closing(loop):
            peer,addr=loop.accept()
            with closing(peer):
                assert addr[0]=="127.0.0.1",addr[0]
                peer.sendall(("local-"+str(loop.getsockname()[1])).encode())
    with sp.Popen(['./build/tunnel-gateway-x64','-listen','127.0.0.1:18443','-data-dir',tmp,'-socket',tmp+'/unused.sock'],
                  stdout=sp.DEVNULL,stderr=sp.DEVNULL,stdin=sp.DEVNULL) as gw:
        try:
            for _ in range(100):
                if gw.poll() is not None:
                    raise RuntimeError("Gateway startup failed")
                if (Path(tmp)/'gateway.crt').is_file():
                    print('CERT '+base64.b64encode((Path(tmp)/'gateway.crt').read_bytes()).decode(),flush=True)
                    select.select([0],[],[],18)
                    break
                time.sleep(0.05)
        finally:
            gw.terminate()
            gw.wait(8)
"""
assert sys.platform=='win32'
with sp.Popen(['wsl.exe','-d','Ubuntu','--exec','python3','-u','-c',probe,*sys.argv[1:]],
              stdin=sp.PIPE,stdout=sp.PIPE, text=True,encoding='utf-8') as wsl:
    try:
        cert=None
        for line in wsl.stdout:
            if line.strip()=="LOCAL READY":
                for port in (23306,26379,13306,16379):
                    with socket.create_connection(("127.0.0.1",port),timeout=5) as sock:
                        assert sock.makefile("rb").read()==("local-"+str(port)).encode()
                print('PASS Windows -> WSL loopback 23306,26379,13306,16379 with simultaneous LAN bind')
                continue
            if line.startswith("CERT "):
                cert=base64.b64decode(line.split()[1]).decode()
                break
            print(line.strip())
        assert cert
        ctx=ssl.create_default_context(cadata=cert)
        op=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ctx))
        url='https://127.0.0.1:18443/'
        with op.open(url+'api/status',timeout=5) as resp:
            data=json.load(resp)
            assert not data['initialized'] and not data['authenticated']
            print('PASS Windows -> WSL HTTPS localhost',data['version'])
        with op.open(url,timeout=5) as resp:
            assert '批量映射' in resp.read().decode()
            print('PASS management page served with trusted temporary certificate')
    finally:
        wsl.stdin.close()
        wsl.wait(25)
    assert wsl.returncode==0
    print('PASS temporary process closed, no permanent installation')
