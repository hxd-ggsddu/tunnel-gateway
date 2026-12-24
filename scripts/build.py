"""Build Linux tarballs and single-command installers. No secrets or test data enter dist."""
import gzip, hashlib, io, json, os, pathlib, subprocess as sp, tarfile
from pathlib import Path

base=Path(__file__).resolve().parents[1]
os.chdir(base)
out=base/'dist'
out.mkdir(exist_ok=True)
build=base/'build'
build.mkdir(exist_ok=True)
def sha(b):
    return hashlib.sha256(b).hexdigest()

def src(path):
    return Path(path).read_bytes().replace(b'\r\n',b'\n')

licenses=b'Go toolchain and standard library\n'+src(Path(sp.check_output(['go','env','GOROOT'],text=True).strip())/'LICENSE')
mods=sp.check_output(['go','list','-m','-f','{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}','all'],text=True)
for line in mods.splitlines():
    if not line.strip(): continue
    name,ver,where=line.split(' ',2)
    if name not in ['golang.org/x/crypto','golang.org/x/term','golang.org/x/sys']:continue
    licenses+=('\n'+name+' '+ver+'\n').encode()+src(Path(where)/'LICENSE')
checks=[]
for target,cpu in [('x64','amd64'),('arm64','arm64')]:
    env=dict(os.environ,GOOS='linux',GOARCH=cpu,CGO_ENABLED='0')
    binary=build/('tunnel-gateway-'+target)
    sp.run(['go','build','-trimpath','-buildvcs=false','-ldflags=-s -w -buildid=','-o',str(binary),'./cmd/tunnel-gateway'],check=True,env=env)
    version=sp.check_output(['go','version','-m',str(binary)],text=True).splitlines()[0].split(': ')[-1]
    name='tunnel-gateway-linux-'+target
    files={
      'ARCH':(target+'\n').encode(),
      'bin/tunnel-gateway':binary.read_bytes(),
      'systemd/tunnel-gateway.service':src('systemd/tunnel-gateway.service'),
      'systemd/tunnel-gateway-route.service':src('systemd/tunnel-gateway-route.service'),
      'install.sh':src('scripts/install.sh'),
      'tunnel-gatewayctl':src('scripts/tunnel-gatewayctl'),
      'README.md':src('README.md'),
      'THIRD-PARTY-NOTICES.txt':licenses,
    }
    files['SHA256SUMS']=''.join(f'{sha(data)}  {path}\n' for path,data in files.items()).encode()
    archive=io.BytesIO()
    with gzip.GzipFile(fileobj=archive,mode='wb',mtime=0,compresslevel=8) as gz:
        with tarfile.open(mode='w',fileobj=gz,format=tarfile.USTAR_FORMAT) as tar:
            for path,content in files.items():
                info=tarfile.TarInfo(name+'/'+path)
                info.size=len(content)
                info.mode=0o755 if path in ['bin/tunnel-gateway','install.sh','tunnel-gatewayctl'] else 0o644
                info.uid=info.gid=0
                info.mtime=0
                tar.addfile(info,io.BytesIO(content))
    payload=archive.getvalue()
    header=src('scripts/self-extract.sh').replace(b'@DIGEST@',sha(payload).encode()).replace(b'@FOLDER@',name.encode())
    assert header.endswith(b'__TUNNEL_GATEWAY_ARCHIVE__\n')
    for suffix,content in [('.run',header+payload),('.tar.gz',payload)]:
        (out/(name+suffix)).write_bytes(content)
        checks.append(f'{sha(content)}  {name}{suffix}\n')
        print(version, name+suffix,len(content))
(out/'SHA256SUMS').write_bytes(''.join(checks).encode())
(out/'部署使用说明.md').write_bytes(src('README.md'))

