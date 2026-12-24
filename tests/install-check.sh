#!/usr/bin/env bash
set -Eeuo pipefail
[[ -f /root/result && $(cat /etc/hostname) == tg-lab && $(cat /run/systemd/container) == tg-lab ]]
exec >>/root/result 2>&1
trap 'rc=$?; echo "exit=$rc"; if ((rc));then systemctl --no-pager status tunnel-gateway tunnel-gateway-route || true; journalctl -b -u tunnel-gateway -u tunnel-gateway-route -n 25 --no-pager;fi; systemctl --no-block exit "$rc" || true' EXIT
echo 'Testing private PID 1'
cat /proc/1/comm
cd /root
pkg=test.run
args=()
address=10.86.0.20
port=18080
if [[ -f previous.run ]];then pkg=previous.run;fi
if [[ -f local ]];then
 address=127.0.0.1
 port=18443
 args=(--ip "$address" --port "$port")
fi
export TG_URL="https://$address:$port"
export TG_PORT="$port"
if bash test.run --ip 0.0.0.0 > /root/wrong 2>&1;then exit 1;fi
if bash test.run --ip 203.0.113.1 > /root/wrong 2>&1;then exit 1;fi
if bash test.run --ip 127.0.0.2 > /root/wrong 2>&1;then exit 1;fi
echo 'PASS rejected wildcard, public and unspecified loopback addresses'
bash "$pkg" "${args[@]}" > /root/output
grep -v 'setup=' /root/output
grep -q '#setup=' /root/output
grep -Fq "$TG_URL/" /root/output
systemctl is-enabled tunnel-gateway
systemctl is-active tunnel-gateway tunnel-gateway-route
systemd-analyze verify /etc/systemd/system/tunnel-gateway*.service
stat -c '%a %U %G %n' /var/lib/tunnel-gateway /var/lib/tunnel-gateway/master.key /run/tunnel-gateway-route/control.sock
python3 - <<'PY'
import os,urllib.request,ssl,json,pathlib,secrets
base=pathlib.Path('/var/lib/tunnel-gateway')
token=(base/'bootstrap.token').read_text().strip()
payload={'username':'sample','password':secrets.token_hex(24),'token':token}
context=ssl.create_default_context(cafile=str(base/'gateway.crt'))
req=urllib.request.Request(os.environ['TG_URL']+'/api/setup',headers={'Content-Type':'application/json','X-TG-Request':'1'},data=json.dumps(payload).encode())
with urllib.request.urlopen(req,context=context) as r:
 assert r.status==200
 assert json.load(r)['token']
assert not (base/'bootstrap.token').exists()
PY
sha256sum /var/lib/tunnel-gateway/{config.json,master.key,gateway.key} > /root/oldsha
echo "Testing upgrade"
bash test.run > /root/upgraded
grep -v 'setup=' /root/upgraded
if grep -q '#setup=' /root/upgraded;then exit 1;fi
grep -Fq "$TG_URL/" /root/upgraded
grep -Fq '1.1.1' /root/upgraded
if [[ -f local ]];then
 ss -H -lnt "sport = :18443" | grep -F '127.0.0.1:18443'
 [[ $(ss -H -lnt 'sport = :18443' | wc -l) == 1 ]]
 echo 'PASS localhost-only management installation and upgrade'
fi
sha256sum --check /root/oldsha
systemctl is-active tunnel-gateway tunnel-gateway-route
/usr/local/sbin/tunnel-gatewayctl info
runuser -u tunnel-gateway -- python3 - "$TG_PORT" <<'PY'
import socket,json,sys
c=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
c.settimeout(5)
c.connect('/run/tunnel-gateway-route/control.sock')
c.sendall(json.dumps({'Host':'10.86.0.20','Sources':'10.86.0.3','Exclude':'2022'}).encode()+b'\n')
rule=json.loads(c.makefile().readline())
assert not rule['Error'], rule
assert set([22,int(sys.argv[1]),18081,2022])<=set(rule['Reserved'])
c.close()
print("PASS systemd capability separation and rule lifecycle")
PY
old=$(systemctl show --value -p MainPID tunnel-gateway)
systemctl kill --signal=KILL --kill-whom=main tunnel-gateway
for i in {1..40};do
 sleep .25
 if systemctl is-active --quiet tunnel-gateway && /usr/local/sbin/tunnel-gatewayctl info >/dev/null 2>&1;then break;fi
done
new=$(systemctl show --value -p MainPID tunnel-gateway)
[[ "$new" != "$old" && "$new" != 0 ]]
/usr/local/sbin/tunnel-gatewayctl info
test ! -f /var/lib/tunnel-gateway/bootstrap.token
sha256sum --check /root/oldsha
echo "PASS systemd crash recovery"
echo "SYSTEMD_INSTALL_PASS"

