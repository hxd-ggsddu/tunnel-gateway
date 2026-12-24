#!/usr/bin/env bash
set -Eeuo pipefail
umask 027
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
cd -- "$(dirname -- "$(readlink -f -- "$0")")"
die(){ echo "安装未完成  $*" >&2; exit 1; }
[[ $EUID == 0 ]] || die "请使用 sudo bash 安装包名.run 或 sudo bash install.sh"
[[ $(uname -s) == Linux && -d /run/systemd/system ]] || die "需要使用 systemd 的 Linux 主机"
for cmd in ip ss sha256sum install systemctl useradd groupadd getent awk sed runuser grep; do
  command -v "$cmd" >/dev/null || die "缺少命令 $cmd，请先补齐系统工具"
done
case $(uname -m) in
 x86_64) arch=x64 ;;
 aarch64|arm64) arch=arm64 ;;
 *) die "仅支持 x86_64 或 aarch64" ;;
esac
[[ $(<ARCH) == "$arch" ]] || die "架构不匹配，请使用 linux-$arch 部署包"
sha256sum --quiet -c SHA256SUMS || die "部署包校验失败"
bin/tunnel-gateway -version >/dev/null || die "程序无法运行，请检查架构和目录执行权限"
app=/opt/tunnel-gateway
conf=/etc/tunnel-gateway
db=/var/lib/tunnel-gateway
units=/etc/systemd/system
envfile=$conf/gateway.env
ctl=/usr/local/sbin/tunnel-gatewayctl
web=tunnel-gateway.service
route=tunnel-gateway-route.service
ipaddr=''
port=18080
extra=''
if [[ -f "$envfile" ]]; then
  old=$(sed -n 's/^TG_LISTEN=//p' "$envfile")
  ipaddr=${old%:*}
  port=${old##*:}
  extra=$(sed -n 's/^TG_EXTRA=//p' "$envfile")
fi
while (( $# )); do
 case "$1" in
   --ip) ipaddr=${2:?缺少管理 IP};shift 2 ;;
   --port) port=${2:?缺少端口};shift 2 ;;
   --reserve) extra=${2:?请提供保留端口，如 80,443};shift 2 ;;
   *) die "参数支持 --ip 内网IPv4或127.0.0.1 --port 18080 --reserve 80,443" ;;
 esac
done
port_valid(){ [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] && (( $1 <= 65535 )); }
port_valid "$port" && (( port != 22 && port != 18081 && port >= 1024 )) || die "管理端口应在 1024 到 65535 之间，18081 为整机中继预留"
if [[ -n "$extra" ]]; then
 [[ $extra =~ ^[0-9]+(,[0-9]+)*$ ]] || die "保留端口请用英文逗号分隔"
 IFS=, read -ra list <<<"$extra"
 (( ${#list[@]} < 125 )) || die "保留端口过多"
 for n in "${list[@]}";do port_valid "$n" || die "无效的保留端口 $n";done
fi
private(){ [[ $1 =~ ^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.) ]]; }
default_if=$(ip -4 route show default | awk 'NR==1 {print $5}')
candidates=$(ip -o -4 addr show scope global | awk '{split($4,ip,"/"); print $2,ip[1]}')
if [[ -z $ipaddr ]]; then
 while read -r dev addr; do
   private "$addr" || continue
   if [[ $dev == "$default_if" ]]; then ipaddr=$addr; break; fi
   [[ $dev =~ ^(veth|br-|docker|virbr|cni|flannel) ]] && continue
   [[ -n $ipaddr ]] || ipaddr=$addr
 done <<<"$candidates"
fi
if [[ $ipaddr == 127.0.0.1 ]]; then
 ip -o -4 addr show dev lo | awk 'split($4,a,"/") && a[1]=="127.0.0.1" {seen=1}END{exit !seen}' || die "请先启用本机回环地址 127.0.0.1"
else
 private "$ipaddr" && awk -v addr="$ipaddr" '$2==addr{seen=1}END{exit !seen}' <<<"$candidates" || die "请用 --ip 指定网卡上已配置的内网 IPv4 地址，或使用 127.0.0.1 仅在本机管理。"
fi
listen="$ipaddr:$port"
sshport=$(awk '{print $4}' <<<"${SSH_CONNECTION:-}")
protected="$port"
if port_valid "$sshport" && [[ $sshport != 22 ]];then protected+=",$sshport";fi
[[ -z $extra ]] || protected+=",$extra"
if ! systemctl is-active --quiet "$web" && ss -H -ltn "sport = :$port" | grep -q .; then
 die "管理端口 $port 已有监听，请追加 --port 指定空闲端口"
fi
if [[ -e "$app/tunnel-gateway" && ! -e "$app/.installed" ]];then die "$app 中已有其他程序";fi
if [[ ! -e "$app/.installed" ]];then
 for item in "$ctl" "$units/$web" "$units/$route";do [[ ! -e $item ]] || die "路径已被使用 $item";done
fi
echo "[1/3] 校验通过，管理入口使用 $listen"
for account in tunnel-gateway tg-router;do
 if getent passwd "$account" >/dev/null;then
   [[ -e "$app/.installed" ]] || die "同名系统账号已存在 $account，请核实"
   [[ $(id -u "$account") -ne 0 ]] || die "不能以 root 运行网关"
 fi
done
nologin=$(command -v nologin) || die "找不到 nologin"
getent group tunnel-gateway >/dev/null || groupadd --system tunnel-gateway
for account in tunnel-gateway tg-router; do
 getent passwd "$account" >/dev/null || useradd --system -g tunnel-gateway --no-create-home --home-dir /nonexistent --shell "$nologin" "$account"
done
install -d -m 0755 "$app"
install -d -m 0700 -o tunnel-gateway -g tunnel-gateway "$db"
install -d -m 0750 -o root -g tunnel-gateway "$conf"
install -d -m 0755 /usr/local/sbin


echo "[2/3] 安装 systemd 服务，保留已有账号和隧道数据"
rollback="$app/.previous"
targets=("$app/tunnel-gateway" "$envfile" "$units/$web" "$units/$route" "$ctl")
upgrade=0
if [[ -e "$app/.installed" && -f "$app/tunnel-gateway" ]]; then
 upgrade=1
 install -d -m 0700 "$rollback"
 for f in "${targets[@]}";do cp -a -- "$f" "$rollback/$(basename "$f")";done
 systemctl stop "$web" "$route"
fi
on_error(){
 local code=$?
 trap - ERR
 set +e
 echo "安装未完成，请检查 systemctl status $web 和 journalctl -u $web" >&2
 if (( upgrade ));then
   systemctl stop "$web" "$route"
   for f in "${targets[@]}";do cp -a -- "$rollback/$(basename "$f")" "$f";done
   systemctl daemon-reload
   systemctl start "$web"
   echo "已恢复上一个版本的程序和服务配置，请检查服务状态。" >&2
 fi
 exit "$code"
}
trap on_error ERR
install -m 0644 ARCH "$app/.installed"
install -m 0755 bin/tunnel-gateway "$app/tunnel-gateway.new"
mv -f -- "$app/tunnel-gateway.new" "$app/tunnel-gateway"
install -m 0755 tunnel-gatewayctl "$ctl"
install -m 0644 "systemd/$web" "systemd/$route" "$units/"
printf 'TG_LISTEN=%s\nTG_RESERVED=%s\nTG_EXTRA=%s\n' "$listen" "$protected" "$extra" > "$envfile.new"
chown root:tunnel-gateway "$envfile.new"
chmod 0640 "$envfile.new"
mv -f -- "$envfile.new" "$envfile"
systemctl daemon-reload
systemctl enable "$web"
systemctl restart "$web"
echo "[3/3] 等待 HTTPS 健康检查"
ready=0
for ((i=0;i<40;i++));do
 if systemctl is-active --quiet "$web" && "$ctl" info >/dev/null 2>&1;then ready=1;break;fi
 sleep 0.5
done
if (( !ready ));then
 echo "管理服务健康检查失败" >&2
 false
fi
trap - ERR
echo
echo "安装成功    Tunnel Gateway $("$app/tunnel-gateway" -version)  ($arch)"
"$ctl" info
if command -v nft >/dev/null && systemctl is-active --quiet "$route" && [[ -S /run/tunnel-gateway-route/control.sock ]];then
 echo "可用模式    整机同端口、单端口映射"
else
 echo "可用模式    单端口映射"
 echo "整机模式暂不可用。请安装 nftables 并执行 sudo systemctl restart $route，或查看该服务日志。" >&2
fi
echo "管理命令    sudo tunnel-gatewayctl info"
if [[ $ipaddr == 127.0.0.1 ]]; then
 echo "管理页仅在本机回环地址监听。共享业务时，在页面中使用网关内网 IP 并指定允许访问的电脑。"
else
 echo "请仅在可信内网放行管理端口 $port。安装程序没有更改现有的防火墙放行策略。"
fi

