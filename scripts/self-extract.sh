#!/usr/bin/env bash
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
if [[ $EUID != 0 ]];then echo "请使用 sudo bash $0" >&2;exit 1;fi
if [[ $(uname -s) != Linux ]];then echo "此安装包用于 Linux";exit 1;fi
wd=$(mktemp -d /var/tmp/tg-install.XXXXXXXX)
finish(){
 if [[ $wd =~ ^/var/tmp/tg-install\.[a-zA-Z0-9]{8}$ && -d $wd && ! -L $wd ]];then
   rm -rf -- "$wd"
 fi
}
trap finish EXIT
line=$(awk '/^__TUNNEL_GATEWAY_ARCHIVE__$/{print NR+1; exit}' "$0")
[[ -n $line ]] || { echo "未找到安装数据";exit 1; }
tail -n +"$line" "$0" > "$wd/package.tar.gz"
echo "@DIGEST@  $wd/package.tar.gz" | sha256sum --quiet -c - || { echo "安装包校验失败，请重新传输文件";exit 1; }
tar -xzf "$wd/package.tar.gz" -C "$wd" --no-same-owner
bash "$wd/@FOLDER@/install.sh" "$@"
exit $?
__TUNNEL_GATEWAY_ARCHIVE__
