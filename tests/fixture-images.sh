#!/usr/bin/env bash
# Sourced by integration.sh, only inside its disposable Linux mount/PID/net namespaces.
# Unpack existing local test images into private tmpfs. No published ports or user data.
[[ $$ == 1 && $(stat -f -c %T /tmp) == tmpfs ]] || exit 2
[[ -z $(ip route show default) && $(ip -o link show | wc -l) == 1 ]] || exit 2
export TG_DB_ROOT
TG_DB_ROOT=$(mktemp -d /tmp/tg-dbs.XXXXXXXX)
chmod 755 "$TG_DB_ROOT"
unpack_fixture() {
 local name=$1 tag=$2 path="$TG_DB_ROOT/$1" id dev
 mkdir -m 0755 "$path"
 id=$(docker --host unix:///var/run/docker.sock create --pull=never --network none --read-only "$tag")
 [[ $id =~ ^[a-f0-9]{64}$ ]] || return 1
 if ! docker --host unix:///var/run/docker.sock export "$id" | tar -xf - --no-same-owner --no-same-permissions -C "$path"; then
   docker --host unix:///var/run/docker.sock rm -v "$id" >/dev/null
   return 1
 fi
 docker --host unix:///var/run/docker.sock rm -v "$id" >/dev/null
 mkdir -p "$path"/{dev,tmp}
 for dev in null urandom random zero; do
   touch "$path/dev/$dev"
   mount --bind "/dev/$dev" "$path/dev/$dev"
 done
 for n in 12 11; do
   install -o 999 -g 999 -m 0700 -d "$path/tmp/db$n"
 done
 chmod 1777 "$path/tmp"
 echo "Prepared isolated $name fixture from $tag"
}
unpack_fixture mysql mysql:8.0
unpack_fixture redis redis:7.2.8
