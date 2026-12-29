#!/usr/bin/env bash
# Run in a new private mount, PID and network namespace. No external targets.
set -euo pipefail
if [[ ${1:-} != --isolated ]];then
 [[ $EUID == 0 ]] || { echo "run with sudo";exit 2; }
 exec unshare --mount --net --pid --fork --mount-proc --kill-child bash "$0" --isolated "$@"
fi
[[ $$ == 1 ]] || exit 2
mount --make-rprivate /
mount -t tmpfs -o mode=1777 tmpfs /tmp
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy
export no_proxy="*"
ip link set lo up
dir=$(mktemp -d /tmp/tg-suite.XXXXXXXX)
chmod 755 "$dir"
cp "$2" "$dir/gw"
cp "$(dirname "$0")/integration.py" "$dir/"
if [[ ${TG_JUMP:-} == 1 ]]; then
 cp "$(dirname "$0")/jump.py" "$dir/"
fi
if [[ ${TG_MULTIPLE:-} == 1 ]]; then
 cp "$(dirname "$0")/multiple_targets.py" "$dir/"
 cp "$(dirname "$0")/../docs/示例-Windows本机.txt" "$dir/loopback.txt"
fi
if [[ ${TG_DATABASES:-} == 1 ]]; then
 [[ ${TG_MULTIPLE:-} == 1 ]] || exit 2
 cp "$(dirname "$0")/business.py" "$dir/"
 source "$(dirname "$0")/fixture-images.sh"
fi
if [[ ${TG_LAB_UI:-} == 1 ]]; then
 [[ ${TG_DATABASES:-} == 1 && ${TG_LOCAL_ADMIN:-} == 1 ]] || exit 2
 repo=$(cd "$(dirname "$0")/.." && pwd)
 cp "$repo"/tests/{lab-browser.cjs,ui-in-lab.sh} "$dir/"
 cp "$repo/docs/示例-原端口.txt" "$dir/original.txt"
 cp "$repo/docs/示例-本机推荐.txt" "$dir/alternate.txt"
fi
cd "$dir"
chmod 755 gw
chown nobody:$(id -gn nobody) "$dir"
mkdir -m 0700 secrets
ssh-keygen -q -t ed25519 -N '' -f secrets/host
python3 -c 'import secrets; print(secrets.token_hex(24))' >secrets/passphrase
chmod 600 secrets/passphrase
ssh-keygen -q -t ed25519 -N "$(cat secrets/passphrase)" -f secrets/client
chmod 755 secrets
chmod 644 secrets/client.pub
ip link add c0 type veth peer name c1
ip link add b0 type veth peer name b1
unshare --net sleep 300 & client=$!
unshare --net sleep 300 & backend=$!
init_netns() {
 local proc=$1 i
 for i in {1..100}; do
   if [[ -e /proc/$proc/ns/net && $(readlink /proc/"$proc"/ns/net) != "$(readlink /proc/1/ns/net)" ]]; then
     nsenter -t "$proc" -n ip link set lo up
     return
   fi
   sleep 0.02
 done
 echo "Failed to start isolated netns $proc" >&2
 exit 1
}
init_netns "$client"
init_netns "$backend"
ip addr add 10.71.0.10/24 dev c0
ip addr add 10.71.0.11/24 dev c0
ip link set c0 up
ip link set c1 netns "$client"
nsenter -t "$client" -n ip addr add 10.71.0.12/24 dev c1
nsenter -t "$client" -n ip addr add 10.71.0.13/24 dev c1
nsenter -t "$client" -n ip link set c1 up
ip addr add 10.72.0.1/24 dev b0
ip link set b0 up
ip link set b1 netns "$backend"
nsenter -t "$backend" -n ip addr add 10.72.0.2/24 dev b1
nsenter -t "$backend" -n ip link set b1 up
if [[ ${TG_JUMP:-} == 1 ]]; then
 # Separate loopback interfaces ensure that a local connection cannot
 # accidentally reach the SSH listener on the jump server.
 unshare --net sleep 300 & jump=$!
 init_netns "$jump"
 export TG_JUMP_NS="$jump"
 ip link add j0 type veth peer name j1
 ip link set j1 netns "$jump"
 ip addr add 10.75.0.1/24 dev j0
 ip link set j0 up
 nsenter -t "$jump" -n ip addr add 10.75.0.2/24 dev j1
 nsenter -t "$jump" -n ip link set j1 up
 ip link add j2 type veth peer name j3
 ip link set j2 netns "$jump"
 ip link set j3 netns "$backend"
 nsenter -t "$jump" -n ip addr add 10.76.0.1/24 dev j2
 nsenter -t "$jump" -n ip link set j2 up
 nsenter -t "$backend" -n ip addr add 10.76.0.2/24 dev j3
 nsenter -t "$backend" -n ip link set j3 up
 ssh-keygen -q -t ed25519 -N '' -f secrets/jump-host
 ssh-keygen -q -t ed25519 -N '' -f secrets/jump-key
 printf '[10.76.0.1]:2222 %s\n' "$(cat secrets/jump-host.pub)" > secrets/known_hosts
 cat >jump.conf <<EOF
ListenAddress 10.75.0.2
ListenAddress 10.76.0.1
Port 2222
PidFile $dir/jump.pid
HostKey $dir/secrets/jump-host
AuthorizedKeysFile $dir/secrets/jump-key.pub
UsePAM yes
AllowUsers nobody
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
StrictModes no
PermitRootLogin no
AllowTcpForwarding yes
GatewayPorts no
PermitListen 127.0.0.1:42222
PermitOpen 127.0.0.1:42222
MaxSessions 0
LogLevel ERROR
EOF
fi
allowed="127.0.0.1:3306 127.0.0.1:6379 127.0.0.1:8091 127.0.0.1:4444 127.0.0.1:2223"
if [[ ${TG_MULTIPLE:-} == 1 ]]; then
 # No default route or connection to an external interface in this namespace.
 ip addr add 10.80.0.10/24 dev c0
 for src in 31 32 33; do
   nsenter -t "$client" -n ip addr add "10.80.0.$src/24" dev c1
 done
 targets=()
 allowed=""
 for suffix in 11 12; do
   unshare --net sleep 300 & target=$!
   init_netns "$target"
   targets+=("$target")
   host=10.81.0.$suffix
   peer=10.73.0.$suffix
   ip link add "ssh$suffix" type veth peer name "t$suffix"
   ip link set "ssh$suffix" netns "$backend"
   ip link set "t$suffix" netns "$target"
   nsenter -t "$backend" -n ip addr add "$peer" peer "$host/32" dev "ssh$suffix"
   nsenter -t "$backend" -n ip link set "ssh$suffix" up
   nsenter -t "$target" -n ip addr add "$host" peer "$peer/32" dev "t$suffix"
   nsenter -t "$target" -n ip link set "t$suffix" up
   if ip route get "$host" >/dev/null 2>&1; then echo 'Unexpected direct route to test target' >&2; exit 1; fi
   nsenter -t "$backend" -n ip route get "$host" >/dev/null
   allowed+=" $host:3306 $host:6379"
 done
 export TG_TARGET_NS="${targets[0]},${targets[1]}"
 echo 'PASS isolated gateway has no direct route to either target'
fi
# A fixture-only SSH daemon with no password access, shell or unrestricted forwarding.
cat >sshd.conf <<EOF
ListenAddress 10.72.0.2
Port 2222
PidFile $dir/sshd.pid
HostKey $dir/secrets/host
AuthorizedKeysFile $dir/secrets/client.pub
UsePAM yes
AllowUsers nobody
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
StrictModes no
PermitRootLogin no
AllowTcpForwarding local
PermitOpen $allowed
MaxSessions 0
LogLevel ERROR
EOF
if [[ ! -d /run/sshd ]];then mount -t tmpfs tmpfs /run; mkdir /run/sshd; fi
echo "Private network fixture $dir"
python3 -u integration.py "$client" "$backend"


if [[ ${TG_LAB_UI:-} == 1 ]]; then
 for pic in pairs preview conflicts ready; do
   cp "screens/$pic.png" "$repo/build/lab-$pic.png"
 done
fi
