#!/usr/bin/env bash
# Isolated, ephemeral Ubuntu systemd boot for a packaged installer. Host WSL lab only.
set -euo pipefail
if [[ ${1:-} != --private ]];then
 root=$PWD
 exec systemd-run --setenv="TG_INSTALL_VARIANT=${TG_INSTALL_VARIANT:-standard}" --pipe --collect --wait --quiet --property=Delegate=yes --property=RuntimeMaxSec=100s --working-directory="$root" unshare --mount --net --pid --uts --ipc --cgroup --fork --mount-proc --kill-child bash tests/install-lab.sh --private
fi
[[ $$ == 1 && $(cat /proc/self/cgroup) == '0::/' ]] || exit 2
mount --make-rprivate /
hostname tg-lab
ip link set lo up
ip link add lab0 type dummy
ip addr add 10.86.0.20/24 dev lab0
ip link set lab0 up
mount -t tmpfs tmpfs /tmp
r=$(mktemp -d /tmp/tg-boot.XXXXXXXX)
mount -t tmpfs tmpfs "$r"
mkdir -p "$r"/{usr,etc/systemd/system,etc/pam.d,etc/default,etc/security,root,proc,sys,dev,run,tmp,var/tmp,var/log,var/lib,home,opt,mnt,old}
mount --bind /usr "$r/usr"
mount -o remount,bind,ro "$r/usr"
mount -t tmpfs tmpfs "$r/usr/local"
mount -t tmpfs tmpfs "$r/run"
mount -t tmpfs tmpfs "$r/dev"
mkdir "$r/dev"/{pts,shm}
mount -t devpts -o newinstance,ptmxmode=0666 devpts "$r/dev/pts"
ln -s pts/ptmx "$r/dev/ptmx"
ln -s /proc/self/fd "$r/dev/fd"
for d in null full zero urandom random tty; do touch "$r/dev/$d";mount --bind "/dev/$d" "$r/dev/$d";done
# A local console for systemd's output. Pass logs through the test process's stdout.
touch "$r/dev/console";mount --bind /dev/null "$r/dev/console"
mount --bind /proc "$r/proc"
mount -t sysfs -o ro,nodev,nosuid,noexec sysfs "$r/sys"
mount -t cgroup2 cgroup2 "$r/sys/fs/cgroup"
mkdir "$r/sys/fs/cgroup/testhost"
echo 1 > "$r/sys/fs/cgroup/testhost/cgroup.procs"
for link in bin sbin lib lib64;do ln -s usr/"$link" "$r/$link";done
mkdir -p "$r/etc/alternatives"
ln -s "$(readlink -f /usr/bin/awk)" "$r/etc/alternatives/awk"
for f in login.defs default/useradd pam.d/runuser pam.d/common-session pam.d/common-session-noninteractive pam.d/common-auth pam.d/common-password pam.d/common-account pam.d/other nsswitch.conf shells;do
 if [[ -f /etc/$f ]];then cp "/etc/$f" "$r/etc/$f";fi
done
printf 'root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n' >"$r/etc/passwd"
printf 'root:x:0:\nnogroup:x:65534:\nsystemd-journal:x:999:\nshadow:x:42:\n' >"$r/etc/group"
printf 'root:!:20000:0:99999:7:::\n' >"$r/etc/shadow"
touch "$r/etc/gshadow" "$r/etc/machine-id"
chmod 600 "$r/etc/shadow" "$r/etc/gshadow"
ln -s ../usr/lib/os-release "$r/etc/os-release"
echo '127.0.0.1 localhost' >"$r/etc/hosts"
echo 'tg-lab' >"$r/etc/hostname"
chmod 1777 "$r/tmp" "$r/var/tmp"
cp dist/tunnel-gateway-linux-x64.run "$r/root/test.run"
case ${TG_INSTALL_VARIANT:-standard} in
  local) touch "$r/root/local" ;;
  upgrade) cp build/v1.0.0-linux-x64.run "$r/root/previous.run" ;;
  wslupgrade) touch "$r/root/local"; cp build/v1.1.0-linux-x64.run "$r/root/previous.run" ;;
  jumpupgrade) touch "$r/root/local"; cp build/v1.1.1-linux-x64.run "$r/root/previous.run" ;;
  natupgrade) touch "$r/root/nat"; cp build/v1.1.1-linux-x64.run "$r/root/previous.run" ;;
  standard) ;;
  *) exit 2 ;;
esac
touch "$r/root/result"
testlog=$(mktemp "$PWD/build/boot.XXXXXXXX")
echo "Test log $testlog"
mount --bind "$testlog" "$r/root/result"
cp tests/install-check.sh "$r/root/check.sh"
ln -s /dev/null "$r/etc/systemd/system/systemd-remount-fs.service"
ln -s /dev/null "$r/etc/systemd/system/systemd-networkd.service"
cat >"$r/etc/systemd/system/tg-check.service" <<'EOF'
[Unit]
Description=Exercise local installer inside a private systemd instance
After=basic.target
OnFailure=exit.target

[Service]
Type=oneshot
StandardOutput=journal
ExecStart=/bin/bash /root/check.sh
TimeoutStartSec=75s
EOF
cat >"$r/etc/systemd/system/multi-user.target" <<'EOF'
[Unit]
Description=Test target
Requires=basic.target
After=basic.target
EOF
# Run a private init with no host services or mounts writable.
cd "$r"
exec python3 -c '
import os,ctypes
libc=ctypes.CDLL(None,use_errno=True)
def check(n):
 if n<0: raise OSError(ctypes.get_errno(),os.strerror(ctypes.get_errno()))
check(libc.unshare(0x02000000))
check(libc.umount2(b"sys/fs/cgroup",2))
check(libc.mount(b"cgroup2",b"sys/fs/cgroup",b"cgroup2",0,None))
check(libc.syscall(155,b".",b"old"))
os.chdir("/")
check(libc.umount2(b"/old",2))
assert os.path.exists("/root/test.run")
assert os.getpid()==1
assert open("/proc/self/cgroup").read().strip()=="0::/"
env={"container":"tg-lab","LANG":"C.UTF-8","PATH":"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin","SYSTEMD_LOG_LEVEL":"warning","SYSTEMD_LOG_TARGET":"journal-or-kmsg","SYSTEMD_HOSTNAME":"tg-lab"}
os.execve("/usr/lib/systemd/systemd",["systemd","--system","--unit=tg-check.service","--show-status=no"],env)
'
