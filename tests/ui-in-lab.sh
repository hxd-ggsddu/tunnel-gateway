#!/usr/bin/env bash
set -euo pipefail
[[ $PWD == /tmp/tg-suite.* && $(cat /proc/1/comm) == bash && -z $(ip route show default) ]] || exit 2
user=${TG_UI_USER:?set TG_UI_USER to the unprivileged test runner account}
[[ $(id -u "$user") != 0 ]] || exit 2
install -o "$user" -g "$(id -gn "$user")" -d -m 0700 screens screens/home
exec setpriv --reuid="$user" --regid="$(id -g "$user")" --clear-groups --no-new-privs env HOME="$PWD/screens/home" node lab-browser.cjs
