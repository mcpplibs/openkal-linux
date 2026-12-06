#!/usr/bin/env bash
# A Secret Service of its own, for a run that writes secrets: a private session
# bus and a gnome-keyring whose login collection is made and unlocked in a
# directory of the run's. Nothing reaches the user's own bus or keyring.
#
#   scratch-secret-service.sh start DIR   prints the variables a client needs
#   scratch-secret-service.sh stop DIR
#
# The conformance suite's `secret' feature writes into a store only when
# OPENKAL_CONFORMANCE_SECRET=1 (openkal SPEC clause 11, entry 67): the store is
# a user's own. CI gives it this one; a developer runs the suite the same way:
#
#   eval "$(bash tools/scratch-secret-service.sh start /tmp/okl-secret)"
#   bash .spec/tools/run-conformance.sh openkal-linux . full,optional,secret
#   bash tools/scratch-secret-service.sh stop /tmp/okl-secret
#
# Needs dbus-daemon and gnome-keyring-daemon (Debian and Ubuntu: dbus-daemon,
# gnome-keyring).
set -euo pipefail
cmd="${1:?usage: scratch-secret-service.sh start|stop DIR}"
dir="${2:?usage: scratch-secret-service.sh start|stop DIR}"

case "$cmd" in
start)
    for tool in dbus-daemon gnome-keyring-daemon; do
        command -v "$tool" > /dev/null || { echo "no $tool on PATH" >&2; exit 2; }
    done
    rm -rf "$dir"; mkdir -p "$dir/home" "$dir/data" "$dir/run"; chmod 700 "$dir/run"
    address="unix:path=$dir/run/bus"
    # A bus that activates nothing: the service on it is the one started below,
    # not whichever the machine's own configuration names.
    cat > "$dir/bus.conf" <<EOF
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig><type>session</type><listen>$address</listen><auth>EXTERNAL</auth>
<policy context="default"><allow send_destination="*" eavesdrop="true"/><allow eavesdrop="true"/><allow own="*"/></policy>
</busconfig>
EOF
    env -i PATH="$PATH" HOME="$dir/home" setsid dbus-daemon --nofork --config-file="$dir/bus.conf" \
        > "$dir/bus.log" 2>&1 < /dev/null &
    echo $! > "$dir/bus.pid"
    for _ in $(seq 100); do [ -S "$dir/run/bus" ] && break; sleep 0.05; done
    [ -S "$dir/run/bus" ] || { echo "the bus did not start (see $dir/bus.log)" >&2; exit 1; }
    # The login collection, made and unlocked by the password on standard input.
    printf 'scratch-password' | env -i PATH="$PATH" HOME="$dir/home" XDG_DATA_HOME="$dir/data" \
        XDG_RUNTIME_DIR="$dir/run" DBUS_SESSION_BUS_ADDRESS="$address" \
        setsid gnome-keyring-daemon --foreground --unlock --components=secrets > "$dir/keyring.log" 2>&1 &
    echo $! > "$dir/keyring.pid"
    for _ in $(seq 100); do [ -f "$dir/data/keyrings/login.keyring" ] && break; sleep 0.05; done
    [ -f "$dir/data/keyrings/login.keyring" ] || { echo "the keyring did not start (see $dir/keyring.log)" >&2; exit 1; }
    echo "export DBUS_SESSION_BUS_ADDRESS='$address'"
    echo "export OPENKAL_CONFORMANCE_SECRET=1"
    ;;
stop)
    for p in keyring bus; do
        [ -f "$dir/$p.pid" ] && kill "$(cat "$dir/$p.pid")" 2> /dev/null || true
    done
    rm -rf "$dir"
    ;;
*)
    echo "usage: scratch-secret-service.sh start|stop DIR" >&2; exit 2 ;;
esac
