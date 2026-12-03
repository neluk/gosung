#!/bin/sh
# Build an offline verification root. Never resolve or write host unit paths.
set -eu
umask 077
base=$(mktemp -d /workspaces/neluk/.staging/g2/tmp/phase2b2c3-build.XXXXXXXX)
printf '%s\n' "$base"
export TMPDIR=/workspaces/neluk/.staging/g2/t
export GOTMPDIR="$TMPDIR"
export GOCACHE=/workspaces/neluk/.staging/g2/cache
export PATH=/workspaces/linkport-monitor/.go-toolchain/bin:$PATH
export GOPROXY=off GOSUMDB=off GOTOOLCHAIN=local GOFLAGS=-mod=vendor
cd /workspaces/neluk/components/gosung
root=$base/verify-root
bin=$root/var/lib/gosung-phase2b2c3/bin
units=$root/etc/systemd/system
state=$root/var/lib/gosung-phase2b2c3/state
worker=$root/var/lib/gosung-phase2b2c3/profile/worker
mkdir -p "$base/payload/bin" "$bin" "$state" "$worker" "$units" "$root/usr/lib/systemd"
mkdir -p "$base/payload/apparmor" "$base/payload/dbus" "$base/payload/tools"
cp -a /usr/lib/systemd/system "$root/usr/lib/systemd/"
cp integration/inert/units/* "$units/"
bindev=$(stat -c %d "$bin")
binino=$(stat -c %i "$bin")
integration/inert/build-pinned.sh role "$bin" "$bindev" "$binino" "$(stat -c %d "$state")" "$(stat -c %i "$state")"
dev=$(stat -c %d "$bin/gosung-inert-role")
ino=$(stat -c %i "$bin/gosung-inert-role")
size=$(stat -c %s "$bin/gosung-inert-role")
digest=$(sha256sum "$bin/gosung-inert-role" | cut -d' ' -f1)
printf '%s %s %s %s\n' "$dev" "$ino" "$size" "$digest" > "$bin/launch.manifest"
ROLE_SHA256=$digest integration/inert/build-pinned.sh initializers "$bin" "$dev" "$ino" "$bindev" "$binino" "$size" "$(stat -c %d "$worker")" "$(stat -c %i "$worker")"
cc -Wall -Wextra -Werror -O2 -static integration/inert/verity.c -o "$base/payload/tools/verity"
for role in supervisor watchdog chrome actuator; do
    integration/inert/render-policy.sh "$role" dbus > "$base/payload/dbus/gosung2b2c3-$role.conf"
    policy=$base/payload/apparmor/gosung2b2c3-$role
    integration/inert/render-policy.sh "$role" apparmor > "$policy"
    /usr/sbin/apparmor_parser -Q -T "$policy"
done
cp "$bin/"* "$base/payload/bin/"
mkdir -p "$base/payload/units"
cp "$units/"* "$base/payload/units/"
systemd-analyze verify --root="$root" --generators=no --man=no --recursive-errors=no "$units/"*
