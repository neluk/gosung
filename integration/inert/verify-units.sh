#!/bin/sh
# Generate disposable definitions for offline syntax validation. Do not load them.
set -eu
stage=$1
case $stage in
    /workspaces/neluk/.staging/g2/tmp/phase2b2c2) ;;
    *) exit 2 ;;
esac
units=$stage/units
mkdir -p "$units"
cat > "$units/system-gosung2b2c2.slice" <<'UNIT'
[Unit]
Description=Inert syntax fixture slice
[Slice]
UNIT
for role in supervisor watchdog workload; do
    case $role in
        supervisor) uid=271820107; gid=271820106 ;;
        watchdog) uid=271820103; gid=271820105 ;;
        workload) uid=271820104; gid=271820104 ;;
    esac
    config=$units/gosung2b2c2-$role.service
    {
        echo '[Unit]'
        echo "Description=Inert $role syntax fixture"
        echo 'ConditionPathExists=/var/lib/gosung-phase2b2c2/native-approval'
        if [ "$role" != supervisor ]; then
            echo 'BindsTo=gosung2b2c2-supervisor.service'
            echo 'After=gosung2b2c2-supervisor.service'
        fi
        echo '[Service]'
        echo 'Slice=system-gosung2b2c2.slice'
        echo "User=$uid"
        echo "Group=$gid"
        echo 'SupplementaryGroups='
        echo 'CapabilityBoundingSet=CAP_SETGID CAP_SETPCAP'
        echo 'AmbientCapabilities=CAP_SETGID CAP_SETPCAP'
        echo 'NoNewPrivileges=yes'
        echo "ExecStart=$stage/bin/initializer"
        echo 'PrivateNetwork=yes'
        echo 'ProtectSystem=strict'
        echo 'ProtectControlGroups=yes'
        echo 'Delegate=no'
        echo 'KillMode=control-group'
        echo 'KillSignal=SIGKILL'
        if [ "$role" = supervisor ]; then
            echo 'Type=notify'
            echo 'NotifyAccess=main'
            echo 'WatchdogSec=1s'
            echo 'WatchdogSignal=SIGKILL'
            echo 'Restart=on-failure'
            echo 'FileDescriptorStoreMax=1'
            echo 'FileDescriptorStorePreserve=yes'
        else
            echo 'Type=exec'
            echo 'ExitType=main'
            echo 'Restart=no'
        fi
    } > "$config"
done
for role in watchdog workload; do
    cat > "$units/gosung2b2c2-kill-$role.socket" <<UNIT
[Unit]
Description=Inert $role stop endpoint syntax fixture
ConditionPathExists=/var/lib/gosung-phase2b2c2/native-approval
[Socket]
ListenSequentialPacket=/run/gosung-phase2b2c2/kill-$role.sock
SocketUser=271820107
SocketMode=0600
Accept=yes
MaxConnections=1
UNIT
    cat > "$units/gosung2b2c2-kill-$role@.service" <<UNIT
[Unit]
Description=Inert $role cgroup kill syntax fixture
ConditionPathExists=/var/lib/gosung-phase2b2c2/native-approval
[Service]
Type=oneshot
User=271820108
Group=271820108
Slice=system-gosung2b2c2.slice
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
PrivateNetwork=yes
StandardInput=null
StandardOutput=file:/sys/fs/cgroup/system.slice/system-gosung2b2c2.slice/gosung2b2c2-$role.service/cgroup.kill
StandardError=journal
ExecStart=/usr/bin/printf 1
UNIT
done
SYSTEMD_UNIT_PATH="$units:/usr/lib/systemd/system" \
    /usr/bin/systemd-analyze verify --man=no --generators=no --recursive-errors=no "$units"/*
