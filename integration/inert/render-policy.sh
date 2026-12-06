#!/bin/sh
set -eu
cd "$(dirname "$0")"
role=$1
case $role in
    supervisor) uid=271820107; rules=supervisor.apparmor.inc ;;
    watchdog) uid=271820103; rules=gate.apparmor.inc ;;
    chrome) uid=271820104; rules=gate.apparmor.inc ;;
    actuator) uid=271820108; rules= ;;
    *) exit 2 ;;
esac
case $2 in
    apparmor)
        if [ "$role" = actuator ]; then
            sed "s/@ROLE@/watchdog/g" actuator.apparmor.in
            sed -e "1,2d" -e "s/@ROLE@/chrome/g" actuator.apparmor.in
        else
            if [ "$role" = chrome ]; then
                sed -e "/^# ROLE_RULES/r $rules" -e "/^# ROLE_RULES/r chrome.apparmor.inc" role.apparmor.in
            else
                sed "/^# ROLE_RULES/r $rules" role.apparmor.in
            fi | sed "s/@ROLE@/$role/g"
        fi
        ;;
    dbus)
        if [ "$role" = supervisor ]; then
            sed -e '/<!-- SUPERVISOR_RULES -->/r supervisor.dbus.inc' -e "s/@UID@/$uid/g" manager-policy.conf.in
        else
            sed "s/@UID@/$uid/g" manager-policy.conf.in
        fi
        ;;
    *) exit 2 ;;
esac
