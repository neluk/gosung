#!/bin/sh
# Pure builds only. All output paths and pins are supplied by the caller.
set -eu
cd "$(dirname "$0")/../.."
part=$1
out=$2
shift 2
case $out in /*) ;; *) exit 2 ;; esac
for number do
    case $number in ''|*[!0-9]*) exit 2 ;; esac
done
case $part in
    role)
        [ "$#" = 4 ]
        go build -tags netgo,osusergo -ldflags "-X gosung/internal/inert.releaseBinDevice=$1 -X gosung/internal/inert.releaseBinInode=$2 -X gosung/internal/inert.releaseStateDevice=$3 -X gosung/internal/inert.releaseStateInode=$4 -linkmode external -extldflags=-static" \
            -trimpath -buildvcs=false -o "$out/gosung-inert-role" ./cmd/gosung-inert-role
        ;;
    initializers)
        [ "$#" = 7 ]
        dev=$1 ino=$2 bindev=$3 binino=$4 size=$5 profiledev=$6 profileino=$7
        digest=${ROLE_SHA256:?supply the independently measured installed role digest}
        case $digest in *[!0-9a-f]*) exit 2 ;; esac
        [ "${#digest}" = 64 ]
        for role in supervisor watchdog chrome; do
            case $role in
                supervisor) uid=271820107 gid=271820106 ;;
                watchdog) uid=271820103 gid=271820105 ;;
                chrome) uid=271820104 gid=271820104 ;;
            esac
            cc -Wall -Wextra -Werror -O2 -static -DMANAGED_ROLE \
                -DROLE_UID="$uid" -DROLE_GID="$gid" -DENTRY_DEVICE="$dev" -DENTRY_INODE="$ino" \
                -DBIN_DEVICE="$bindev" -DBIN_INODE="$binino" -DENTRY_SIZE="$size" "-DENTRY_SHA256=\"$digest\"" \
                -DPROFILE_DEVICE="$profiledev" -DPROFILE_INODE="$profileino" \
                integration/inert/initializer.c -lnettle -o "$out/init-$role"
        done
        ;;
    *) exit 2 ;;
esac
