// A test translation unit only. It never enables or acquires capabilities.
#define main production_entry
#include "initializer.c"
#undef main
#include <stdio.h>

static int denied(long result) { return result == -1 && errno == EPERM; }

int main(void) {
    if (geteuid() == 0 || install_filter())
        return 1;
    if (!denied(syscall(SYS_setgroups, UINT64_C(1) << 32, NULL)) ||
        !denied(syscall(SYS_setgroups, 0, UINT64_C(1) << 32)) ||
        !denied(syscall(SYS_setgroups, 1, NULL)) ||
        !denied(syscall(SYS_setresgid, getgid(), getgid(), getgid())) ||
        !denied(syscall(SYS_setresuid, getuid(), getuid(), getuid())) ||
        !denied(prctl(PR_SET_SECUREBITS, 0, 0, 0, 0)) ||
        !denied(prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, CAP_SETGID, 0, 0)) ||
        prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1)
        return 2;
    if (!denied(syscall(SYS_setgroups, 0, NULL)) || !caps(0))
        return 3;
    struct __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct attempt[2] = {{.effective = BOOTSTRAP, .permitted = BOOTSTRAP}};
    if (drop_filter() || !denied(syscall(SYS_capset, &header, attempt)) || !caps(0))
        return 4;
    puts("Kernel seccomp checks passed with already-empty sets; no capability-bearing transition was exercised.");
    return 0;
}
