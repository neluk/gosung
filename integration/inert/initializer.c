// Linux/AMD64 only. Build separately from the Go runtime.
#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <linux/audit.h>
#include <linux/capability.h>
#include <linux/filter.h>
#include <linux/openat2.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <fcntl.h>
#include <unistd.h>

#ifndef ROLE_UID
#define ROLE_UID 271820107
#endif
#ifndef ROLE_GID
#define ROLE_GID 271820106
#endif
#ifndef ENTRY_DEVICE
#define ENTRY_DEVICE 0
#endif
#ifndef ENTRY_INODE
#define ENTRY_INODE 0
#endif
#define ENTRY_NAME "gosung-inert-role"
#define BOOTSTRAP ((1U << CAP_SETGID) | (1U << CAP_SETPCAP))

#define LD(member) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, member))
#define LD_HI(member) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, member) + 4)
#define JEQ(value, yes, no) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, value, yes, no)
#define RET(value) BPF_STMT(BPF_RET | BPF_K, value)
#define REJECT RET(SECCOMP_RET_ERRNO | EPERM)
#define DENY(nr) JEQ(nr, 0, 1), REJECT

static int install_filter(void) {
    struct sock_filter instructions[] = {
        LD(arch), JEQ(AUDIT_ARCH_X86_64, 1, 0), RET(SECCOMP_RET_KILL_PROCESS),
        LD(nr),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, 0x40000000, 0, 1),
        RET(SECCOMP_RET_KILL_PROCESS),
        DENY(SYS_setuid), DENY(SYS_setreuid), DENY(SYS_setresuid), DENY(SYS_setfsuid),
        DENY(SYS_setgid), DENY(SYS_setregid), DENY(SYS_setresgid), DENY(SYS_setfsgid),
        // On this ABI both 64-bit syscall arguments to setgroups must be zero.
        JEQ(SYS_setgroups, 0, 9),
        LD(args[0]), JEQ(0, 0, 6),
        LD_HI(args[0]),
        JEQ(0, 0, 4),
        LD(args[1]), JEQ(0, 0, 2),
        LD_HI(args[1]),
        JEQ(0, 1, 0), REJECT,
        JEQ(SYS_prctl, 0, 8),
        LD(args[0]), DENY(PR_SET_SECUREBITS),
        JEQ(PR_CAP_AMBIENT, 0, 4),
        LD(args[1]), JEQ(PR_CAP_AMBIENT_IS_SET, 2, 0),
        JEQ(PR_CAP_AMBIENT_CLEAR_ALL, 1, 0), REJECT,
        RET(SECCOMP_RET_ALLOW),
    };
    // The non-setgroups path skips only the argument checks.
    struct sock_fprog program = {sizeof(instructions) / sizeof(instructions[0]), instructions};
    return prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
           syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program);
}

static int drop_filter(void) {
    struct sock_filter instructions[] = {
        LD(nr), DENY(SYS_capset), RET(SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = {sizeof(instructions) / sizeof(instructions[0]), instructions};
    return syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program);
}

static int identity(void) {
    uid_t real, effective, saved;
    gid_t rg, eg, sg;
    return ROLE_UID != 0 && ROLE_GID != 0 &&
           getresuid(&real, &effective, &saved) == 0 &&
           getresgid(&rg, &eg, &sg) == 0 &&
           real == ROLE_UID && effective == ROLE_UID && saved == ROLE_UID &&
           rg == ROLE_GID && eg == ROLE_GID && sg == ROLE_GID;
}

static int caps(int bootstrap) {
    struct __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct data[2] = {{0}};
    uint32_t expected = bootstrap ? BOOTSTRAP : 0;
    if (syscall(SYS_capget, &header, data) ||
        data[0].effective != expected || data[0].permitted != expected ||
        data[0].inheritable != expected ||
        data[1].effective || data[1].permitted || data[1].inheritable)
        return 0;
    int supported = 0;
    for (unsigned bit = 0; bit < 64; bit++) {
        int bounded = prctl(PR_CAPBSET_READ, bit, 0, 0, 0);
        if (bounded < 0 && errno == EINVAL)
            break;
        int wanted = (expected & (UINT64_C(1) << bit)) != 0;
        if (bounded != wanted || prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, bit, 0, 0) != wanted)
            return 0;
        supported++;
    }
    return supported > CAP_SETPCAP && supported > CAP_SETGID;
}

static int protected_open(int parent, const char *name, int directory) {
    struct open_how how = {
        .flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK | (directory ? O_DIRECTORY : 0),
        .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS,
    };
    int fd = syscall(SYS_openat2, parent, name, &how, sizeof(how));
    struct stat st;
    if (fd < 0)
        return -1;
    if (fstat(fd, &st) || st.st_uid != 0 || (st.st_mode & 0022) ||
        (directory ? !S_ISDIR(st.st_mode) :
         !S_ISREG(st.st_mode) || (st.st_mode & 06000) || !(st.st_mode & 0111) ||
         ENTRY_INODE == 0 || st.st_dev != ENTRY_DEVICE || st.st_ino != ENTRY_INODE)) {
        close(fd);
        return -1;
    }
    return fd;
}

static int fixed_entry(void) {
    const char *parts[] = {"var", "lib", "gosung-phase2b2c2", "bin", ENTRY_NAME};
    int fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    for (unsigned i = 0; fd >= 0 && i < sizeof(parts) / sizeof(parts[0]); i++) {
        int next = protected_open(fd, parts[i], i < 4);
        close(fd);
        fd = next;
    }
    return fd;
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc != 1 || !identity() || !caps(1) ||
        syscall(SYS_setfsuid, -1) != ROLE_UID || syscall(SYS_setfsgid, -1) != ROLE_GID ||
        syscall(SYS_close_range, 3U, ~0U, 0U) || install_filter())
        goto denied;
    struct __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct empty[2] = {{0}};
    if (syscall(SYS_setgroups, 0, NULL) || getgroups(0, NULL) != 0 ||
        prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) ||
        prctl(PR_CAPBSET_DROP, CAP_SETGID, 0, 0, 0) ||
        prctl(PR_CAPBSET_DROP, CAP_SETPCAP, 0, 0, 0) ||
        syscall(SYS_capset, &header, empty) || drop_filter() ||
        !identity() || !caps(0) || prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1)
        goto denied;
    int fd = fixed_entry();
    if (fd >= 0) {
        char *const args[] = {ENTRY_NAME, NULL};
        char *const env[] = {NULL};
        syscall(SYS_execveat, fd, "", args, env, AT_EMPTY_PATH);
        close(fd);
    }
denied:
    static const char rejection[] = "inert initializer: credential, capability or pinned entry verification failed\n";
    if (write(STDERR_FILENO, rejection, sizeof(rejection) - 1) < 0)
        return 126;
    return 126;
}
