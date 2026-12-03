// Linux/AMD64 only. Build separately from the Go runtime.
#define _GNU_SOURCE
#include <errno.h>
#include <elf.h>
#include <linux/fs.h>
#include <sys/ioctl.h>
#ifdef ENTRY_SHA256
#include <nettle/sha2.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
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
        LD(nr), DENY(SYS_capset),
#ifdef MANAGED_ROLE
        DENY(SYS_execve),
        JEQ(SYS_execveat, 0, 9),
        LD(args[0]), JEQ(4, 0, 6),
        LD_HI(args[0]), JEQ(0, 0, 4),
        LD(args[4]), JEQ(AT_EMPTY_PATH, 0, 2),
        LD_HI(args[4]), JEQ(0, 1, 0), REJECT,
#endif
        RET(SECCOMP_RET_ALLOW),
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
    const char *parts[] = {"var", "lib",
#ifdef MANAGED_ROLE
        "gosung-phase2b2c3",
#else
        "gosung-phase2b2c2",
#endif
        "bin", ENTRY_NAME};
    int fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    for (unsigned i = 0; fd >= 0 && i < sizeof(parts) / sizeof(parts[0]); i++) {
        int next = protected_open(fd, parts[i], i < 4);
        close(fd);
#ifdef ENTRY_SHA256
        struct stat st;
        if (i == 3 && next >= 0 && (fstat(next, &st) || st.st_dev != BIN_DEVICE || st.st_ino != BIN_INODE)) {
            close(next);
            return -1;
        }
#endif
        fd = next;
    }
    return fd;
}

#ifdef MANAGED_ROLE
#ifndef PROFILE_DEVICE
#define PROFILE_DEVICE 0
#define PROFILE_INODE 0
#endif
// PID 1 passes activation and stored descriptors from slot 3. Validate the
// envelope only after the irreversible drop. Supply no caller environment.
static int report_status(const char *stage) {
    FILE *f = fopen("/proc/thread-self/status", "re");
    if (!f)
        return -1;
    static const char *fields[] = {"Uid:", "Gid:", "Groups:", "CapInh:", "CapPrm:",
                                   "CapEff:", "CapBnd:", "CapAmb:", "NoNewPrivs:", "Seccomp:"};
    unsigned seen = 0;
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        for (unsigned i = 0; i < sizeof(fields)/sizeof(fields[0]); ++i) {
            if (strncmp(line, fields[i], strlen(fields[i])) != 0)
                continue;
            if ((seen & (1U << i)) || !strchr(line, '\n') ||
                dprintf(STDERR_FILENO, "%s %s", stage, line) < 0) {
                fclose(f);
                return -1;
            }
            seen |= 1U << i;
        }
    }
    int ok = !ferror(f) && seen == (1U << (sizeof(fields)/sizeof(fields[0]))) - 1;
    return fclose(f) == 0 && ok ? 0 : -1;
}

static char *manager_slot(void) {
    const char *count = getenv("LISTEN_FDS");
    const char *name = getenv("LISTEN_FDNAMES");
    const char *owner = getenv("LISTEN_PID");
    if (!count && !name && !owner && ROLE_UID == 271820107 &&
        fcntl(3, F_GETFD) == -1 && errno == EBADF)
        return "INERT_SLOT=none";
    char pid[32];
    snprintf(pid, sizeof(pid), "%ld", (long)getpid());
    if (!owner || strcmp(owner, pid) || !count || strcmp(count, "1") || !name)
        return NULL;
    if (ROLE_UID == 271820107) {
        struct stat st;
        if (strcmp(name, "profile") || fstat(3, &st) ||
            st.st_mode != (S_IFDIR | 0700) || st.st_uid != 271820104 ||
            st.st_gid != 271820104 || PROFILE_INODE == 0 || st.st_dev != PROFILE_DEVICE ||
            st.st_ino != PROFILE_INODE || (fcntl(3, F_GETFL) & (O_PATH | O_ACCMODE)) != O_RDONLY)
            return NULL;
        return "INERT_SLOT=profile";
    }
    int kind = 0, listening = 0;
    socklen_t len = sizeof(kind);
    struct sockaddr_un addr = {0};
    socklen_t addrlen = sizeof(addr);
    const char *path = ROLE_UID == 271820103 ?
        "/run/gosung-phase2b2c3/gosung2b2c1-watchdog.sock" :
        "/run/gosung-phase2b2c3/gosung2b2c1-chrome.sock";
    if ((ROLE_UID != 271820103 && ROLE_UID != 271820104) ||
        strcmp(name, "role-listener") ||
        getsockopt(3, SOL_SOCKET, SO_TYPE, &kind, &len) || kind != SOCK_SEQPACKET ||
        getsockopt(3, SOL_SOCKET, SO_ACCEPTCONN, &listening, &len) || listening != 1 ||
        getsockname(3, (struct sockaddr *)&addr, &addrlen) || addr.sun_family != AF_UNIX ||
        addrlen != offsetof(struct sockaddr_un, sun_path) + strlen(path) + 1 ||
        memcmp(addr.sun_path, path, strlen(path) + 1))
        return NULL;
    return "INERT_SLOT=listener";
}
#endif

#ifdef ENTRY_SHA256
// The build pins a static AMD64 ELF. A verity-protected or fully sealed inode excludes even
// a previously opened writable handle; plain DAC alone is insufficient.
static int writer_excluded(int fd) {
    int attrs = 0;
    if (ioctl(fd, FS_IOC_GETFLAGS, &attrs) == 0 && (attrs & FS_VERITY_FL))
        return 1;
    int seals = fcntl(fd, F_GET_SEALS);
    const int required = F_SEAL_SEAL | F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW;
    return seals >= 0 && (seals & required) == required;
}

static int measure_entry(int fd) {
    struct stat st;
    Elf64_Ehdr header;
    if (fstat(fd, &st) || st.st_size != ENTRY_SIZE || st.st_size <= 0 ||
        !writer_excluded(fd) ||
        pread(fd, &header, sizeof(header), 0) != sizeof(header) ||
        memcmp(header.e_ident, ELFMAG, SELFMAG) || header.e_ident[EI_CLASS] != ELFCLASS64 ||
        header.e_ident[EI_DATA] != ELFDATA2LSB || header.e_machine != EM_X86_64 ||
        header.e_type != ET_EXEC || header.e_phentsize != sizeof(Elf64_Phdr) ||
        !header.e_phnum || header.e_phnum > 128 ||
        header.e_phoff > (uint64_t)st.st_size ||
        header.e_phnum * sizeof(Elf64_Phdr) > (uint64_t)st.st_size - header.e_phoff)
        return -1;
    for (unsigned i = 0; i < header.e_phnum; ++i) {
        Elf64_Phdr ph;
        if (pread(fd, &ph, sizeof(ph), header.e_phoff + i * sizeof(ph)) != sizeof(ph) ||
            ph.p_type == PT_INTERP)
            return -1;
    }
    struct sha256_ctx hash;
    sha256_init(&hash);
    unsigned char buf[8192], digest[SHA256_DIGEST_SIZE];
    for (off_t offset = 0; offset < st.st_size;) {
        ssize_t n = pread(fd, buf, sizeof(buf), offset);
        if (n <= 0)
            return -1;
        sha256_update(&hash, n, buf);
        offset += n;
    }
    sha256_digest(&hash, sizeof(digest), digest);
    char hex[2 * sizeof(digest) + 1];
    for (unsigned i = 0; i < sizeof(digest); ++i)
        snprintf(hex + 2*i, 3, "%02x", digest[i]);
    return strcmp(hex, ENTRY_SHA256);
}

// Slots 0..3 are unaffected. Keep both objects through exactly the fixed
// in-place exec. The runtime marks them CLOEXEC before opening any channel.
static int launch_handles(int fd) {
    if (measure_entry(fd))
        return -1;
    if (fd == 4) {
        if (fcntl(fd, F_SETFD, 0)) return -1;
    } else if (dup3(fd, 4, 0) < 0)
        return -1;
    int self = syscall(SYS_pidfd_open, getpid(), 0);
    if (self < 0) return -1;
    if (self == 5) return fcntl(self, F_SETFD, 0);
    int result = dup3(self, 5, 0);
    close(self);
    return result < 0 ? -1 : 0;
}
#endif

int main(int argc, char **argv) {
    (void)argv;
    if (argc != 1 || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) || !identity() || !caps(1) ||
        syscall(SYS_setfsuid, -1) != ROLE_UID || syscall(SYS_setfsgid, -1) != ROLE_GID ||
#ifdef MANAGED_ROLE
        syscall(SYS_close_range, 4U, ~0U, 0U) ||
#else
        syscall(SYS_close_range, 3U, ~0U, 0U) ||
#endif
        install_filter())
        goto denied;
    struct __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct empty[2] = {{0}};
#ifdef MANAGED_ROLE
    if (report_status("bootstrap"))
        goto denied;
#endif
    if (syscall(SYS_setgroups, 0, NULL) || getgroups(0, NULL) != 0 ||
        prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) ||
        prctl(PR_CAPBSET_DROP, CAP_SETGID, 0, 0, 0) ||
        prctl(PR_CAPBSET_DROP, CAP_SETPCAP, 0, 0, 0) ||
        syscall(SYS_capset, &header, empty) || drop_filter() ||
        !identity() || !caps(0) || prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1)
        goto denied;
#ifdef MANAGED_ROLE
    char *slot = manager_slot();
    if (!slot || report_status("dropped"))
        goto denied;
    char *const env[] = {slot, NULL};
#else
    char *const env[] = {NULL};
#endif
    int fd = fixed_entry();
    if (fd >= 0) {
        char *const args[] = {ENTRY_NAME, NULL};
#ifdef MANAGED_ROLE
#ifdef ENTRY_SHA256
        if (launch_handles(fd) == 0)
            syscall(SYS_execveat, 4, "", args, env, AT_EMPTY_PATH);
#endif
#else
        syscall(SYS_execveat, fd, "", args, env, AT_EMPTY_PATH);
#endif
        (void)args;
        (void)env;
        close(fd);
    }
denied:
    static const char rejection[] = "inert initializer: credential, capability or pinned entry verification failed\n";
    if (write(STDERR_FILENO, rejection, sizeof(rejection) - 1) < 0)
        return 126;
    return 126;
}
