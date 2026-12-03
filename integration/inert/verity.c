// Enable or measure SHA-256 fs-verity on one already-installed regular file.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/fsverity.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

static int enable(int fd) {
    struct fsverity_enable_arg arg = {
        .version = 1,
        .hash_algorithm = FS_VERITY_HASH_ALG_SHA256,
        .block_size = 4096,
    };
    return ioctl(fd, FS_IOC_ENABLE_VERITY, &arg);
}

static int measure(int fd) {
    // ABI header is two uint16_t values followed by a flexible digest array.
    union {
        struct fsverity_digest result;
        uint16_t aligned_storage[18];
    } digest = {0};
    digest.result.digest_size = 32;
    if (ioctl(fd, FS_IOC_MEASURE_VERITY, &digest.result) < 0)
        return -1;
    if (digest.result.digest_algorithm != FS_VERITY_HASH_ALG_SHA256 ||
        digest.result.digest_size != 32) {
        errno = EINVAL;
        return -1;
    }
    const unsigned char *bytes = (const unsigned char *)&digest + sizeof(digest.result);
    for (unsigned i = 0; i < digest.result.digest_size; ++i)
        if (printf("%02x", bytes[i]) < 0)
            return -1;
    if (putchar('\n') == EOF || fflush(stdout) == EOF)
        return -1;
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 3 || (strcmp(argv[1], "enable") && strcmp(argv[1], "measure"))) {
        fputs("usage: verity enable|measure installed-file\n", stderr);
        return 2;
    }
    int fd = open(argv[2], O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        perror("verity open");
        return 1;
    }
    struct stat st;
    int result = fstat(fd, &st);
    if (result == 0 && (!S_ISREG(st.st_mode) || st.st_nlink != 1)) {
        errno = EINVAL;
        result = -1;
    }
    if (result == 0)
        result = strcmp(argv[1], "enable") == 0 ? enable(fd) : measure(fd);
    if (result < 0)
        perror("verity");
    int closed = close(fd);
    return result < 0 || closed != 0;
}
