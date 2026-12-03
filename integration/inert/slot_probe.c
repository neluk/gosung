// Exercise the manager's fd-count, name and process binding without privileged
// credentials.
#define MANAGED_ROLE
#define main managed_entry
#include "initializer.c"
#undef main

int main(void) {
    if (ROLE_UID != 271820107 || clearenv() || syscall(SYS_close_range, 3U, ~0U, 0U))
        return 1;
    char *slot = manager_slot();
    if (!slot || strcmp(slot, "INERT_SLOT=none"))
        return 2;
    char pid[32];
    snprintf(pid, sizeof(pid), "%ld", (long)getpid());
    if (setenv("LISTEN_PID", pid, 1) || setenv("LISTEN_FDNAMES", "profile", 1) ||
        setenv("LISTEN_FDS", "2", 1) || manager_slot() != NULL)
        return 3;
    if (open(".", O_RDONLY | O_DIRECTORY) != 3 || setenv("LISTEN_FDS", "1", 1) ||
        manager_slot() != NULL)
        return 4;
    if (setenv("LISTEN_FDNAMES", "role-listener", 1) || manager_slot() != NULL ||
        setenv("LISTEN_PID", "1", 1) || manager_slot() != NULL)
        return 5;
    puts("Empty store accepted. Extra count, unpinned directory, wrong name and foreign PID refused.");
    return 0;
}
