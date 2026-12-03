// Unprivileged fixture build. ENTRY_SIZE and ENTRY_SHA256 pin exclusively the
// test target. It consumes no path or executable selector.
#define main fixed_initializer
#include "../initializer.c"
#undef main
int main(int argc,char **argv){
    if(geteuid()==0 || argc!=2 || prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0) ||
       prctl(PR_SET_DUMPABLE,0,0,0,0) || launch_handles(4))return 126;
    if (!strcmp(argv[1],"crash"))_exit(125);
    if (!strcmp(argv[1],"exec-failure"))close(4);
    char *args[]={"receipt-entry",argv[1],NULL}, *env[]={NULL};
    syscall(SYS_execveat,4,"",args,env,AT_EMPTY_PATH);
    return 126;
}
