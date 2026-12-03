// Static inert fixture. Slots 4 and 5 come from the actual launch_handles
// implementation. Slot 3 is a private transport to the normal-user test.
#define _GNU_SOURCE
#include <string.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int sendfds(int s, const void *b, size_t n, const int *fds, int count) {
    struct iovec iov = {(void *)b, n};
    char control[CMSG_SPACE(sizeof(int)*3)] = {0};
    struct msghdr msg = {.msg_iov=&iov,.msg_iovlen=1,.msg_control=control,
                         .msg_controllen=CMSG_SPACE(count*sizeof(int))};
    struct cmsghdr *cm=CMSG_FIRSTHDR(&msg);
    cm->cmsg_level=SOL_SOCKET;cm->cmsg_type=SCM_RIGHTS;cm->cmsg_len=CMSG_LEN(count*sizeof(int));
    memcpy(CMSG_DATA(cm),fds,count*sizeof(int));
    return sendmsg(s,&msg,MSG_NOSIGNAL)==(ssize_t)n ? 0 : -1;
}
int main(int argc,char **argv) {
    struct stat image,self;
    if(argc!=2 || prctl(PR_SET_DUMPABLE,0,0,0,0) || prctl(PR_GET_DUMPABLE,0,0,0,0)!=0 ||
       fstat(4,&image)||stat("/proc/self/exe",&self)||image.st_dev!=self.st_dev||image.st_ino!=self.st_ino)
        return 1;
    int pair[2];
    if(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair)||sendfds(3,"R",1,&pair[1],1))return 2;
    close(pair[1]);
    char buf[1024];
    ssize_t n=read(pair[0],buf,sizeof(buf)-1);
    if(n<=0)return 3;
    buf[n]=0;
    const char *mode=argv[1];
    int rights[3]={5,4,4},count=2;
    if(!strcmp(mode,"exit"))return 0;
    if(!strcmp(mode,"wrong-pid"))rights[0]=syscall(SYS_pidfd_open,getppid(),0);
    if(!strcmp(mode,"duplicate"))count=3;
    if(!strcmp(mode,"missing"))count=1;
    if(!strcmp(mode,"wrong-image"))rights[1]=5;
    if(!strcmp(mode,"replay")||!strcmp(mode,"wrong-run")){
        char *p=strstr(buf,!strcmp(mode,"replay")?"\"Nonce\":\"":"\"Generation\":\"");
        if(!p)return 4;
        p=strchr(p,':')+2;
        *p=*p=='0'?'1':'0';
    }
    if(sendfds(pair[0],buf,n,rights,count))return 5;
    return read(3,buf,1)<0;
}
