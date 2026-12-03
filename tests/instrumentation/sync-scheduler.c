/* Observe real libc calls to schedule a pending notification at either
   consumption point. No production parser, importer or executor is mocked. */
#include <sys/socket.h>
#include <stdio.h>
#include <limits.h>
#include <stdbool.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>

int __real_fclose(FILE *);
ssize_t __real_send(int, const void *, size_t, int);
static pid_t owner;
static bool stats_seen, held, interrupted;
static void identify(void) __attribute__((constructor));
static void identify(void) { owner=getpid(); }

static void hold(void) {
  held=true;
  char ready[96], release[96];
  snprintf(ready,sizeof(ready),"test-sync-ready-%ld",(long)getpid());
  snprintf(release,sizeof(release),"test-sync-release-%ld",(long)getpid());
  FILE *f=fopen(ready,"w");
  if (!f) { raise(SIGINT); return; }
  fputs("ready\n",f); __real_fclose(f);
  for (int i=0;i<10000;++i) {
    if (!access(release,F_OK)) return;
    usleep(1000);
  }
  raise(SIGINT);
}

int __wrap_fclose(FILE *f) {
  bool stats=false;
  if (getpid()==owner && !stats_seen) {
    char link[64], path[PATH_MAX];
    snprintf(link,sizeof(link),"/proc/self/fd/%d",fileno(f));
    ssize_t n=readlink(link,path,sizeof(path)-1);
    if (n>0) { path[n]=0; stats=n>=13 && !strcmp(path+n-13,"/fuzzer_stats"); }
  }
  int result=__real_fclose(f);
  if (stats && !result) {
    stats_seen=true;
    const char *mode=getenv("CMSS_SYNC_MODE");
    if (mode && !strcmp(mode,"main")) hold();
  }
  return result;
}

ssize_t __wrap_send(int fd, const void *bytes, size_t length, int flags) {
  if (getpid()==owner && stats_seen && !held) {
    const char *mode=getenv("CMSS_SYNC_MODE");
    if (mode && !strcmp(mode,"mutation")) hold();
  }
  ssize_t result=__real_send(fd,bytes,length,flags);
  if (getpid()==owner && getenv("CMSS_SYNC_STOP_IMPORT") && !interrupted) {
    const unsigned char *data=bytes;
    const char *marker="SYNC_MAGIC_4d819b76";
    for (size_t i=0;i+strlen(marker)<=length;++i) {
      if (!memcmp(data+i,marker,strlen(marker))) {
        interrupted=true; raise(SIGINT); break;
      }
    }
  }
  return result;
}
