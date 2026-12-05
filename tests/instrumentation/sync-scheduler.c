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
#include "fuzz/cmss_client.h"
extern cmss_client_t client;

int __real_fclose(FILE *);
ssize_t __real_send(int, const void *, size_t, int);
static pid_t owner;
static bool stats_seen, held, interrupted;
static void identify(void) __attribute__((constructor));
static void identify(void) { owner=getpid(); }

static void delay_with_mixed_ack(void) {
  if (!getenv("CMSS_SYNC_MIXED_ACK") || client.sid != 1) return;
  seed_info_t seed={0};strcpy(seed.seed_file_name,"test-sync-report");
  uint64_t now=ipc_now_ms();
  mss_message_t report={.cmd=SYNC_SEED,.from=client.sid,.to=-1,.len=sizeof(seed),
    .request_id=++client.next_request,.created_ms=now,.origin_sid=client.sid};
  memcpy(report.data,&seed,sizeof(seed));
  /* Queue the first real report at the public pending/IPC boundary so the
     previously queued SYNC stays ahead of its ACK during the pause. */
  if (ipc_pending_add(&client.pending,0,&report,SEED_ENSURE,now,0)!=IPC_OK ||
      ipc_pending_pump(&client.pending,client.shada,true,now)!=IPC_OK) {raise(SIGINT);return;}
  char marker[96];snprintf(marker,sizeof(marker),"test-sync-mixed-sent-%ld",(long)getpid());
  FILE *f=fopen(marker,"w");if(!f){raise(SIGINT);return;}
  fprintf(f,"%llu\n",(unsigned long long)client.next_request);__real_fclose(f);
  /* Remain inside an actual target send longer than the request deadline. */
  uint64_t deadline=ipc_now_ms()+CMSS_REQUEST_TIMEOUT_MS+500;
  while(ipc_now_ms()<deadline && !shared_data_failed(client.shada) &&
        !__atomic_load_n(&client.shada->stopping,__ATOMIC_ACQUIRE)) usleep(1000);
  /* A new report after the long execution must also consume the old ACK
     before it pumps deadlines; no imported execution is triggered here. */
  if (!shared_data_failed(client.shada) &&
      !__atomic_load_n(&client.shada->stopping,__ATOMIC_ACQUIRE) &&
      cmss_client_send_seed(&client,&seed)!=IPC_OK) raise(SIGINT);
}

static void hold(void) {
  held=true;
  char ready[96], release[96];
  snprintf(ready,sizeof(ready),"test-sync-ready-%ld",(long)getpid());
  snprintf(release,sizeof(release),"test-sync-release-%ld",(long)getpid());
  FILE *f=fopen(ready,"w");
  if (!f) { raise(SIGINT); return; }
  fputs("ready\n",f); __real_fclose(f);
  int limit=getenv("CMSS_SYNC_MIXED_ACK") ? 40000 : 10000;
  for (int i=0;i<limit;++i) {
    if (!access(release,F_OK)) { delay_with_mixed_ack(); return; }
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
