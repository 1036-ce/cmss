/* Protocol client and finite process-tree fixture, not an afl-fuzz. */
#include "fuzz/cmss_client.h"
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/wait.h>
static volatile sig_atomic_t stopping;
static void stop(int sig) { (void)sig; stopping=1; }
static void handlers(bool hostile) {
  signal(SIGINT,hostile?SIG_IGN:stop);signal(SIGTERM,hostile?SIG_IGN:stop);signal(SIGHUP,hostile?SIG_IGN:stop);
}
static void trace(const char *role,int sid) {
  char path[64],temp[80];snprintf(path,sizeof(path),"proc-%ld",(long)getpid());snprintf(temp,sizeof(temp),".%s.tmp",path);
  FILE *f=fopen(temp,"w");if(!f)_exit(90);
  fprintf(f,"%ld %ld %ld %ld %d %s\n",(long)getpid(),(long)getppid(),(long)getpgrp(),(long)getsid(0),sid,role);
  if(fclose(f)||rename(temp,path))_exit(90);
}
static pid_t branch(bool hostile, int sid) {
  pid_t p = fork();
  if (p) return p;
  if (setsid() < 0) _exit(90);
  stopping = 0;
  handlers(hostile);
  pid_t worker = fork();
  if (worker < 0) _exit(90);
  if (!worker) {
    if (setsid() < 0) _exit(90);
    stopping = 0;
    handlers(hostile);
    trace("detached-worker", sid);
    while (!stopping) pause();
    _exit(0);
  }
  trace("session-leader", sid);
  while (!stopping) pause();
  kill(worker, SIGINT);
  while (waitpid(worker, NULL, 0) < 0 && errno == EINTR) {}
  _exit(0);
}
static pid_t cleanup_branch(int sid) {
  pid_t p = fork();
  if (p) return p;
  if (setpgid(0, 0) < 0) _exit(90);
  stopping = 0;
  handlers(true);
  pid_t worker = fork();
  if (worker < 0) _exit(90);
  if (!worker) {
    stopping = 0;
    handlers(true);
    trace("cleanup-worker", sid);
    while (1) pause();
  }
  trace("cleanup-leader", sid);
  while (1) pause();
}
int main(void) {
  handlers(false);trace("initializing",-1);
  const char *mode=getenv("CMSS_SUPERVISION_CASE");if(!mode)mode="normal-int";
  if(!strcmp(mode,"init-fail"))return 23;
  cmss_client_t c={0};if(cmss_client_connect(&c)!=IPC_OK)return 2;
  trace("client",c.sid);
  char path[64];snprintf(path,sizeof(path),"ready-%d",c.sid);
  FILE *f=fopen(path,"w");if(!f)return 2;fprintf(f,"%ld %s\n",(long)getpid(),c.shada->header.task_id);if(fclose(f))return 2;
  bool hostile=!strcmp(mode,"crash-tree")||!strcmp(mode,"hung-tree")||(!strcmp(mode,"cleanup-stuck")&&c.sid==0);
  bool tree=hostile||!strncmp(mode,"normal-",7)||!strcmp(mode,"repeated-stop")||!strcmp(mode,"cleanup-stuck")||!strcmp(mode,"archive-error");
  pid_t child=tree?branch(hostile,c.sid):0;if(child<0)return 2;
  pid_t cleanup=(!strcmp(mode,"cleanup-stuck")&&c.sid==0)?cleanup_branch(c.sid):0;if(cleanup<0)return 2;
  if(!strcmp(mode,"early-zero")&&c.sid==0) {
    while(access("trigger",F_OK)&&!stopping)usleep(1000);
  } else if((!strcmp(mode,"crash-tree")||!strcmp(mode,"cleanup-stuck"))&&c.sid==0) {
    while(access("trigger",F_OK)&&!stopping)usleep(1000);
    raise(SIGKILL);
  } else if(!strcmp(mode,"archive-error")&&c.sid==0) {
    while(access("trigger",F_OK)&&!stopping)usleep(1000);
    seed_info_t bad={0};seed_info_set_file_name("missing-seed-file",17,&bad);
    cmss_client_send_seed(&c,&bad);
    while(!stopping&&!shared_data_failed(c.shada))usleep(1000);
  } else {
    if(!strcmp(mode,"hung-tree")&&c.sid==0)handlers(true);
    while(!stopping&&!shared_data_failed(c.shada))usleep(1000);
  }
  if(child>0&&!hostile){kill(child,SIGINT);while(waitpid(child,NULL,0)<0&&errno==EINTR){}}
  cmss_client_finish(&c);
  uint8_t trace[CVG_MAP_SIZE];memset(trace,0,sizeof(trace));trace[0]=(uint8_t)(1u<<c.sid);
  cmss_client_claim_coverage(&c,trace);
  cmss_client_finalize_coverage(&c);
  return c.failed||shared_data_failed(c.shada)?2:0;
}
