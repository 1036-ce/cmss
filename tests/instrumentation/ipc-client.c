/* A real protocol client fixture, not afl-fuzz and not an E2E replacement. */
#include "fuzz/cmss_client.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
static volatile sig_atomic_t stopping;
static void stop(int sig){(void)sig;stopping=1;}
static void marker(const char *name,long value) {
  char temporary[128];snprintf(temporary,sizeof(temporary),".%s.tmp",name);
  FILE *f=fopen(temporary,"w");if(!f)exit(3);fprintf(f,"%ld\n",value);
  if(fclose(f)||rename(temporary,name))exit(3);
}
int main(void) {
  signal(SIGINT,stop);
  const char *mode=getenv("CMSS_IPC_CASE");if(!mode)return 2;
  cmss_client_t c={0};
  if(!strcmp(mode,"config-timeout")) {
    if(!shm_lookup(cmss_shm_name(),sizeof(shared_data_t),&c.shm_info))return 2;
    c.shada=(shared_data_t *)c.shm_info.data;
    if(shared_data_error(c.shada,c.shm_info.size,getenv(CMSS_TASK_ENV),true))return 2;
    c.sid=get_sid(c.shada);
    if(c.sid==1){marker("ready-1",getpid());while(!stopping)usleep(1000);return 2;}
    c.ring_buf=&c.shada->ring_bufs[c.sid];c.msg_que=&c.shada->msg_que;c.cvg_map=&c.shada->cvg_map;
    mss_message_t config;uint64_t until=ipc_now_ms()+CMSS_CONFIG_TIMEOUT_MS;
    for(;;){ipc_status_t status=slave_try_fetch(c.ring_buf,&config);
      if(status==IPC_OK)break;
      if((status!=IPC_EMPTY&&status!=IPC_BUSY)||ipc_now_ms()>until||stopping)return 2;
      usleep(1000);}
    if(config.cmd!=ARGS)return 2;c.config_request=config.request_id;
    mss_message_t ack={.cmd=ARGS_ENSURE,.from=c.sid,.to=-1,.request_id=config.request_id};
    while(slave_send(c.msg_que,&ack,message_real_length(&ack))!=IPC_OK){if(stopping||ipc_now_ms()>until)return 2;usleep(1000);}
  } else if(cmss_client_connect(&c)!=IPC_OK)return 2;
  char ready[64];snprintf(ready,sizeof(ready),"ready-%d",c.sid);marker(ready,getpid());
  uint64_t deadline=ipc_now_ms()+5000;
  while(access("ready-0",F_OK)||access("ready-1",F_OK)) {
    if(stopping||shared_data_failed(c.shada)||ipc_now_ms()>deadline)return 2;
    usleep(1000);
  }
  if(c.sid==0&&!strcmp(mode,"lock-death")) {
    int pipefd[2];if(pipe(pipefd))return 2;pid_t pid=fork();if(pid<0)return 2;
    if(!pid){close(pipefd[0]);if(ipc_try_lock(&c.shada->ring_bufs[1].state.mutex)!=IPC_OK)_exit(2);
      char b=1;if(write(pipefd[1],&b,1)!=1)_exit(3);raise(SIGKILL);_exit(4);}
    close(pipefd[1]);char b;if(read(pipefd[0],&b,1)!=1)return 2;close(pipefd[0]);
    int status;if(waitpid(pid,&status,0)!=pid)return 2;marker("dead-lock-owner",pid);
  }
  if(c.sid==0&&strcmp(mode,"config-timeout")) {
    if(!strcmp(mode,"budget"))ipc_pending_init(&c.pending,1,CMSS_REQUEST_TIMEOUT_MS);
    for(int i=0;i<80;++i) {
      char path[64];snprintf(path,sizeof(path),"id:%06d,raw",i);
      FILE *f=fopen(path,"wb");if(!f)return 2;
      char bytes[64];int n=snprintf(bytes,sizeof(bytes),"request-%d",i);bytes[n++]=0;bytes[n++]='Z';
      if(fwrite(bytes,1,n,f)!=(size_t)n||fclose(f))return 2;
      seed_info_t seed={0};seed_info_set_file_name(path,strlen(path),&seed);
      if(cmss_client_send_seed(&c,&seed)!=IPC_OK)break;
    }
    marker("requests-queued",c.next_request);
  }
  bool received[81]={0};int count=0;
  while(!stopping&&!shared_data_failed(c.shada)) {
    bool slow=c.sid==1&&(!strcmp(mode,"resume")||!strcmp(mode,"stop")||!strcmp(mode,"slow-timeout"));
    if(!slow||!access("resume",F_OK)) {
      mss_message_t msg;ipc_status_t status=cmss_client_try_fetch(&c,&msg);
      if(status==IPC_OK) {
        if(msg.request_id>80||received[msg.request_id]){shared_data_fail(c.shada);break;}
        received[msg.request_id]=true;marker("received-1",++count);
      } else if(status!=IPC_EMPTY)break;
    }
    if(c.sid==0&&!c.pending.bytes)marker("confirmed-0",c.next_request);
    usleep(1000);
  }
  ipc_status_t status=cmss_client_finish(&c);
  uint8_t trace[CVG_MAP_SIZE];memset(trace,0,sizeof(trace));trace[0]=(uint8_t)(1u<<c.sid);
  cmss_client_claim_coverage(&c,trace);
  cmss_client_finalize_coverage(&c);
  bool failed=status!=IPC_OK||shared_data_failed(c.shada);
  munmap(c.shm_info.data,c.shm_info.size);close(c.shm_info.fd);
  return failed?2:0;
}
