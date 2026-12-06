/* Real task/IPC client for namespace tests; deliberately not an afl-fuzz. */
#include "fuzz/cmss_client.h"
#include <stdio.h>
#include <string.h>
#include <signal.h>
static volatile sig_atomic_t stopping;
static void stop(int sig) { (void)sig; stopping=1; }
static int marker(const char *prefix,cmss_client_t *c) {
  char path[64],temporary[80];snprintf(path,sizeof(path),"%s-%d",prefix,c->sid);
  snprintf(temporary,sizeof(temporary),".%s.tmp",path);FILE *f=fopen(temporary,"w");if(!f)return -1;
  fprintf(f,"%ld %d %s\n",(long)getpid(),c->sid,c->shada->header.task_id);
  return fclose(f)||rename(temporary,path)?-1:0;
}
int main(void) {
  signal(SIGINT,stop);cmss_client_t c={0};
  if(cmss_client_connect(&c)!=IPC_OK)return 2;
  if(marker("ready",&c))return 2;
  char path[64],bytes[128];snprintf(path,sizeof(path),"id:%06d,raw",c.sid);
  int length=snprintf(bytes,sizeof(bytes),"%s/%d",c.shada->header.task_id,c.sid);
  bytes[length++]=0;bytes[length++]='Z';
  FILE *f=fopen(path,"wb");if(!f)return 2;
  if(fwrite(bytes,1,length,f)!=(size_t)length||fclose(f))return 2;
  seed_info_t seed={0};seed_info_set_file_name(path,strlen(path),&seed);
  if(cmss_client_send_seed(&c,&seed)!=IPC_OK)return 2;
  bool received=false,confirmed=false;
  while(!stopping&&!shared_data_failed(c.shada)) {
    mss_message_t msg;ipc_status_t status=cmss_client_try_fetch(&c,&msg);
    if(status==IPC_OK) {
      seed_info_t archive;memcpy(&archive,msg.data,sizeof(archive));
      if(msg.cmd!=SYNC_SEED||strncmp(archive.seed_file_name,"master/",7)||received)return 3;
      FILE *in=fopen(archive.seed_file_name,"rb");if(!in)return 3;
      char content[128];size_t got=fread(content,1,sizeof(content),in);fclose(in);
      if(got<32||memcmp(content,c.shada->header.task_id,32))return 3;
      received=true;if(marker("received",&c))return 3;
    } else if(status!=IPC_EMPTY)break;
    if(!confirmed&&!c.pending.bytes){confirmed=true;if(marker("confirmed",&c))return 3;}
    usleep(1000);
  }
  ipc_status_t result=cmss_client_finish(&c);
  unsigned tag=getenv("CMSS_TEST_TAG")?atoi(getenv("CMSS_TEST_TAG")):0;
  uint8_t trace[CVG_MAP_SIZE];memset(trace,0,sizeof(trace));trace[0]=(uint8_t)(1u<<(tag*2+c.sid));
  cmss_client_claim_coverage(&c,trace);
  cmss_client_finalize_coverage(&c);
  bool failed=result!=IPC_OK||shared_data_failed(c.shada);
  shm_dtor(&c.shm_info);
  return failed?2:0;
}
