#include "master.h"
extern "C" {
#include "fuzz/cmss_client.h"
}
#include <filesystem>
#include <fstream>
#include <set>
#include <cstring>
#include <cstdio>
#include <sys/stat.h>
#include <sys/wait.h>
#include <signal.h>
#define CHECK(c) do { if (!(c)) { fprintf(stderr,"CHECK line %d: %s\n",__LINE__,#c); exit(2); } } while (0)

static cmss_client_t local(shared_data_t *s,int sid) {
  cmss_client_t c{};c.sid=sid;c.shada=s;c.ring_buf=&s->ring_bufs[sid];
  c.msg_que=&s->msg_que;c.cvg_map=&s->cvg_map;c.config_request=1;return c;
}
static void configure(master_session &master) {
  CHECK(master.start()==IPC_OK);CHECK(master.service()==IPC_OK);
  for(int sid=0;sid<master.shared->slave_count;++sid) {
    mss_message_t msg{};CHECK(slave_try_fetch(&master.shared->ring_bufs[sid],&msg)==IPC_OK);
    CHECK(msg.cmd==ARGS&&msg.request_id==1);
    msg={};msg.cmd=ARGS_ENSURE;msg.from=sid;msg.to=-1;msg.request_id=1;
    CHECK(slave_send(&master.shared->msg_que,&msg,message_real_length(&msg))==IPC_OK);
    CHECK(master.service()==IPC_OK);
  }
  CHECK(master.pending.bytes==0);
}
static void publish(cmss_client_t &c,int index) {
  char path[64];snprintf(path,sizeof(path),"id:%06d,raw",index);
  std::ofstream f(path,std::ios::binary);std::string bytes="sample"+std::to_string(index);
  bytes.push_back(0);bytes+="tail";f.write(bytes.data(),bytes.size());f.close();CHECK(f.good());
  seed_info_t seed{};seed_info_set_file_name(path,strlen(path),&seed);
  CHECK(cmss_client_send_seed(&c,&seed)==IPC_OK);
}
static void drain(cmss_client_t &c,std::set<uint64_t> &received) {
  for(int n=0;n<128;++n) {
    mss_message_t msg{};auto status=cmss_client_try_fetch(&c,&msg);
    if(status==IPC_EMPTY)return;
    CHECK(status==IPC_OK&&msg.cmd==SYNC_SEED);CHECK(received.insert(msg.request_id).second);
  }
}
static void saturation(shared_data_t *s) {
  master_session master(s);configure(master);
  auto sender=local(s,0),slow=local(s,1),fast=local(s,2);
  std::set<uint64_t> seen0,seen1,seen2;
  for(int i=1;i<=30;++i)publish(sender,i);
  uint64_t deadline=ipc_now_ms()+5000;
  while(seen2.size()<30) {
    CHECK(ipc_now_ms()<deadline);CHECK(master.service()==IPC_OK);
    drain(sender,seen0);drain(fast,seen2);
  }
  CHECK(master.seeds.size()==30&&master.pending.bytes>0&&seen1.empty());
  while(seen1.size()<30||sender.pending.bytes||master.pending.bytes) {
    CHECK(ipc_now_ms()<deadline);CHECK(master.service()==IPC_OK);
    drain(sender,seen0);drain(fast,seen2);drain(slow,seen1);
  }
  CHECK(seen1.size()==30&&seen2.size()==30&&sender.next_request==30);
  ipc_pending_clear(&sender.pending);ipc_pending_clear(&slow.pending);ipc_pending_clear(&fast.pending);
  puts("PASS: saturated uplink/downlinks retain 30 requests, slow receiver cannot block fast peer, exact numbered delivery");
}
static void duplicates(shared_data_t *s) {
  master_session master(s);configure(master);auto sender=local(s,0);
  publish(sender,100);CHECK(master.service()==IPC_OK);CHECK(master.accepted[0]==1);
  CHECK(!unlink("id:000100,raw"));
  /* Delayed confirmation: retransmit after retry interval before reading ACK.
     Accepted request is confirmed even if the source has since disappeared. */
  CHECK(ipc_pending_pump(&sender.pending,s,true,ipc_now_ms()+CMSS_RETRY_MS+1)==IPC_OK);
  CHECK(master.service()==IPC_OK);CHECK(master.seeds.size()==1);
  std::set<uint64_t> unused;drain(sender,unused);CHECK(sender.pending.bytes==0);
  for(int sid=1;sid<3;++sid) {
    mss_message_t msg{};CHECK(slave_try_fetch(&s->ring_bufs[sid],&msg)==IPC_OK);
    CHECK(msg.cmd==SYNC_SEED&&msg.request_id==1);
    CHECK(slave_try_fetch(&s->ring_bufs[sid],&msg)==IPC_EMPTY);
  }
  ipc_pending_clear(&sender.pending);
  puts("PASS: delayed/lost ACK retries are confirmed by request ID without duplicate broadcast or source reopening");
}
static void limits(shared_data_t *s) {
  ipc_pending_t p{};ipc_pending_init(&p,1,CMSS_REQUEST_TIMEOUT_MS);
  mss_message_t msg{};msg.cmd=SEED_ENSURE;msg.from=-1;msg.to=1;msg.request_id=1;
  CHECK(ipc_pending_add(&p,1,&msg,HELLO,100,0)==IPC_BUDGET);
  ipc_pending_init(&p,CMSS_PENDING_BUDGET,CMSS_REQUEST_TIMEOUT_MS);
  CHECK(ipc_pending_add(&p,1,&msg,HELLO,100,0)==IPC_OK);
  CHECK(ipc_pending_pump(&p,s,false,100+CMSS_REQUEST_TIMEOUT_MS)==IPC_TIMEOUT);ipc_pending_clear(&p);
  master_session master(s);CHECK(master.start()==IPC_OK);
  CHECK(ipc_pending_pump(&master.pending,s,false,ipc_now_ms()+CMSS_CONFIG_TIMEOUT_MS)==IPC_TIMEOUT);
  /* A dead owner leaves a non-robust semaphore locked: no queue repair. */
  int pipefd[2];CHECK(!pipe(pipefd));pid_t child=fork();CHECK(child>=0);
  if(!child){close(pipefd[0]);if(ipc_try_lock(&s->ring_bufs[1].state.mutex)!=IPC_OK)_exit(2);
    char b=1;if(write(pipefd[1],&b,1)!=1)_exit(3);pause();_exit(4);}
  close(pipefd[1]);char b;CHECK(read(pipefd[0],&b,1)==1);close(pipefd[0]);
  CHECK(!kill(child,SIGKILL));int status;CHECK(waitpid(child,&status,0)==child);
  CHECK(master_send_one(1,s,&msg,message_real_length(&msg))==IPC_BUSY);
  ipc_pending_init(&p,CMSS_PENDING_BUDGET,CMSS_REQUEST_TIMEOUT_MS);
  CHECK(ipc_pending_add(&p,1,&msg,HELLO,100,0)==IPC_OK);
  CHECK(ipc_pending_pump(&p,s,false,101)==IPC_OK);
  CHECK(ipc_pending_pump(&p,s,false,100+CMSS_REQUEST_TIMEOUT_MS)==IPC_TIMEOUT);ipc_pending_clear(&p);
  puts("PASS: 4MiB accounting, 20s request/lock deadline and 45s config deadline; dead owner never blocks a queue operation");
}
static void mixed_confirmations(shared_data_t *s) {
  s->ring_bufs[0].state.capacity=RING_BUF_SIZE;
  auto c=local(s,0); c.next_request=1;
  mss_message_t seed{};seed.cmd=SYNC_SEED;seed.from=0;seed.to=-1;
  seed.request_id=1;seed.len=sizeof(seed_info_t);strcpy(seed.data,"queue/id:000001");
  uint64_t old=ipc_now_ms()-CMSS_REQUEST_TIMEOUT_MS-1;
  CHECK(ipc_pending_add(&c.pending,0,&seed,SEED_ENSURE,old,0)==IPC_OK);
  CHECK(ipc_pending_pump(&c.pending,s,true,old)==IPC_OK);
  seed.from=-1;seed.to=0;seed.origin_sid=1;
  CHECK(master_send_one(0,s,&seed,message_real_length(&seed))==IPC_OK);
  mss_message_t ack{};ack.cmd=SEED_ENSURE;ack.from=-1;ack.to=0;ack.request_id=1;
  CHECK(master_send_one(0,s,&ack,message_real_length(&ack))==IPC_OK);
  mss_message_t received{};
  auto status=cmss_client_try_fetch(&c,&received);
  fprintf(stderr,"mixed SYNC/ACK status=%s pending_acks=%zu\n",ipc_status_name(status),c.pending.pending_ack_count);
  CHECK(status==IPC_OK&&received.cmd==SYNC_SEED&&c.pending.pending_ack_count==0);
  CHECK(cmss_client_try_fetch(&c,&received)==IPC_EMPTY);
  ipc_pending_clear(&c.pending);
  // More than the old 64-message scan, FIFO imports, BUSY recovery and true failure.
  for(int scenario=0;scenario<7;++scenario) {
    auto *q=(shared_data_t*)mmap(nullptr,sizeof(shared_data_t),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    CHECK(q!=MAP_FAILED);shared_data_init(2,q);auto peer=local(q,0);peer.next_request=2;
    seed.from=0;seed.to=-1;seed.request_id=1;
    CHECK(ipc_pending_add(&peer.pending,0,&seed,SEED_ENSURE,old,0)==IPC_OK);
    auto enqueue=[&](mss_message_t &m){CHECK(master_send_one(0,q,&m,message_real_length(&m))==IPC_OK);};
    if(scenario==0)enqueue(ack); // ACK-first control
    for(unsigned id=10;id<13;++id){seed.from=-1;seed.to=0;seed.request_id=id;enqueue(seed);}
    if(scenario==1) {
      auto duplicate=ack;duplicate.request_id=2;
      for(int i=0;i<70;++i)enqueue(duplicate);
    }
    if(scenario!=3)enqueue(ack);
    if(scenario==2)CHECK(ipc_try_lock(&q->ring_bufs[0].state.mutex)==IPC_OK);
    if(scenario==4)peer.pending.budget=peer.pending.bytes; // combined inbox/outbox budget
    if(scenario==5)__atomic_store_n(&q->stopping,1,__ATOMIC_RELEASE);
    if(scenario==6) {
      seed_info_t report{};strcpy(report.seed_file_name,"queue/new");
      auto status=cmss_client_send_seed(&peer,&report);
      fprintf(stderr,"new send after arrived old ACK: %s\n",ipc_status_name(status));
      CHECK(status==IPC_OK);
      auto new_ack=ack;new_ack.request_id=peer.next_request;enqueue(new_ack);
    }
    auto result=cmss_client_try_fetch(&peer,&received);
    if(scenario==2) {
      CHECK(result==IPC_EMPTY&&!peer.failed);
      CHECK(sem_post(&q->ring_bufs[0].state.mutex)==0);
      result=cmss_client_try_fetch(&peer,&received);
    }
    if(scenario==3)CHECK(result==IPC_TIMEOUT&&peer.failed);
    else if(scenario==4)CHECK(result==IPC_BUDGET&&peer.failed);
    else {
      CHECK(result==IPC_OK&&received.request_id==10&&peer.pending.pending_ack_count==0);
      CHECK(cmss_client_try_fetch(&peer,&received)==IPC_OK&&received.request_id==11);
      CHECK(cmss_client_try_fetch(&peer,&received)==IPC_OK&&received.request_id==12);
      CHECK(cmss_client_try_fetch(&peer,&received)==IPC_EMPTY&&peer.pending.bytes==0);
    }
    ipc_pending_clear(&peer.pending);CHECK(peer.pending.bytes==0&&peer.pending.pending_items==0);
    shared_data_dtor(2,q);CHECK(!munmap(q,sizeof(*q)));
  }
  puts("PASS: arrived ACK behind SYNC is consumed before request timeout");
}
int main(int argc,char **argv) {
  CHECK(argc==3);alarm(15);std::string path=std::string(argv[2])+"/ipc-session-XXXXXX";
  CHECK(mkdtemp(path.data()));CHECK(!chdir(path.c_str()));CHECK(!mkdir("master",0700));
  auto *s=(shared_data_t*)mmap(nullptr,sizeof(shared_data_t),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
  CHECK(s!=MAP_FAILED);shared_data_init(3,s);
  /* All three real queue paths use 257 bytes here, including the uplink. */
  s->msg_que.state.capacity=257;for(int i=0;i<3;++i)s->ring_bufs[i].state.capacity=257;
  if(!strcmp(argv[1],"saturation"))saturation(s);
  else if(!strcmp(argv[1],"duplicates"))duplicates(s);
  else if(!strcmp(argv[1],"mixed"))mixed_confirmations(s);
  else { CHECK(!strcmp(argv[1],"limits"));limits(s); }
  shared_data_dtor(3,s);CHECK(!munmap(s,sizeof(*s)));return 0;
}
