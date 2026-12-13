#include "slave.h"
#include "args.h"
#include <stdio.h>
#include <string.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>
#define CHECK(c) do { if (!(c)) { fprintf(stderr,"CHECK line %d: %s\n",__LINE__,#c); exit(2); } } while (0)
typedef struct { ipc_queue_t q; char data[257]; } tiny_queue;

static void boundaries(void) {
  tiny_queue queue;
  CHECK(ipc_queue_init(&queue.q, 63) == IPC_OK);
  queue.q.head = queue.q.tail = 61; /* the length prefix itself wraps */
  const char raw[] = "request\0body";
  CHECK(ipc_queue_push(&queue.q, queue.data, raw, sizeof(raw)) == IPC_OK);
  char out[80]; memset(out, 0x5a, sizeof(out)); int length;
  CHECK(ipc_queue_pop(&queue.q, queue.data, out, sizeof(out), &length) == IPC_OK);
  CHECK(length == sizeof(raw) && !memcmp(raw,out,length));
  CHECK(ipc_queue_push(&queue.q,queue.data,raw,-1) == IPC_INVALID);
  CHECK(ipc_queue_push(&queue.q,queue.data,raw,0) == IPC_INVALID);
  CHECK(ipc_queue_push(&queue.q,queue.data,out,60) == IPC_INVALID);
  unsigned sent = 0;
  while (ipc_queue_push(&queue.q,queue.data,raw,sizeof(raw)) == IPC_OK) ++sent;
  CHECK(sent > 1 && ipc_queue_push(&queue.q,queue.data,raw,sizeof(raw)) == IPC_FULL);
  for (unsigned i=0;i<sent;++i) {
    CHECK(ipc_queue_pop(&queue.q,queue.data,out,sizeof(out),&length) == IPC_OK);
    CHECK(!memcmp(raw,out,sizeof(raw)));
  }
  CHECK(ipc_queue_pop(&queue.q,queue.data,out,sizeof(out),&length) == IPC_EMPTY);
  CHECK(ipc_queue_push(&queue.q,queue.data,raw,sizeof(raw)) == IPC_OK);
  memset(out,0x5a,sizeof(out));
  CHECK(ipc_queue_pop(&queue.q,queue.data,out,1,&length) == IPC_INVALID);
  for(unsigned i=0;i<sizeof(out);++i) CHECK(out[i]==0x5a);
  sem_destroy(&queue.q.mutex);
  int invalid[] = {-1,0,64,1000000,8};
  for (unsigned n=0;n<sizeof(invalid)/sizeof(*invalid);++n) {
    CHECK(ipc_queue_init(&queue.q,63) == IPC_OK);
    memcpy(queue.data,&invalid[n],sizeof(int)); queue.q.tail=sizeof(int);
    memset(out,0x5a,sizeof(out));
    CHECK(ipc_queue_pop(&queue.q,queue.data,out,sizeof(out),&length) == IPC_INVALID);
    for(unsigned i=0;i<sizeof(out);++i) CHECK(out[i]==0x5a);
    sem_destroy(&queue.q.mutex);
  }
  puts("PASS: tiny queue full/empty, wrapped prefix, negative/zero/oversized/truncated frames and destination bounds");
}
static void producers(void) {
  tiny_queue *queue=mmap(NULL,sizeof(*queue),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
  CHECK(queue!=MAP_FAILED && ipc_queue_init(&queue->q,257)==IPC_OK);
  pid_t children[4];
  for (int p=0;p<4;++p) {
    children[p]=fork(); CHECK(children[p]>=0);
    if (!children[p]) {
      for (int seq=0;seq<100;++seq) {
        int payload[2]={p,seq}; uint64_t deadline=ipc_now_ms()+5000;
        for (;;) {
          ipc_status_t s=ipc_queue_push(&queue->q,queue->data,payload,sizeof(payload));
          if(s==IPC_OK)break;
          if((s!=IPC_FULL && s!=IPC_BUSY)||ipc_now_ms()>=deadline)_exit(3);
          usleep(100);
        }
      }
      _exit(0);
    }
  }
  bool seen[4][100]={{0}}; uint64_t deadline=ipc_now_ms()+5000;
  for(int received=0;received<400;) {
    int payload[2],len;
    ipc_status_t s=ipc_queue_pop(&queue->q,queue->data,payload,sizeof(payload),&len);
    if(s==IPC_EMPTY||s==IPC_BUSY){CHECK(ipc_now_ms()<deadline);usleep(100);continue;}
    CHECK(s==IPC_OK && len==sizeof(payload));
    CHECK(payload[0]>=0&&payload[0]<4&&payload[1]>=0&&payload[1]<100);
    CHECK(!seen[payload[0]][payload[1]]);seen[payload[0]][payload[1]]=true;++received;
  }
  for(int p=0;p<4;++p){int status;CHECK(waitpid(children[p],&status,0)==children[p]);CHECK(WIFEXITED(status)&&!WEXITSTATUS(status));}
  sem_destroy(&queue->q.mutex);CHECK(!munmap(queue,sizeof(*queue)));
  puts("PASS: four real producer processes, 400 exact frames, no loss/duplication");
}
static void validation(void) {
  mss_message_t msg={.cmd=SYNC_SEED,.from=0,.to=-1,.len=sizeof(seed_info_t),.request_id=1};
  strcpy(msg.data,"queue/id:000001");
  CHECK(message_validate(&msg,message_real_length(&msg),2)==IPC_OK);
  int length=message_real_length(&msg);
  CHECK(message_validate(&msg,length-1,2)==IPC_INVALID);
  CHECK(message_validate(&msg,1,2)==IPC_INVALID);
  msg.len=-1;CHECK(message_real_length(&msg)==-1);msg.len=sizeof(seed_info_t);
  msg.from=2;CHECK(message_validate(&msg,length,2)==IPC_INVALID);msg.from=0;
  msg.request_id=0;CHECK(message_validate(&msg,length,2)==IPC_INVALID);msg.request_id=1;
  memset(msg.data,'x',sizeof(seed_info_t));CHECK(message_validate(&msg,length,2)==IPC_INVALID);
  msg.cmd=ARGS;msg.from=-1;msg.to=0;msg.len=sizeof(args_t);
  args_t args=args_common(0);memcpy(msg.data,&args,sizeof(args));
  CHECK(message_validate(&msg,message_real_length(&msg),2)==IPC_OK);
  memset(msg.data,'x',ARGS_BUF_SIZE);CHECK(message_validate(&msg,message_real_length(&msg),2)==IPC_INVALID);
  puts("PASS: command size, frame size, peer, request ID and string termination validation");
}
static void state_map_api(void) {
  shared_data_t *shada = mmap(NULL, sizeof(*shada), PROT_READ | PROT_WRITE,
                              MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  CHECK(shada != MAP_FAILED);
  shared_data_init(2, shada);

  /* Sentinel {0} / single-element sequences are ignored. */
  const uint32_t sentinel[] = {0};
  CHECK(!cmss_state_map_has_new(shada, sentinel, 1));
  CHECK(!cmss_state_map_claim(shada, sentinel, 1));

  /* New state and transition (0 -> 200 -> 404) detected and claimed once. */
  const uint32_t seq_a[] = {0, 200, 404};
  CHECK(cmss_state_map_has_new(shada, seq_a, 3));
  CHECK(cmss_state_map_claim(shada, seq_a, 3));
  CHECK(!cmss_state_map_has_new(shada, seq_a, 3));
  CHECK(!cmss_state_map_claim(shada, seq_a, 3));

  /* Same states in a new transition order (0 -> 404 -> 200) must still trigger. */
  const uint32_t seq_b[] = {0, 404, 200};
  CHECK(cmss_state_map_has_new(shada, seq_b, 3));
  CHECK(cmss_state_map_claim(shada, seq_b, 3));
  CHECK(!cmss_state_map_has_new(shada, seq_b, 3));

  /* Mark pre-populates bits (bootstrap) without false positives afterward. */
  const uint32_t seq_c[] = {0, 220, 331};
  cmss_state_map_mark(shada, seq_c, 3);
  CHECK(!cmss_state_map_has_new(shada, seq_c, 3));

  /* Budget check respects max_state_seeds and state_only_count. */
  __atomic_store_n(&shada->state_map.max_state_seeds, 0u, __ATOMIC_RELEASE);
  CHECK(!cmss_state_map_budget_available(shada));
  __atomic_store_n(&shada->state_map.max_state_seeds, 2u, __ATOMIC_RELEASE);
  __atomic_store_n(&shada->state_map.state_only_count, 1u, __ATOMIC_RELEASE);
  CHECK(cmss_state_map_budget_available(shada));
  __atomic_store_n(&shada->state_map.state_only_count, 2u, __ATOMIC_RELEASE);
  CHECK(!cmss_state_map_budget_available(shada));

  shared_data_dtor(2, shada);
  CHECK(!munmap(shada, sizeof(*shada)));
  puts("PASS: shared state_map detects new states/transitions, ignores sentinel, enforces budget");
}
int main(void) { alarm(15); boundaries(); producers(); validation(); state_map_api(); return 0; }
