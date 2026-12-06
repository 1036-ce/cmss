/* Only test builds link these queue controls. */
#include "shared_data.h"
#include "message.h"
#include <stdlib.h>
#include <string.h>
void __real_shared_data_init_sized(int,shared_data_t *,size_t);
void __wrap_shared_data_init_sized(int count,shared_data_t *s,size_t mapped_size) {
  __real_shared_data_init_sized(count,s,mapped_size);
  s->msg_que.state.capacity=257;
  for(int i=0;i<count;++i)s->ring_bufs[i].state.capacity=257;
}
ipc_status_t __real_ring_buf_push_msg(ring_buffer_t *,const char *,int);
ipc_status_t __wrap_ring_buf_push_msg(ring_buffer_t *q,const char *data,int len) {
  const char *mode=getenv("CMSS_IPC_CASE");
  if(mode&&!strcmp(mode,"request-timeout")&&len>=(int)offsetof(mss_message_t,data)) {
    const mss_message_t *m=(const mss_message_t *)data;
    if(m->cmd==SEED_ENSURE&&m->to==0)return IPC_FULL;
  }
  return __real_ring_buf_push_msg(q,data,len);
}
