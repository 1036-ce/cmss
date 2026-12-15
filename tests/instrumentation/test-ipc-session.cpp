#include "master.h"
#include "config.h"
extern "C" {
#include "fuzz/cmss_client.h"
}
#include <atomic>
#include <filesystem>
#include <fstream>
#include <set>
#include <thread>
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
static void bootstrap(void) {
  size_t total = shared_data_total_size(3);
  auto *s = (shared_data_t *)mmap(nullptr, total, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  CHECK(s != MAP_FAILED);
  shared_data_init_sized(3, s, total);
  CHECK(std::filesystem::remove_all("master") >= 0);
  CHECK(master_dir_init());
  master_session master(s);
  configure(master);
  auto c0 = local(s, 0);
  CHECK(shared_data_bootstrap_state(s) == CMSS_BOOTSTRAP_PENDING);

  /* 1) Multi-region seed with embedded NUL and state annotations. */
  std::string m1("OPT\0A", 5), m2("PLAY\0B", 6);
  std::string raw1 = m1 + m2;
  cmss_wire_region_t regs1[2] = {{0, 4, 0, 2}, {5, 10, 2, 3}};
  uint32_t states1[5] = {0, 200, 0, 200, 201};
  uint8_t mini[CVG_MAP_SIZE >> 3];
  memset(mini, 0, sizeof(mini));
  mini[0] = 0x20;
  cmss_seed_payload_hdr_t hdr{};
  hdr.magic = CMSS_SEED_PAYLOAD_MAGIC;
  hdr.flags = CMSS_SEED_FLAG_INITIAL;
  hdr.seed_len = (uint32_t)raw1.size();
  hdr.region_count = 2;
  hdr.total_state_entries = 5;
  hdr.unique_state_count = 3;
  hdr.bitmap_size = 1;
  hdr.exec_cksum = 0x12345678u;
  hdr.exec_us = 1234;
  memcpy(hdr.trace_mini, mini, sizeof(mini));
  CHECK(cmss_client_send_bootstrap_seed(&c0, &hdr, (const uint8_t *)raw1.data(), regs1, states1) == IPC_OK);
  CHECK(master.service() == IPC_OK);
  CHECK(master.global_pool.size() == 1);
  mss_message_t unused{};
  CHECK(cmss_client_try_fetch(&c0, &unused) == IPC_EMPTY && c0.pending.bytes == 0);

  /* 2) Duplicate bytes are deduplicated without growing global_pool. */
  CHECK(cmss_client_send_bootstrap_seed(&c0, &hdr, (const uint8_t *)raw1.data(), regs1, states1) == IPC_OK);
  CHECK(master.service() == IPC_OK);
  CHECK(master.global_pool.size() == 1);
  CHECK(cmss_client_try_fetch(&c0, &unused) == IPC_EMPTY && c0.pending.bytes == 0);

  /* 3) Full MAX_FILE (1 MiB) seed fits in uplink payload slot and archives cleanly. */
  std::string big(MAX_FILE, 'Z');
  big[0] = 'A'; big[MAX_FILE - 1] = 'Q';
  cmss_wire_region_t regs_big[1] = {{0, MAX_FILE - 1, 0, 2}};
  uint32_t states_big[2] = {0, 300};
  hdr.seed_len = MAX_FILE;
  hdr.region_count = 1;
  hdr.total_state_entries = 2;
  hdr.unique_state_count = 2;
  CHECK(cmss_client_send_bootstrap_seed(&c0, &hdr, (const uint8_t *)big.data(), regs_big, states_big) == IPC_OK);
  CHECK(master.service() == IPC_OK);
  CHECK(master.global_pool.size() == 2);
  CHECK(cmss_client_try_fetch(&c0, &unused) == IPC_EMPTY && c0.pending.bytes == 0);

  /* Verify master/queue/, master/replayable-queue/, and master/ipsm.dot. */
  size_t q_cnt = 0, rq_cnt = 0;
  for (const auto &e : std::filesystem::directory_iterator("master/queue")) {
    if (e.is_regular_file()) ++q_cnt;
  }
  for (const auto &e : std::filesystem::directory_iterator("master/replayable-queue")) {
    if (e.is_regular_file()) ++rq_cnt;
  }
  CHECK(q_cnt == 2 && rq_cnt == 2);
  std::ifstream q0("master/queue/id:000000,orig:sid0", std::ios::binary);
  std::string q0_bytes((std::istreambuf_iterator<char>(q0)), {});
  CHECK(q0_bytes == raw1);
  std::ifstream rq0("master/replayable-queue/id:000000,orig:sid0", std::ios::binary);
  std::string rq0_bytes((std::istreambuf_iterator<char>(rq0)), {});
  CHECK(rq0_bytes.size() == raw1.size() + 8);
  uint32_t l0 = 0, l1 = 0;
  memcpy(&l0, rq0_bytes.data(), 4);
  memcpy(&l1, rq0_bytes.data() + 4 + m1.size(), 4);
  CHECK(l0 == m1.size() && l1 == m2.size());
  std::ifstream dot("master/ipsm.dot");
  std::string dot_text((std::istreambuf_iterator<char>(dot)), {});
  CHECK(dot_text.find("200") != std::string::npos && dot_text.find("300") != std::string::npos);

  /* 4) Single-in-flight guard rejects concurrent BOOTSTRAP_SEED / BOOTSTRAP_DONE,
        and duplicate BOOTSTRAP_SEED / BOOTSTRAP_DONE are acknowledged idempotently. */
  {
    cmss_wire_region_t dup_reg = {0, 3, 0, 2};
    uint32_t dup_states[2] = {0, 200};
    cmss_seed_payload_hdr_t dup_hdr = hdr;
    dup_hdr.seed_len = 4;
    dup_hdr.region_count = 1;
    dup_hdr.total_state_entries = 2;
    CHECK(cmss_client_send_bootstrap_seed(&c0, &dup_hdr, (const uint8_t *)"ping", &dup_reg, dup_states) == IPC_OK);
    CHECK(cmss_client_send_bootstrap_seed(&c0, &dup_hdr, (const uint8_t *)"ping", &dup_reg, dup_states) == IPC_BUSY);
    c0.failed = 0; __atomic_store_n(&s->ipc_failed, 0, __ATOMIC_RELEASE);
    CHECK(cmss_client_send_bootstrap_done(&c0, 3, 1, 4) == IPC_BUSY);
    c0.failed = 0; __atomic_store_n(&s->ipc_failed, 0, __ATOMIC_RELEASE);
    CHECK(master.service() == IPC_OK);
    CHECK(cmss_client_try_fetch(&c0, &unused) == IPC_EMPTY && c0.pending.bytes == 0);
    /* Replay already-accepted BOOTSTRAP_SEED request_id: idempotent ACK, no duplicate pool entry. */
    size_t pool_before = master.global_pool.size();
    cmss_slot_ref_t dup_ref{(uint32_t)(sizeof(dup_hdr) + 4 + sizeof(dup_reg) + sizeof(dup_states)), 0};
    mss_message_t replay{};
    replay.cmd = BOOTSTRAP_SEED; replay.from = 0; replay.to = -1;
    replay.request_id = c0.next_bootstrap_request; replay.len = sizeof(dup_ref);
    memcpy(replay.data, &dup_ref, sizeof(dup_ref));
    CHECK(slave_send(&s->msg_que, &replay, message_real_length(&replay)) == IPC_OK);
    CHECK(master.service() == IPC_OK);
    CHECK(master.global_pool.size() == pool_before);
    mss_message_t ack{};
    CHECK(slave_try_fetch(&s->ring_bufs[0], &ack) == IPC_OK && ack.cmd == BOOTSTRAP_ACK && ack.request_id == replay.request_id);
  }

  /* 5) BOOTSTRAP_DONE publishes bootstrap_ready == READY and duplicate DONE is idempotent. */
  CHECK(cmss_client_send_bootstrap_done(&c0, 3, 1, 4) == IPC_OK);
  CHECK(master.service() == IPC_OK);
  CHECK(shared_data_bootstrap_state(s) == CMSS_BOOTSTRAP_READY);
  CHECK(cmss_client_try_fetch(&c0, &unused) == IPC_EMPTY && c0.pending.bytes == 0);
  {
    cmss_bootstrap_done_t done_dup{3, 1, 4};
    mss_message_t replay{};
    replay.cmd = BOOTSTRAP_DONE; replay.from = 0; replay.to = -1;
    replay.request_id = c0.next_bootstrap_request; replay.len = sizeof(done_dup);
    memcpy(replay.data, &done_dup, sizeof(done_dup));
    CHECK(slave_send(&s->msg_que, &replay, message_real_length(&replay)) == IPC_OK);
    CHECK(master.service() == IPC_OK);
    mss_message_t ack{};
    CHECK(slave_try_fetch(&s->ring_bufs[0], &ack) == IPC_OK && ack.cmd == BOOTSTRAP_ACK && ack.request_id == replay.request_id);
  }

  /* 6) Corrupted out-of-bounds region in slot is rejected. */
  size_t cap = 0;
  uint8_t *slot = shared_data_uplink_slot(s, 0, &cap);
  CHECK(slot && cap == CMSS_PAYLOAD_SLOT_SIZE);
  cmss_seed_payload_hdr_t bad_hdr = hdr;
  bad_hdr.seed_len = 4;
  bad_hdr.region_count = 1;
  bad_hdr.total_state_entries = 0;
  cmss_wire_region_t bad_reg = {0, 99, 0, 0};
  memcpy(slot, &bad_hdr, sizeof(bad_hdr));
  memcpy(slot + sizeof(bad_hdr), "abcd", 4);
  memcpy(slot + sizeof(bad_hdr) + 4, &bad_reg, sizeof(bad_reg));
  cmss_slot_ref_t ref{(uint32_t)(sizeof(bad_hdr) + 4 + sizeof(bad_reg)), 0};
  mss_message_t bad_msg{};
  bad_msg.cmd = BOOTSTRAP_SEED; bad_msg.from = 0; bad_msg.to = -1;
  bad_msg.request_id = ++c0.next_bootstrap_request; bad_msg.len = sizeof(ref);
  memcpy(bad_msg.data, &ref, sizeof(ref));
  CHECK(slave_send(&s->msg_que, &bad_msg, message_real_length(&bad_msg)) == IPC_OK);
  CHECK(master.service() == IPC_INVALID);

  ipc_pending_clear(&c0.pending);
  shared_data_dtor(3, s);
  CHECK(!munmap(s, total));

  /* 7) Non-empty pool with only sentinel state {0} (state_count == 1) in state-aware mode
        must NOT populate global_states and must fail fast on BOOTSTRAP_DONE. */
  CHECK(!mkdir("sub2", 0700));
  CHECK(!chdir("sub2"));
  CHECK(!mkdir("master", 0700));
  size_t total2 = shared_data_total_size(2);
  auto *s2 = (shared_data_t *)mmap(nullptr, total2, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  CHECK(s2 != MAP_FAILED);
  shared_data_init_sized(2, s2, total2);
  master_session m2_sess(s2);
  configure(m2_sess);
  auto c2 = local(s2, 0);
  cmss_wire_region_t sentinel_reg = {0, 4, 0, 1};
  uint32_t sentinel_state[1] = {0};
  cmss_seed_payload_hdr_t sentinel_hdr = hdr;
  sentinel_hdr.seed_len = 5;
  sentinel_hdr.region_count = 1;
  sentinel_hdr.total_state_entries = 1;
  CHECK(cmss_client_send_bootstrap_seed(&c2, &sentinel_hdr, (const uint8_t *)"hello", &sentinel_reg, sentinel_state) == IPC_OK);
  CHECK(m2_sess.service() == IPC_OK);
  CHECK(cmss_client_try_fetch(&c2, &unused) == IPC_EMPTY && c2.pending.bytes == 0);
  CHECK(m2_sess.global_pool.size() == 1 && m2_sess.global_states.empty());
  CHECK(cmss_client_send_bootstrap_done(&c2, 1, 1, 0) == IPC_OK);
  CHECK(m2_sess.service() == IPC_INVALID);
  CHECK(shared_data_bootstrap_state(s2) == CMSS_BOOTSTRAP_FAILED);
  CHECK(shared_data_failed(s2));
  ipc_pending_clear(&c2.pending);
  shared_data_dtor(2, s2);
  CHECK(!munmap(s2, total2));
  puts("PASS: bootstrap pool ingests 1MiB/multi-region seeds, deduplicates, exports master/, gates readiness, rejects bad slots/zero-state");
}

static void centralized_loop() {
  size_t total = shared_data_total_size(3);
  auto *s = (shared_data_t *)mmap(nullptr, total, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  CHECK(s != MAP_FAILED);
  shared_data_init_sized(3, s, total);
  master_session master(s);
  configure(master);
  auto c0 = local(s, 0), c1 = local(s, 1), c2 = local(s, 2);

  /* 1) Bootstrap single 2-region seed: region0 reaches 200, region1 reaches 300 (terminal). */
  std::string m1 = "OPTIONS rtsp://127.0.0.1:8554/ RTSP/1.0\r\n\r\n";
  std::string m2 = "DESCRIBE rtsp://127.0.0.1:8554/a RTSP/1.0\r\n\r\n";
  std::string raw0 = m1 + m2;
  cmss_wire_region_t regs0[2] = {
      {0, (int32_t)m1.size() - 1, 0, 2},
      {(int32_t)m1.size(), (int32_t)raw0.size() - 1, 2, 3},
  };
  uint32_t states0[5] = {0, 200, 0, 200, 300};
  cmss_seed_payload_hdr_t hdr{};
  hdr.magic = CMSS_SEED_PAYLOAD_MAGIC;
  hdr.flags = CMSS_SEED_FLAG_INITIAL;
  hdr.seed_len = (uint32_t)raw0.size();
  hdr.region_count = 2;
  hdr.total_state_entries = 5;
  hdr.unique_state_count = 3;
  hdr.bitmap_size = 120;
  hdr.exec_cksum = 0x11223344u;
  hdr.depth = 1;
  hdr.exec_us = 400;
  hdr.trace_mini[0] = 1;
  CHECK(cmss_client_send_bootstrap_seed(&c0, &hdr, (const uint8_t *)raw0.data(), regs0, states0) == IPC_OK);
  CHECK(master.service() == IPC_OK);
  mss_message_t unused{};
  CHECK(cmss_client_try_fetch(&c0, &unused) == IPC_EMPTY && c0.pending.bytes == 0);
  CHECK(cmss_client_send_bootstrap_done(&c0, 1, 1, 3) == IPC_OK);
  CHECK(master.service() == IPC_OK);
  CHECK(cmss_client_try_fetch(&c0, &unused) == IPC_EMPTY && c0.pending.bytes == 0);
  CHECK(shared_data_bootstrap_state(s) == CMSS_BOOTSTRAP_READY);

  /* 2) Single-seed concurrent GET_SEED across sid=0 and sid=1 in ROUND_ROBIN & RANDOM;
        terminal state 300 (invalid M2) must never be dispatched. */
  master.state_selection_algo = 2; /* ROUND_ROBIN */
  master.seed_selection_algo = 2;
  for (int round = 0; round < 4; ++round) {
    cmss_client_t *cli = (round % 2 == 0) ? &c0 : &c1;
    cmss_get_seed_req_t req{};
    cmss_seed_task_t task{};
    /* Send GET_SEED manually via non-blocking pattern: service master in a helper thread or call send+service+fetch. */
    uint64_t req_id = ++cli->next_get_seed_request;
    mss_message_t gmsg{};
    gmsg.cmd = GET_SEED; gmsg.from = cli->sid; gmsg.to = -1;
    gmsg.request_id = req_id; gmsg.origin_sid = cli->sid;
    gmsg.len = sizeof(req); memcpy(gmsg.data, &req, sizeof(req));
    CHECK(ipc_pending_add(&cli->pending, 0, &gmsg, SEED_TASK, ipc_now_ms(), 0) == IPC_OK);
    CHECK(ipc_pending_pump(&cli->pending, cli->shada, true, ipc_now_ms()) == IPC_OK);
    CHECK(master.service() == IPC_OK);
    mss_message_t resp{};
    CHECK(cmss_client_try_fetch(cli, &resp) == IPC_OK && resp.cmd == SEED_TASK && resp.request_id == req_id);
    cmss_slot_ref_t ref{}; memcpy(&ref, resp.data, sizeof(ref));
    size_t cap = 0;
    uint8_t *slot = shared_data_downlink_slot(s, cli->sid, &cap);
    CHECK(slot && ref.payload_len <= cap);
    cmss_seed_task_hdr_t thdr{}; memcpy(&thdr, slot, sizeof(thdr));
    CHECK(thdr.magic == CMSS_SEED_TASK_MAGIC);
    CHECK(thdr.seed_id == 0);
    CHECK(thdr.target_state_id != 300); /* terminal state skipped */
    CHECK(thdr.m2_start_region_id < thdr.region_count && thdr.m2_region_count >= 1);
    CHECK(thdr.m2_start_region_id + thdr.m2_region_count <= thdr.region_count);
    CHECK(thdr.perf_score >= 10 && thdr.seed_len == raw0.size());
    CHECK(memcmp(slot + sizeof(thdr), raw0.data(), raw0.size()) == 0);
    cmss_seed_task_free(&task);
  }
  master.state_selection_algo = 1; /* RANDOM */
  master.seed_selection_algo = 1;

  /* 3) SUBMIT_SEED from sid=1 with binary NUL + new state 400: ingests, updates ipsm.dot, NO broadcast. */
  std::string n1("A\0B", 3);
  std::string n2 = "SETUP rtsp://127.0.0.1:8554/b RTSP/1.0\r\n\r\n";
  std::string raw1 = n1 + n2;
  cmss_wire_region_t regs1[2] = {
      {0, (int32_t)n1.size() - 1, 0, 2},
      {(int32_t)n1.size(), (int32_t)raw1.size() - 1, 2, 3},
  };
  uint32_t states1[5] = {0, 200, 0, 200, 400};
  cmss_seed_payload_hdr_t shdr = hdr;
  shdr.flags = CMSS_SEED_FLAG_NEW_COV;
  shdr.seed_len = (uint32_t)raw1.size();
  shdr.region_count = 2;
  shdr.total_state_entries = 5;
  shdr.depth = 2;
  shdr.trace_mini[0] = 0;
  shdr.trace_mini[1] = 1;
  CHECK(cmss_client_submit_seed(&c1, &shdr, (const uint8_t *)raw1.data(), regs1, states1) == IPC_OK);
  CHECK(master.service() == IPC_OK);
  CHECK(cmss_client_try_fetch(&c1, &unused) == IPC_EMPTY && c1.pending.bytes == 0);
  CHECK(master.global_pool.size() == 2);
  CHECK(master.downlink_broadcasts == 0);
  /* Verify sid=0 and sid=2 received NO broadcast SYNC_SEED. */
  CHECK(cmss_client_try_fetch(&c0, &unused) == IPC_EMPTY);
  CHECK(cmss_client_try_fetch(&c2, &unused) == IPC_EMPTY);
  CHECK(std::filesystem::exists("master/queue/id:000001,src:sid1"));
  CHECK(std::filesystem::exists("master/replayable-queue/id:000001,src:sid1"));
  {
    std::ifstream dot("master/ipsm.dot");
    std::string dot_text((std::istreambuf_iterator<char>(dot)), {});
    CHECK(dot_text.find("400") != std::string::npos);
  }

  /* 4) Duplicate SUBMIT_SEED from sid=2 is deduplicated via SHA-512. */
  CHECK(cmss_client_submit_seed(&c2, &shdr, (const uint8_t *)raw1.data(), regs1, states1) == IPC_OK);
  CHECK(master.service() == IPC_OK);
  CHECK(cmss_client_try_fetch(&c2, &unused) == IPC_EMPTY && c2.pending.bytes == 0);
  CHECK(master.global_pool.size() == 2 && master.seeds_deduped == 1);

  /* 5) Non-state-aware mode cycles through pool and increments global_queue_cycle. */
  master.state_aware_mode = 0;
  uint32_t seen_ids[3] = {99, 99, 99};
  uint32_t cycles[3] = {0, 0, 0};
  for (int k = 0; k < 3; ++k) {
    cmss_get_seed_req_t req{};
    uint64_t req_id = ++c0.next_get_seed_request;
    mss_message_t gmsg{};
    gmsg.cmd = GET_SEED; gmsg.from = 0; gmsg.to = -1;
    gmsg.request_id = req_id; gmsg.origin_sid = 0;
    gmsg.len = sizeof(req); memcpy(gmsg.data, &req, sizeof(req));
    CHECK(ipc_pending_add(&c0.pending, 0, &gmsg, SEED_TASK, ipc_now_ms(), 0) == IPC_OK);
    CHECK(ipc_pending_pump(&c0.pending, c0.shada, true, ipc_now_ms()) == IPC_OK);
    CHECK(master.service() == IPC_OK);
    mss_message_t resp{};
    CHECK(cmss_client_try_fetch(&c0, &resp) == IPC_OK && resp.cmd == SEED_TASK);
    uint8_t *slot = shared_data_downlink_slot(s, 0, nullptr);
    cmss_seed_task_hdr_t thdr{}; memcpy(&thdr, slot, sizeof(thdr));
    CHECK((thdr.flags & CMSS_TASK_FLAG_STATE_AWARE) == 0);
    CHECK(thdr.m2_start_region_id < thdr.region_count && thdr.m2_region_count >= 1);
    seen_ids[k] = thdr.seed_id;
    cycles[k] = thdr.global_queue_cycle;
  }
  CHECK(seen_ids[0] == 0 && seen_ids[1] == 1 && seen_ids[2] == 0);
  CHECK(cycles[1] == cycles[0] + 1 && cycles[2] == cycles[1]);

  /* 6) Verify shared_data_all_same_endpoint() for homogeneous netns vs heterogeneous ports. */
  s->slots[0].owner_pid = getpid();
  s->slots[0].protocol = 1; s->slots[0].port = 8554; strcpy(s->slots[0].host, "127.0.0.1");
  __atomic_store_n(&s->slots[0].endpoint_registered, 1, __ATOMIC_RELEASE);
  s->slots[1].owner_pid = getpid();
  s->slots[1].protocol = 1; s->slots[1].port = 8554; strcpy(s->slots[1].host, "127.0.0.1");
  __atomic_store_n(&s->slots[1].endpoint_registered, 1, __ATOMIC_RELEASE);
  CHECK(shared_data_all_same_endpoint(s, 1, "127.0.0.1", 8554));
  CHECK(!shared_data_all_same_endpoint(s, 1, "127.0.0.1", 8555));
  s->slots[1].port = 8555;
  CHECK(!shared_data_all_same_endpoint(s, 1, "127.0.0.1", 8554));

  /* 7) Exercise high-level cmss_client_get_seed() API via concurrent master thread,
        plus idempotent duplicate GET_SEED / SUBMIT_SEED. */
  {
    volatile uint8_t stop_flag = 0;
    std::atomic<bool> stop_master{false};
    std::thread mthr([&]() {
      while (!stop_master.load(std::memory_order_acquire)) {
        master.service();
        usleep(200);
      }
    });
    cmss_get_seed_req_t req{};
    cmss_seed_task_t task{};
    CHECK(cmss_client_get_seed(&c1, &req, &task, &stop_flag) == IPC_OK);
    CHECK(task.hdr.magic == CMSS_SEED_TASK_MAGIC && task.bytes && task.regions);
    CHECK(task.hdr.m2_start_region_id < task.hdr.region_count && task.hdr.m2_region_count >= 1);
    cmss_seed_task_free(&task);
    CHECK(task.bytes == nullptr && task.regions == nullptr);
    stop_master.store(true, std::memory_order_release);
    mthr.join();

    /* Duplicate GET_SEED with already-accepted request_id returns idempotent SEED_TASK. */
    mss_message_t dup_g{};
    dup_g.cmd = GET_SEED; dup_g.from = 1; dup_g.to = -1;
    dup_g.request_id = c1.next_get_seed_request; dup_g.origin_sid = 1;
    dup_g.len = sizeof(req); memcpy(dup_g.data, &req, sizeof(req));
    CHECK(slave_send(&s->msg_que, &dup_g, message_real_length(&dup_g)) == IPC_OK);
    CHECK(master.service() == IPC_OK);
    mss_message_t dup_resp{};
    CHECK(slave_try_fetch(&s->ring_bufs[1], &dup_resp) == IPC_OK &&
          dup_resp.cmd == SEED_TASK && dup_resp.request_id == dup_g.request_id);

    /* Duplicate SUBMIT_SEED with already-accepted request_id returns idempotent SUBMIT_ACK. */
    size_t pool_before = master.global_pool.size();
    cmss_slot_ref_t sref{(uint32_t)(sizeof(shdr) + raw1.size() + sizeof(regs1) + sizeof(states1)), 0};
    mss_message_t dup_s{};
    dup_s.cmd = SUBMIT_SEED; dup_s.from = 1; dup_s.to = -1;
    dup_s.request_id = c1.next_submit_request; dup_s.origin_sid = 1;
    dup_s.len = sizeof(sref); memcpy(dup_s.data, &sref, sizeof(sref));
    CHECK(slave_send(&s->msg_que, &dup_s, message_real_length(&dup_s)) == IPC_OK);
    CHECK(master.service() == IPC_OK);
    CHECK(master.global_pool.size() == pool_before);
    mss_message_t dup_ack{};
    CHECK(slave_try_fetch(&s->ring_bufs[1], &dup_ack) == IPC_OK &&
          dup_ack.cmd == SUBMIT_ACK && dup_ack.request_id == dup_s.request_id);
  }

  /* 8) Corrupted SEED_TASK in downlink slot is rejected by cmss_client_get_seed(). */
  {
    volatile uint8_t stop_flag = 0;
    uint64_t next_id = c2.next_get_seed_request + 1;
    uint8_t *dslot = shared_data_downlink_slot(s, 2, nullptr);
    cmss_seed_task_hdr_t bad{};
    bad.magic = 0xDEADBEEFu;
    memcpy(dslot, &bad, sizeof(bad));
    cmss_slot_ref_t bad_ref{(uint32_t)sizeof(bad), 0};
    mss_message_t bad_task{};
    bad_task.cmd = SEED_TASK; bad_task.from = -1; bad_task.to = 2;
    bad_task.request_id = next_id; bad_task.origin_sid = -1;
    bad_task.len = sizeof(bad_ref); memcpy(bad_task.data, &bad_ref, sizeof(bad_ref));
    CHECK(master_send_one(2, s, &bad_task, message_real_length(&bad_task)) == IPC_OK);
    cmss_get_seed_req_t req{};
    cmss_seed_task_t task{};
    CHECK(cmss_client_get_seed(&c2, &req, &task, &stop_flag) == IPC_INVALID);
    cmss_seed_task_free(&task);
  }

  ipc_pending_clear(&c0.pending);
  ipc_pending_clear(&c1.pending);
  ipc_pending_clear(&c2.pending);
  shared_data_dtor(3, s);
  CHECK(!munmap(s, total));
  puts("PASS: centralized GET_SEED/SEED_TASK/SUBMIT_SEED loop, M2 validation, dedup, zero broadcast");
}

static void favor_scheduler() {
  size_t total = shared_data_total_size(3);
  auto *s = (shared_data_t *)mmap(nullptr, total, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  CHECK(s != MAP_FAILED);
  shared_data_init_sized(3, s, total);
  master_session master(s);
  configure(master);
  auto c0 = local(s, 0), c1 = local(s, 1);

  auto make_seed = [&](cmss_client_t &cli, bool is_boot, const std::string &body,
                       uint32_t uniq_states, uint64_t exec_us, uint32_t depth,
                       uint32_t gen_state, uint32_t bit_idx) {
    std::string m1 = "OPTIONS " + body + "\r\n\r\n";
    std::string m2 = "DESCRIBE " + body + "\r\n\r\n";
    std::string raw = m1 + m2;
    cmss_wire_region_t regs[2] = {
        {0, (int32_t)m1.size() - 1, 0, 2},
        {(int32_t)m1.size(), (int32_t)raw.size() - 1, 2, 3},
    };
    uint32_t sts[5] = {0, 200, 0, 200, 300};
    cmss_seed_payload_hdr_t hdr{};
    hdr.magic = CMSS_SEED_PAYLOAD_MAGIC;
    hdr.flags = is_boot ? CMSS_SEED_FLAG_INITIAL : CMSS_SEED_FLAG_NEW_COV;
    hdr.seed_len = (uint32_t)raw.size();
    hdr.region_count = 2;
    hdr.total_state_entries = 5;
    hdr.generating_state_id = gen_state;
    hdr.unique_state_count = uniq_states;
    hdr.bitmap_size = 100;
    hdr.exec_cksum = 0x55aa0000u + bit_idx;
    hdr.depth = depth;
    hdr.exec_us = exec_us;
    hdr.trace_mini[bit_idx >> 3] |= (uint8_t)(1u << (bit_idx & 7));
    if (is_boot) {
      CHECK(cmss_client_send_bootstrap_seed(&cli, &hdr, (const uint8_t *)raw.data(), regs, sts) == IPC_OK);
    } else {
      CHECK(cmss_client_submit_seed(&cli, &hdr, (const uint8_t *)raw.data(), regs, sts) == IPC_OK);
    }
    CHECK(master.service() == IPC_OK);
    mss_message_t unused{};
    CHECK(cmss_client_try_fetch(&cli, &unused) == IPC_EMPTY && cli.pending.bytes == 0);
  };

  /* 1) top_rated & cull_queue: unique_state_count wins first, then smaller exec_us * len;
        initial seed keeps favored=true. */
  make_seed(c0, true, "seed0_init", 2, 1000, 1, 0, 0);
  CHECK(cmss_client_send_bootstrap_done(&c0, 1, 1, 3) == IPC_OK);
  CHECK(master.service() == IPC_OK);
  mss_message_t unused{};
  CHECK(cmss_client_try_fetch(&c0, &unused) == IPC_EMPTY && c0.pending.bytes == 0);

  make_seed(c1, false, "seed1_slower_more_states", 3, 2000, 2, 200, 0);
  CHECK(master.top_rated[0] == 1);
  make_seed(c1, false, "seed2_fast", 3, 100, 2, 200, 0);
  CHECK(master.top_rated[0] == 2);

  /* 2) Deterministic single-assignment guard (skip_deterministic = 0) + cull_queue trigger. */
  master.skip_deterministic = 0;
  master.state_selection_algo = 3; /* FAVOR */
  master.seed_selection_algo = 3;  /* FAVOR */

  auto do_get = [&](cmss_client_t &cli, const cmss_get_seed_req_t &req) {
    cmss_seed_task_hdr_t out{};
    uint64_t req_id = ++cli.next_get_seed_request;
    mss_message_t gmsg{};
    gmsg.cmd = GET_SEED; gmsg.from = cli.sid; gmsg.to = -1;
    gmsg.request_id = req_id; gmsg.origin_sid = cli.sid;
    gmsg.len = sizeof(req); memcpy(gmsg.data, &req, sizeof(req));
    CHECK(ipc_pending_add(&cli.pending, 0, &gmsg, SEED_TASK, ipc_now_ms(), 0) == IPC_OK);
    CHECK(ipc_pending_pump(&cli.pending, cli.shada, true, ipc_now_ms()) == IPC_OK);
    CHECK(master.service() == IPC_OK);
    mss_message_t resp{};
    CHECK(cmss_client_try_fetch(&cli, &resp) == IPC_OK && resp.cmd == SEED_TASK && resp.request_id == req_id);
    uint8_t *slot = shared_data_downlink_slot(s, cli.sid, nullptr);
    memcpy(&out, slot, sizeof(out));
    return out;
  };

  cmss_get_seed_req_t empty_req{};
  int det_grants_per_seed[3] = {0, 0, 0};
  for (int i = 0; i < 6; ++i) {
    auto h = do_get(i % 2 == 0 ? c0 : c1, empty_req);
    CHECK(h.seed_id < 3);
    if (h.flags & CMSS_TASK_FLAG_RUN_DET) det_grants_per_seed[h.seed_id]++;
  }
  /* After cull_queue: seed 0 (initial) & seed 2 (top_rated winner) are favored; seed 1 is not. */
  CHECK(master.global_pool[0].favored == true);
  CHECK(master.global_pool[1].favored == false);
  CHECK(master.global_pool[2].favored == true);
  /* No seed may receive RUN_DET more than once across concurrent workers. */
  for (int id = 0; id < 3; ++id) {
    CHECK(det_grants_per_seed[id] <= 1);
  }

  /* 3) Piggybacked state_fuzzs + was_fuzzed_map + det_done + REPORT_STATS idempotency. */
  cmss_get_seed_req_t pig{};
  pig.stats_seq = 1;
  pig.prev_seed_id = 0;
  pig.prev_target_state_id = 200;
  pig.prev_completed = 1;
  pig.prev_has_seed = 1;
  pig.prev_det_completed = 1;
  pig.state_delta_count = 2;
  pig.state_deltas[0] = {200, 17};
  pig.state_deltas[1] = {0, 5};
  do_get(c0, pig);
  CHECK(master.was_fuzzed_map[200].count(0) == 1);
  CHECK(master.global_pool[0].det_done == true);
  CHECK(master.state_info[200].fuzzs == 17);
  CHECK(master.state_info[0].fuzzs == 5);

  /* Sending REPORT_STATS with the exact same stats_seq from c0 must be ignored (no double-count). */
  CHECK(cmss_client_report_stats(&c0, &pig) == IPC_OK);
  CHECK(master.service() == IPC_OK);
  CHECK(master.state_info[200].fuzzs == 17);

  /* Fresh stats_seq from c1 merges once, and out-of-range state_delta_count is safely clamped. */
  cmss_get_seed_req_t flush_req{};
  flush_req.stats_seq = 1;
  flush_req.state_delta_count = CMSS_MAX_PIGGYBACK_STATES + 10u;
  flush_req.state_deltas[0] = {200, 9};
  CHECK(cmss_client_report_stats(&c1, &flush_req) == IPC_OK);
  CHECK(master.service() == IPC_OK);
  CHECK(master.state_info[200].fuzzs == 26);

  /* 4) FAVOR switches from 5-cycle round-robin to weighted scoring, advances global_queue_cycle
        in state-aware mode, and saturates high scores rather than dropping to 1. */
  uint32_t cycle_before = master.global_queue_cycle;
  for (int i = 0; i < 20; ++i) {
    do_get(c0, empty_req);
  }
  CHECK(master.state_cycles >= 5);
  CHECK(master.global_queue_cycle > cycle_before);
  CHECK(master.state_info[200].score > 0 && master.state_info[0].score > 0);
  CHECK(master.state_info[200].paths_discovered >= 2);

  /* 5) Exercise candidates.size() > 10 FAVOR seed selection on a new state 400 unreachable
        from initial seed 0, plus high-score saturation. */
  for (int k = 0; k < 12; ++k) {
    std::string m1 = "OPTIONS s400_" + std::to_string(k) + "\r\n\r\n";
    std::string m2 = "DESCRIBE s400_" + std::to_string(k) + "\r\n\r\n";
    std::string raw = m1 + m2;
    cmss_wire_region_t regs[2] = {
        {0, (int32_t)m1.size() - 1, 0, 2},
        {(int32_t)m1.size(), (int32_t)raw.size() - 1, 2, 3},
    };
    uint32_t sts[5] = {0, 400, 0, 400, 404};
    cmss_seed_payload_hdr_t hdr{};
    hdr.magic = CMSS_SEED_PAYLOAD_MAGIC;
    hdr.flags = CMSS_SEED_FLAG_NEW_COV;
    hdr.seed_len = (uint32_t)raw.size();
    hdr.region_count = 2;
    hdr.total_state_entries = 5;
    hdr.generating_state_id = 400;
    hdr.unique_state_count = 3;
    hdr.bitmap_size = 100;
    hdr.exec_cksum = 0x7700u + (uint32_t)k;
    hdr.depth = 2;
    hdr.exec_us = 100 + (uint64_t)k;
    hdr.trace_mini[(10 + k) >> 3] |= (uint8_t)(1u << ((10 + k) & 7));
    CHECK(cmss_client_submit_seed(&c1, &hdr, (const uint8_t *)raw.data(), regs, sts) == IPC_OK);
    CHECK(master.service() == IPC_OK);
    CHECK(cmss_client_try_fetch(&c1, &unused) == IPC_EMPTY && c1.pending.bytes == 0);
  }
  CHECK(master.state_seeds[400].size() == 12);
  /* Huge paths_discovered must saturate to 1000000000u instead of falling back to 1u. */
  master.state_info[400].paths_discovered = 1000000000ULL;
  for (int i = 0; i < 6; ++i) {
    auto h = do_get(c0, empty_req);
    CHECK(h.m2_start_region_id < h.region_count && h.m2_region_count >= 1);
  }
  CHECK(master.state_info[400].score == 1000000000u);

  /* 6) perf_score reflects handicap & depth and decrements handicap. */
  master.global_queue_cycle = 5; /* new seed gets handicap = 4 */
  make_seed(c0, false, "seed_deep", 3, 100, 16, 200, 1);
  uint32_t deep_id = static_cast<uint32_t>(master.global_pool.size() - 1);
  CHECK(master.global_pool[deep_id].handicap == 4);
  master.state_aware_mode = 0;
  master.non_state_cursor = deep_id;
  auto deep_task = do_get(c0, empty_req);
  CHECK(deep_task.seed_id == deep_id && deep_task.perf_score == 1600);
  CHECK(master.global_pool[deep_id].handicap == 0);

  ipc_pending_clear(&c0.pending);
  ipc_pending_clear(&c1.pending);
  shared_data_dtor(3, s);
  CHECK(!munmap(s, total));
  puts("PASS: FAVOR top_rated/cull_queue, 5-cycle->weighted scoring, piggybacked state_fuzzs/REPORT_STATS, det guard, perf_score");
}

static void donor_bundle() {
  size_t total = shared_data_total_size(2);
  auto *s = (shared_data_t *)mmap(nullptr, total, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  CHECK(s != MAP_FAILED);
  shared_data_init_sized(2, s, total);
  master_session master(s);
  configure(master);
  auto c0 = local(s, 0), c1 = local(s, 1);

  auto ingest = [&](cmss_client_t &cli, bool boot, const std::string &r0, const std::string &r1) {
    std::string raw = r0 + r1;
    cmss_wire_region_t regs[2] = {
        {0, (int32_t)r0.size() - 1, 0, 2},
        {(int32_t)r0.size(), (int32_t)raw.size() - 1, 2, 3},
    };
    uint32_t sts[5] = {0, 200, 0, 200, 300};
    cmss_seed_payload_hdr_t hdr{};
    hdr.magic = CMSS_SEED_PAYLOAD_MAGIC;
    hdr.flags = boot ? CMSS_SEED_FLAG_INITIAL : CMSS_SEED_FLAG_NEW_COV;
    hdr.seed_len = (uint32_t)raw.size();
    hdr.region_count = 2;
    hdr.total_state_entries = 5;
    hdr.unique_state_count = 3;
    hdr.bitmap_size = 50;
    hdr.exec_cksum = 0x1234u;
    hdr.depth = 1;
    hdr.exec_us = 200;
    hdr.trace_mini[0] = 1;
    if (boot) CHECK(cmss_client_send_bootstrap_seed(&cli, &hdr, (const uint8_t *)raw.data(), regs, sts) == IPC_OK);
    else CHECK(cmss_client_submit_seed(&cli, &hdr, (const uint8_t *)raw.data(), regs, sts) == IPC_OK);
    CHECK(master.service() == IPC_OK);
    mss_message_t unused{};
    CHECK(cmss_client_try_fetch(&cli, &unused) == IPC_EMPTY && cli.pending.bytes == 0);
  };

  auto fetch_via_client = [&](cmss_client_t &cli, cmss_seed_task_t *out) {
    volatile uint8_t stop_flag = 0;
    std::atomic<bool> stop_master{false};
    std::thread mthr([&]() {
      while (!stop_master.load(std::memory_order_acquire)) {
        master.service();
        usleep(200);
      }
    });
    cmss_get_seed_req_t req{};
    ipc_status_t st = cmss_client_get_seed(&cli, &req, out, &stop_flag);
    stop_master.store(true, std::memory_order_release);
    mthr.join();
    return st;
  };

  /* 1) Single-seed pool returns empty donor sets. */
  ingest(c0, true, "OPTIONS a\r\n\r\n", "DESCRIBE a\r\n\r\n");
  CHECK(cmss_client_send_bootstrap_done(&c0, 1, 1, 3) == IPC_OK);
  CHECK(master.service() == IPC_OK);
  mss_message_t unused{};
  CHECK(cmss_client_try_fetch(&c0, &unused) == IPC_EMPTY && c0.pending.bytes == 0);

  cmss_seed_task_t t1{};
  CHECK(fetch_via_client(c0, &t1) == IPC_OK);
  CHECK(t1.hdr.donor_region_count == 0 && t1.hdr.splice_donor_count == 0 && t1.hdr.donor_blob_bytes == 0);
  cmss_seed_task_free(&t1);

  /* 2) Multi-seed pool with region_level_mutation = 0 sends splice donors only. */
  ingest(c1, false, "SETUP peer_b\r\n\r\n", "PLAY peer_b\r\n\r\n");
  ingest(c1, false, "TEARDOWN peer_c\r\n\r\n", "PAUSE peer_c\r\n\r\n");
  master.region_level_mutation = 0;
  cmss_seed_task_t t2{};
  CHECK(fetch_via_client(c0, &t2) == IPC_OK);
  CHECK(t2.hdr.donor_region_count == 0 && t2.hdr.splice_donor_count == 2 && t2.donor_blob != nullptr);
  cmss_seed_task_free(&t2);

  /* 3) Multi-seed pool with region_level_mutation = 1 sends both region & splice donors. */
  master.region_level_mutation = 1;
  cmss_seed_task_t t3{};
  CHECK(fetch_via_client(c0, &t3) == IPC_OK);
  CHECK(t3.hdr.donor_region_count > 0 && t3.hdr.donor_region_count <= CMSS_MAX_DONOR_REGIONS);
  CHECK(t3.hdr.splice_donor_count == 2);
  CHECK(t3.donor_regions && t3.splice_donors && t3.donor_blob);
  for (uint32_t i = 0; i < t3.hdr.donor_region_count; ++i) {
    CHECK(t3.donor_regions[i].len > 0);
    CHECK(t3.donor_regions[i].offset + t3.donor_regions[i].len <= t3.hdr.donor_blob_bytes);
  }
  cmss_seed_task_free(&t3);
  CHECK(t3.donor_regions == nullptr && t3.splice_donors == nullptr && t3.donor_blob == nullptr);

  /* 4) Corrupted donor slice offset is rejected by cmss_client_get_seed(). */
  {
    volatile uint8_t stop_flag = 0;
    uint64_t next_id = c1.next_get_seed_request + 1;
    uint8_t *dslot = shared_data_downlink_slot(s, 1, nullptr);
    cmss_seed_task_hdr_t bad{};
    bad.magic = CMSS_SEED_TASK_MAGIC;
    bad.seed_len = 4;
    bad.region_count = 1;
    bad.m2_start_region_id = 0;
    bad.m2_region_count = 1;
    bad.donor_region_count = 1;
    bad.splice_donor_count = 0;
    bad.donor_blob_bytes = 4;
    cmss_wire_region_t reg = {0, 3, 0, 0};
    cmss_donor_slice_t bad_sl = {10, 4, 0}; /* OOB offset > donor_blob_bytes */
    size_t off = 0;
    memcpy(dslot + off, &bad, sizeof(bad)); off += sizeof(bad);
    memcpy(dslot + off, "abcd", 4); off += 4;
    memcpy(dslot + off, &reg, sizeof(reg)); off += sizeof(reg);
    memcpy(dslot + off, &bad_sl, sizeof(bad_sl)); off += sizeof(bad_sl);
    memcpy(dslot + off, "wxyz", 4); off += 4;
    cmss_slot_ref_t bad_ref{(uint32_t)off, 0};
    mss_message_t bad_task{};
    bad_task.cmd = SEED_TASK; bad_task.from = -1; bad_task.to = 1;
    bad_task.request_id = next_id; bad_task.origin_sid = -1;
    bad_task.len = sizeof(bad_ref); memcpy(bad_task.data, &bad_ref, sizeof(bad_ref));
    CHECK(master_send_one(1, s, &bad_task, message_real_length(&bad_task)) == IPC_OK);
    cmss_get_seed_req_t req{};
    cmss_seed_task_t task{};
    CHECK(cmss_client_get_seed(&c1, &req, &task, &stop_flag) == IPC_INVALID);
    cmss_seed_task_free(&task);

    /* Oversized donor region (> CMSS_MAX_DONOR_REGION_BYTES) is also rejected. */
    c1.failed = 0; __atomic_store_n(&s->ipc_failed, 0, __ATOMIC_RELEASE);
    ipc_pending_clear(&c1.pending);
    uint32_t over_len = CMSS_MAX_DONOR_REGION_BYTES + 1u;
    next_id = c1.next_get_seed_request + 1;
    bad.donor_blob_bytes = over_len;
    cmss_donor_slice_t over_sl = {0, over_len, 0};
    off = 0;
    memcpy(dslot + off, &bad, sizeof(bad)); off += sizeof(bad);
    memcpy(dslot + off, "abcd", 4); off += 4;
    memcpy(dslot + off, &reg, sizeof(reg)); off += sizeof(reg);
    memcpy(dslot + off, &over_sl, sizeof(over_sl)); off += sizeof(over_sl);
    memset(dslot + off, 'x', over_len); off += over_len;
    bad_ref.payload_len = (uint32_t)off;
    bad_task.request_id = next_id;
    memcpy(bad_task.data, &bad_ref, sizeof(bad_ref));
    CHECK(master_send_one(1, s, &bad_task, message_real_length(&bad_task)) == IPC_OK);
    CHECK(cmss_client_get_seed(&c1, &req, &task, &stop_flag) == IPC_INVALID);
    cmss_seed_task_free(&task);
  }

  ipc_pending_clear(&c0.pending);
  ipc_pending_clear(&c1.pending);
  shared_data_dtor(2, s);
  CHECK(!munmap(s, total));
  puts("PASS: ephemeral donor bundle empty/region/splice sampling, client deserialization, and OOB rejection");
}
static void state_seeds() {
  size_t total = shared_data_total_size(2);
  auto *s = (shared_data_t *)mmap(nullptr, total, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  CHECK(s != MAP_FAILED);
  shared_data_init_sized(2, s, total);
  setenv(CMSS_MAX_STATE_SEEDS_ENV, "2", 1);
  master_session master(s);
  unsetenv(CMSS_MAX_STATE_SEEDS_ENV);
  CHECK(master.max_state_seeds == 2);
  CHECK(__atomic_load_n(&s->state_map.max_state_seeds, __ATOMIC_ACQUIRE) == 2);
  configure(master);
  auto c0 = local(s, 0), c1 = local(s, 1);

  auto submit_seed = [&](cmss_client_t &cli, bool boot, const std::string &raw,
                         const std::vector<uint32_t> &sts, uint32_t flags) {
    cmss_wire_region_t reg = {0, (int32_t)raw.size() - 1, 0, (uint32_t)sts.size()};
    cmss_seed_payload_hdr_t hdr{};
    hdr.magic = CMSS_SEED_PAYLOAD_MAGIC;
    hdr.flags = flags;
    hdr.seed_len = (uint32_t)raw.size();
    hdr.region_count = 1;
    hdr.total_state_entries = (uint32_t)sts.size();
    hdr.unique_state_count = (uint32_t)sts.size();
    hdr.bitmap_size = 20;
    hdr.exec_cksum = 0x5555u;
    hdr.depth = 1;
    hdr.exec_us = 100;
    hdr.trace_mini[0] = 1;
    if (boot) CHECK(cmss_client_send_bootstrap_seed(&cli, &hdr, (const uint8_t *)raw.data(), &reg, sts.data()) == IPC_OK);
    else CHECK(cmss_client_submit_seed(&cli, &hdr, (const uint8_t *)raw.data(), &reg, sts.data()) == IPC_OK);
    CHECK(master.service() == IPC_OK);
    mss_message_t unused{};
    CHECK(cmss_client_try_fetch(&cli, &unused) == IPC_EMPTY && cli.pending.bytes == 0);
  };

  /* Bootstrap initial seed with {0, 200}. */
  submit_seed(c0, true, "INIT_SEED", {0, 200}, CMSS_SEED_FLAG_INITIAL);
  CHECK(cmss_client_send_bootstrap_done(&c0, 1, 1, 2) == IPC_OK);
  CHECK(master.service() == IPC_OK);
  mss_message_t unused{};
  CHECK(cmss_client_try_fetch(&c0, &unused) == IPC_EMPTY && c0.pending.bytes == 0);

  /* 1) STATE_ONLY seed with new state/edge {0, 200, 404} is archived with explicit ',state' suffix. */
  submit_seed(c1, false, "STATE_SEED_1", {0, 200, 404},
              CMSS_SEED_FLAG_NEW_STATE | CMSS_SEED_FLAG_STATE_ONLY);
  CHECK(master.global_pool.size() == 2);
  CHECK(master.seeds_state_archived == 1);
  CHECK(__atomic_load_n(&s->state_map.state_only_count, __ATOMIC_ACQUIRE) == 1);
  CHECK(std::filesystem::exists("master/queue/id:000001,src:sid1,state"));
  CHECK(std::filesystem::exists("master/replayable-queue/id:000001,src:sid1,state"));
  CHECK(master.global_ipsm_edges.count({200, 404}) == 1);

  /* 2) STATE_ONLY seed with different bytes but NO new state/edge is filtered by master. */
  submit_seed(c1, false, "STATE_SEED_DUP_EDGE", {0, 200, 404},
              CMSS_SEED_FLAG_NEW_STATE | CMSS_SEED_FLAG_STATE_ONLY);
  CHECK(master.global_pool.size() == 2);
  CHECK(master.seeds_state_archived == 1);
  CHECK(master.seeds_state_deduped == 1);
  CHECK(!std::filesystem::exists("master/queue/id:000002,src:sid1,state"));

  /* 3) STATE_ONLY seed with new transition order {0, 404, 200} is accepted. */
  submit_seed(c1, false, "STATE_SEED_NEW_EDGE", {0, 404, 200},
              CMSS_SEED_FLAG_NEW_STATE | CMSS_SEED_FLAG_STATE_ONLY);
  CHECK(master.global_pool.size() == 3);
  CHECK(master.seeds_state_archived == 2);
  CHECK(std::filesystem::exists("master/queue/id:000002,src:sid1,state"));
  CHECK(master.global_ipsm_edges.count({404, 200}) == 1);

  /* 4) 3rd STATE_ONLY seed with brand new state {0, 500} is capped at CMSS_MAX_STATE_SEEDS=2. */
  submit_seed(c1, false, "STATE_SEED_CAPPED", {0, 500},
              CMSS_SEED_FLAG_NEW_STATE | CMSS_SEED_FLAG_STATE_ONLY);
  CHECK(master.global_pool.size() == 3);
  CHECK(master.seeds_state_archived == 2);
  CHECK(master.seeds_state_capped == 1);
  CHECK(!std::filesystem::exists("master/queue/id:000003,src:sid1,state"));

  /* 5) Coverage seed with PARTIAL_CAL is still accepted even when state-only cap is full. */
  submit_seed(c1, false, "COV_PARTIAL_CAL", {0, 500},
              CMSS_SEED_FLAG_NEW_COV | CMSS_SEED_FLAG_PARTIAL_CAL);
  CHECK(master.global_pool.size() == 4);
  CHECK(master.seeds_partial_cal == 1);
  CHECK(std::filesystem::exists("master/queue/id:000003,src:sid1"));

  /* 6) CMSS_MAX_STATE_SEEDS=0 disables state-only budget and caps STATE_ONLY submit with SUBMIT_ACK. */
  setenv(CMSS_MAX_STATE_SEEDS_ENV, "0", 1);
  master_session disabled_master(s);
  unsetenv(CMSS_MAX_STATE_SEEDS_ENV);
  disabled_master.configured[1] = true;
  disabled_master.submit_accepted[1] = c1.next_submit_request;
  CHECK(disabled_master.max_state_seeds == 0);
  CHECK(__atomic_load_n(&s->state_map.max_state_seeds, __ATOMIC_ACQUIRE) == 0);
  CHECK(!cmss_state_map_budget_available(s));
  {
    const std::string raw = "DISABLED_STATE_SEED";
    const uint32_t sts[2] = {0, 600};
    cmss_wire_region_t reg = {0, (int32_t)raw.size() - 1, 0, 2};
    cmss_seed_payload_hdr_t hdr{};
    hdr.magic = CMSS_SEED_PAYLOAD_MAGIC;
    hdr.flags = CMSS_SEED_FLAG_NEW_STATE | CMSS_SEED_FLAG_STATE_ONLY;
    hdr.seed_len = (uint32_t)raw.size();
    hdr.region_count = 1;
    hdr.total_state_entries = 2;
    hdr.unique_state_count = 2;
    hdr.bitmap_size = 10;
    hdr.exec_cksum = 0x600u;
    hdr.depth = 1;
    hdr.exec_us = 100;
    hdr.trace_mini[0] = 1;
    CHECK(cmss_client_submit_seed(&c1, &hdr, (const uint8_t *)raw.data(), &reg, sts) == IPC_OK);
    CHECK(disabled_master.service() == IPC_OK);
    mss_message_t ack_unused{};
    CHECK(cmss_client_try_fetch(&c1, &ack_unused) == IPC_EMPTY && c1.pending.bytes == 0);
    CHECK(disabled_master.global_pool.empty());
    CHECK(disabled_master.seeds_state_capped == 1);
  }

  ipc_pending_clear(&c0.pending);
  ipc_pending_clear(&c1.pending);
  shared_data_dtor(2, s);
  CHECK(!munmap(s, total));
  puts("PASS: master validates STATE_ONLY seeds against exact IPSM, tags ',state', and filters duplicate edges");
}
static void stale_args() {
  size_t total = shared_data_total_size(2);
  auto *s = (shared_data_t *)mmap(nullptr, total, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  CHECK(s != MAP_FAILED);
  shared_data_init_sized(2, s, total);
  auto c1 = local(s, 1);
  c1.config_request = 1;

  /* 1) Once bootstrap_ready == READY, stale startup ARGS retries must be dropped without enqueuing ARGS_ENSURE. */
  shared_data_set_bootstrap_state(s, CMSS_BOOTSTRAP_READY);
  args_t args = args_common(1);
  mss_message_t stale{};
  stale.cmd = ARGS;
  stale.from = -1;
  stale.to = 1;
  stale.request_id = 1;
  stale.len = sizeof(args);
  memcpy(stale.data, &args, sizeof(args));
  CHECK(ring_buf_push_msg(&s->ring_bufs[1], (char *)&stale, message_real_length(&stale)) == IPC_OK);

  mss_message_t unused{};
  CHECK(cmss_client_try_fetch(&c1, &unused) == IPC_EMPTY);
  CHECK(c1.pending.bytes == 0);
  mss_message_t up{};
  int up_len = 0;
  CHECK(msg_queue_try_get_msg(&s->msg_que, (char *)&up, sizeof(up), &up_len) == IPC_EMPTY);

  /* 2) Even if msg_que is transiently IPC_BUSY when SEED_TASK arrives, cmss_client_get_seed()
     must drain any remaining unsent control frame in c->pending before returning to fuzz_one(). */
  uint8_t *dslot = shared_data_downlink_slot(s, 1, nullptr);
  CHECK(dslot != nullptr);
  cmss_seed_task_hdr_t thdr{};
  thdr.magic = CMSS_SEED_TASK_MAGIC;
  thdr.seed_id = 0;
  thdr.seed_len = 4;
  thdr.region_count = 1;
  thdr.m2_start_region_id = 0;
  thdr.m2_region_count = 1;
  thdr.perf_score = 100;
  thdr.global_pool_size = 1;
  thdr.global_queue_cycle = 1;
  cmss_wire_region_t treg = {0, 3, 0, 0};
  size_t off = 0;
  memcpy(dslot + off, &thdr, sizeof(thdr)); off += sizeof(thdr);
  memcpy(dslot + off, "PING", 4); off += 4;
  memcpy(dslot + off, &treg, sizeof(treg)); off += sizeof(treg);
  cmss_slot_ref_t tref{static_cast<uint32_t>(off), 0};
  mss_message_t task_msg{};
  task_msg.cmd = SEED_TASK;
  task_msg.from = -1;
  task_msg.to = 1;
  task_msg.request_id = 1;
  task_msg.origin_sid = -1;
  task_msg.len = sizeof(tref);
  memcpy(task_msg.data, &tref, sizeof(tref));
  CHECK(ring_buf_push_msg(&s->ring_bufs[1], (char *)&task_msg, message_real_length(&task_msg)) == IPC_OK);

  mss_message_t unsent_ack{};
  unsent_ack.cmd = ARGS_ENSURE;
  unsent_ack.from = 1;
  unsent_ack.to = -1;
  unsent_ack.request_id = 1;
  CHECK(ipc_pending_add(&c1.pending, 0, &unsent_ack, HELLO, ipc_now_ms(), 0) == IPC_OK);

  /* Hold msg_que mutex for 30ms so initial pumps see IPC_BUSY when SEED_TASK is fetched. */
  CHECK(sem_wait(&s->msg_que.state.mutex) == 0);
  std::thread releaser([&]() {
    usleep(30000);
    sem_post(&s->msg_que.state.mutex);
  });
  cmss_get_seed_req_t req{};
  cmss_seed_task_t got{};
  volatile uint8_t stop_flag = 0;
  CHECK(cmss_client_get_seed(&c1, &req, &got, &stop_flag) == IPC_OK);
  releaser.join();
  CHECK(c1.pending.bytes == 0);
  CHECK(msg_queue_try_get_msg(&s->msg_que, (char *)&up, sizeof(up), &up_len) == IPC_OK);
  CHECK(up.cmd == ARGS_ENSURE && up.request_id == 1);
  cmss_seed_task_free(&got);

  ipc_pending_clear(&c1.pending);
  shared_data_dtor(2, s);
  CHECK(!munmap(s, total));
  puts("PASS: stale ARGS ignored after config confirmed and GET_SEED drains pending before returning");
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
  else if(!strcmp(argv[1],"bootstrap"))bootstrap();
  else if(!strcmp(argv[1],"centralized-loop"))centralized_loop();
  else if(!strcmp(argv[1],"favor-scheduler"))favor_scheduler();
  else if(!strcmp(argv[1],"donor-bundle"))donor_bundle();
  else if(!strcmp(argv[1],"state-seeds"))state_seeds();
  else if(!strcmp(argv[1],"stale-args"))stale_args();
  else { CHECK(!strcmp(argv[1],"limits"));limits(s); }
  shared_data_dtor(3,s);CHECK(!munmap(s,sizeof(*s)));return 0;
}
