#include "master.h"
extern "C" {
#include "fuzz/cmss_client.h"
}
#include <filesystem>
#include <fstream>
#include <iterator>
#include <vector>
#include <cstring>
#include <cerrno>
#include <cstdio>
#include <sys/stat.h>
#define CHECK(c) do { if (!(c)) { fprintf(stderr,"CHECK line %d: %s\n",__LINE__,#c); exit(2); } } while (0)

static std::string read_file(const std::string &name) {
  std::ifstream f(name,std::ios::binary);CHECK(f.good());
  return std::string(std::istreambuf_iterator<char>(f),{});
}
static void write_file(const std::string &name,const std::string &bytes) {
  std::ofstream f(name,std::ios::binary);f.write(bytes.data(),bytes.size());f.close();CHECK(f.good());
}
static std::string object_name(const char *suffix) {
  return "/cmss-resource-"+std::to_string(getpid())+"-"+suffix;
}
static bool exists(const char *name) {
  int fd=shm_open(name,O_RDONLY|O_CLOEXEC,0);if(fd<0)return false;close(fd);return true;
}
static void ownership(void) {
  auto name=object_name("owner");shm_info_t owner,failed,reader;
  CHECK(shm_init(name.c_str(),sizeof(shared_data_t),&owner));
  auto *s=(shared_data_t*)owner.data;shared_data_init(2,s);
  std::vector<char> before(owner.data,owner.data+owner.size);
  CHECK(!shm_init(name.c_str(),sizeof(shared_data_t),&failed)&&errno==EEXIST);
  CHECK(shm_dtor(&failed));CHECK(!memcmp(before.data(),owner.data,owner.size));
  CHECK(shm_lookup(name.c_str(),sizeof(shared_data_t),&reader));CHECK(shm_dtor(&reader));
  CHECK(exists(name.c_str()));
  pid_t child=fork();CHECK(child>=0);
  if(!child){bool ok=shm_dtor(&owner);_exit(ok?0:3);}
  int status;CHECK(waitpid(child,&status,0)==child&&WIFEXITED(status)&&!WEXITSTATUS(status));
  CHECK(exists(name.c_str()));CHECK(!memcmp(before.data(),owner.data,owner.size));
  shared_data_dtor(2,s);CHECK(shm_dtor(&owner));CHECK(!exists(name.c_str()));

  CHECK(shm_init(name.c_str(),16,&owner));memcpy(owner.data,"old-size",8);
  CHECK(!shm_lookup(name.c_str(),sizeof(shared_data_t),&reader)&&errno==EPROTO);
  CHECK(exists(name.c_str())&&!memcmp(owner.data,"old-size",8));CHECK(shm_dtor(&owner));

  CHECK(shm_init(name.c_str(),16,&owner));CHECK(!shm_unlink(name.c_str()));
  shm_info_t replacement;CHECK(shm_init(name.c_str(),16,&replacement));memcpy(replacement.data,"replacement",11);
  CHECK(!shm_dtor(&owner));CHECK(exists(name.c_str())&&!memcmp(replacement.data,"replacement",11));
  CHECK(shm_dtor(&replacement));
  unsetenv(CMSS_SHM_ENV);CHECK(!strcmp(cmss_shm_name(),CMSS_DEFAULT_SHM_NAME));
  for(const char *bad:{"","/","bad/name","//bad"}) {
    CHECK(!setenv(CMSS_SHM_ENV,bad,1));CHECK(!cmss_shm_name()&&errno==EINVAL);
  }
  std::string long_name(NAME_MAX+1,'n');CHECK(!setenv(CMSS_SHM_ENV,long_name.c_str(),1));CHECK(!cmss_shm_name());
  unsetenv(CMSS_SHM_ENV);
  puts("PASS: exclusive create, no clearing/unlink by failed creator, reader or fork child; old size and replacement retained; name validation/default");
}
static void expect_refusal(shm_info_t &owner) {
  std::vector<char> before(owner.data,owner.data+owner.size);
  cmss_client_t c{};CHECK(cmss_client_connect(&c)!=IPC_OK);CHECK(!c.shada);
  CHECK(!memcmp(before.data(),owner.data,owner.size));CHECK(exists(owner.name));
}
static void headers(void) {
  auto name=object_name("header");shm_info_t owner;
  CHECK(shm_init(name.c_str(),sizeof(shared_data_t),&owner));
  auto *s=(shared_data_t*)owner.data;shared_data_init(2,s);
  CHECK(!shared_data_error(s,owner.size,s->header.task_id,true));
  CHECK(!setenv(CMSS_SHM_ENV,name.c_str(),1));CHECK(!setenv(CMSS_TASK_ENV,s->header.task_id,1));
  shared_header_t valid=s->header;
  for(int field=0;field<8;++field) {
    s->header=valid;
    switch(field){case 0:s->header.magic^=1;break;case 1:s->header.version++;break;
      case 2:s->header.total_size--;break;case 3:s->header.header_size--;break;
      case 4:s->header.task_id[0]=0;break;case 5:s->header.task_id[32]='x';break;
      case 6:s->header.creator=0;break;case 7:s->header.ready=0;break;}
    expect_refusal(owner);CHECK(s->sid==0);
  }
  s->header=valid;CHECK(!setenv(CMSS_TASK_ENV,"not-the-parent-task",1));expect_refusal(owner);
  unsetenv(CMSS_TASK_ENV);expect_refusal(owner);CHECK(!setenv(CMSS_TASK_ENV,valid.task_id,1));
  int root=open(".",O_RDONLY|O_CLOEXEC);CHECK(root>=0);
  CHECK(!mkdir("different-cwd",0700)&&!chdir("different-cwd"));expect_refusal(owner);
  CHECK(!fchdir(root)&&!close(root));CHECK(s->sid==0);
  shared_data_dtor(2,s);CHECK(shm_dtor(&owner));unsetenv(CMSS_SHM_ENV);unsetenv(CMSS_TASK_ENV);
  puts("PASS: client rejects magic/version/length/task/creator/readiness/cwd before claiming a slot or changing foreign state");
}
static void archive(void) {
  CHECK(master_dir_init());write_file("master/sentinel","prior");
  CHECK(!master_dir_init());CHECK(read_file("master/sentinel")=="prior");
  auto *s=new shared_data_t{};shared_data_init(2,s);
  std::string source(127,'s'),bytes("raw\0binary\0tail",15);write_file(source,bytes);
  seed_info_t input{};seed_info_set_file_name(source.c_str(),source.size(),&input);
  mss_message_t msg{};msg.cmd=SYNC_SEED;msg.from=0;msg.to=-1;msg.request_id=1;msg.len=sizeof(input);
  memcpy(msg.data,&input,sizeof(input));std::unordered_map<std::string,seed_info_t> pool;
  CHECK(master_sync_seed_handler(2,s,pool,msg)==IPC_OK);CHECK(pool.size()==1);
  int length;CHECK(ring_buf_try_get_msg(&s->ring_bufs[1],(char*)&msg,sizeof(msg),&length)==IPC_OK);
  seed_info_t published{};memcpy(&published,msg.data,sizeof(published));
  std::string path=published.seed_file_name;CHECK(path.rfind("master/",0)==0&&path.size()<FILE_NAME_SIZE);
  CHECK(path==pool.begin()->second.seed_file_name&&path!=source);CHECK(!unlink(source.c_str()));
  CHECK(read_file(path)==bytes);
  CHECK(ring_buf_try_get_msg(&s->ring_bufs[0],(char*)&msg,sizeof(msg),&length)==IPC_OK&&msg.cmd==SEED_ENSURE);
  std::string second="id:000002,copy";write_file(second,bytes);seed_info_set_file_name(second.c_str(),second.size(),&input);
  msg={};msg.cmd=SYNC_SEED;msg.from=0;msg.to=-1;msg.request_id=2;msg.len=sizeof(input);memcpy(msg.data,&input,sizeof(input));
  CHECK(master_sync_seed_handler(2,s,pool,msg)==IPC_OK&&pool.size()==1);
  CHECK(ring_buf_try_get_msg(&s->ring_bufs[0],(char*)&msg,sizeof(msg),&length)==IPC_OK&&msg.request_id==2);
  CHECK(ring_buf_empty(&s->ring_bufs[1]));CHECK(read_file(path)==bytes);
  pid_t pid=fork();CHECK(pid>=0);
  if(!pid){std::string too_long(128,'t');seed_info_t seed{};seed_info_set_file_name(too_long.data(),too_long.size(),&seed);_exit(0);}
  int status;CHECK(waitpid(pid,&status,0)==pid&&WIFEXITED(status)&&WEXITSTATUS(status)==1);
  shared_data_dtor(2,s);delete s;
  puts("PASS: 127-byte original path becomes short master-owned binary archive, survives unlink, dedup owns stable path; 128-byte sender path rejected");
}
static void outputs(void) {
  const char *conflicts[]={"master","master.log","slave0.log","fuzzer1","cvg_map","cvg_map.partial","cvg_map.tmp","cvg_map.partial.tmp",".cmss-task.lock"};
  for(const char *path:conflicts){write_file(path,"sentinel");{task_root_guard g;CHECK(!g.acquire(2));}CHECK(read_file(path)=="sentinel");CHECK(!unlink(path));}
  CHECK(!symlink("missing-target","fuzzer0"));{task_root_guard g;CHECK(!g.acquire(2));}CHECK(std::filesystem::is_symlink("fuzzer0"));CHECK(!unlink("fuzzer0"));
  {task_root_guard first;CHECK(first.acquire(2));{task_root_guard second;CHECK(!second.acquire(2));}CHECK(std::filesystem::exists(".cmss-task.lock"));}
  CHECK(!std::filesystem::exists(".cmss-task.lock"));
  cvg_map_t map;cvg_map_init(&map);write_file("cvg_map.tmp","prior-map");
  CHECK(!cvg_map_dump_exclusive(&map,"cvg_map.tmp"));CHECK(read_file("cvg_map.tmp")=="prior-map");
  puts("PASS: all reserved outputs and dangling symlinks retained; exclusive task-root guard and bitmap creation");
}
static void payload_slots(void) {
  CHECK(shared_data_total_size(0) == 0);
  CHECK(shared_data_total_size(MAX_PROCESS_CNT + 1) == 0);
  size_t total3 = shared_data_total_size(3);
  CHECK(total3 > sizeof(shared_data_t));
  CHECK(total3 < 64u * 1024u * 1024u);
  auto name = object_name("slots");
  shm_info_t owner{}, reader{};
  CHECK(shm_init(name.c_str(), total3, &owner));
  auto *s = (shared_data_t *)owner.data;
  shared_data_init_sized(3, s, owner.size);
  CHECK(!shared_data_failed(s));
  CHECK(!shared_data_error(s, owner.size, s->header.task_id, true));
  CHECK(s->payload_slot_size == CMSS_PAYLOAD_SLOT_SIZE);
  CHECK(shm_lookup_shared(name.c_str(), &reader));
  CHECK(reader.size == total3);
  auto *rs = (shared_data_t *)reader.data;
  CHECK(!shared_data_error(rs, reader.size, s->header.task_id, true));
  size_t cap = 0;
  CHECK(shared_data_uplink_slot(s, -1, &cap) == nullptr && cap == 0);
  CHECK(shared_data_uplink_slot(s, 3, &cap) == nullptr && cap == 0);
  CHECK(shared_data_downlink_slot(s, 3, &cap) == nullptr && cap == 0);
  for (int sid = 0; sid < 3; ++sid) {
    size_t ucap = 0, dcap = 0;
    uint8_t *up = shared_data_uplink_slot(s, sid, &ucap);
    uint8_t *dn = shared_data_downlink_slot(s, sid, &dcap);
    CHECK(up && dn && ucap == CMSS_PAYLOAD_SLOT_SIZE && dcap == CMSS_PAYLOAD_SLOT_SIZE);
    CHECK(up != dn);
    up[0] = (uint8_t)(0x10 + sid);
    up[ucap - 1] = (uint8_t)(0x20 + sid);
    dn[0] = (uint8_t)(0x30 + sid);
    dn[dcap - 1] = (uint8_t)(0x40 + sid);
  }
  for (int sid = 0; sid < 3; ++sid) {
    size_t ucap = 0, dcap = 0;
    uint8_t *up = shared_data_uplink_slot(rs, sid, &ucap);
    uint8_t *dn = shared_data_downlink_slot(rs, sid, &dcap);
    CHECK(up[0] == (uint8_t)(0x10 + sid) && up[ucap - 1] == (uint8_t)(0x20 + sid));
    CHECK(dn[0] == (uint8_t)(0x30 + sid) && dn[dcap - 1] == (uint8_t)(0x40 + sid));
  }
  /* Truncated mapping must be rejected by shared_data_error(). */
  CHECK(shared_data_error(s, sizeof(shared_data_t), s->header.task_id, false) != nullptr);
  CHECK(shm_dtor(&reader));
  shared_data_dtor(3, s);
  CHECK(shm_dtor(&owner));
  CHECK(!exists(name.c_str()));
  puts("PASS: dynamic per-instance payload slots sized under 64MiB, isolated, validated, and cleanly unlinked");
}
int main(int argc,char **argv) {
  if(argc==3&&!strcmp(argv[1],"orphan")) {
    CHECK(!chdir(argv[2]));task_root_guard root;CHECK(root.acquire(2));
    shm_info_t owner;CHECK(shm_init(cmss_shm_name(),sizeof(shared_data_t),&owner));
    auto *s=(shared_data_t*)owner.data;shared_data_init(2,s);CHECK(!shared_data_failed(s));
    CHECK(log_init()&&master_dir_init());
    CHECK(dprintf(root.fd,"creator=%ld task=%s shm=%s\n",(long)getpid(),s->header.task_id,owner.name)>0);
    write_file("master/sentinel","orphan-data");write_file("ready-owner",s->header.task_id);
    for(;;)pause();
  }
  CHECK(argc==3);alarm(20);std::string dir=std::string(argv[2])+"/task-resources-XXXXXX";
  CHECK(mkdtemp(dir.data())&&!chdir(dir.c_str()));
  if(!strcmp(argv[1],"archive")) {
    std::string deep(190,'d');CHECK(!mkdir(deep.c_str(),0700)&&!chdir(deep.c_str()));
    CHECK(std::filesystem::current_path().string().size()>FILE_NAME_SIZE);
  }
  if(!strcmp(argv[1],"ownership"))ownership();else if(!strcmp(argv[1],"headers"))headers();
  else if(!strcmp(argv[1],"archive"))archive();else if(!strcmp(argv[1],"payload-slots"))payload_slots();
  else{CHECK(!strcmp(argv[1],"outputs"));outputs();}
  return 0;
}
