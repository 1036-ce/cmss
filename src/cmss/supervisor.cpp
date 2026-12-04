#include "supervisor.h"
extern "C" {
#include "cmss_config.h"
#include "ipc.h"
#include "log.h"
}
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <dirent.h>
#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <set>

namespace {
struct identity { pid_t parent, group, session; uint64_t start; };
bool inspect(pid_t pid, identity &id) {
  std::ifstream file("/proc/"+std::to_string(pid)+"/stat");
  if (!file) return false;
  std::ostringstream buffer; buffer << file.rdbuf();
  std::string text = buffer.str();
  auto end=text.rfind(')'); if(end==std::string::npos) return false;
  std::istringstream fields(text.substr(end+1)); std::vector<std::string> parts;
  for(std::string field;fields>>field;) parts.push_back(field);
  if(parts.size()<20)return false;
  try { id={std::stoi(parts[1]),std::stoi(parts[2]),std::stoi(parts[3]),std::stoull(parts[19])}; }
  catch(...) { return false; }
  return true;
}
bool exited(int fd) {
  struct pollfd p={fd,POLLIN,0};
  return ::poll(&p,1,0)>0 && (p.revents&(POLLIN|POLLHUP));
}
void child_error(int fd,int stage,int error) {
  int packet[2]={stage,error};ssize_t written;
  do { written=write(fd,packet,sizeof(packet)); } while(written<0&&errno==EINTR);
  _exit(127);
}
}
process_supervisor::process_supervisor(const volatile sig_atomic_t *stop):stop_signal(stop),controller(getpid()){}
process_supervisor::~process_supervisor() {
  for(auto &entry:live)close(entry.second.fd);
  for(auto &child:children)if(child.exec_fd>=0)close(child.exec_fd);
}
void process_supervisor::fail(const char *reason) { failed_=true;log_error("master: supervision failed: %s",reason); }
bool process_supervisor::enable() {
  if(prctl(PR_SET_CHILD_SUBREAPER,1,0,0,0)){fail("cannot enable subreaper");return false;}
  int fd=syscall(SYS_pidfd_open,controller,0);
  if(fd<0){fail("pidfd support unavailable");return false;}
  close(fd);return true;
}
bool process_supervisor::track(pid_t pid,pid_t parent,int root) {
  auto existing=live.find(pid);
  if(existing!=live.end()) {
    identity current;
    if(inspect(pid,current)&&current.start==existing->second.start) {
      existing->second.parent=current.parent;existing->second.group=current.group;existing->second.session=current.session;
      return true;
    }
    if(!exited(existing->second.fd))return true;
  }
  int fd=syscall(SYS_pidfd_open,pid,0);
  if(fd<0){
    if(root>=0||(errno!=ESRCH&&errno!=EINVAL))fail("cannot open owned process pidfd");
    return false;
  }
  identity id;
  if(!inspect(pid,id)||id.parent!=parent){close(fd);return false;}
  if(parent!=controller){
    auto owner=live.find(parent);
    if(owner==live.end()||exited(owner->second.fd)||(root<0&&exited(fd))){close(fd);return false;}
  }
  if(existing!=live.end()){close(existing->second.fd);live.erase(existing);}
  live.emplace(pid,process{pid,id.parent,id.group,id.session,id.start,fd,root});
  log_info("master: track pid=%ld ppid=%ld pgid=%ld session=%ld start=%llu root=%d",
            (long)pid,(long)id.parent,(long)id.group,(long)id.session,(unsigned long long)id.start,root);
  return true;
}
bool process_supervisor::launch(char *file,char **argv) {
  if(*stop_signal||failed_)return false;
  int errors[2],gate[2];
  if(pipe2(errors,O_CLOEXEC|O_NONBLOCK)){fail("exec error pipe");return false;}
  if(socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,gate)){
    close(errors[0]);close(errors[1]);fail("startup gate");return false;}
  sigset_t blocked,old;sigemptyset(&blocked);
  for(int sig:{SIGINT,SIGTERM,SIGHUP}) sigaddset(&blocked,sig);
  if(sigprocmask(SIG_BLOCK,&blocked,&old)){
    for(int fd:{errors[0],errors[1],gate[0],gate[1]}) close(fd);
    fail("block startup signals");
    return false;
  }
  int slot=static_cast<int>(children.size());
  const char *prev_slot_ptr=getenv(CMSS_INSTANCE_ENV);
  bool had_prev_slot=(prev_slot_ptr!=nullptr);
  std::string prev_slot=had_prev_slot?prev_slot_ptr:"";
  std::string slot_str=std::to_string(slot);
  if(setenv(CMSS_INSTANCE_ENV,slot_str.c_str(),1)){
    for(int fd:{errors[0],errors[1],gate[0],gate[1]}) close(fd);
    sigprocmask(SIG_SETMASK,&old,nullptr);
    fail("set instance index environment");
    return false;
  }
  pid_t pid=fork();int error=errno;
  if(!pid){
    close(errors[0]);close(gate[1]);
    if(setpgid(0,0))child_error(errors[1],1,errno);
    struct sigaction action{};action.sa_handler=SIG_DFL;sigemptyset(&action.sa_mask);
    for(int sig:{SIGINT,SIGTERM,SIGHUP})if(sigaction(sig,&action,nullptr))child_error(errors[1],1,errno);
    char token;ssize_t got;do{got=read(gate[0],&token,1);}while(got<0&&errno==EINTR);
    close(gate[0]);if(got!=1)child_error(errors[1],2,ECANCELED);
    if(sigprocmask(SIG_SETMASK,&old,nullptr))child_error(errors[1],1,errno);
    execv(file,argv);child_error(errors[1],3,errno);
  }
  if(had_prev_slot)setenv(CMSS_INSTANCE_ENV,prev_slot.c_str(),1);
  else unsetenv(CMSS_INSTANCE_ENV);
  close(errors[1]);close(gate[0]);
  if(pid<0){
    close(errors[0]);close(gate[1]);sigprocmask(SIG_SETMASK,&old,nullptr);
    log_error("master: fork failed: %s",strerror(error));failed_=true;return false;
  }
  bool registered=track(pid,controller,slot);
  identity id{};inspect(pid,id);
  children.push_back(fuzzer_process{pid,id.start,errors[0]});no_children=false;
  if(!registered){
    /* This PID is our unreaped direct fork child; it cannot have been reused. */
    kill(pid,SIGKILL);fail("cannot register direct child identity");
  }
  if(setpgid(pid,pid)&&errno!=EACCES&&errno!=ESRCH)fail("assign fuzzer process group");
  if(sigprocmask(SIG_SETMASK,&old,nullptr))fail("restore startup signals");
  char token=1;
  if(!*stop_signal&&!failed_){
    ssize_t sent;
    do{sent=send(gate[1],&token,1,MSG_NOSIGNAL);}while(sent<0&&errno==EINTR);
    if(sent!=1)fail("release startup gate");
  }
  close(gate[1]);
  log_info("master: launched slot=%d pid=%ld start=%llu exec_pending=1",slot,(long)pid,(unsigned long long)id.start);
  return !failed_;
}
void process_supervisor::read_exec(fuzzer_process &child) {
  while(child.exec_fd>=0){
    ssize_t got=read(child.exec_fd,(char*)child.exec_error+child.exec_bytes,sizeof(child.exec_error)-child.exec_bytes);
    if(got>0){
      child.exec_bytes+=got;
      if(child.exec_bytes==sizeof(child.exec_error)){
        log_error("master: startup failed pid=%ld stage=%d errno=%d (%s)",(long)child.pid,
                  child.exec_error[0],child.exec_error[1],strerror(child.exec_error[1]));
        child.phase="exec-failed";failed_=true;close(child.exec_fd);child.exec_fd=-1;
      }
    } else if(!got){
      if(child.exec_bytes){fail("truncated exec error packet");child.phase="exec-failed";}
      else child.phase="exec-pipe-closed";
      close(child.exec_fd);child.exec_fd=-1;
    } else if(errno==EINTR){
      continue;
    } else {
      if(errno!=EAGAIN){fail("read exec error pipe");close(child.exec_fd);child.exec_fd=-1;}
      break;
    }
  }
}
void process_supervisor::discover() {
  std::vector<pid_t> parents{controller};
  for(const auto &entry:live)if(!exited(entry.second.fd))parents.push_back(entry.first);
  std::set<pid_t> visited;
  for(size_t index=0;index<parents.size();++index){
    pid_t parent=parents[index];if(!visited.insert(parent).second)continue;
    if(parent!=controller){
      auto it=live.find(parent);identity id;
      if(it==live.end()||exited(it->second.fd)||!inspect(parent,id)||id.start!=it->second.start)continue;
      it->second.parent=id.parent;it->second.group=id.group;it->second.session=id.session;
    }
    std::string path="/proc/"+std::to_string(parent)+"/task";DIR *tasks=opendir(path.c_str());
    if(!tasks){if(errno!=ENOENT&&errno!=ESRCH)fail("inspect owned process threads");continue;}
    while(dirent *thread=readdir(tasks)){
      if(thread->d_name[0]=='.')continue;
      std::ifstream list(path+"/"+thread->d_name+"/children");
      for(pid_t pid;list>>pid;){
        auto it=live.find(pid);
        if(it==live.end()||exited(it->second.fd)){
          if(!track(pid,parent,-1))continue;
        }
        parents.push_back(pid);
      }
    }
    closedir(tasks);
  }
}
void process_supervisor::signal_process(process &child,int sig) {
  if(exited(child.fd))return;
  if(syscall(SYS_pidfd_send_signal,child.fd,sig,nullptr,0)&&errno!=ESRCH){
    log_error("master: signal failed pid=%ld start=%llu signal=%d: %s",(long)child.pid,
              (unsigned long long)child.start,sig,strerror(errno));failed_=true;
  }
}
void process_supervisor::poll() {
  uint64_t now=ipc_now_ms();
  if(now>=next_scan||stopping){discover();next_scan=now+10;}
  for(auto &child:children)read_exec(child);
  for(unsigned count=0;count<256;++count){
    int status;pid_t pid=waitpid(-1,&status,WNOHANG);
    if(pid<0){if(errno==ECHILD)no_children=true;else if(errno!=EINTR)fail("waitpid supervision");break;}
    if(!pid){no_children=false;break;}
    no_children=false;bool required=false;
    for(auto &child:children)if(child.pid==pid&&!child.reaped){
      required=true;child.reaped=true;child.status=status;
      log_info("master: reaped fuzzer pid=%ld phase=%s status=%d",(long)pid,child.phase.c_str(),status);
      if(!stopping&&!*stop_signal){log_error("master: required instance exited early pid=%ld",(long)pid);failed_=true;}
      if(!WIFEXITED(status)||WEXITSTATUS(status)){
        if(WIFSIGNALED(status))log_error("master: child pid=%ld terminated signal=%d",(long)pid,WTERMSIG(status));
        else log_error("master: child pid=%ld exited status=%d",(long)pid,WEXITSTATUS(status));
        failed_=true;
      }
      break;
    }
    if(!required)log_info("master: reaped adopted descendant pid=%ld status=%d",(long)pid,status);
    auto it=live.find(pid);if(it!=live.end()){close(it->second.fd);live.erase(it);}
  }
  for(auto it=live.begin();it!=live.end();){
    auto &child=it->second;
    if(child.root<0&&exited(child.fd)){
      identity id;
      if(!inspect(child.pid,id)||id.start!=child.start){close(child.fd);it=live.erase(it);continue;}
    }
    if(stopping){
      identity id;
      if(escalation && child.last_signal != escalation){signal_process(child,escalation);child.last_signal=escalation;}
      else if(!escalation&&child.root<0&&!child.last_signal&&inspect(child.pid,id)&&id.parent==controller){
        signal_process(child,SIGINT);child.last_signal=SIGINT;
      }
    }
    ++it;
  }
}
void process_supervisor::begin_shutdown() {
  stopping=true;discover();
  for(auto &entry:live){
    auto &child=entry.second;
    if(child.root>=0&&!exited(child.fd)){
      identity id;
      if(inspect(child.pid,id)&&id.start==child.start&&id.group==child.pid){
        if(kill(-child.pid,SIGINT)&&errno!=ESRCH)fail("signal owned fuzzer group");
      } else signal_process(child,SIGINT);
      child.last_signal=SIGINT;
    }
  }
}
void process_supervisor::escalate(int sig) {
  failed_=true;escalation=sig;discover();
  log_error("master: shutdown timeout escalate signal=%d tracked=%zu",sig,live.size());
  pid_t caller_group=getpgrp();
  for(auto &entry:live){
    auto &child=entry.second;
    if(!exited(child.fd)){
      identity id;
      if(child.pid!=caller_group&&inspect(child.pid,id)&&id.start==child.start&&id.group==child.pid){
        if(kill(-child.pid,sig)&&errno!=ESRCH)fail("escalate owned process group");
      }
      signal_process(child,sig);
    }
    child.last_signal=sig;
  }
}
bool process_supervisor::empty() const {
  if(!no_children||!live.empty())return false;
  for(const auto &child:children)if(!child.reaped)return false;
  return true;
}
void process_supervisor::report_remaining() const {
  for(const auto &entry:live) {
    const auto &child=entry.second;
    log_error("master: unreaped/remaining pid=%ld ppid=%ld pgid=%ld session=%ld start=%llu root=%d exited=%d",
              (long)child.pid,(long)child.parent,(long)child.group,(long)child.session,
              (unsigned long long)child.start,child.root,exited(child.fd));
  }
  for(const auto &child:children)if(!child.reaped)
    log_error("master: required PID still unreaped pid=%ld start=%llu phase=%s",(long)child.pid,
              (unsigned long long)child.start,child.phase.c_str());
}
