#pragma once
#include <signal.h>
#include <sys/types.h>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

struct fuzzer_process {
  pid_t pid;
  uint64_t start;
  int exec_fd, exec_bytes = 0, status = 0;
  int exec_error[2]{};
  bool reaped = false;
  std::string phase = "starting";
};
/* The controller launches all its direct children through this object.
   PR_SET_CHILD_SUBREAPER then makes newly adopted children task-owned too.
   Signals to detached descendants use pidfds, never names or stale PIDs. */
class process_supervisor {
  struct process {
    pid_t pid, parent, group, session;
    uint64_t start;
    int fd, root;
    int last_signal = 0;
  };
  const volatile sig_atomic_t *stop_signal;
  pid_t controller;
  bool failed_ = false, stopping = false, no_children = false;
  int escalation = 0;
  uint64_t next_scan = 0;
  std::map<pid_t, process> live;
  bool track(pid_t pid, pid_t parent, int root);
  void discover();
  void read_exec(fuzzer_process &child);
  void signal_process(process &child, int sig);
public:
  std::vector<fuzzer_process> children;
  explicit process_supervisor(const volatile sig_atomic_t *stop);
  ~process_supervisor();
  bool enable();
  bool launch(char *file, char **argv);
  void poll();
  void begin_shutdown();
  void escalate(int sig);
  void report_remaining() const;
  bool empty() const;
  bool failed() const { return failed_; }
  void fail(const char *reason);
};
