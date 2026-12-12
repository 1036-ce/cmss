/*
  Copyright 2013 Google LLC All rights reserved.

  Licensed under the Apache License, Version 2.0 (the "License");
  you may not use this file except in compliance with the License.
  You may obtain a copy of the License at:

    http://www.apache.org/licenses/LICENSE-2.0

  Unless required by applicable law or agreed to in writing, software
  distributed under the License is distributed on an "AS IS" BASIS,
  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
  See the License for the specific language governing permissions and
  limitations under the License.
*/

#include "internal.h"
#include <poll.h>

/* system() ignores SIGINT in the caller while waiting. Keep the fuzzer's
   handlers active so CMSS can stop it even during per-request cleanup. */
void run_cleanup_script(void) {
  if (!cleanup_script || stop_soon || child_timed_out) return;
  pid_t pid = fork();
  if (pid < 0) PFATAL("fork() failed for cleanup script");
  if (!pid) {
    setpgid(0, 0);
    execl("/bin/sh", "sh", "-c", cleanup_script, (char *)NULL);
    _exit(127);
  }
  setpgid(pid, pid);
  while (1) {
    pid_t waited = waitpid(pid, NULL, WNOHANG);
    if (waited == pid) break;
    if (waited < 0 && errno != EINTR) PFATAL("waitpid() failed for cleanup script");
    if (stop_soon || child_timed_out) {
      kill(-pid, SIGKILL);
      while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
      break;
    }
    usleep(1000);
  }
}

static u64 readiness_now_us(void) {
  struct timespec now;
  clock_gettime(CLOCK_MONOTONIC, &now);
  return (u64)now.tv_sec * 1000000 + now.tv_nsec / 1000;
}

/* Do not read the forkserver status: run_target() owns that completion. */
static int wait_target_ready(void) {
  u64 started = readiness_now_us();
  for (;;) {
    if (stop_soon) return 1;
    if (child_timed_out) {
      log_warn("target readiness timeout endpoint=%s:%u", net_ip, net_port);
      return 1;
    }
    bool exited = false;
    if (dumb_mode == 1 || no_forkserver) {
      siginfo_t info = {0};
      if (waitid(P_PID, child_pid, &info, WEXITED | WNOHANG | WNOWAIT) == 0)
        exited = info.si_pid == child_pid;
      else if (errno != EINTR) goto error;
    } else {
      struct pollfd pfd = {.fd = fsrv_st_fd, .events = POLLIN};
      int status = poll(&pfd, 1, 0);
      if (status < 0 && errno != EINTR) goto error;
      if (status > 0 && (pfd.revents & POLLNVAL)) { errno = EBADF; goto error; }
      exited = status > 0 && (pfd.revents & (POLLIN | POLLHUP | POLLERR));
    }
    if (exited) {
      log_warn("target exited before socket readiness endpoint=%s:%u", net_ip, net_port);
      return 1;
    }
    char reason[128];
    int status = cmss_target_socket_ready(child_pid, net_protocol == PRO_TCP,
                                          (char *)net_ip, net_port, reason, sizeof(reason));
    if (status < 0) {
      log_error("target socket readiness probe failed: %s", reason);
      kill(child_pid, SIGKILL);
      return 2;
    }
    if (status && (!server_wait || readiness_now_us() - started >= server_wait_usecs)) return 0;
    usleep(1000);
  }
error:
  log_error("target readiness process check failed: %s", strerror(errno));
  if (child_pid > 0) kill(child_pid, SIGKILL);
  return 2;
}

int send_over_network()
{
  int n;
  u8 likely_buggy = 0;
  struct sockaddr_in serv_addr;
  struct sockaddr_in local_serv_addr;

  //Clean up the server if needed
  run_cleanup_script();
  if (stop_soon || child_timed_out) return 0;

  //Clear the response buffer and reset the response buffer size
  if (response_buf) {
    ck_free(response_buf);
    response_buf = NULL;
    response_buf_size = 0;
  }

  if (response_bytes) {
    ck_free(response_bytes);
    response_bytes = NULL;
  }
  messages_sent = 0;

  if (cmss_target_ready_socket) {
    int status = wait_target_ready();
    if (status) return status;
  } else {
    usleep(server_wait_usecs);
  }

  //Create a TCP/UDP socket
  int sockfd = -1;
  if (net_protocol == PRO_TCP)
    sockfd = socket(AF_INET, SOCK_STREAM, 0);
  else if (net_protocol == PRO_UDP)
    sockfd = socket(AF_INET, SOCK_DGRAM, 0);

  if (sockfd < 0) {
    PFATAL("Cannot create a socket");
  }

  //Set timeout for socket data sending/receiving -- otherwise it causes a big delay
  //if the server is still alive after processing all the requests
  struct timeval timeout;
  timeout.tv_sec = 0;
  timeout.tv_usec = socket_timeout_usecs;
  setsockopt(sockfd, SOL_SOCKET, SO_SNDTIMEO, (char *)&timeout, sizeof(timeout));

  memset(&serv_addr, '0', sizeof(serv_addr));

  serv_addr.sin_family = AF_INET;
  serv_addr.sin_port = htons(net_port);
  serv_addr.sin_addr.s_addr = inet_addr(net_ip);

  //This piece of code is only used for targets that send responses to a specific port number
  //The Kamailio SIP server is an example. After running this code, the intialized sockfd
  //will be bound to the given local port
  if(local_port > 0) {
    local_serv_addr.sin_family = AF_INET;
    local_serv_addr.sin_addr.s_addr = INADDR_ANY;
    local_serv_addr.sin_port = htons(local_port);

    local_serv_addr.sin_addr.s_addr = inet_addr(net_ip);
    if (bind(sockfd, (struct sockaddr*) &local_serv_addr, sizeof(struct sockaddr_in)))  {
      FATAL("Unable to bind socket on local source port");
    }
  }

  if(connect(sockfd, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) < 0) {
    //If it cannot connect to the server under test
    //try it again as the server initial startup time is varied
    for (n=0; n < 1000; n++) {
      if (stop_soon || child_timed_out) {
        close(sockfd);
        return 0;
      }
      if (dumb_mode == 1 || no_forkserver) {
        siginfo_t info;
        memset(&info, 0, sizeof(info));
        if (child_pid > 0 &&
            waitid(P_PID, child_pid, &info, WEXITED | WNOHANG | WNOWAIT) == 0 &&
            info.si_pid == child_pid) {
          close(sockfd);
          return 1;
        }
      } else if (fsrv_st_fd >= 0) {
        struct pollfd pfd = {.fd = fsrv_st_fd, .events = POLLIN};
        if (poll(&pfd, 1, 0) > 0 && (pfd.revents & (POLLIN | POLLHUP))) {
          close(sockfd);
          return 1;
        }
      }
      if (connect(sockfd, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) == 0) break;
      usleep(1000);
    }
    if (n== 1000) {
      close(sockfd);
      return 1;
    }
  }

  //retrieve early server response if needed
  if (net_recv(sockfd, timeout, poll_wait_msecs, &response_buf, &response_buf_size)) goto HANDLE_RESPONSES;

  //write the request messages
  kliter_t(lms) *it;
  messages_sent = 0;

  for (it = kl_begin(kl_messages); it != kl_end(kl_messages); it = kl_next(it)) {
    if (stop_soon || child_timed_out) break;
    n = net_send(sockfd, timeout, kl_val(it)->mdata, kl_val(it)->msize);
    messages_sent++;

    //Allocate memory to store new accumulated response buffer size
    response_bytes = (u32 *) ck_realloc(response_bytes, messages_sent * sizeof(u32));

    //Jump out if something wrong leading to incomplete message sent
    if (n != kl_val(it)->msize) {
      goto HANDLE_RESPONSES;
    }

    //retrieve server response
    u32 prev_buf_size = response_buf_size;
    if (net_recv(sockfd, timeout, poll_wait_msecs, &response_buf, &response_buf_size)) {
      goto HANDLE_RESPONSES;
    }

    //Update accumulated response buffer size
    response_bytes[messages_sent - 1] = response_buf_size;

    //set likely_buggy flag if AFLNet does not receive any feedback from the server
    //it could be a signal of a potentiall server crash, like the case of CVE-2019-7314
    if (prev_buf_size == response_buf_size) likely_buggy = 1;
    else likely_buggy = 0;
  }

HANDLE_RESPONSES:

  net_recv(sockfd, timeout, poll_wait_msecs, &response_buf, &response_buf_size);

  if (messages_sent > 0 && response_bytes != NULL) {
    response_bytes[messages_sent - 1] = response_buf_size;
  }

  //wait a bit letting the server to complete its remaining task(s)
  memset(session_virgin_bits, 255, MAP_SIZE);
  while(!stop_soon && !child_timed_out) {
    if (has_new_bits(session_virgin_bits) != 2) {
      break;
    }
  }

  close(sockfd);

  if (likely_buggy && false_negative_reduction) {
    return 0;
  }

  if (terminate_child && (child_pid > 0)) {
    kill(child_pid, SIGTERM);
  }

  //give the server a bit more time to gracefully terminate
  while(!stop_soon && !child_timed_out) {
    int status = kill(child_pid, 0);
    if ((status != 0) && (errno == ESRCH)) break;
    usleep(1000);
  }

  return 0;
}
/* End of AFLNet-specific variables & functions */

/* Get unix time in milliseconds */
