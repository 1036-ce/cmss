#define AFL_MAIN
#include "android-ashmem.h"
#define MESSAGES_TO_STDOUT

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define _FILE_OFFSET_BITS 64

#include "config.h"
#include "types.h"
#include "debug.h"
#include "alloc-inl.h"
#include "hash.h"
#include "worker.h"

#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <signal.h>
#include <dirent.h>
#include <ctype.h>
#include <fcntl.h>
#include <termios.h>
#include <dlfcn.h>
#include <sched.h>

#include <sys/wait.h>
#include <sys/time.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/resource.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <sys/file.h>
#include <sys/capability.h>

#include "aflnet.h"
#include <graphviz/gvc.h>

/* Lots of globals, but mostly for the status UI and other things where it
   really makes no sense to haul them around as function parameters. */


u8 *in_dir,                    /* Input directory with test cases  */
   *out_file,                  /* File to fuzz, if any             */
   *out_dir,                   /* Working & output directory       */
   *in_bitmap,                 /* Input bitmap                     */
   *doc_path,                  /* Path to documentation dir        */
   *target_path,               /* Path to target binary            */
   *orig_cmdline;              /* Original command line            */

u32 exec_tmout = EXEC_TIMEOUT; /* Configurable exec timeout (ms)   */
static u32 hang_tmout = EXEC_TIMEOUT; /* Timeout used for hang det (ms)   */

u64 mem_limit  = MEM_LIMIT;    /* Memory cap for child (MB)        */

u8  skip_deterministic,        /* Skip deterministic stages?       */
    use_splicing,              /* Recombine input files?           */
    dumb_mode,                 /* Run in non-instrumented mode?    */
    score_changed,             /* Scoring for favorites changed?   */
    kill_signal,               /* Signal that killed the child     */
    resuming_fuzz,             /* Resuming an older fuzzing job?   */
    timeout_given,             /* Specific timeout given?          */
    not_on_tty,                /* stdout is not a tty              */
    uses_asan,                 /* Target uses ASAN?                */
    no_forkserver,             /* Disable forkserver?              */
    crash_mode,                /* Crash mode! Yeah!                */
    in_place_resume,           /* Attempt in-place resume?         */
    auto_changed,              /* Auto-generated tokens changed?   */
    no_cpu_meter_red,          /* Feng shui on the status screen   */
    no_arith,                  /* Skip most arithmetic ops         */
    shuffle_queue,             /* Shuffle input queue?             */
    bitmap_changed = 1,        /* Time to update bitmap?           */
    skip_requested,            /* Skip request, via SIGUSR1        */
    run_over10m,               /* Run time over 10 minutes?        */
    fast_cal;                  /* Try to calibrate faster?         */

static s32 out_fd,                    /* Persistent fd for out_file       */
           dev_urandom_fd = -1,       /* Persistent fd for /dev/urandom   */
           dev_null_fd = -1,          /* Persistent fd for /dev/null      */
           fsrv_ctl_fd,               /* Fork server control pipe (write) */
           fsrv_st_fd;                /* Fork server status pipe (read)   */

static s32 forksrv_pid,               /* PID of the fork server           */
           child_pid = -1,            /* PID of the fuzzed program        */
           out_dir_fd = -1;           /* FD of the lock file              */

u8* trace_bits;                /* SHM with instrumentation bitmap  */

u8  virgin_bits[MAP_SIZE],     /* Regions yet untouched by fuzzing */
    virgin_tmout[MAP_SIZE],    /* Bits we haven't seen in tmouts   */
    virgin_crash[MAP_SIZE];    /* Bits we haven't seen in crashes  */

static u8  var_bytes[MAP_SIZE];       /* Bytes that appear to be variable */

static s32 shm_id;                    /* ID of the SHM region             */

static volatile u8 stop_soon,         /* Ctrl-C pressed?                  */
                child_timed_out;   /* Traced process timed out?        */

u32 queued_paths,              /* Total number of queued testcases */
    queued_variable,           /* Testcases with variable behavior */
    queued_discovered,         /* Items discovered during this run */
    queued_with_cov,           /* Paths with new coverage bytes    */
    pending_not_fuzzed,        /* Queued but not done yet          */
    pending_favored,           /* Pending favored paths            */
    cur_skipped_paths,         /* Abandoned inputs in cur cycle    */
    cur_depth,                 /* Current path depth               */
    max_depth,                 /* Max path depth                   */
    var_byte_count,            /* Bitmap bytes with var behavior   */
    current_entry,             /* Current queue entry ID           */
    havoc_div = 1;             /* Cycle count divisor for havoc    */

u64 total_crashes,             /* Total number of crashes          */
    unique_crashes,            /* Crashes with unique signatures   */
    total_tmouts,              /* Total number of timeouts         */
    unique_tmouts,             /* Timeouts with unique signatures  */
    unique_hangs,              /* Hangs with unique signatures     */
    total_execs,               /* Total execve() calls             */
    slowest_exec_ms,           /* Slowest testcase non hang in ms  */
    start_time,                /* Unix start time (ms)             */
    last_path_time,            /* Time for most recent path (ms)   */
    last_crash_time,           /* Time for most recent crash (ms)  */
    last_hang_time,            /* Time for most recent hang (ms)   */
    last_crash_execs,          /* Exec counter at last crash       */
    queue_cycle,               /* Queue round counter              */
    cycles_wo_finds;           /* Cycles without any new paths     */

static u32 subseq_tmouts;             /* Number of timeouts in a row      */

static u8 *stage_name = "init",       /* Name of the current fuzz stage   */
          *stage_short,               /* Short stage name                 */
          *syncing_party;             /* Currently syncing with...        */

static s32 stage_cur, stage_max;      /* Stage progression                */
static s32 splicing_with = -1;        /* Splicing with which test case?   */

static u32 master_id, master_max;     /* Master instance job splitting    */

static u32 syncing_case;              /* Syncing with case #...           */

static s32 stage_cur_byte,            /* Byte offset of current stage op  */
           stage_cur_val;             /* Value used for stage op          */

static u8  stage_val_type;            /* Value type (STAGE_VAL_*)         */

static u64 stage_finds[32],           /* Patterns found per fuzz stage    */
           stage_cycles[32];          /* Execs per fuzz stage             */

static u32 rand_cnt;                  /* Random number counter            */

static u64 total_cal_us,              /* Total calibration time (us)      */
           total_cal_cycles;          /* Total calibration cycles         */

static u64 total_bitmap_size,         /* Total bit count for all bitmaps  */
           total_bitmap_entries;      /* Number of bitmaps counted        */


static FILE* plot_file;               /* Gnuplot output file              */

static struct queue_entry *queue,     /* Fuzzing queue (linked list)      */
                          *queue_cur, /* Current offset within the queue  */
                          *queue_top, /* Top of the list                  */
                          *q_prev100; /* Previous 100 marker              */

static struct queue_entry*
top_rated[MAP_SIZE];                /* Top entries for bitmap bytes     */

static struct extra_data* extras;     /* Extra tokens to fuzz with        */
static u32 extras_cnt;                /* Total number of tokens read      */

static struct extra_data* a_extras;   /* Automatically selected extras    */
static u32 a_extras_cnt;              /* Total number of tokens available */

static u8* (*post_handler)(u8* buf, u32* len);

/* Interesting values, as per config.h */

static s8  interesting_8[]  = { INTERESTING_8 };
static s16 interesting_16[] = { INTERESTING_8, INTERESTING_16 };
static s32 interesting_32[] = { INTERESTING_8, INTERESTING_16, INTERESTING_32 };

char** use_argv;  /* argument to run the target program. In vanilla AFL, this is a local variable in main. */
/* add these declarations here so we can call these functions earlier */
static u8 run_target(char** argv, u32 timeout);
static inline u32 UR(u32 limit);
static inline u8 has_new_bits(u8* virgin_map);

/* AFLNet-specific variables & functions */

u32 server_wait_usecs = 10000;
u32 poll_wait_msecs = 1;
u32 socket_timeout_usecs = 1000;
u8 net_protocol;
u8* net_ip;
u32 net_port;
char *response_buf = NULL;
int response_buf_size = 0; //the size of the whole response buffer
u32 *response_bytes = NULL; //an array keeping accumulated response buffer size
                            //e.g., response_bytes[i] keeps the response buffer size
                            //once messages 0->i have been received and processed by the SUT
u32 max_annotated_regions = 0;
u32 target_state_id = 0;
u32 *state_ids = NULL;
u32 state_ids_count = 0;
u32 selected_state_index = 0;
u32 state_cycles = 0;
u32 messages_sent = 0;
u8 session_virgin_bits[MAP_SIZE];     /* Regions yet untouched while the SUT is still running */
u8 *cleanup_script; /* script to clean up the environment of the SUT -- make fuzzing more deterministic */
u8 *netns_name; /* network namespace name to run server in */
char **was_fuzzed_map = NULL; /* A 2D array keeping state-specific was_fuzzed information */
u32 fuzzed_map_states = 0;
u32 fuzzed_map_qentries = 0;
u32 max_seed_region_count = 0;
u32 local_port;		/* TCP/UDP port number to use as source */

/* flags */
u8 use_net = 0;
u8 poll_wait = 0;
u8 server_wait = 0;
u8 socket_timeout = 0;
u8 protocol_selected = 0;
u8 terminate_child = 0;
u8 corpus_read_or_sync = 0;
u8 state_aware_mode = 1;
u8 region_level_mutation = 0;
u8 state_selection_algo = ROUND_ROBIN, seed_selection_algo = RANDOM_SELECTION;
u8 false_negative_reduction = 0;

/* Hash table/map and list */
klist_t(lms) *kl_messages;
khash_t(hs32) *khs_ipsm_paths;
khash_t(hms) *khms_states;

//M2_prev points to the last message of M1 (i.e., prefix)
//If M1 is empty, M2_prev == NULL
//M2_next points to the first message of M3 (i.e., suffix)
//If M3 is empty, M2_next point to the end of the kl_messages linked list
kliter_t(lms) *M2_prev, *M2_next;

//Function pointers pointing to Protocol-specific functions
unsigned int* (*extract_response_codes)(unsigned char* buf, unsigned int buf_size, unsigned int* state_count_ref) = NULL;
region_t* (*extract_requests)(unsigned char* buf, unsigned int buf_size, unsigned int* region_count_ref) = NULL;

/* Get state index in the state IDs list, given a state ID */
u32 get_state_index(u32 state_id) {
  u32 index = 0;
  for (index = 0; index < state_ids_count; index++) {
    if (state_ids[index] == state_id) break;
  }
  return index;
}

/* Expand the size of the map when a new seed or a new state has been discovered */
void expand_was_fuzzed_map(u32 new_states, u32 new_qentries) {
  int i, j;
  //Realloc the memory
  was_fuzzed_map = (char **)ck_realloc(was_fuzzed_map, (fuzzed_map_states + new_states) * sizeof(char *));
  for (i = 0; i < fuzzed_map_states + new_states; i++)
    was_fuzzed_map[i] = (char *)ck_realloc(was_fuzzed_map[i], (fuzzed_map_qentries + new_qentries) * sizeof(char));

  //All new cells are marked as -1 -- meaning UNREACHABLE
  //Keep other cells untouched
  for (i = 0; i < fuzzed_map_states + new_states; i++)
    for (j = 0; j < fuzzed_map_qentries + new_qentries; j++)
      if ((i >= fuzzed_map_states) || (j >= fuzzed_map_qentries)) was_fuzzed_map[i][j] = -1;

  //Update total number of states (rows) and total number of queue entries (columns) in the was_fuzzed_map
  fuzzed_map_states += new_states;
  fuzzed_map_qentries += new_qentries;
}

/* Get unique state count, given a state sequence */
u32 get_unique_state_count(unsigned int *state_sequence, unsigned int state_count) {
  //A hash set is used so that no state is counted twice
  khash_t(hs32) *khs_state_ids;
  khs_state_ids = kh_init(hs32);

  unsigned int discard, state_id, i;
  u32 result = 0;

  for (i = 0; i < state_count; i++) {
    state_id = state_sequence[i];

    if (kh_get(hs32, khs_state_ids, state_id) != kh_end(khs_state_ids)) {
      continue;
    } else {
      kh_put(hs32, khs_state_ids, state_id, &discard);
      result++;
    }
  }

  kh_destroy(hs32, khs_state_ids);
  return result;
}

/* Check if a state sequence is interesting (e.g., new state is discovered). Loop is taken into account */
u8 is_state_sequence_interesting(unsigned int *state_sequence, unsigned int state_count) {
  //limit the loop count to only 1
  u32 *trimmed_state_sequence = NULL;
  u32 i, count = 0;
  for (i=0; i < state_count; i++) {
    if ((i >= 2) && (state_sequence[i] == state_sequence[i - 1]) && (state_sequence[i] == state_sequence[i - 2])) continue;
    count++;
    trimmed_state_sequence = (u32 *)realloc(trimmed_state_sequence, count * sizeof(unsigned int));
    trimmed_state_sequence[count - 1] = state_sequence[i];
  }

  //Calculate the hash based on the shortened state sequence
  u32 hashKey = hash32(trimmed_state_sequence, count * sizeof(unsigned int), 0);
  if (trimmed_state_sequence) free(trimmed_state_sequence);

  if (kh_get(hs32, khs_ipsm_paths, hashKey) != kh_end(khs_ipsm_paths)) {
    return 0;
  } else {
    int dummy;
    kh_put(hs32, khs_ipsm_paths, hashKey, &dummy);
    return 1;
  }
}

/* Update the annotations of regions (i.e., state sequence received from the server) */
void update_region_annotations(struct queue_entry* q)
{
  u32 i = 0;

  for (i = 0; i < messages_sent; i++) {
    if ((response_bytes[i] == 0) || ( i > 0 && (response_bytes[i] - response_bytes[i - 1] == 0))) {
      q->regions[i].state_sequence = NULL;
      q->regions[i].state_count = 0;
    } else {
      unsigned int state_count;
      q->regions[i].state_sequence = (*extract_response_codes)(response_buf, response_bytes[i], &state_count);
      q->regions[i].state_count = state_count;
    }
  }
}


/* Choose a region data for region-level mutations */
u8* choose_source_region(u32 *out_len) {
  u8 *out = NULL;
  *out_len = 0;
  struct queue_entry *q = queue;

  //randomly select a seed
  u32 index = UR(queued_paths);
  while (index != 0) {
    q = q->next;
    index--;
  }

  //randomly select a region in the selected seed
  if (q->region_count) {
    u32 reg_index = UR(q->region_count);
    u32 len = q->regions[reg_index].end_byte - q->regions[reg_index].start_byte + 1;
    if (len <= MAX_FILE) {
      out = (u8 *)ck_alloc(len);
      if (out == NULL) PFATAL("Unable allocate a memory region to store a region");
      *out_len = len;
      //Read region data into memory. */
      FILE *fp = fopen(q->fname, "rb");
      fseek(fp, q->regions[reg_index].start_byte, SEEK_CUR);
      fread(out, 1, len, fp);
      fclose(fp);
    }
  }

  return out;
}

/* Update #fuzzs visiting a specific state */
void update_fuzzs() {
  unsigned int state_count, i, discard;
  unsigned int *state_sequence = (*extract_response_codes)(response_buf, response_buf_size, &state_count);

  //A hash set is used so that the #paths is not updated more than once for one specific state
  khash_t(hs32) *khs_state_ids;
  khint_t k;
  khs_state_ids = kh_init(hs32);

  for(i = 0; i < state_count; i++) {
    unsigned int state_id = state_sequence[i];

    if (kh_get(hs32, khs_state_ids, state_id) != kh_end(khs_state_ids)) {
      continue;
    } else {
      kh_put(hs32, khs_state_ids, state_id, &discard);
      k = kh_get(hms, khms_states, state_id);
      if (k != kh_end(khms_states)) {
        kh_val(khms_states, k)->fuzzs++;
      }
    }
  }
  ck_free(state_sequence);
  kh_destroy(hs32, khs_state_ids);
}

/* Return the index of the "region" containing a given value */
u32 index_search(u32 *A, u32 n, u32 val) {
  u32 index = 0;
  for(index = 0; index < n; index++) {
    if (val <= A[index]) break;
  }
  return index;
}

/* Update state-aware variables */
void update_state_aware_variables(struct queue_entry *q, u8 dry_run)
{
  khint_t k;
  int discard, i;
  state_info_t *state;
  unsigned int state_count;

  if (!response_buf_size || !response_bytes) return;

  unsigned int *state_sequence = (*extract_response_codes)(response_buf, response_buf_size, &state_count);

  q->unique_state_count = get_unique_state_count(state_sequence, state_count);

  if (is_state_sequence_interesting(state_sequence, state_count)) {
    //Save the current kl_messages to a file which can be used to replay the newly discovered paths on the ipsm
    u8 *temp_str = state_sequence_to_string(state_sequence, state_count);
    u8 *fname = alloc_printf("%s/replayable-new-ipsm-paths/id:%s:%s", out_dir, temp_str, dry_run ? basename(q->fname) : "new");
    save_kl_messages_to_file(kl_messages, fname, 1, messages_sent);
    ck_free(temp_str);
    ck_free(fname);
  }

  //Update others no matter the new seed leads to interesting state sequence or not

  //Annotate the regions
  update_region_annotations(q);

  //Update the states hashtable to keep the list of seeds which help us to reach a specific state
  //Iterate over the regions & their annotated state (sub)sequences and update the hashtable accordingly
  //All seed should "reach" state 0 (initial state) so we add this one to the map first
  k = kh_get(hms, khms_states, 0);
  if (k != kh_end(khms_states)) {
    state = kh_val(khms_states, k);
    state->seeds = (void **) ck_realloc (state->seeds, (state->seeds_count + 1) * sizeof(void *));
    state->seeds[state->seeds_count] = (void *)q;
    state->seeds_count++;

    was_fuzzed_map[0][q->index] = 0; //Mark it as reachable but not fuzzed
  } else {
    PFATAL("AFLNet - the states hashtable should always contain an entry of the initial state");
  }

  //Now update other states
  for(i = 0; i < q->region_count; i++) {
    unsigned int regional_state_count = q->regions[i].state_count;
    if (regional_state_count > 0) {
      //reachable_state_id is the last ID in the state_sequence
      unsigned int reachable_state_id = q->regions[i].state_sequence[regional_state_count - 1];

      k = kh_get(hms, khms_states, reachable_state_id);
      if (k != kh_end(khms_states)) {
        state = kh_val(khms_states, k);
        state->seeds = (void **) ck_realloc (state->seeds, (state->seeds_count + 1) * sizeof(void *));
        state->seeds[state->seeds_count] = (void *)q;
        state->seeds_count++;
      } else {
        //XXX. This branch is supposed to be not reachable
        //However, due to some undeterminism, new state could be seen during regions' annotating process
        //even though the state was not observed before
        //To completely fix this, we should fix all causes leading to potential undeterminism
        //For now, we just add the state into the hashtable

        state_info_t *newState = (state_info_t *) ck_alloc (sizeof(state_info_t));
        newState->id = reachable_state_id;
        newState->is_covered = 1;
        newState->paths = 0;
        newState->paths_discovered = 0;
        newState->selected_times = 0;
        newState->fuzzs = 0;
        newState->score = 1;
        newState->selected_seed_index = 0;
        newState->seeds = NULL;
        newState->seeds = (void **) ck_realloc (newState->seeds, sizeof(void *));
        newState->seeds[0] = (void *)q;
        newState->seeds_count = 1;

        k = kh_put(hms, khms_states, reachable_state_id, &discard);
        kh_value(khms_states, k) = newState;

        //Insert this into the state_ids array too
        state_ids = (u32 *) ck_realloc(state_ids, (state_ids_count + 1) * sizeof(u32));
        state_ids[state_ids_count++] = reachable_state_id;

        if (reachable_state_id != 0) expand_was_fuzzed_map(1, 0);
      }

      was_fuzzed_map[get_state_index(reachable_state_id)][q->index] = 0; //Mark it as reachable but not fuzzed
    }
  }

  //Update the number of paths which have traversed a specific state
  //It can be used for calculating fuzzing energy
  //A hash set is used so that the #paths is not updated more than once for one specific state
  khash_t(hs32) *khs_state_ids;
  khs_state_ids = kh_init(hs32);

  for(i = 0; i < state_count; i++) {
    unsigned int state_id = state_sequence[i];

    if (kh_get(hs32, khs_state_ids, state_id) != kh_end(khs_state_ids)) {
      continue;
    } else {
      kh_put(hs32, khs_state_ids, state_id, &discard);
      k = kh_get(hms, khms_states, state_id);
      if (k != kh_end(khms_states)) {
        kh_val(khms_states, k)->paths++;
      }
    }
  }
  kh_destroy(hs32, khs_state_ids);

  //Update paths_discovered
  if (!dry_run) {
    k = kh_get(hms, khms_states, target_state_id);
    if (k != kh_end(khms_states)) {
      kh_val(khms_states, k)->paths_discovered++;
    }
  }

  //Free state sequence
  if (state_sequence) {
    ck_free(state_sequence);
  }
}

/* Send (mutated) messages in order to the server under test */
int send_over_network()
{
  int n;
  u8 likely_buggy = 0;
  struct sockaddr_in serv_addr;
  struct sockaddr_in local_serv_addr;

  //Clean up the server if needed
  if (cleanup_script) {
    system(cleanup_script);
  }

  //Wait a bit for the server initialization
  usleep(server_wait_usecs);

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

    local_serv_addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    if (bind(sockfd, (struct sockaddr*) &local_serv_addr, sizeof(struct sockaddr_in)))  {
      FATAL("Unable to bind socket on local source port");
    }
  }

  if(connect(sockfd, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) < 0) {
    //If it cannot connect to the server under test
    //try it again as the server initial startup time is varied
    for (n=0; n < 1000; n++) {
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
  while(1) {
    if (has_new_bits(session_virgin_bits) != 2) break;
  }

  close(sockfd);

  if (likely_buggy && false_negative_reduction) return 0;

  if (terminate_child && (child_pid > 0)) kill(child_pid, SIGTERM);

  //give the server a bit more time to gracefully terminate
  while(1) {
    int status = kill(child_pid, 0);
    if ((status != 0) && (errno == ESRCH)) break;
  }

  return 0;
}
/* End of AFLNet-specific variables & functions */


/* Generate a random number (from 0 to limit - 1). This may
   have slight bias. */
static inline u32 UR(u32 limit) {
  if (unlikely(!rand_cnt--)) {

    u32 seed[2];

    ck_read(dev_urandom_fd, &seed, sizeof(seed), "/dev/urandom");

    srandom(seed[0]);
    rand_cnt = (RESEED_RNG / 2) + (seed[1] % RESEED_RNG);

  }

  return random() % limit;
}

/* Mark deterministic checks as done for a particular queue entry. We use the
   .state file to avoid repeating deterministic fuzzing when resuming aborted
   scans. */
static void mark_as_det_done(struct queue_entry* q) {
  u8* fn = strrchr(q->fname, '/');
  s32 fd;

  fn = alloc_printf("%s/queue/.state/deterministic_done/%s", out_dir, fn + 1);

  fd = open(fn, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0) {
    PFATAL("Unable to create '%s'", fn);
  }
  close(fd);

  ck_free(fn);

  q->passed_det = 1;
}

/* Mark as variable. Create symlinks if possible to make it easier to examine
   the files. */
static void mark_as_variable(struct queue_entry* q) {
  u8 *fn = strrchr(q->fname, '/') + 1, *ldest;

  ldest = alloc_printf("../../%s", fn);
  fn = alloc_printf("%s/queue/.state/variable_behavior/%s", out_dir, fn);

  if (symlink(ldest, fn)) {

    s32 fd = open(fn, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) PFATAL("Unable to create '%s'", fn);
    close(fd);

  }

  ck_free(ldest);
  ck_free(fn);

  q->var_behavior = 1;
}


/* Append new test case to the queue. */
static void add_to_queue(u8* fname, u32 len, u8 passed_det) {
  struct queue_entry* q = ck_alloc(sizeof(struct queue_entry));

  q->fname        = fname;
  q->len          = len;
  q->depth        = cur_depth + 1;
  q->passed_det   = passed_det;
  q->regions      = NULL;
  q->region_count = 0;
  q->index        = queued_paths;
  q->generating_state_id = target_state_id;
  q->is_initial_seed = 0;
  q->unique_state_count = 0;

  if (q->depth > max_depth) max_depth = q->depth;

  if (queue_top) {

    queue_top->next = q;
    queue_top = q;

  } else q_prev100 = queue = queue_top = q;

  queued_paths++;
  pending_not_fuzzed++;

  cycles_wo_finds = 0;

  if (!(queued_paths % 100)) {

    q_prev100->next_100 = q;
    q_prev100 = q;

  }

  /* AFLNet: extract regions keeping client requests if needed */
  if (corpus_read_or_sync) {
    FILE *fp;
    unsigned char *buf;

    /* opening file for reading */
    fp = fopen(fname , "rb");

    buf = (unsigned char *)ck_alloc(len);
    u32 byte_count = fread(buf, 1, len, fp);
    fclose(fp);

    if (byte_count != len) PFATAL("AFLNet - Inconsistent file length '%s'", fname);
    q->regions = (*extract_requests)(buf, len, &q->region_count);
    ck_free(buf);

    //Keep track the maximal number of seed regions
    //We use this for some optimization to reduce the overhead while following the server's sequence diagram
    if ((corpus_read_or_sync == 1) && (q->region_count > max_seed_region_count)) max_seed_region_count = q->region_count;

  } else {
    //Convert the linked list kl_messages to regions
    q->regions = convert_kl_messages_to_regions(kl_messages, &q->region_count, messages_sent);
  }

  /* save the regions' information to file for debugging purpose */
  u8 *fn = alloc_printf("%s/regions/%s", out_dir, basename(fname));
  save_regions_to_file(q->regions, q->region_count, fn);
  ck_free(fn);

  last_path_time = get_cur_time();

  //Add a new column to the was_fuzzed map
  if (fuzzed_map_states) {
    expand_was_fuzzed_map(0, 1);
  } else {
    //Also add a new row (for state 0) if needed
    expand_was_fuzzed_map(1, 1);
  }
}


/* Destroy the entire queue. */

void destroy_queue(void) {
  struct queue_entry *q = queue, *n;

  while (q) {

    n = q->next;
    ck_free(q->fname);
    ck_free(q->trace_mini);
    u32 i;
    //Free AFLNet-specific data structure
    for (i = 0; i < q->region_count; i++) {
      if (q->regions[i].state_sequence) ck_free(q->regions[i].state_sequence);
    }
    if (q->regions) ck_free(q->regions);
    ck_free(q);
    q = n;

  }
}


/* Write bitmap to file. The bitmap is useful mostly for the secret
   -B option, to focus a separate fuzzing session on a particular
   interesting input without rediscovering all the others. */
void write_bitmap(void) {
  u8* fname;
  s32 fd;

  if (!bitmap_changed) {
    return;
  }
  bitmap_changed = 0;

  fname = alloc_printf("%s/fuzz_bitmap", out_dir);
  fd = open(fname, O_WRONLY | O_CREAT | O_TRUNC, 0600);

  if (fd < 0) PFATAL("Unable to open '%s'", fname);

  ck_write(fd, virgin_bits, MAP_SIZE, fname);

  close(fd);
  ck_free(fname);
}


/* Check if the current execution path brings anything new to the table.
   Update virgin bits to reflect the finds. Returns 1 if the only change is
   the hit-count for a particular tuple; 2 if there are new tuples seen.
   Updates the map, so subsequent calls will always return 0.

   This function is called after every exec() on a fairly large buffer, so
   it needs to be fast. We do this in 32-bit and 64-bit flavors. */
static inline u8 has_new_bits(u8* virgin_map) {

  u64* current = (u64*)trace_bits;
  u64* virgin  = (u64*)virgin_map;

  u32  i = (MAP_SIZE >> 3);

  u8   ret = 0;

  while (i--) {

    /* Optimize for (*current & *virgin) == 0 - i.e., no bits in current bitmap
       that have not been already cleared from the virgin map - since this will
       almost always be the case. */

    if (unlikely(*current) && unlikely(*current & *virgin)) {

      if (likely(ret < 2)) {

        u8* cur = (u8*)current;
        u8* vir = (u8*)virgin;

        /* Looks like we have not found any new bytes yet; see if any non-zero
           bytes in current[] are pristine in virgin[]. */

        if ((cur[0] && vir[0] == 0xff) || (cur[1] && vir[1] == 0xff) ||
            (cur[2] && vir[2] == 0xff) || (cur[3] && vir[3] == 0xff) ||
            (cur[4] && vir[4] == 0xff) || (cur[5] && vir[5] == 0xff) ||
            (cur[6] && vir[6] == 0xff) || (cur[7] && vir[7] == 0xff)) ret = 2;
        else ret = 1;
      }

      *virgin &= ~*current;

    }

    current++;
    virgin++;

  }

  if (ret && virgin_map == virgin_bits) {
    bitmap_changed = 1;
  }

  return ret;
}


#define FF(_b)  (0xff << ((_b) << 3))

/* Count the number of bytes set in the bitmap. Called fairly sporadically,
   mostly to update the status screen or calibrate and examine confirmed
   new paths. */
static u32 count_bytes(u8* mem) {
  u32* ptr = (u32*)mem;
  u32  i   = (MAP_SIZE >> 2);
  u32  ret = 0;

  while (i--) {

    u32 v = *(ptr++);

    if (!v) continue;
    if (v & FF(0)) ret++;
    if (v & FF(1)) ret++;
    if (v & FF(2)) ret++;
    if (v & FF(3)) ret++;

  }

  return ret;
}


/* Destructively simplify trace by eliminating hit count information
   and replacing it with 0x80 or 0x01 depending on whether the tuple
   is hit or not. Called on every new crash or timeout, should be
   reasonably fast. */
static const u8 simplify_lookup[256] = {
  [0]         = 1,
  [1 ... 255] = 128
};

static void simplify_trace(u64* mem) {

  u32 i = MAP_SIZE >> 3;

  while (i--) {

    /* Optimize for sparse bitmaps. */

    if (unlikely(*mem)) {

      u8* mem8 = (u8*)mem;

      mem8[0] = simplify_lookup[mem8[0]];
      mem8[1] = simplify_lookup[mem8[1]];
      mem8[2] = simplify_lookup[mem8[2]];
      mem8[3] = simplify_lookup[mem8[3]];
      mem8[4] = simplify_lookup[mem8[4]];
      mem8[5] = simplify_lookup[mem8[5]];
      mem8[6] = simplify_lookup[mem8[6]];
      mem8[7] = simplify_lookup[mem8[7]];

    } else *mem = 0x0101010101010101ULL;

    mem++;

  }

}

/* Destructively classify execution counts in a trace. This is used as a
   preprocessing step for any newly acquired traces. Called on every exec,
   must be fast. */
static const u8 count_class_lookup8[256] = {

  [0]           = 0,
  [1]           = 1,
  [2]           = 2,
  [3]           = 4,
  [4 ... 7]     = 8,
  [8 ... 15]    = 16,
  [16 ... 31]   = 32,
  [32 ... 127]  = 64,
  [128 ... 255] = 128

};

static u16 count_class_lookup16[65536];


void init_count_class16(void) {

  u32 b1, b2;

  for (b1 = 0; b1 < 256; b1++)
    for (b2 = 0; b2 < 256; b2++)
      count_class_lookup16[(b1 << 8) + b2] =
        (count_class_lookup8[b1] << 8) |
        count_class_lookup8[b2];

}


static inline void classify_counts(u64* mem) {

  u32 i = MAP_SIZE >> 3;

  while (i--) {

    /* Optimize for sparse bitmaps. */

    if (unlikely(*mem)) {

      u16* mem16 = (u16*)mem;

      mem16[0] = count_class_lookup16[mem16[0]];
      mem16[1] = count_class_lookup16[mem16[1]];
      mem16[2] = count_class_lookup16[mem16[2]];
      mem16[3] = count_class_lookup16[mem16[3]];

    }

    mem++;

  }

}


/* Get rid of shared memory (atexit handler). */

static void remove_shm(void) {

  shmctl(shm_id, IPC_RMID, NULL);

}


/* When we bump into a new path, we call this to see if the path appears
   more "favorable" than any of the existing ones. The purpose of the
   "favorables" is to have a minimal set of paths that trigger all the bits
   seen in the bitmap so far, and focus on fuzzing them at the expense of
   the rest.

   The first step of the process is to maintain a list of top_rated[] entries
   for every byte in the bitmap. We win that slot if there is no previous
   contender, or if the contender has smaller unique state count or
   it has a more favorable speed x size factor. */
static void update_bitmap_score(struct queue_entry* q) {
  u32 i;
  u64 fav_factor = q->exec_us * q->len;

  /* For every byte set in trace_bits[], see if there is a previous winner,
     and how it compares to us. */

  for (i = 0; i < MAP_SIZE; i++)

    if (trace_bits[i]) {

      if (top_rated[i]) {

        /* AFLNet check unique state count first */

        if (q->unique_state_count < top_rated[i]->unique_state_count) continue;

        /* Faster-executing or smaller test cases are favored. */

        if ((q->unique_state_count < top_rated[i]->unique_state_count) && (fav_factor > top_rated[i]->exec_us * top_rated[i]->len)) continue;

        /* Looks like we're going to win. Decrease ref count for the
           previous winner, discard its trace_bits[] if necessary. */

        if (!--top_rated[i]->tc_ref) {
          ck_free(top_rated[i]->trace_mini);
          top_rated[i]->trace_mini = 0;
        }

      }

      /* Insert ourselves as the new winner. */

      top_rated[i] = q;
      q->tc_ref++;

      if (!q->trace_mini) {
        q->trace_mini = ck_alloc(MAP_SIZE >> 3);
        minimize_bits(q->trace_mini, trace_bits);
      }

      score_changed = 1;

    }
}

/* Configure shared memory and virgin_bits. This is called at startup. */

void setup_shm(void) {
  u8* shm_str;

  if (!in_bitmap) memset(virgin_bits, 255, MAP_SIZE);

  memset(virgin_tmout, 255, MAP_SIZE);
  memset(virgin_crash, 255, MAP_SIZE);

  shm_id = shmget(IPC_PRIVATE, MAP_SIZE, IPC_CREAT | IPC_EXCL | 0600);

  if (shm_id < 0) PFATAL("shmget() failed");

  atexit(remove_shm);

  shm_str = alloc_printf("%d", shm_id);

  /* If somebody is asking us to fuzz instrumented binaries in dumb mode,
     we don't want them to detect instrumentation, since we won't be sending
     fork server commands. This should be replaced with better auto-detection
     later on, perhaps? */

  if (!dumb_mode) setenv(SHM_ENV_VAR, shm_str, 1);

  ck_free(shm_str);

  trace_bits = shmat(shm_id, NULL, 0);

  if (!trace_bits) {
    PFATAL("shmat() failed");
  }
}

/* Read extras from a file, sort by size. */
static void load_extras_file(u8* fname, u32* min_len, u32* max_len,
    u32 dict_level) {
  FILE* f;
  u8  buf[MAX_LINE];
  u8  *lptr;
  u32 cur_line = 0;

  f = fopen(fname, "r");

  if (!f) PFATAL("Unable to open '%s'", fname);

  while ((lptr = fgets(buf, MAX_LINE, f))) {

    u8 *rptr, *wptr;
    u32 klen = 0;

    cur_line++;

    /* Trim on left and right. */

    while (isspace(*lptr)) lptr++;

    rptr = lptr + strlen(lptr) - 1;
    while (rptr >= lptr && isspace(*rptr)) rptr--;
    rptr++;
    *rptr = 0;

    /* Skip empty lines and comments. */

    if (!*lptr || *lptr == '#') continue;

    /* All other lines must end with '"', which we can consume. */

    rptr--;

    if (rptr < lptr || *rptr != '"')
      FATAL("Malformed name=\"value\" pair in line %u.", cur_line);

    *rptr = 0;

    /* Skip alphanumerics and dashes (label). */

    while (isalnum(*lptr) || *lptr == '_') lptr++;

    /* If @number follows, parse that. */

    if (*lptr == '@') {

      lptr++;
      if (atoi(lptr) > dict_level) continue;
      while (isdigit(*lptr)) lptr++;

    }

    /* Skip whitespace and = signs. */

    while (isspace(*lptr) || *lptr == '=') lptr++;

    /* Consume opening '"'. */

    if (*lptr != '"')
      FATAL("Malformed name=\"keyword\" pair in line %u.", cur_line);

    lptr++;

    if (!*lptr) FATAL("Empty keyword in line %u.", cur_line);

    /* Okay, let's allocate memory and copy data between "...", handling
       \xNN escaping, \\, and \". */

    extras = ck_realloc_block(extras, (extras_cnt + 1) *
        sizeof(struct extra_data));

    wptr = extras[extras_cnt].data = ck_alloc(rptr - lptr);

    while (*lptr) {

      char* hexdigits = "0123456789abcdef";

      switch (*lptr) {

        case 1 ... 31:
        case 128 ... 255:
          FATAL("Non-printable characters in line %u.", cur_line);

        case '\\':

          lptr++;

          if (*lptr == '\\' || *lptr == '"') {
            *(wptr++) = *(lptr++);
            klen++;
            break;
          }

          if (*lptr != 'x' || !isxdigit(lptr[1]) || !isxdigit(lptr[2]))
            FATAL("Invalid escaping (not \\xNN) in line %u.", cur_line);

          *(wptr++) =
            ((strchr(hexdigits, tolower(lptr[1])) - hexdigits) << 4) |
            (strchr(hexdigits, tolower(lptr[2])) - hexdigits);

          lptr += 3;
          klen++;

          break;

        default:

          *(wptr++) = *(lptr++);
          klen++;

      }

    }

    extras[extras_cnt].len = klen;

    if (extras[extras_cnt].len > MAX_DICT_FILE)
      FATAL("Keyword too big in line %u (%s, limit is %s)", cur_line,
          DMS(klen), DMS(MAX_DICT_FILE));

    if (*min_len > klen) *min_len = klen;
    if (*max_len < klen) *max_len = klen;

    extras_cnt++;

  }

  fclose(f);
}


/* Read extras from the extras directory and sort them by size. */

static void load_extras(u8* dir) {
  DIR* d;
  struct dirent* de;
  u32 min_len = MAX_DICT_FILE, max_len = 0, dict_level = 0;
  u8* x;

  /* If the name ends with @, extract level and continue. */

  if ((x = strchr(dir, '@'))) {

    *x = 0;
    dict_level = atoi(x + 1);

  }

  ACTF("Loading extra dictionary from '%s' (level %u)...", dir, dict_level);

  d = opendir(dir);

  if (!d) {

    if (errno == ENOTDIR) {
      load_extras_file(dir, &min_len, &max_len, dict_level);
      goto check_and_sort;
    }

    PFATAL("Unable to open '%s'", dir);

  }

  if (x) FATAL("Dictionary levels not supported for directories.");

  while ((de = readdir(d))) {

    struct stat st;
    u8* fn = alloc_printf("%s/%s", dir, de->d_name);
    s32 fd;

    if (lstat(fn, &st) || access(fn, R_OK))
      PFATAL("Unable to access '%s'", fn);

    /* This also takes care of . and .. */
    if (!S_ISREG(st.st_mode) || !st.st_size) {

      ck_free(fn);
      continue;

    }

    if (st.st_size > MAX_DICT_FILE)
      FATAL("Extra '%s' is too big (%s, limit is %s)", fn,
          DMS(st.st_size), DMS(MAX_DICT_FILE));

    if (min_len > st.st_size) min_len = st.st_size;
    if (max_len < st.st_size) max_len = st.st_size;

    extras = ck_realloc_block(extras, (extras_cnt + 1) *
        sizeof(struct extra_data));

    extras[extras_cnt].data = ck_alloc(st.st_size);
    extras[extras_cnt].len  = st.st_size;

    fd = open(fn, O_RDONLY);

    if (fd < 0) PFATAL("Unable to open '%s'", fn);

    ck_read(fd, extras[extras_cnt].data, st.st_size, fn);

    close(fd);
    ck_free(fn);

    extras_cnt++;

  }

  closedir(d);

check_and_sort:

  if (!extras_cnt) FATAL("No usable files in '%s'", dir);

  qsort(extras, extras_cnt, sizeof(struct extra_data), compare_extras_len);

  OKF("Loaded %u extra tokens, size range %s to %s.", extras_cnt,
      DMS(min_len), DMS(max_len));

  if (max_len > 32)
    WARNF("Some tokens are relatively large (%s) - consider trimming.",
        DMS(max_len));

  if (extras_cnt > MAX_DET_EXTRAS)
    WARNF("More than %u tokens - will use them probabilistically.",
        MAX_DET_EXTRAS);
}

/* Maybe add automatic extra. */
static void maybe_add_auto(u8* mem, u32 len) {
  u32 i;

  /* Allow users to specify that they don't want auto dictionaries. */

  if (!MAX_AUTO_EXTRAS || !USE_AUTO_EXTRAS) return;

  /* Skip runs of identical bytes. */

  for (i = 1; i < len; i++)
    if (mem[0] ^ mem[i]) break;

  if (i == len) return;

  /* Reject builtin interesting values. */

  if (len == 2) {

    i = sizeof(interesting_16) >> 1;

    while (i--)
      if (*((u16*)mem) == interesting_16[i] ||
          *((u16*)mem) == SWAP16(interesting_16[i])) return;

  }

  if (len == 4) {

    i = sizeof(interesting_32) >> 2;

    while (i--)
      if (*((u32*)mem) == interesting_32[i] ||
          *((u32*)mem) == SWAP32(interesting_32[i])) return;

  }

  /* Reject anything that matches existing extras. Do a case-insensitive
     match. We optimize by exploiting the fact that extras[] are sorted
     by size. */

  for (i = 0; i < extras_cnt; i++)
    if (extras[i].len >= len) break;

  for (; i < extras_cnt && extras[i].len == len; i++)
    if (!memcmp_nocase(extras[i].data, mem, len)) return;

  /* Last but not least, check a_extras[] for matches. There are no
     guarantees of a particular sort order. */

  auto_changed = 1;

  for (i = 0; i < a_extras_cnt; i++) {

    if (a_extras[i].len == len && !memcmp_nocase(a_extras[i].data, mem, len)) {

      a_extras[i].hit_cnt++;
      goto sort_a_extras;

    }

  }

  /* At this point, looks like we're dealing with a new entry. So, let's
     append it if we have room. Otherwise, let's randomly evict some other
     entry from the bottom half of the list. */

  if (a_extras_cnt < MAX_AUTO_EXTRAS) {

    a_extras = ck_realloc_block(a_extras, (a_extras_cnt + 1) *
        sizeof(struct extra_data));

    a_extras[a_extras_cnt].data = ck_memdup(mem, len);
    a_extras[a_extras_cnt].len  = len;
    a_extras_cnt++;

  } else {

    i = MAX_AUTO_EXTRAS / 2 +
      UR((MAX_AUTO_EXTRAS + 1) / 2);

    ck_free(a_extras[i].data);

    a_extras[i].data    = ck_memdup(mem, len);
    a_extras[i].len     = len;
    a_extras[i].hit_cnt = 0;

  }

sort_a_extras:

  /* First, sort all auto extras by use count, descending order. */

  qsort(a_extras, a_extras_cnt, sizeof(struct extra_data),
      compare_extras_use_d);

  /* Then, sort the top USE_AUTO_EXTRAS entries by size. */

  qsort(a_extras, MIN(USE_AUTO_EXTRAS, a_extras_cnt),
      sizeof(struct extra_data), compare_extras_len);
}

/* Save automatically generated extras. */
static void save_auto(void) {
  u32 i;

  if (!auto_changed) return;
  auto_changed = 0;

  for (i = 0; i < MIN(USE_AUTO_EXTRAS, a_extras_cnt); i++) {

    u8* fn = alloc_printf("%s/queue/.state/auto_extras/auto_%06u", out_dir, i);
    s32 fd;

    fd = open(fn, O_WRONLY | O_CREAT | O_TRUNC, 0600);

    if (fd < 0) PFATAL("Unable to create '%s'", fn);

    ck_write(fd, a_extras[i].data, a_extras[i].len, fn);

    close(fd);
    ck_free(fn);

  }
}

/* Load automatically generated extras. */
static void load_auto(void) {
  u32 i;

  for (i = 0; i < USE_AUTO_EXTRAS; i++) {

    u8  tmp[MAX_AUTO_EXTRA + 1];
    u8* fn = alloc_printf("%s/.state/auto_extras/auto_%06u", in_dir, i);
    s32 fd, len;

    fd = open(fn, O_RDONLY, 0600);

    if (fd < 0) {

      if (errno != ENOENT) PFATAL("Unable to open '%s'", fn);
      ck_free(fn);
      break;

    }

    /* We read one byte more to cheaply detect tokens that are too
       long (and skip them). */
    len = read(fd, tmp, MAX_AUTO_EXTRA + 1);

    if (len < 0) PFATAL("Unable to read from '%s'", fn);

    if (len >= MIN_AUTO_EXTRA && len <= MAX_AUTO_EXTRA)
      maybe_add_auto(tmp, len);

    close(fd);
    ck_free(fn);

  }

  if (i) {
    OKF("Loaded %u auto-discovered dictionary tokens.", i);
  }
  else {
    OKF("No auto-generated dictionary tokens to reuse.");
  }
}


/* Destroy extras. */
static void destroy_extras(void) {

  u32 i;

  for (i = 0; i < extras_cnt; i++)
    ck_free(extras[i].data);

  ck_free(extras);

  for (i = 0; i < a_extras_cnt; i++)
    ck_free(a_extras[i].data);

  ck_free(a_extras);

}

/* Move process to the network namespace "netns_name" */
static void move_process_to_netns() {
  const char *netns_path_fmt = "/var/run/netns/%s";
  char netns_path[272]; /* 15 for "/var/.." + 256 for netns name + 1 '\0' */
  int netns_fd;

  if (strlen(netns_name) > 256)
    FATAL("Network namespace name \"%s\" is too long", netns_name);

  sprintf(netns_path, netns_path_fmt, netns_name);

  netns_fd = open(netns_path, O_RDONLY);
  if (netns_fd == -1)
    PFATAL("Unable to open %s", netns_path);

  if (setns(netns_fd, CLONE_NEWNET) == -1)
    PFATAL("setns failed");
}

/* Spin up fork server (instrumented mode only). The idea is explained here:

http://lcamtuf.blogspot.com/2014/10/fuzzing-binaries-without-execve.html

In essence, the instrumentation allows us to skip execve(), and just keep
cloning a stopped child. So, we just execute once, and then send commands
through a pipe. The other part of this logic is in afl-as.h. */
void init_forkserver(char** argv) {

  static struct itimerval it;
  int st_pipe[2], ctl_pipe[2];
  int status;
  s32 rlen;

  ACTF("Spinning up the fork server...");

  if (pipe(st_pipe) || pipe(ctl_pipe)) PFATAL("pipe() failed");

  forksrv_pid = fork();

  if (forksrv_pid < 0) PFATAL("fork() failed");

  if (!forksrv_pid) {

    struct rlimit r;

    /* Umpf. On OpenBSD, the default fd limit for root users is set to
       soft 128. Let's try to fix that... */

    if (!getrlimit(RLIMIT_NOFILE, &r) && r.rlim_cur < FORKSRV_FD + 2) {

      r.rlim_cur = FORKSRV_FD + 2;
      setrlimit(RLIMIT_NOFILE, &r); /* Ignore errors */

    }

    if (mem_limit) {

      r.rlim_max = r.rlim_cur = ((rlim_t)mem_limit) << 20;

#ifdef RLIMIT_AS

      setrlimit(RLIMIT_AS, &r); /* Ignore errors */

#else

      /* This takes care of OpenBSD, which doesn't have RLIMIT_AS, but
         according to reliable sources, RLIMIT_DATA covers anonymous
         maps - so we should be getting good protection against OOM bugs. */

      setrlimit(RLIMIT_DATA, &r); /* Ignore errors */

#endif /* ^RLIMIT_AS */


    }

    /* Dumping cores is slow and can lead to anomalies if SIGKILL is delivered
       before the dump is complete. */

    r.rlim_max = r.rlim_cur = 0;

    setrlimit(RLIMIT_CORE, &r); /* Ignore errors */

    /* Move the process to the different namespace. */

    if (netns_name)
      move_process_to_netns();

    /* Isolate the process and configure standard descriptors. If out_file is
       specified, stdin is /dev/null; otherwise, out_fd is cloned instead. */

    setsid();

    dup2(dev_null_fd, 1);
    dup2(dev_null_fd, 2);

    if (out_file) {

      dup2(dev_null_fd, 0);

    } else {

      dup2(out_fd, 0);
      close(out_fd);

    }

    /* Set up control and status pipes, close the unneeded original fds. */

    if (dup2(ctl_pipe[0], FORKSRV_FD) < 0) PFATAL("dup2() failed");
    if (dup2(st_pipe[1], FORKSRV_FD + 1) < 0) PFATAL("dup2() failed");

    close(ctl_pipe[0]);
    close(ctl_pipe[1]);
    close(st_pipe[0]);
    close(st_pipe[1]);

    close(out_dir_fd);
    close(dev_null_fd);
    close(dev_urandom_fd);
    close(fileno(plot_file));

    /* This should improve performance a bit, since it stops the linker from
       doing extra work post-fork(). */

    if (!getenv("LD_BIND_LAZY")) setenv("LD_BIND_NOW", "1", 0);

    /* Set sane defaults for ASAN if nothing else specified. */

    setenv("ASAN_OPTIONS", "abort_on_error=1:"
        "detect_leaks=0:"
        "symbolize=0:"
        "allocator_may_return_null=1", 0);

    /* MSAN is tricky, because it doesn't support abort_on_error=1 at this
       point. So, we do this in a very hacky way. */

    setenv("MSAN_OPTIONS", "exit_code=" STRINGIFY(MSAN_ERROR) ":"
        "symbolize=0:"
        "abort_on_error=1:"
        "allocator_may_return_null=1:"
        "msan_track_origins=0", 0);

    execv(target_path, argv);

    /* Use a distinctive bitmap signature to tell the parent about execv()
       falling through. */

    *(u32*)trace_bits = EXEC_FAIL_SIG;
    exit(0);

  }

  /* Close the unneeded endpoints. */

  close(ctl_pipe[0]);
  close(st_pipe[1]);

  fsrv_ctl_fd = ctl_pipe[1];
  fsrv_st_fd  = st_pipe[0];

  /* Wait for the fork server to come up, but don't wait too long. */

  it.it_value.tv_sec = ((exec_tmout * FORK_WAIT_MULT) / 1000);
  it.it_value.tv_usec = ((exec_tmout * FORK_WAIT_MULT) % 1000) * 1000;

  setitimer(ITIMER_REAL, &it, NULL);

  rlen = read(fsrv_st_fd, &status, 4);

  it.it_value.tv_sec = 0;
  it.it_value.tv_usec = 0;

  setitimer(ITIMER_REAL, &it, NULL);

  /* If we have a four-byte "hello" message from the server, we're all set.
     Otherwise, try to figure out what went wrong. */

  if (rlen == 4) {
    OKF("All right - fork server is up.");
    return;
  }

  if (child_timed_out)
    FATAL("Timeout while initializing fork server (adjusting -t may help)");

  if (waitpid(forksrv_pid, &status, 0) <= 0)
    PFATAL("waitpid() failed");

  if (WIFSIGNALED(status)) {

    if (mem_limit && mem_limit < 500 && uses_asan) {

      SAYF("\n" cLRD "[-] " cRST
          "Whoops, the target binary crashed suddenly, before receiving any input\n"
          "    from the fuzzer! Since it seems to be built with ASAN and you have a\n"
          "    restrictive memory limit configured, this is expected; please read\n"
          "    %s/notes_for_asan.txt for help.\n", doc_path);

    } else if (!mem_limit) {

      SAYF("\n" cLRD "[-] " cRST
          "Whoops, the target binary crashed suddenly, before receiving any input\n"
          "    from the fuzzer! There are several probable explanations:\n\n"

          "    - The binary is just buggy and explodes entirely on its own. If so, you\n"
          "      need to fix the underlying problem or find a better replacement.\n\n"

#ifdef __APPLE__

          "    - On MacOS X, the semantics of fork() syscalls are non-standard and may\n"
          "      break afl-fuzz performance optimizations when running platform-specific\n"
          "      targets. To fix this, set AFL_NO_FORKSRV=1 in the environment.\n\n"

#endif /* __APPLE__ */

          "    - Less likely, there is a horrible bug in the fuzzer. If other options\n"
          "      fail, poke <lcamtuf@coredump.cx> for troubleshooting tips.\n");

    } else {

      SAYF("\n" cLRD "[-] " cRST
          "Whoops, the target binary crashed suddenly, before receiving any input\n"
          "    from the fuzzer! There are several probable explanations:\n\n"

          "    - The current memory limit (%s) is too restrictive, causing the\n"
          "      target to hit an OOM condition in the dynamic linker. Try bumping up\n"
          "      the limit with the -m setting in the command line. A simple way confirm\n"
          "      this diagnosis would be:\n\n"

#ifdef RLIMIT_AS
          "      ( ulimit -Sv $[%llu << 10]; /path/to/fuzzed_app )\n\n"
#else
          "      ( ulimit -Sd $[%llu << 10]; /path/to/fuzzed_app )\n\n"
#endif /* ^RLIMIT_AS */

          "      Tip: you can use http://jwilk.net/software/recidivm to quickly\n"
          "      estimate the required amount of virtual memory for the binary.\n\n"

          "    - The binary is just buggy and explodes entirely on its own. If so, you\n"
          "      need to fix the underlying problem or find a better replacement.\n\n"

#ifdef __APPLE__

          "    - On MacOS X, the semantics of fork() syscalls are non-standard and may\n"
          "      break afl-fuzz performance optimizations when running platform-specific\n"
          "      targets. To fix this, set AFL_NO_FORKSRV=1 in the environment.\n\n"

#endif /* __APPLE__ */

          "    - Less likely, there is a horrible bug in the fuzzer. If other options\n"
          "      fail, poke <lcamtuf@coredump.cx> for troubleshooting tips.\n",
        DMS(mem_limit << 20), mem_limit - 1);

    }

    FATAL("Fork server crashed with signal %d", WTERMSIG(status));

  }

  if (*(u32*)trace_bits == EXEC_FAIL_SIG)
    FATAL("Unable to execute target application ('%s')", argv[0]);

  if (mem_limit && mem_limit < 500 && uses_asan) {

    SAYF("\n" cLRD "[-] " cRST
        "Hmm, looks like the target binary terminated before we could complete a\n"
        "    handshake with the injected code. Since it seems to be built with ASAN and\n"
        "    you have a restrictive memory limit configured, this is expected; please\n"
        "    read %s/notes_for_asan.txt for help.\n", doc_path);

  } else if (!mem_limit) {

    SAYF("\n" cLRD "[-] " cRST
        "Hmm, looks like the target binary terminated before we could complete a\n"
        "    handshake with the injected code. Perhaps there is a horrible bug in the\n"
        "    fuzzer. Poke <lcamtuf@coredump.cx> for troubleshooting tips.\n");

  } else {

    SAYF("\n" cLRD "[-] " cRST
        "Hmm, looks like the target binary terminated before we could complete a\n"
        "    handshake with the injected code. There are %s probable explanations:\n\n"

        "%s"
        "    - The current memory limit (%s) is too restrictive, causing an OOM\n"
        "      fault in the dynamic linker. This can be fixed with the -m option. A\n"
        "      simple way to confirm the diagnosis may be:\n\n"

#ifdef RLIMIT_AS
        "      ( ulimit -Sv $[%llu << 10]; /path/to/fuzzed_app )\n\n"
#else
        "      ( ulimit -Sd $[%llu << 10]; /path/to/fuzzed_app )\n\n"
#endif /* ^RLIMIT_AS */

        "      Tip: you can use http://jwilk.net/software/recidivm to quickly\n"
        "      estimate the required amount of virtual memory for the binary.\n\n"

        "    - Less likely, there is a horrible bug in the fuzzer. If other options\n"
        "      fail, poke <lcamtuf@coredump.cx> for troubleshooting tips.\n",
        getenv(DEFER_ENV_VAR) ? "three" : "two",
        getenv(DEFER_ENV_VAR) ?
          "    - You are using deferred forkserver, but __AFL_INIT() is never\n"
          "      reached before the program terminates.\n\n" : "",
        DMS(mem_limit << 20), mem_limit - 1);

  }

  FATAL("Fork server handshake failed");

}


/* Execute target application, monitoring for timeouts. Return status
   information. The called program will update trace_bits[]. */
static u8 run_target(char** argv, u32 timeout) {

  static struct itimerval it;
  static u32 prev_timed_out = 0;
  static u64 exec_ms = 0;

  int status = 0;
  u32 tb4;

  child_timed_out = 0;

  /* After this memset, trace_bits[] are effectively volatile, so we
     must prevent any earlier operations from venturing into that
     territory. */

  memset(trace_bits, 0, MAP_SIZE);
  MEM_BARRIER();

  s32 res;

  /* In non-dumb mode, we have the fork server up and running, so simply
     tell it to have at it, and then read back PID. */

  if ((res = write(fsrv_ctl_fd, &prev_timed_out, 4)) != 4) {

    if (stop_soon) return 0;
    RPFATAL(res, "Unable to request new process from fork server (OOM?)");

  }

  if ((res = read(fsrv_st_fd, &child_pid, 4)) != 4) {

    if (stop_soon) return 0;
    RPFATAL(res, "Unable to request new process from fork server (OOM?)");

  }

  if (child_pid <= 0) FATAL("Fork server is misbehaving (OOM?)");


  /* Configure timeout, as requested by user, then wait for child to terminate. */

  it.it_value.tv_sec = (timeout / 1000);
  it.it_value.tv_usec = (timeout % 1000) * 1000;

  setitimer(ITIMER_REAL, &it, NULL);

  /* The SIGALRM handler simply kills the child_pid and sets child_timed_out. */

  if (use_net) {
    send_over_network();
  }

  if ((res = read(fsrv_st_fd, &status, 4)) != 4) {

    if (stop_soon) return 0;
    RPFATAL(res, "Unable to communicate with fork server (OOM?)");

  }


  if (!WIFSTOPPED(status)) child_pid = 0;

  getitimer(ITIMER_REAL, &it);
  exec_ms = (u64) timeout - (it.it_value.tv_sec * 1000 +
      it.it_value.tv_usec / 1000);

  it.it_value.tv_sec = 0;
  it.it_value.tv_usec = 0;

  setitimer(ITIMER_REAL, &it, NULL);

  total_execs++;

  /* Any subsequent operations on trace_bits must not be moved by the
     compiler below this point. Past this location, trace_bits[] behave
     very normally and do not have to be treated as volatile. */

  MEM_BARRIER();

  tb4 = *(u32*)trace_bits;

#ifdef WORD_SIZE_64
  classify_counts((u64*)trace_bits);
#else
  classify_counts((u32*)trace_bits);
#endif /* ^WORD_SIZE_64 */

  prev_timed_out = child_timed_out;

  /* Report outcome to caller. */

  if (WIFSIGNALED(status) && !stop_soon) {

    kill_signal = WTERMSIG(status);

    if (child_timed_out && kill_signal == SIGKILL) return FAULT_TMOUT;

    if (kill_signal == SIGTERM) return FAULT_NONE;

    return FAULT_CRASH;

  }

  /* A somewhat nasty hack for MSAN, which doesn't support abort_on_error and
     must use a special exit code. */

  if (uses_asan && WEXITSTATUS(status) == MSAN_ERROR) {
    kill_signal = 0;
    return FAULT_CRASH;
  }

  if ((dumb_mode == 1 || no_forkserver) && tb4 == EXEC_FAIL_SIG)
    return FAULT_ERROR;

  /* It makes sense to account for the slowest units only if the testcase was run
     under the user defined timeout. */
  if (!(timeout > exec_tmout) && (slowest_exec_ms < exec_ms)) {
    slowest_exec_ms = exec_ms;
  }

  return FAULT_NONE;

}

/* Calibrate a new test case. This is done when processing the input directory
   to warn about flaky or otherwise problematic test cases early on; and when
   new paths are discovered to detect variable behavior and so on. */
static u8 calibrate_case(char** argv, struct queue_entry* q, u8* use_mem,
    u32 handicap, u8 from_queue) {

  static u8 first_trace[MAP_SIZE];

  u8  fault = 0, new_bits = 0, var_detected = 0,
      first_run = (q->exec_cksum == 0);

  u64 start_us, stop_us;

  s32 old_sc = stage_cur, old_sm = stage_max;
  u32 use_tmout = exec_tmout;
  u8* old_sn = stage_name;

  /* Be a bit more generous about timeouts when resuming sessions, or when
     trying to calibrate already-added finds. This helps avoid trouble due
     to intermittent latency. */

  if (!from_queue || resuming_fuzz)
    use_tmout = MAX(exec_tmout + CAL_TMOUT_ADD,
        exec_tmout * CAL_TMOUT_PERC / 100);

  q->cal_failed++;

  stage_name = "calibration";
  stage_max  = fast_cal ? 3 : CAL_CYCLES;

  /* Make sure the forkserver is up before we do anything, and let's not
     count its spin-up time toward binary calibration. */

  if (dumb_mode != 1 && !no_forkserver && !forksrv_pid)
    init_forkserver(argv);

  if (q->exec_cksum) memcpy(first_trace, trace_bits, MAP_SIZE);

  start_us = get_cur_time_us();

  for (stage_cur = 0; stage_cur < stage_max; stage_cur++) {

    u32 cksum;

    fault = run_target(argv, use_tmout);

    /* stop_soon is set by the handler for Ctrl+C. When it's pressed,
       we want to bail out quickly. */

    if (stop_soon || fault != crash_mode) goto abort_calibration;

    if (!dumb_mode && !stage_cur && !count_bytes(trace_bits)) {
      fault = FAULT_NOINST;
      goto abort_calibration;
    }

    cksum = hash32(trace_bits, MAP_SIZE, HASH_CONST);

    if (q->exec_cksum != cksum) {

      u8 hnb = has_new_bits(virgin_bits);
      if (hnb > new_bits) new_bits = hnb;

      if (q->exec_cksum) {

        u32 i;

        for (i = 0; i < MAP_SIZE; i++) {

          if (!var_bytes[i] && first_trace[i] != trace_bits[i]) {

            var_bytes[i] = 1;
            stage_max    = CAL_CYCLES_LONG;

          }

        }

        var_detected = 1;

      } else {

        q->exec_cksum = cksum;
        memcpy(first_trace, trace_bits, MAP_SIZE);

      }

    }

  }

  stop_us = get_cur_time_us();

  total_cal_us     += stop_us - start_us;
  total_cal_cycles += stage_max;

  /* OK, let's collect some stats about the performance of this test case.
     This is used for fuzzing air time calculations in calculate_score(). */

  q->exec_us     = (stop_us - start_us) / stage_max;
  q->bitmap_size = count_bytes(trace_bits);
  q->handicap    = handicap;
  q->cal_failed  = 0;

  total_bitmap_size += q->bitmap_size;
  total_bitmap_entries++;

  update_bitmap_score(q);

  /* If this case didn't result in new output from the instrumentation, tell
     parent. This is a non-critical problem, but something to warn the user
     about. */

  if (!dumb_mode && first_run && !fault && !new_bits) fault = FAULT_NOBITS;

abort_calibration:

  if (new_bits == 2 && !q->has_new_cov) {
    q->has_new_cov = 1;
    queued_with_cov++;
  }

  /* Mark variable paths. */

  if (var_detected) {

    var_byte_count = count_bytes(var_bytes);

    if (!q->var_behavior) {
      mark_as_variable(q);
      queued_variable++;
    }

  }

  stage_name = old_sn;
  stage_cur  = old_sc;
  stage_max  = old_sm;

  return fault;

}

static void nuke_resume_dir(void);

/* Create hard links for input test cases in the output directory, choosing
   good names and pivoting accordingly. */
static void pivot_inputs(void) {

  struct queue_entry* q = queue;
  u32 id = 0;

  ACTF("Creating hard links for all input files...");

  while (q) {

    u8  *nfn, *rsl = strrchr(q->fname, '/');
    u32 orig_id;

    if (!rsl) rsl = q->fname; else rsl++;

    /* If the original file name conforms to the syntax and the recorded
       ID matches the one we'd assign, just use the original file name.
       This is valuable for resuming fuzzing runs. */

#ifndef SIMPLE_FILES
#  define CASE_PREFIX "id:"
#else
#  define CASE_PREFIX "id_"
#endif /* ^!SIMPLE_FILES */

    if (!strncmp(rsl, CASE_PREFIX, 3) &&
        sscanf(rsl + 3, "%06u", &orig_id) == 1 && orig_id == id) {

      u8* src_str;
      u32 src_id;

      resuming_fuzz = 1;
      nfn = alloc_printf("%s/queue/%s", out_dir, rsl);

      /* Since we're at it, let's also try to find parent and figure out the
         appropriate depth for this entry. */

      src_str = strchr(rsl + 3, ':');

      if (src_str && sscanf(src_str + 1, "%06u", &src_id) == 1) {

        struct queue_entry* s = queue;
        while (src_id-- && s) s = s->next;
        if (s) q->depth = s->depth + 1;

        if (max_depth < q->depth) max_depth = q->depth;

      }

    } else {

      /* No dice - invent a new name, capturing the original one as a
         substring. */

#ifndef SIMPLE_FILES

      u8* use_name = strstr(rsl, ",orig:");

      if (use_name) use_name += 6; else use_name = rsl;
      nfn = alloc_printf("%s/queue/id:%06u,orig:%s", out_dir, id, use_name);

#else

      nfn = alloc_printf("%s/queue/id_%06u", out_dir, id);

#endif /* ^!SIMPLE_FILES */

    }

    /* Pivot to the new queue entry. */

    link_or_copy(q->fname, nfn);
    ck_free(q->fname);
    q->fname = nfn;

    /* Make sure that the passed_det value carries over, too. */

    if (q->passed_det) mark_as_det_done(q);

    q = q->next;
    id++;

  }

  if (in_place_resume) {
    nuke_resume_dir();
  }
}


#ifndef SIMPLE_FILES

/* Construct a file name for a new test case, capturing the operation
   that led to its discovery. Uses a static buffer. */
static u8* describe_op(u8 hnb) {
  static u8 ret[256];

  if (syncing_party) {

    sprintf(ret, "sync:%s,src:%06u", syncing_party, syncing_case);

  } else {

    sprintf(ret, "src:%06u", current_entry);

    if (splicing_with >= 0)
      sprintf(ret + strlen(ret), "+%06u", splicing_with);

    sprintf(ret + strlen(ret), ",op:%s", stage_short);

    if (stage_cur_byte >= 0) {

      sprintf(ret + strlen(ret), ",pos:%u", stage_cur_byte);

      if (stage_val_type != STAGE_VAL_NONE)
        sprintf(ret + strlen(ret), ",val:%s%+d",
            (stage_val_type == STAGE_VAL_BE) ? "be:" : "",
            stage_cur_val);

    } else sprintf(ret + strlen(ret), ",rep:%u", stage_cur_val);

  }

  if (hnb == 2) strcat(ret, ",+cov");

  return ret;
}

#endif /* !SIMPLE_FILES */

/* Write a message accompanying the crash directory :-) */
static void write_crash_readme(void) {

  u8* fn = alloc_printf("%s/replayable-crashes/README.txt", out_dir);
  s32 fd;
  FILE* f;

  fd = open(fn, O_WRONLY | O_CREAT | O_EXCL, 0600);
  ck_free(fn);

  /* Do not die on errors here - that would be impolite. */

  if (fd < 0) return;

  f = fdopen(fd, "w");

  if (!f) {
    close(fd);
    return;
  }

  fprintf(f, "Command line used to find this crash:\n\n"

      "%s\n\n"

      "If you can't reproduce a bug outside of afl-fuzz, be sure to set the same\n"
      "memory limit. The limit used for this fuzzing session was %s.\n\n"

      "Need a tool to minimize test cases before investigating the crashes or sending\n"
      "them to a vendor? Check out the afl-tmin that comes with the fuzzer!\n\n"

      "Found any cool bugs in open-source tools using afl-fuzz? If yes, please drop\n"
      "me a mail at <lcamtuf@coredump.cx> once the issues are fixed - I'd love to\n"
      "add your finds to the gallery at:\n\n"

      "  http://lcamtuf.coredump.cx/afl/\n\n"

      "Thanks :-)\n",

      orig_cmdline, DMS(mem_limit << 20)); /* ignore errors */

  fclose(f);

}


/* Check if the result of an execve() during routine fuzzing is interesting,
   save or queue the input test case for further analysis if so. Returns 1 if
   entry is saved, 0 otherwise. */

static u8 save_if_interesting(char** argv, void* mem, u32 len, u8 fault) {
  u8  *fn = "";
  u8  hnb;
  //s32 fd;
  u8  keeping = 0, res;

  if (fault == crash_mode) {

    /* Keep only if there are new bits in the map, add to queue for
       future fuzzing, etc. */

    if (!(hnb = has_new_bits(virgin_bits))) {
      if (crash_mode) total_crashes++;
      return 0;
    }

#ifndef SIMPLE_FILES

    fn = alloc_printf("%s/queue/id:%06u,%s", out_dir, queued_paths,
        describe_op(hnb));

#else

    fn = alloc_printf("%s/queue/id_%06u", out_dir, queued_paths);

#endif /* ^!SIMPLE_FILES */

    u32 full_len = save_kl_messages_to_file(kl_messages, fn, 0, messages_sent);

    /* We use the actual length of all messages (full_len), not the len of the mutated message subsequence (len)*/
    add_to_queue(fn, full_len, 0);

    update_state_aware_variables(queue_top, 0);

    /* save the seed to file for replaying */
    u8 *fn_replay = alloc_printf("%s/replayable-queue/%s", out_dir, basename(queue_top->fname));
    save_kl_messages_to_file(kl_messages, fn_replay, 1, messages_sent);
    ck_free(fn_replay);

    if (hnb == 2) {
      queue_top->has_new_cov = 1;
      queued_with_cov++;
    }

    queue_top->exec_cksum = hash32(trace_bits, MAP_SIZE, HASH_CONST);

    /* Try to calibrate inline; this also calls update_bitmap_score() when
       successful. */
    res = calibrate_case(argv, queue_top, mem, queue_cycle - 1, 0);

    if (res == FAULT_ERROR)
      FATAL("Unable to execute target application");

    /*fd = open(fn, O_WRONLY | O_CREAT | O_EXCL, 0600);
      if (fd < 0) PFATAL("Unable to create '%s'", fn);
      ck_write(fd, mem, len, fn);
      close(fd);*/

    keeping = 1;

  }

  switch (fault) {

    case FAULT_TMOUT:

      /* Timeouts are not very interesting, but we're still obliged to keep
         a handful of samples. We use the presence of new bits in the
         hang-specific bitmap as a signal of uniqueness. In "dumb" mode, we
         just keep everything. */

      total_tmouts++;

      if (unique_hangs >= KEEP_UNIQUE_HANG) return keeping;

      if (!dumb_mode) {

#ifdef WORD_SIZE_64
        simplify_trace((u64*)trace_bits);
#else
        simplify_trace((u32*)trace_bits);
#endif /* ^WORD_SIZE_64 */

        if (!has_new_bits(virgin_tmout)) return keeping;

      }

      unique_tmouts++;

      /* Before saving, we make sure that it's a genuine hang by re-running
         the target with a more generous timeout (unless the default timeout
         is already generous). */

      if (exec_tmout < hang_tmout) {

        u8 new_fault;
        new_fault = run_target(argv, hang_tmout);

        /* A corner case that one user reported bumping into: increasing the
           timeout actually uncovers a crash. Make sure we don't discard it if
           so. */

        if (!stop_soon && new_fault == FAULT_CRASH) goto keep_as_crash;

        if (stop_soon || new_fault != FAULT_TMOUT) return keeping;

      }

#ifndef SIMPLE_FILES

      fn = alloc_printf("%s/replayable-hangs/id:%06llu,%s", out_dir,
          unique_hangs, describe_op(0));

#else

      fn = alloc_printf("%s/replayable-hangs/id_%06llu", out_dir,
          unique_hangs);

#endif /* ^!SIMPLE_FILES */

      unique_hangs++;

      last_hang_time = get_cur_time();

      break;

    case FAULT_CRASH:

keep_as_crash:

      /* This is handled in a manner roughly similar to timeouts,
         except for slightly different limits and no need to re-run test
         cases. */

      total_crashes++;

      if (unique_crashes >= KEEP_UNIQUE_CRASH) return keeping;

      if (!dumb_mode) {

#ifdef WORD_SIZE_64
        simplify_trace((u64*)trace_bits);
#else
        simplify_trace((u32*)trace_bits);
#endif /* ^WORD_SIZE_64 */

        if (!has_new_bits(virgin_crash)) return keeping;

      }

      if (!unique_crashes) write_crash_readme();

#ifndef SIMPLE_FILES

      fn = alloc_printf("%s/replayable-crashes/id:%06llu,sig:%02u,%s", out_dir,
          unique_crashes, kill_signal, describe_op(0));

#else

      fn = alloc_printf("%s/replayable-crashes/id_%06llu_%02u", out_dir, unique_crashes,
          kill_signal);

#endif /* ^!SIMPLE_FILES */

      unique_crashes++;

      last_crash_time = get_cur_time();
      last_crash_execs = total_execs;

      break;

    case FAULT_ERROR: FATAL("Unable to execute target application");

    default: return keeping;

  }

  /* If we're here, we apparently want to save the crash or hang
     test case, too. */

  save_kl_messages_to_file(kl_messages, fn, 1, messages_sent);

  /*fd = open(fn, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) PFATAL("Unable to create '%s'", fn);
    ck_write(fd, mem, len, fn);
    close(fd);*/

  ck_free(fn);

  return keeping;
}


/* When resuming, try to find the queue position to start from. This makes sense
   only when resuming, and when we can find the original fuzzer_stats. */
static u32 find_start_position(void) {

  static u8 tmp[4096]; /* Ought to be enough for anybody. */

  u8  *fn, *off;
  s32 fd, i;
  u32 ret;

  if (!resuming_fuzz) {
    return 0;
  }

  if (in_place_resume) fn = alloc_printf("%s/fuzzer_stats", out_dir);
  else fn = alloc_printf("%s/../fuzzer_stats", in_dir);

  fd = open(fn, O_RDONLY);
  ck_free(fn);

  if (fd < 0) {
    return 0;
  }

  i = read(fd, tmp, sizeof(tmp) - 1); (void)i; /* Ignore errors */
  close(fd);

  off = strstr(tmp, "cur_path          : ");
  if (!off) {
    return 0;
  }

  ret = atoi(off + 20);
  if (ret >= queued_paths) {
    ret = 0;
  }
  return ret;
}


/* The same, but for timeouts. The idea is that when resuming sessions without
   -t given, we don't want to keep auto-scaling the timeout over and over
   again to prevent it from growing due to random flukes. */

static void find_timeout(void) {
  static u8 tmp[4096]; /* Ought to be enough for anybody. */

  u8  *fn, *off;
  s32 fd, i;
  u32 ret;

  if (!resuming_fuzz) {
    return;
  }

  if (in_place_resume) {
    fn = alloc_printf("%s/fuzzer_stats", out_dir);
  }
  else {
    fn = alloc_printf("%s/../fuzzer_stats", in_dir);
  }

  fd = open(fn, O_RDONLY);
  ck_free(fn);

  if (fd < 0) {
    return;
  }

  i = read(fd, tmp, sizeof(tmp) - 1); (void)i; /* Ignore errors */
  close(fd);

  off = strstr(tmp, "exec_timeout      : ");
  if (!off) {
    return;
  }

  ret = atoi(off + 20);
  if (ret <= 4) {
    return;
  }

  exec_tmout = ret;
  timeout_given = 3;
}

/* Delete the temporary directory used for in-place session resume. */
static void nuke_resume_dir(void) {
  u8* fn;

  fn = alloc_printf("%s/_resume/.state/deterministic_done", out_dir);
  if (delete_files(fn, CASE_PREFIX)) goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/_resume/.state/auto_extras", out_dir);
  if (delete_files(fn, "auto_")) goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/_resume/.state/redundant_edges", out_dir);
  if (delete_files(fn, CASE_PREFIX)) goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/_resume/.state/variable_behavior", out_dir);
  if (delete_files(fn, CASE_PREFIX)) goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/_resume/.state", out_dir);
  if (rmdir(fn) && errno != ENOENT) goto dir_cleanup_failed;
  ck_free(fn);

  fn = alloc_printf("%s/_resume", out_dir);
  if (delete_files(fn, CASE_PREFIX)) goto dir_cleanup_failed;
  ck_free(fn);

  return;

dir_cleanup_failed:

  FATAL("_resume directory cleanup failed");
}

/* Write a modified test case, run program, process results. Handle
   error conditions, returning 1 if it's time to bail out. This is
   a helper function for fuzz_one(). */
u8 common_fuzz_stuff(char** argv, u8* out_buf, u32 len) {
  u8 fault;

  if (post_handler) {

    out_buf = post_handler(out_buf, &len);
    if (!out_buf || !len) return 0;

  }

  /* AFLNet update kl_messages linked list */

  // parse the out_buf into messages
  u32 region_count = 0;
  region_t *regions = (*extract_requests)(out_buf, len, &region_count);
  if (!region_count) PFATAL("AFLNet Region count cannot be Zero");

  // update kl_messages linked list
  u32 i;
  kliter_t(lms) *prev_last_message, *cur_last_message;
  prev_last_message = get_last_message(kl_messages);

  // limit the #messages based on max_seed_region_count to reduce overhead
  for (i = 0; i < region_count; i++) {
    u32 len;
    //Identify region size
    if (i == max_seed_region_count) {
      len = regions[region_count - 1].end_byte - regions[i].start_byte + 1;
    } else {
      len = regions[i].end_byte - regions[i].start_byte + 1;
    }

    //Create a new message
    message_t *m = (message_t *) ck_alloc(sizeof(message_t));
    m->mdata = (char *) ck_alloc(len);
    m->msize = len;
    if (m->mdata == NULL) PFATAL("Unable to allocate memory region to store new message");
    memcpy(m->mdata, &out_buf[regions[i].start_byte], len);

    //Insert the message to the linked list
    *kl_pushp(lms, kl_messages) = m;

    //Update M2_next in case it points to the tail (M3 is empty)
    //because the tail in klist is updated once a new entry is pushed into it
    //in fact, the old tail storage is used to store the newly added entry and a new tail is created
    if (M2_next->next == kl_end(kl_messages)) {
      M2_next = kl_end(kl_messages);
    }

    if (i == max_seed_region_count) break;
  }
  ck_free(regions);

  cur_last_message = get_last_message(kl_messages);

  // update the linked list with the new M2 & free the previous M2

  //detach the head of previous M2 from the list
  kliter_t(lms) *old_M2_start;
  if (M2_prev == NULL) {
    old_M2_start = kl_begin(kl_messages);
    kl_begin(kl_messages) = kl_next(prev_last_message);
    kl_next(cur_last_message) = M2_next;
    kl_next(prev_last_message) = kl_end(kl_messages);
  } else {
    old_M2_start = kl_next(M2_prev);
    kl_next(M2_prev) = kl_next(prev_last_message);
    kl_next(cur_last_message) = M2_next;
    kl_next(prev_last_message) = kl_end(kl_messages);
  }

  // free the previous M2
  kliter_t(lms) *cur_it, *next_it;
  cur_it = old_M2_start;
  next_it = kl_next(cur_it);
  do {
    ck_free(kl_val(cur_it)->mdata);
    ck_free(kl_val(cur_it));
    kmp_free(lms, kl_messages->mp, cur_it);
    --kl_messages->size;

    cur_it = next_it;
    next_it = kl_next(next_it);
  } while(cur_it != M2_next);

  /* End of AFLNet code */

  fault = run_target(argv, exec_tmout);

  //Update fuzz count, no matter whether the generated test is interesting or not
  update_fuzzs();

  if (stop_soon) return 1;

  if (fault == FAULT_TMOUT) {

    if (subseq_tmouts++ > TMOUT_LIMIT) {
      cur_skipped_paths++;
      return 1;
    }

  } else subseq_tmouts = 0;

  /* Users can hit us with SIGUSR1 to request the current input
     to be abandoned. */

  if (skip_requested) {

    skip_requested = 0;
    cur_skipped_paths++;
    return 1;

  }

  /* This handles FAULT_ERROR for us: */

  queued_discovered += save_if_interesting(argv, out_buf, len, fault);

  return 0;
}


/* Helper to choose random block len for block operations in fuzz_one().
   Doesn't return zero, provided that max_len is > 0. */
static u32 choose_block_len(u32 limit) {
  u32 min_value, max_value;
  u32 rlim = MIN(queue_cycle, 3);

  if (!run_over10m) rlim = 1;

  switch (UR(rlim)) {

    case 0:  min_value = 1;
             max_value = HAVOC_BLK_SMALL;
             break;

    case 1:  min_value = HAVOC_BLK_SMALL;
             max_value = HAVOC_BLK_MEDIUM;
             break;

    default:

             if (UR(10)) {

               min_value = HAVOC_BLK_MEDIUM;
               max_value = HAVOC_BLK_LARGE;

             } else {

               min_value = HAVOC_BLK_LARGE;
               max_value = HAVOC_BLK_XL;

             }

  }

  if (min_value >= limit) min_value = 1;

  return min_value + UR(MIN(max_value, limit) - min_value + 1);
}


/* Calculate case desirability score to adjust the length of havoc fuzzing.
   A helper function for fuzz_one(). Maybe some of these constants should
   go into config.h. */
static u32 calculate_score(struct queue_entry* q) {
  u32 avg_exec_us = total_cal_us / total_cal_cycles;
  u32 avg_bitmap_size = total_bitmap_size / total_bitmap_entries;
  u32 perf_score = 100;

  /* Adjust score based on execution speed of this path, compared to the
     global average. Multiplier ranges from 0.1x to 3x. Fast inputs are
     less expensive to fuzz, so we're giving them more air time. */
  if (q->exec_us * 0.1 > avg_exec_us) perf_score = 10;
  else if (q->exec_us * 0.25 > avg_exec_us) perf_score = 25;
  else if (q->exec_us * 0.5 > avg_exec_us) perf_score = 50;
  else if (q->exec_us * 0.75 > avg_exec_us) perf_score = 75;
  else if (q->exec_us * 4 < avg_exec_us) perf_score = 300;
  else if (q->exec_us * 3 < avg_exec_us) perf_score = 200;
  else if (q->exec_us * 2 < avg_exec_us) perf_score = 150;

  /* Adjust score based on bitmap size. The working theory is that better
     coverage translates to better targets. Multiplier from 0.25x to 3x. */
  if (q->bitmap_size * 0.3 > avg_bitmap_size) perf_score *= 3;
  else if (q->bitmap_size * 0.5 > avg_bitmap_size) perf_score *= 2;
  else if (q->bitmap_size * 0.75 > avg_bitmap_size) perf_score *= 1.5;
  else if (q->bitmap_size * 3 < avg_bitmap_size) perf_score *= 0.25;
  else if (q->bitmap_size * 2 < avg_bitmap_size) perf_score *= 0.5;
  else if (q->bitmap_size * 1.5 < avg_bitmap_size) perf_score *= 0.75;

  /* Adjust score based on handicap. Handicap is proportional to how late
     in the game we learned about this path. Latecomers are allowed to run
     for a bit longer until they catch up with the rest. */
  if (q->handicap >= 4) {

    perf_score *= 4;
    q->handicap -= 4;

  } else if (q->handicap) {

    perf_score *= 2;
    q->handicap--;

  }

  /* Final adjustment based on input depth, under the assumption that fuzzing
     deeper test cases is more likely to reveal stuff that can't be
     discovered with traditional fuzzers. */
  switch (q->depth) {

    case 0 ... 3:   break;
    case 4 ... 7:   perf_score *= 2; break;
    case 8 ... 13:  perf_score *= 3; break;
    case 14 ... 25: perf_score *= 4; break;
    default:        perf_score *= 5;

  }

  /* Make sure that we don't go over limit. */
  if (perf_score > HAVOC_MAX_MULT * 100) {
    perf_score = HAVOC_MAX_MULT * 100;
  }

  return perf_score;
}

/* Take the current entry from the queue, fuzz it for a while. This
   function is a tad too long... returns 0 if fuzzed successfully, 1 if
   skipped or bailed out. */
static u8 fuzz_one(char** argv) {

  /* s32 len, fd, temp_len, i, j;
   * u8  *in_buf = NULL, *out_buf, *orig_in, *ex_tmp, *eff_map = 0;
   * u64 havoc_queued,  orig_hit_cnt, new_hit_cnt;
   * u32 splice_cycle = 0, perf_score = 100, orig_perf, prev_cksum, eff_cnt = 1, M2_len; */
  s32 len, fd, temp_len, i;
  u8  *in_buf = NULL, *out_buf, *orig_in, *eff_map = 0;
  u64 havoc_queued,  orig_hit_cnt, new_hit_cnt;
  u32 splice_cycle = 0, perf_score = 100, orig_perf, M2_len;

  u8  ret_val = 1, doing_det = 0;


  subseq_tmouts = 0;

  cur_depth = queue_cur->depth;

  u32 M2_start_region_ID = 0, M2_region_count = 0;
  /* Identify the prefix M1, the candidate subsequence M2, and the suffix M3. See AFLNet paper */
  /* In this implementation, we only need to indentify M2_start_region_ID which is the first region of M2
     and M2_region_count which is the total number of regions in M2. How the information is identified is
     state aware dependent. However, once the information is clear, the code for fuzzing preparation is the same */

  /* In state aware mode, select M2 based on the targeted state ID */
  u32 total_region = queue_cur->region_count;
  if (total_region == 0) PFATAL("0 region found for %s", queue_cur->fname);

  if (target_state_id == 0) {
    //No prefix subsequence (M1 is empty)
    M2_start_region_ID = 0;
    M2_region_count = 0;

    //To compute M2_region_count, we identify the first region which has a different annotation
    //Now we quickly compare the state count, we could make it more fine grained by comparing the exact response codes
    for(i = 0; i < queue_cur->region_count ; i++) {
      if (queue_cur->regions[i].state_count != queue_cur->regions[0].state_count) break;
      M2_region_count++;
    }
  } else {
    //M1 is unlikely to be empty
    M2_start_region_ID = 0;

    //Identify M2_start_region_ID first based on the target_state_id
    for(i = 0; i < queue_cur->region_count; i++) {
      u32 regionalStateCount = queue_cur->regions[i].state_count;
      if (regionalStateCount > 0) {
        //reachableStateID is the last ID in the state_sequence
        u32 reachableStateID = queue_cur->regions[i].state_sequence[regionalStateCount - 1];
        M2_start_region_ID++;
        if (reachableStateID == target_state_id) break;
      } else {
        //No annotation for this region
        return 1;
      }
    }

    //Then identify M2_region_count
    for(i = M2_start_region_ID; i < queue_cur->region_count ; i++) {
      if (queue_cur->regions[i].state_count != queue_cur->regions[M2_start_region_ID].state_count) break;
      M2_region_count++;
    }

    //Handle corner case(s) and skip the current queue entry
    if (M2_start_region_ID >= queue_cur->region_count) return 1;
  }

  /* Construct the kl_messages linked list and identify boundary pointers (M2_prev and M2_next) */
  kl_messages = construct_kl_messages(queue_cur->fname, queue_cur->regions, queue_cur->region_count);

  kliter_t(lms) *it;

  M2_prev = NULL;
  M2_next = kl_end(kl_messages);

  u32 count = 0;
  for (it = kl_begin(kl_messages); it != kl_end(kl_messages); it = kl_next(it)) {
    if (count == M2_start_region_ID - 1) {
      M2_prev = it;
    }

    if (count == M2_start_region_ID + M2_region_count) {
      M2_next = it;
    }
    count++;
  }

  /* Construct the buffer to be mutated and update out_buf */
  if (M2_prev == NULL) {
    it = kl_begin(kl_messages);
  } else {
    it = kl_next(M2_prev);
  }

  u32 in_buf_size = 0;
  while (it != M2_next) {
    in_buf = (u8 *) ck_realloc (in_buf, in_buf_size + kl_val(it)->msize);
    if (!in_buf) PFATAL("AFLNet cannot allocate memory for in_buf");
    //Retrieve data from kl_messages to populate the in_buf
    memcpy(&in_buf[in_buf_size], kl_val(it)->mdata, kl_val(it)->msize);

    in_buf_size += kl_val(it)->msize;
    it = kl_next(it);
  }

  orig_in = in_buf;

  out_buf = ck_alloc_nozero(in_buf_size);
  memcpy(out_buf, in_buf, in_buf_size);

  //Update len to keep the correct size of the buffer being mutated
  len = in_buf_size;

  //Save the len for later use
  M2_len = len;

  /*********************
   * PERFORMANCE SCORE *
   *********************/

  orig_perf = perf_score = calculate_score(queue_cur);

  /* Skip right away if -d is given, if we have done deterministic fuzzing on
     this entry ourselves (was_fuzzed), or if it has gone through deterministic
     testing in earlier, resumed runs (passed_det). */

  if (skip_deterministic || queue_cur->was_fuzzed || queue_cur->passed_det)
    goto havoc_stage;

  /* Skip deterministic fuzzing if exec path checksum puts this out of scope
     for this master instance. */

  if (master_max && (queue_cur->exec_cksum % master_max) != master_id - 1)
    goto havoc_stage;

  doing_det = 1;

#define FLIP_BIT(_ar, _b) do { \
  u8* _arf = (u8*)(_ar); \
  u32 _bf = (_b); \
  _arf[(_bf) >> 3] ^= (128 >> ((_bf) & 7)); \
} while (0)

havoc_stage:

stage_cur_byte = -1;

/* The havoc stage mutation code is also invoked when splicing files; if the
   splice_cycle variable is set, generate different descriptions and such. */

if (!splice_cycle) {

  stage_name  = "havoc";
  stage_short = "havoc";
  stage_max   = (doing_det ? HAVOC_CYCLES_INIT : HAVOC_CYCLES) *
    perf_score / havoc_div / 100;

} else {

  static u8 tmp[32];

  perf_score = orig_perf;

  sprintf(tmp, "splice %u", splice_cycle);
  stage_name  = tmp;
  stage_short = "splice";
  stage_max   = SPLICE_HAVOC * perf_score / havoc_div / 100;

}

if (stage_max < HAVOC_MIN) {
  stage_max = HAVOC_MIN;
}

temp_len = len;

orig_hit_cnt = queued_paths + unique_crashes;

havoc_queued = queued_paths;

/* We essentially just do several thousand runs (depending on perf_score)
   where we take the input file and make random stacked tweaks. */

for (stage_cur = 0; stage_cur < stage_max; stage_cur++) {

  u32 use_stacking = 1 << (1 + UR(HAVOC_STACK_POW2));

  stage_cur_val = use_stacking;

  for (i = 0; i < use_stacking; i++) {

    switch (UR(15 + 2 + (region_level_mutation ? 4 : 0))) {

      case 0:

        /* Flip a single bit somewhere. Spooky! */

        FLIP_BIT(out_buf, UR(temp_len << 3));
        break;

      case 1:

        /* Set byte to interesting value. */

        out_buf[UR(temp_len)] = interesting_8[UR(sizeof(interesting_8))];
        break;

      case 2:

        /* Set word to interesting value, randomly choosing endian. */

        if (temp_len < 2) break;

        if (UR(2)) {

          *(u16*)(out_buf + UR(temp_len - 1)) =
            interesting_16[UR(sizeof(interesting_16) >> 1)];

        } else {

          *(u16*)(out_buf + UR(temp_len - 1)) = SWAP16(
              interesting_16[UR(sizeof(interesting_16) >> 1)]);

        }

        break;

      case 3:

        /* Set dword to interesting value, randomly choosing endian. */

        if (temp_len < 4) break;

        if (UR(2)) {

          *(u32*)(out_buf + UR(temp_len - 3)) =
            interesting_32[UR(sizeof(interesting_32) >> 2)];

        } else {

          *(u32*)(out_buf + UR(temp_len - 3)) = SWAP32(
              interesting_32[UR(sizeof(interesting_32) >> 2)]);

        }

        break;

      case 4:

        /* Randomly subtract from byte. */

        out_buf[UR(temp_len)] -= 1 + UR(ARITH_MAX);
        break;

      case 5:

        /* Randomly add to byte. */

        out_buf[UR(temp_len)] += 1 + UR(ARITH_MAX);
        break;

      case 6:

        /* Randomly subtract from word, random endian. */

        if (temp_len < 2) break;

        if (UR(2)) {

          u32 pos = UR(temp_len - 1);

          *(u16*)(out_buf + pos) -= 1 + UR(ARITH_MAX);

        } else {

          u32 pos = UR(temp_len - 1);
          u16 num = 1 + UR(ARITH_MAX);

          *(u16*)(out_buf + pos) =
            SWAP16(SWAP16(*(u16*)(out_buf + pos)) - num);

        }

        break;

      case 7:

        /* Randomly add to word, random endian. */

        if (temp_len < 2) break;

        if (UR(2)) {

          u32 pos = UR(temp_len - 1);

          *(u16*)(out_buf + pos) += 1 + UR(ARITH_MAX);

        } else {

          u32 pos = UR(temp_len - 1);
          u16 num = 1 + UR(ARITH_MAX);

          *(u16*)(out_buf + pos) =
            SWAP16(SWAP16(*(u16*)(out_buf + pos)) + num);

        }

        break;

      case 8:

        /* Randomly subtract from dword, random endian. */

        if (temp_len < 4) break;

        if (UR(2)) {

          u32 pos = UR(temp_len - 3);

          *(u32*)(out_buf + pos) -= 1 + UR(ARITH_MAX);

        } else {

          u32 pos = UR(temp_len - 3);
          u32 num = 1 + UR(ARITH_MAX);

          *(u32*)(out_buf + pos) =
            SWAP32(SWAP32(*(u32*)(out_buf + pos)) - num);

        }

        break;

      case 9:

        /* Randomly add to dword, random endian. */

        if (temp_len < 4) break;

        if (UR(2)) {

          u32 pos = UR(temp_len - 3);

          *(u32*)(out_buf + pos) += 1 + UR(ARITH_MAX);

        } else {

          u32 pos = UR(temp_len - 3);
          u32 num = 1 + UR(ARITH_MAX);

          *(u32*)(out_buf + pos) =
            SWAP32(SWAP32(*(u32*)(out_buf + pos)) + num);

        }

        break;

      case 10:

        /* Just set a random byte to a random value. Because,
           why not. We use XOR with 1-255 to eliminate the
           possibility of a no-op. */

        out_buf[UR(temp_len)] ^= 1 + UR(255);
        break;

      case 11 ... 12: {

                        /* Delete bytes. We're making this a bit more likely
                           than insertion (the next option) in hopes of keeping
                           files reasonably small. */

                        u32 del_from, del_len;

                        if (temp_len < 2) break;

                        /* Don't delete too much. */

                        del_len = choose_block_len(temp_len - 1);

                        del_from = UR(temp_len - del_len + 1);

                        memmove(out_buf + del_from, out_buf + del_from + del_len,
                            temp_len - del_from - del_len);

                        temp_len -= del_len;

                        break;

                      }

      case 13:

                      if (temp_len + HAVOC_BLK_XL < MAX_FILE) {

                        /* Clone bytes (75%) or insert a block of constant bytes (25%). */

                        u8  actually_clone = UR(4);
                        u32 clone_from, clone_to, clone_len;
                        u8* new_buf;

                        if (actually_clone) {

                          clone_len  = choose_block_len(temp_len);
                          clone_from = UR(temp_len - clone_len + 1);

                        } else {

                          clone_len = choose_block_len(HAVOC_BLK_XL);
                          clone_from = 0;

                        }

                        clone_to   = UR(temp_len);

                        new_buf = ck_alloc_nozero(temp_len + clone_len);

                        /* Head */

                        memcpy(new_buf, out_buf, clone_to);

                        /* Inserted part */

                        if (actually_clone)
                          memcpy(new_buf + clone_to, out_buf + clone_from, clone_len);
                        else
                          memset(new_buf + clone_to,
                              UR(2) ? UR(256) : out_buf[UR(temp_len)], clone_len);

                        /* Tail */
                        memcpy(new_buf + clone_to + clone_len, out_buf + clone_to,
                            temp_len - clone_to);

                        ck_free(out_buf);
                        out_buf = new_buf;
                        temp_len += clone_len;

                      }

                      break;

      case 14: {

                 /* Overwrite bytes with a randomly selected chunk (75%) or fixed
                    bytes (25%). */

                 u32 copy_from, copy_to, copy_len;

                 if (temp_len < 2) break;

                 copy_len  = choose_block_len(temp_len - 1);

                 copy_from = UR(temp_len - copy_len + 1);
                 copy_to   = UR(temp_len - copy_len + 1);

                 if (UR(4)) {

                   if (copy_from != copy_to)
                     memmove(out_buf + copy_to, out_buf + copy_from, copy_len);

                 } else memset(out_buf + copy_to,
                     UR(2) ? UR(256) : out_buf[UR(temp_len)], copy_len);

                 break;

               }

               /* Values 15 and 16 can be selected only if there are any extras
                  present in the dictionaries. */

      case 15: {
                 if (extras_cnt + a_extras_cnt == 0) {
                   break;
                 }

                 /* Overwrite bytes with an extra. */

                 if (!extras_cnt || (a_extras_cnt && UR(2))) {

                   /* No user-specified extras or odds in our favor. Let's use an
                      auto-detected one. */

                   u32 use_extra = UR(a_extras_cnt);
                   u32 extra_len = a_extras[use_extra].len;
                   u32 insert_at;

                   if (extra_len > temp_len) break;

                   insert_at = UR(temp_len - extra_len + 1);
                   memcpy(out_buf + insert_at, a_extras[use_extra].data, extra_len);

                 } else {

                   /* No auto extras or odds in our favor. Use the dictionary. */

                   u32 use_extra = UR(extras_cnt);
                   u32 extra_len = extras[use_extra].len;
                   u32 insert_at;

                   if (extra_len > temp_len) break;

                   insert_at = UR(temp_len - extra_len + 1);
                   memcpy(out_buf + insert_at, extras[use_extra].data, extra_len);

                 }

                 break;

               }

      case 16: {
                 if (extras_cnt + a_extras_cnt == 0) break;

                 u32 use_extra, extra_len, insert_at = UR(temp_len + 1);
                 u8* new_buf;

                 /* Insert an extra. Do the same dice-rolling stuff as for the
                    previous case. */

                 if (!extras_cnt || (a_extras_cnt && UR(2))) {

                   use_extra = UR(a_extras_cnt);
                   extra_len = a_extras[use_extra].len;

                   if (temp_len + extra_len >= MAX_FILE) break;

                   new_buf = ck_alloc_nozero(temp_len + extra_len);

                   /* Head */
                   memcpy(new_buf, out_buf, insert_at);

                   /* Inserted part */
                   memcpy(new_buf + insert_at, a_extras[use_extra].data, extra_len);

                 } else {

                   use_extra = UR(extras_cnt);
                   extra_len = extras[use_extra].len;

                   if (temp_len + extra_len >= MAX_FILE) break;

                   new_buf = ck_alloc_nozero(temp_len + extra_len);

                   /* Head */
                   memcpy(new_buf, out_buf, insert_at);

                   /* Inserted part */
                   memcpy(new_buf + insert_at, extras[use_extra].data, extra_len);

                 }

                 /* Tail */
                 memcpy(new_buf + insert_at + extra_len, out_buf + insert_at,
                     temp_len - insert_at);

                 ck_free(out_buf);
                 out_buf   = new_buf;
                 temp_len += extra_len;

                 break;

               }
               /* Values 17 to 20 can be selected only if region-level mutations are enabled */

               /* Replace the current region with a random region from a random seed */
      case 17: {
                 u32 src_region_len = 0;
                 u8* new_buf = choose_source_region(&src_region_len);
                 if (new_buf == NULL) {
                   break;
                 }

                 //replace the current region
                 ck_free(out_buf);
                 out_buf = new_buf;
                 temp_len = src_region_len;
                 break;
               }

               /* Insert a random region from a random seed to the beginning of the current region */
      case 18: {
                 u32 src_region_len = 0;
                 u8* src_region = choose_source_region(&src_region_len);
                 if (src_region == NULL) break;

                 if (temp_len + src_region_len >= MAX_FILE) {
                   ck_free(src_region);
                   break;
                 }

                 u8* new_buf = ck_alloc_nozero(temp_len + src_region_len);

                 memcpy(new_buf, src_region, src_region_len);

                 memcpy(&new_buf[src_region_len], out_buf, temp_len);

                 ck_free(out_buf);
                 ck_free(src_region);
                 out_buf = new_buf;
                 temp_len += src_region_len;
                 break;
               }

               /* Insert a random region from a random seed to the end of the current region */
      case 19: {
                 u32 src_region_len = 0;
                 u8* src_region = choose_source_region(&src_region_len);
                 if (src_region == NULL) break;

                 if (temp_len + src_region_len >= MAX_FILE) {
                   ck_free(src_region);
                   break;
                 }

                 u8* new_buf = ck_alloc_nozero(temp_len + src_region_len);

                 memcpy(new_buf, out_buf, temp_len);

                 memcpy(&new_buf[temp_len], src_region, src_region_len);

                 ck_free(out_buf);
                 ck_free(src_region);
                 out_buf = new_buf;
                 temp_len += src_region_len;
                 break;
               }

               /* Duplicate the current region */
      case 20: {
                 if (temp_len * 2 >= MAX_FILE) break;

                 u8* new_buf = ck_alloc_nozero(temp_len * 2);

                 memcpy(new_buf, out_buf, temp_len);

                 memcpy(&new_buf[temp_len], out_buf, temp_len);

                 ck_free(out_buf);
                 out_buf = new_buf;
                 temp_len += temp_len;
                 break;
               }

    }

  }

  if (common_fuzz_stuff(argv, out_buf, temp_len))
    goto abandon_entry;

  /* out_buf might have been mangled a bit, so let's restore it to its
     original size and shape. */

  if (temp_len < len) out_buf = ck_realloc(out_buf, len);
  temp_len = len;
  memcpy(out_buf, in_buf, len);

  /* If we're finding new stuff, let's run for a bit longer, limits
     permitting. */

  if (queued_paths != havoc_queued) {

    if (perf_score <= HAVOC_MAX_MULT * 100) {
      stage_max  *= 2;
      perf_score *= 2;
    }

    havoc_queued = queued_paths;

  }

}

new_hit_cnt = queued_paths + unique_crashes;

if (!splice_cycle) {
  stage_finds[STAGE_HAVOC]  += new_hit_cnt - orig_hit_cnt;
  stage_cycles[STAGE_HAVOC] += stage_max;
} else {
  stage_finds[STAGE_SPLICE]  += new_hit_cnt - orig_hit_cnt;
  stage_cycles[STAGE_SPLICE] += stage_max;
}

#ifndef IGNORE_FINDS

/************
 * SPLICING *
 ************/

/* This is a last-resort strategy triggered by a full round with no findings.
   It takes the current input file, randomly selects another input, and
   splices them together at some offset, then relies on the havoc
   code to mutate that blob. */

retry_splicing:

if (use_splicing && splice_cycle++ < SPLICE_CYCLES &&
    queued_paths > 1 && M2_len > 1) {

  struct queue_entry* target;
  u32 tid, split_at;
  u8* new_buf;
  s32 f_diff, l_diff;

  /* First of all, if we've modified in_buf for havoc, let's clean that
     up... */

  if (in_buf != orig_in) {
    ck_free(in_buf);
    in_buf = orig_in;
    len = M2_len;
  }

  /* Pick a random queue entry and seek to it. Don't splice with yourself. */

  do {
    tid = UR(queued_paths);
  } while (tid == current_entry);

  splicing_with = tid;
  target = queue;

  while (tid >= 100) {
    target = target->next_100; tid -= 100;
  }
  while (tid--) {
    target = target->next;
  }

  /* Make sure that the target has a reasonable length. */

  while (target && (target->len < 2 || target == queue_cur)) {
    target = target->next;
    splicing_with++;
  }

  if (!target) {
    goto retry_splicing;
  }

  /* Read the testcase into a new buffer. */

  fd = open(target->fname, O_RDONLY);

  if (fd < 0) PFATAL("Unable to open '%s'", target->fname);

  new_buf = ck_alloc_nozero(target->len);

  ck_read(fd, new_buf, target->len, target->fname);

  close(fd);

  /* Find a suitable splicing location, somewhere between the first and
     the last differing byte. Bail out if the difference is just a single
     byte or so. */

  locate_diffs(in_buf, new_buf, MIN(len, target->len), &f_diff, &l_diff);

  if (f_diff < 0 || l_diff < 2 || f_diff == l_diff) {
    ck_free(new_buf);
    goto retry_splicing;
  }

  /* Split somewhere between the first and last differing byte. */

  split_at = f_diff + UR(l_diff - f_diff);

  /* Do the thing. */

  len = target->len;
  memcpy(new_buf, in_buf, split_at);
  in_buf = new_buf;

  ck_free(out_buf);
  out_buf = ck_alloc_nozero(len);
  memcpy(out_buf, in_buf, len);

  goto havoc_stage;

}

#endif /* !IGNORE_FINDS */

ret_val = 0;

abandon_entry:

splicing_with = -1;

/* Update pending_not_fuzzed count if we made it through the calibration
   cycle and have not seen this entry before. */

if (!stop_soon && !queue_cur->cal_failed && !queue_cur->was_fuzzed) {
  queue_cur->was_fuzzed = 1;
  was_fuzzed_map[get_state_index(target_state_id)][queue_cur->index] = 1;
  pending_not_fuzzed--;
  if (queue_cur->favored) pending_favored--;
}

//munmap(orig_in, queue_cur->len);
ck_free(orig_in);

if (in_buf != orig_in) ck_free(in_buf);
ck_free(out_buf);
ck_free(eff_map);

delete_kl_messages(kl_messages);

return ret_val;

#undef FLIP_BIT
}


/* Handle stop signal (Ctrl-C, etc). */

static void handle_stop_sig(int sig) {
  stop_soon = 1;

  if (child_pid > 0) {
    kill(child_pid, SIGKILL);
  }
  if (forksrv_pid > 0) {
    kill(forksrv_pid, SIGKILL);
  }
}


/* Handle skip request (SIGUSR1). */

static void handle_skipreq(int sig) {
  skip_requested = 1;
}

/* Handle timeout (SIGALRM). */

static void handle_timeout(int sig) {
  if (child_pid > 0) {

    child_timed_out = 1;
    kill(child_pid, SIGKILL);

  } else if (child_pid == -1 && forksrv_pid > 0) {

    child_timed_out = 1;
    kill(forksrv_pid, SIGKILL);

  }
}

/* Check if we're on TTY. */
static void check_if_tty(void) {
  not_on_tty = 1;
}


/* Prepare output directories and fds. */

void setup_dirs_fds(void) {
  u8* tmp;
  s32 fd;

  ACTF("Setting up output directories...");

  if (mkdir(out_dir, 0700)) {

    if (errno != EEXIST) {
      PFATAL("Unable to create '%s'", out_dir);
    }
  } else {

    if (in_place_resume)
      FATAL("Resume attempted but old output directory not found");

    out_dir_fd = open(out_dir, O_RDONLY);

#ifndef __sun

    if (out_dir_fd < 0 || flock(out_dir_fd, LOCK_EX | LOCK_NB))
      PFATAL("Unable to flock() output directory.");

#endif /* !__sun */

  }

  /* Queue directory for any starting & discovered paths. */

  tmp = alloc_printf("%s/queue", out_dir);
  if (mkdir(tmp, 0700)) PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* Top-level directory for queue metadata used for session
     resume and related tasks. */

  tmp = alloc_printf("%s/queue/.state/", out_dir);
  if (mkdir(tmp, 0700)) PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* Directory for flagging queue entries that went through
     deterministic fuzzing in the past. */

  tmp = alloc_printf("%s/queue/.state/deterministic_done/", out_dir);
  if (mkdir(tmp, 0700)) PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* Directory with the auto-selected dictionary entries. */

  tmp = alloc_printf("%s/queue/.state/auto_extras/", out_dir);
  if (mkdir(tmp, 0700)) PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* The set of paths currently deemed redundant. */

  tmp = alloc_printf("%s/queue/.state/redundant_edges/", out_dir);
  if (mkdir(tmp, 0700)) PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* The set of paths showing variable behavior. */

  tmp = alloc_printf("%s/queue/.state/variable_behavior/", out_dir);
  if (mkdir(tmp, 0700)) PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);


  /* All recorded crashes. */

  tmp = alloc_printf("%s/replayable-crashes", out_dir);
  if (mkdir(tmp, 0700)) PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* All recorded hangs. */

  tmp = alloc_printf("%s/replayable-hangs", out_dir);
  if (mkdir(tmp, 0700)) PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* All files keeping extracted regions -- for debugging purpose. */

  tmp = alloc_printf("%s/regions", out_dir);
  if (mkdir(tmp, 0700)) PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* All recorded new paths exercising the implemented state machine. */

  tmp = alloc_printf("%s/replayable-new-ipsm-paths", out_dir);
  if (mkdir(tmp, 0700)) PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* All recorded paths in structure files. */

  tmp = alloc_printf("%s/replayable-queue", out_dir);
  if (mkdir(tmp, 0700)) PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  /* Generally useful file descriptors. */

  dev_null_fd = open("/dev/null", O_RDWR);
  if (dev_null_fd < 0) PFATAL("Unable to open /dev/null");

  dev_urandom_fd = open("/dev/urandom", O_RDONLY);
  if (dev_urandom_fd < 0) PFATAL("Unable to open /dev/urandom");

  /* Gnuplot output file. */

  tmp = alloc_printf("%s/plot_data", out_dir);
  fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
  if (fd < 0) PFATAL("Unable to create '%s'", tmp);
  ck_free(tmp);

  plot_file = fdopen(fd, "w");
  if (!plot_file) PFATAL("fdopen() failed");

  fprintf(plot_file, "# unix_time, cycles_done, cur_path, paths_total, "
      "pending_total, pending_favs, map_size, unique_crashes, "
      "unique_hangs, max_depth, execs_per_sec\n");
  /* ignore errors */
}


/* Setup the output file for fuzzed data, if not using -f. */

void setup_stdio_file(void) {
  u8* fn = alloc_printf("%s/.cur_input", out_dir);

  unlink(fn); /* Ignore errors */

  out_fd = open(fn, O_RDWR | O_CREAT | O_EXCL, 0600);

  if (out_fd < 0) PFATAL("Unable to create '%s'", fn);

  ck_free(fn);
}


/* Set up signal handlers. More complicated that needs to be, because libc on
   Solaris doesn't resume interrupted reads(), sets SA_RESETHAND when you call
   siginterrupt(), and does other unnecessary things. */
void setup_signal_handlers(void) {
  struct sigaction sa;

  sa.sa_handler   = NULL;
  sa.sa_flags     = SA_RESTART;
  sa.sa_sigaction = NULL;

  sigemptyset(&sa.sa_mask);

  /* Various ways of saying "stop". */

  sa.sa_handler = handle_stop_sig;
  sigaction(SIGHUP, &sa, NULL);
  sigaction(SIGINT, &sa, NULL);
  sigaction(SIGTERM, &sa, NULL);

  /* Exec timeout notifications. */

  sa.sa_handler = handle_timeout;
  sigaction(SIGALRM, &sa, NULL);

  /* Window resize */

  sigaction(SIGWINCH, &sa, NULL);

  /* SIGUSR1: skip entry */

  sa.sa_handler = handle_skipreq;
  sigaction(SIGUSR1, &sa, NULL);

  /* Things we don't care about. */

  sa.sa_handler = SIG_IGN;
  sigaction(SIGTSTP, &sa, NULL);
  sigaction(SIGPIPE, &sa, NULL);
}

#ifndef AFL_LIB

void get_args() {}
void init();
void fuzz_loop();
void cleanup();

/* Main entry point */

int main() {

  init();

  while (1) {
    // 1. build queue_cur with master's arguments

    // 2. fuzz
    fuzz_one(use_argv);
    if (stop_soon) {
      break;
    }
  }

  /* If we stopped programmatically, we kill the forkserver and the current runner.
     If we stopped manually, this is done by the signal handler. */
  if (stop_soon == 2) {
    if (child_pid > 0) {
      kill(child_pid, SIGKILL);
    }
    if (forksrv_pid > 0) {
      kill(forksrv_pid, SIGKILL);
    }
  }

  /* Now that we've killed the forkserver, we wait for it to be able to get rusage stats. */
  if (waitpid(forksrv_pid, NULL, 0) <= 0) {
    WARNF("error waitpid\n");
  }

  write_bitmap();
  save_auto();

  cleanup();
}

void init() {
  u8  *extras_dir = 0;

  struct timeval tv;
  struct timezone tz;

  SAYF(cCYA "afl-fuzz " cBRI VERSION cRST " by <lcamtuf@google.com>\n");

  doc_path = access(DOC_PATH, F_OK) ? "docs" : DOC_PATH;

  gettimeofday(&tv, &tz);
  srandom(tv.tv_sec ^ tv.tv_usec ^ getpid());

  get_args();

  //AFLNet - Check for required arguments
  if (!use_net) {
    FATAL("Please specify network information of the server under test (e.g., tcp://127.0.0.1/8554)");
  }

  if (!protocol_selected) {
    FATAL("Please specify the protocol to be tested using the -P option");
  }

  setup_signal_handlers();
  check_asan_opts();

  if (!strcmp(in_dir, out_dir)) {
    FATAL("Input and output directories can't be the same");
  }

  if (getenv("AFL_NO_FORKSRV"))    no_forkserver    = 1;
  if (getenv("AFL_NO_CPU_RED"))    no_cpu_meter_red = 1;
  if (getenv("AFL_NO_ARITH"))      no_arith         = 1;
  if (getenv("AFL_SHUFFLE_QUEUE")) shuffle_queue    = 1;
  if (getenv("AFL_FAST_CAL"))      fast_cal         = 1;

  if (getenv("AFL_HANG_TMOUT")) {
    hang_tmout = atoi(getenv("AFL_HANG_TMOUT"));
    if (!hang_tmout) FATAL("Invalid value of AFL_HANG_TMOUT");
  }

  if (dumb_mode == 2 && no_forkserver)
    FATAL("AFL_DUMB_FORKSRV and AFL_NO_FORKSRV are mutually exclusive");

  if (getenv("AFL_PRELOAD")) {
    setenv("LD_PRELOAD", getenv("AFL_PRELOAD"), 1);
    setenv("DYLD_INSERT_LIBRARIES", getenv("AFL_PRELOAD"), 1);
  }

  if (getenv("AFL_LD_PRELOAD")) {
    FATAL("Use AFL_PRELOAD instead of AFL_LD_PRELOAD");
  }

  check_if_tty();

  check_crash_handling();
  check_cpu_governor();

  setup_shm();
  init_count_class16();

  setup_dirs_fds();
  load_auto();

  pivot_inputs();

  if (extras_dir) {
    load_extras(extras_dir);
  }

  if (!timeout_given) {
    find_timeout();
  }

  if (!out_file) {
    setup_stdio_file();
  }

  start_time = get_cur_time();

  find_start_position();

  save_auto();

  if (stop_soon) {
    cleanup();
  }

  /* Woop woop woop */

  if (!not_on_tty) {
    sleep(4);
    start_time += 4000;
    if (stop_soon) {
      cleanup();
    }
  }

  if (state_ids_count == 0) {
    PFATAL("No server states have been detected. Server responses are likely empty!");
  }
}

void cleanup() {
  SAYF(CURSOR_SHOW cLRD "\n\n+++ Testing aborted %s +++\n" cRST,
      stop_soon == 2 ? "programmatically" : "by user");

  /* Running for more than 30 minutes but still doing first cycle? */

  if (queue_cycle == 1 && get_cur_time() - start_time > 30 * 60 * 1000) {

    SAYF("\n" cYEL "[!] " cRST
        "Stopped during the first cycle, results may be incomplete.\n"
        "    (For info on resuming, see %s/README.)\n", doc_path);

  }

  fclose(plot_file);
  destroy_queue();
  destroy_extras();
  ck_free(target_path);


  alloc_report();

  OKF("We're done here. Have a nice day!\n");

  exit(0);
}

#endif /* !AFL_LIB */
