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
void setup_ipsm()
{
  ipsm = agopen("g", Agdirected, 0);

  agattr(ipsm, AGNODE, "color", "black"); //Default node colr is black
  agattr(ipsm, AGEDGE, "color", "black"); //Default edge color is black

  khs_ipsm_paths = kh_init(hs32);

  khms_states = kh_init(hms);
}

/* Free memory allocated to state-machine variables */
void destroy_ipsm()
{
  agclose(ipsm);

  kh_destroy(hs32, khs_ipsm_paths);

  state_info_t *state;
  kh_foreach_value(khms_states, state, {ck_free(state->seeds); ck_free(state);});
  kh_destroy(hms, khms_states);

  ck_free(state_ids);
}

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
  for (i = 0; i < fuzzed_map_states + new_states; i++) {
    was_fuzzed_map[i] = (char *)ck_realloc(was_fuzzed_map[i], (fuzzed_map_qentries + new_qentries) * sizeof(char));
  }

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
  if (active_task_mode) {
    if (!active_donors || !active_donors->region_count) return NULL;
    u32 idx = UR(active_donors->region_count);
    u32 len = active_donors->region_len[idx];
    if (!len || !active_donors->region_data[idx]) return NULL;
    out = (u8 *)ck_memdup(active_donors->region_data[idx], len);
    *out_len = len;
    return out;
  }
  if (!queue || !queued_paths) return NULL;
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

/* Local per-round accumulator for state_fuzzs piggybacking in centralized mode. */
static cmss_state_fuzz_delta_t local_state_fuzzs[CMSS_MAX_PIGGYBACK_STATES];
static u32 local_state_fuzzs_count = 0;
u8 last_exec_has_new_state = 0;

void cmss_reset_local_state_fuzzs(void) {
  local_state_fuzzs_count = 0;
}

void cmss_export_local_state_fuzzs(cmss_get_seed_req_t *req) {
  if (!req) return;
  u32 n = local_state_fuzzs_count;
  if (n > CMSS_MAX_PIGGYBACK_STATES) n = CMSS_MAX_PIGGYBACK_STATES;
  req->state_delta_count = n;
  if (n) {
    memcpy(req->state_deltas, local_state_fuzzs, n * sizeof(cmss_state_fuzz_delta_t));
  }
  local_state_fuzzs_count = 0;
}

static void record_local_state_fuzz(u32 state_id) {
  for (u32 i = 0; i < local_state_fuzzs_count; ++i) {
    if (local_state_fuzzs[i].state_id == state_id) {
      if (local_state_fuzzs[i].fuzzs_delta < UINT32_MAX) {
        local_state_fuzzs[i].fuzzs_delta++;
      }
      return;
    }
  }
  if (local_state_fuzzs_count < CMSS_MAX_PIGGYBACK_STATES) {
    local_state_fuzzs[local_state_fuzzs_count].state_id = state_id;
    local_state_fuzzs[local_state_fuzzs_count].fuzzs_delta = 1;
    local_state_fuzzs_count++;
  }
}

/* Update #fuzzs visiting a specific state */
void update_fuzzs() {
  last_exec_has_new_state = 0;
  if (!response_buf || !response_buf_size) return;
  unsigned int state_count = 0, i, discard;
  unsigned int *state_sequence = (*extract_response_codes)(response_buf, response_buf_size, &state_count);

  if (active_task_mode && client.shada && client.shada->payload_slot_size > 0 &&
      cmss_state_map_budget_available(client.shada)) {
    last_exec_has_new_state = cmss_state_map_has_new(client.shada, state_sequence, state_count) ? 1 : 0;
  }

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
      if (active_task_mode) {
        record_local_state_fuzz(state_id);
      } else {
        k = kh_get(hms, khms_states, state_id);
        if (k != kh_end(khms_states)) {
          kh_val(khms_states, k)->fuzzs++;
        }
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

/* Calculate state scores and select the next state */
u32 update_scores_and_select_next_state(u8 mode) {
  u32 result = 0, i;

  if (state_ids_count == 0) return 0;

  u32 *state_scores = NULL;
  state_scores = (u32 *)ck_alloc(state_ids_count * sizeof(u32));
  if (!state_scores) PFATAL("Cannot allocate memory for state_scores");

  khint_t k;
  state_info_t *state;
  //Update the states' score
  for(i = 0; i < state_ids_count; i++) {
    u32 state_id = state_ids[i];

    k = kh_get(hms, khms_states, state_id);
    if (k != kh_end(khms_states)) {
      state = kh_val(khms_states, k);
      switch(mode) {
        case FAVOR:
          state->score = ceil(1000 * pow(2, -log10(log10(state->fuzzs + 1) * state->selected_times + 1)) * pow(2, log(state->paths_discovered + 1)));
          break;
        //other cases are reserved
      }

      if (i == 0) {
        state_scores[i] = state->score;
      } else {
        state_scores[i] = state_scores[i-1] + state->score;
      }
    }
  }

  u32 randV = UR(state_scores[state_ids_count - 1]);
  u32 idx = index_search(state_scores, state_ids_count, randV);
  result = state_ids[idx];

  if (state_scores) ck_free(state_scores);
  return result;
}

/* Select a target state at which we do state-aware fuzzing */
unsigned int choose_target_state(u8 mode) {
  u32 result = 0;

  switch (mode) {
    case RANDOM_SELECTION: //Random state selection
      selected_state_index = UR(state_ids_count);
      result = state_ids[selected_state_index];
      break;
    case ROUND_ROBIN: //Round-robin state selection
      result = state_ids[selected_state_index];
      selected_state_index++;
      if (selected_state_index == state_ids_count) selected_state_index = 0;
      break;
    case FAVOR:
      /* Do ROUND_ROBIN for a few cycles to get enough statistical information*/
      if (state_cycles < 5) {
        result = state_ids[selected_state_index];
        selected_state_index++;
        if (selected_state_index == state_ids_count) {
          selected_state_index = 0;
          state_cycles++;
        }
        break;
      }

      result = update_scores_and_select_next_state(FAVOR);
      break;
    default:
      break;
  }

  return result;
}

/* Select a seed to exercise the target state */
struct queue_entry *choose_seed(u32 target_state_id, u8 mode)
{
  khint_t k;
  state_info_t *state;
  struct queue_entry *result = NULL;

  k = kh_get(hms, khms_states, target_state_id);
  if (k != kh_end(khms_states)) {
    state = kh_val(khms_states, k);

    if (state->seeds_count == 0) return NULL;

    switch (mode) {
      case RANDOM_SELECTION: //Random seed selection
        state->selected_seed_index = UR(state->seeds_count);
        result = state->seeds[state->selected_seed_index];
        break;
      case ROUND_ROBIN: //Round-robin seed selection
        result = state->seeds[state->selected_seed_index];
        state->selected_seed_index++;
        if (state->selected_seed_index == state->seeds_count) state->selected_seed_index = 0;
        break;
      case FAVOR:
        if (state->seeds_count > 10) {
          //Do seed selection similar to AFL + take into account state-aware information
          //e.g., was_fuzzed information becomes state-aware
          u32 passed_cycles = 0;
          while (passed_cycles < 5) {
            result = state->seeds[state->selected_seed_index];
            if (state->selected_seed_index + 1 == state->seeds_count) {
              state->selected_seed_index = 0;
              passed_cycles++;
            } else {
              state->selected_seed_index++;
            }

            //Skip this seed with high probability if it is neither an initial seed nor a seed generated while the
            //current target_state_id was targeted
            if (result->generating_state_id != target_state_id && !result->is_initial_seed && UR(100) < 90) {
              continue;
            }

            u32 target_state_index = get_state_index(target_state_id);
            if (pending_favored) {
              /* If we have any favored, non-fuzzed new arrivals in the queue,
                 possibly skip to them at the expense of already-fuzzed or non-favored
                 cases. */
              if (((was_fuzzed_map[target_state_index][result->index] == 1) || !result->favored) && UR(100) < SKIP_TO_NEW_PROB) continue;

              /* Otherwise, this seed is selected */
              break;
            } else if (!result->favored && queued_paths > 10) {
              /* Otherwise, still possibly skip non-favored cases, albeit less often.
                 The odds of skipping stuff are higher for already-fuzzed inputs and
                 lower for never-fuzzed entries. */
              if (queue_cycle > 1 && (was_fuzzed_map[target_state_index][result->index] == 0)) {
                if (UR(100) < SKIP_NFAV_NEW_PROB) continue;
              } else {
                if (UR(100) < SKIP_NFAV_OLD_PROB) continue;
              }

              /* Otherwise, this seed is selected */
              break;
            }
          }
        } else {
          //Do Round-robin if seeds_count of the selected state is small
          result = state->seeds[state->selected_seed_index];
          state->selected_seed_index++;
          if (state->selected_seed_index == state->seeds_count) state->selected_seed_index = 0;
        }
        break;
      default:
        break;
    }
  } else {
    PFATAL("AFLNet - the states hashtable has no entries for state %d", target_state_id);
  }

  return result;
}

/* Update state-aware variables */
void update_state_aware_variables(struct queue_entry *q, u8 dry_run)
{
  khint_t k;
  int discard, i;
  state_info_t *state;
  unsigned int state_count;

  if (!response_buf_size || !response_bytes) {
    return;
  }

  unsigned int *state_sequence = (*extract_response_codes)(response_buf, response_buf_size, &state_count);

  q->unique_state_count = get_unique_state_count(state_sequence, state_count);

  if (is_state_sequence_interesting(state_sequence, state_count)) {
    bool centralized = (client.shada && client.shada->payload_slot_size > 0);
    if (!centralized) {
      //Save the current kl_messages to a file which can be used to replay the newly discovered paths on the ipsm
      u8 *temp_str = state_sequence_to_string(state_sequence, state_count);
      u8 *fname = alloc_printf("%s/replayable-new-ipsm-paths/id:%s:%s", out_dir, temp_str, dry_run ? basename(q->fname) : "new");
      save_kl_messages_to_file(kl_messages, fname, 1, messages_sent);
      ck_free(temp_str);
      ck_free(fname);
    }

    //Update the IPSM graph
    if (state_count > 1) {
      unsigned int prevStateID = state_sequence[0];

      for(i=1; i < state_count; i++) {
        unsigned int curStateID = state_sequence[i];
        char fromState[STATE_STR_LEN], toState[STATE_STR_LEN];
        snprintf(fromState, STATE_STR_LEN, "%d", prevStateID);
        snprintf(toState, STATE_STR_LEN, "%d", curStateID);

        //Check if the prevStateID and curStateID have been added to the state machine as vertices
        //Check also if the edge prevStateID->curStateID has been added
        Agnode_t *from, *to;
		    Agedge_t *edge;
		    from = agnode(ipsm, fromState, FALSE);
		    if (!from) {
          //Add a node to the graph
          from = agnode(ipsm, fromState, TRUE);
          if (dry_run) {
            agset(from,"color","blue");
          }
          else {
            agset(from,"color","red");
          }

          //Insert this newly discovered state into the states hashtable
          state_info_t *newState_From = (state_info_t *) ck_alloc (sizeof(state_info_t));
          newState_From->id = prevStateID;
          newState_From->is_covered = 1;
          newState_From->paths = 0;
          newState_From->paths_discovered = 0;
          newState_From->selected_times = 0;
          newState_From->fuzzs = 0;
          newState_From->score = 1;
          newState_From->selected_seed_index = 0;
          newState_From->seeds = NULL;
          newState_From->seeds_count = 0;

          k = kh_put(hms, khms_states, prevStateID, &discard);
          kh_value(khms_states, k) = newState_From;

          //Insert this into the state_ids array too
          state_ids = (u32 *) ck_realloc(state_ids, (state_ids_count + 1) * sizeof(u32));
          state_ids[state_ids_count++] = prevStateID;

          if (prevStateID != 0) {
            expand_was_fuzzed_map(1, 0);
          }
        }

		    to = agnode(ipsm, toState, FALSE);
		    if (!to) {
          //Add a node to the graph
          to = agnode(ipsm, toState, TRUE);
          if (dry_run) agset(to,"color","blue");
          else agset(to,"color","red");

          //Insert this newly discovered state into the states hashtable
          state_info_t *newState_To = (state_info_t *) ck_alloc (sizeof(state_info_t));
          newState_To->id = curStateID;
          newState_To->is_covered = 1;
          newState_To->paths = 0;
          newState_To->paths_discovered = 0;
          newState_To->selected_times = 0;
          newState_To->fuzzs = 0;
          newState_To->score = 1;
          newState_To->selected_seed_index = 0;
          newState_To->seeds = NULL;
          newState_To->seeds_count = 0;

          k = kh_put(hms, khms_states, curStateID, &discard);
          kh_value(khms_states, k) = newState_To;

          //Insert this into the state_ids array too
          state_ids = (u32 *) ck_realloc(state_ids, (state_ids_count + 1) * sizeof(u32));
          state_ids[state_ids_count++] = curStateID;

          if (curStateID != 0) {
            expand_was_fuzzed_map(1, 0);
          }
        }

        //Check if an edge from->to exists
		    edge = agedge(ipsm, from, to, NULL, FALSE);
		    if (!edge) {
          //Add an edge to the graph
			    edge = agedge(ipsm, from, to, "new_edge", TRUE);
          if (dry_run) agset(edge, "color", "blue");
          else agset(edge, "color", "red");
		    }

        //Update prevStateID
        prevStateID = curStateID;
      }
    }

    //Update the dot file (legacy non-centralized mode only; centralized mode writes master/ipsm.dot)
    if (!centralized) {
      s32 fd;
      u8* tmp;
      tmp = alloc_printf("%s/ipsm.dot", out_dir);
      fd = open(tmp, O_WRONLY | O_CREAT, 0600);
      if (fd < 0) {
        PFATAL("Unable to create %s", tmp);
      } else {
        ipsm_dot_file = fdopen(fd, "w");
        agwrite(ipsm, ipsm_dot_file);
        close(fileno(ipsm_dot_file));
        ck_free(tmp);
      }
    }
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

        if (reachable_state_id != 0) {
          expand_was_fuzzed_map(1, 0);
        }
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
  if (state_sequence) ck_free(state_sequence);
}

/* Send (mutated) messages in order to the server under test */
