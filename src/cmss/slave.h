#pragma once

#include "message.h"
#include "msg_queue.h"
#include "shared_data.h"
#include "seed_info.h"

//=================== slave utils ====================

ipc_status_t slave_try_fetch(ring_buffer_t* ring_buf, mss_message_t* msg);
ipc_status_t slave_send(msg_queue_t* msg_que, const mss_message_t *msg, int len);

// bool slave_update_cvg_map(cvg_map_t* cvg_map, const uint8_t* trace_bits);
bool slave_update_cvg_map(cvg_map_t* cvg_map, const uint8_t* virgin_map);
uint8_t slave_claim_cvg_map(cvg_map_t *cvg_map, const uint8_t *trace_bits);

int get_sid(shared_data_t* shada);

ring_buffer_t* get_local_ring_buf(int sid, shared_data_t* shada);
