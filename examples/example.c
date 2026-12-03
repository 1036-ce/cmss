#include "worker.h"
#include <stdbool.h>
#include <stdlib.h>

static bool should_stop = false;

void init();
void cleanup();

void get_cmd();
void cmd_route();
void send_back();

int main(int argc, char **argv) {
	init();

	while (true) {
		if (should_stop) {
			break;
		}

		// 1. get some cmd from master, if no cmd then sleep 100ms
		get_cmd();

		// 2. route to specific cmd handle
		cmd_route();

		// 3. send back execution information
		send_back();
	}
	cleanup();
	exit(0);
}
