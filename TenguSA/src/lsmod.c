/*
 * lsmod - list loaded kernel modules from /proc/modules
 *
 * Each line in /proc/modules:
 *   name  size  refcount  deps  state  offset
 */
#include <stdio.h>
#include <string.h>
#include "beacon.h"

void go(char* args, int len) {
    FILE* f = fopen("/proc/modules", "r");
    if (!f) {
        BeaconPrintf(CALLBACK_ERROR, "failed to open /proc/modules\n");
        return;
    }

    char line[512];
    int  count = 0;

    BeaconPrintf(CALLBACK_OUTPUT, "%-32s  %10s  %s\n", "MODULE", "SIZE", "STATE");

    while (fgets(line, sizeof(line), f)) {
        char name[64]  = {0};
        char state[32] = {0};
        long sz        = 0;
        int  refcnt    = 0;

        if (sscanf(line, "%63s %ld %d %*s %31s", name, &sz, &refcnt, state) < 3)
            continue;

        BeaconPrintf(CALLBACK_OUTPUT, "%-32s  %10ld  %s\n", name, sz, state);
        count++;
    }

    fclose(f);
    BeaconPrintf(CALLBACK_OUTPUT, "\n%d module(s) loaded.\n", count);
}
