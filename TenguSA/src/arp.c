#include <stdio.h>
#include "beacon.h"

void go(char* args, int len) {
    (void)args;
    (void)len;

    FILE* f = fopen("/proc/net/arp", "r");
    if (!f) {
        BeaconPrintf(CALLBACK_ERROR, "cannot open /proc/net/arp\n");
        return;
    }
    char line[256];
    while (fgets(line, sizeof(line), f))
        BeaconPrintf(CALLBACK_OUTPUT, "%s", line);
    fclose(f);
}