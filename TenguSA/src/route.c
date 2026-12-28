#include <stdio.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include "beacon.h"

void go(char* args, int len) {
    (void)args;
    (void)len;

    FILE* f = fopen("/proc/net/route", "r");
    if (!f) {
        BeaconPrintf(CALLBACK_ERROR, "cannot open /proc/net/route\n");
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT,
        "%-10s %-16s %-16s %-10s %-8s\n",
        "Iface", "Destination", "Gateway", "Flags", "Metric");

    char iface[16];
    unsigned dest, gw, flags, mask;
    int metric, refcnt, use, window, irtt;
    char line[256];
    fgets(line, sizeof(line), f);
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%s %X %X %X %d %d %d %X %d %d %d",
                   iface, &dest, &gw, &flags, &refcnt, &use,
                   &metric, &mask, &window, &irtt, &irtt) < 8)
            continue;
        struct in_addr da = { .s_addr = dest };
        struct in_addr ga = { .s_addr = gw };
        BeaconPrintf(CALLBACK_OUTPUT, "%-10s %-16s %-16s 0x%-8X %-8d\n",
                     iface, inet_ntoa(da), inet_ntoa(ga), flags, metric);
    }
    fclose(f);
}