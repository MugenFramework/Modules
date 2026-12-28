#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include "beacon.h"

void go(char* args, int len) {
    (void)args;
    (void)len;

    static const char* state_names[] = {
        "UNKNOWN", "ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1",
        "FIN_WAIT2", "TIME_WAIT", "CLOSE", "CLOSE_WAIT", "LAST_ACK",
        "LISTEN", "CLOSING", "NEW_SYN_RECV"
    };

    BeaconPrintf(CALLBACK_OUTPUT,
        "Proto  Local Address           Foreign Address         State\n");

    const char* files[] = { "/proc/net/tcp", "/proc/net/tcp6", NULL };
    for (int fi = 0; files[fi]; fi++) {
        FILE* f = fopen(files[fi], "r");
        if (!f)
            continue;
        char line[512];
        fgets(line, sizeof(line), f);
        while (fgets(line, sizeof(line), f)) {
            unsigned slot, state, inode;
            unsigned long local_addr, rem_addr;
            unsigned local_port, rem_port;
            if (sscanf(line, " %u: %lX:%X %lX:%X %X %*s %*s %*s %*s %*s %u",
                       &slot, &local_addr, &local_port,
                       &rem_addr, &rem_port, &state, &inode) < 6)
                continue;

            char laddr[48], raddr[48];
            if (fi == 0) {
                struct in_addr la = { .s_addr = (uint32_t)local_addr };
                struct in_addr ra = { .s_addr = (uint32_t)rem_addr };
                snprintf(laddr, sizeof(laddr), "%s:%u", inet_ntoa(la), local_port);
                snprintf(raddr, sizeof(raddr), "%s:%u", inet_ntoa(ra), rem_port);
            } else {
                snprintf(laddr, sizeof(laddr), "[ipv6]:%u", local_port);
                snprintf(raddr, sizeof(raddr), "[ipv6]:%u", rem_port);
            }
            const char* sname = (state < 13) ? state_names[state] : "UNKNOWN";
            BeaconPrintf(CALLBACK_OUTPUT, "%-6s %-23s %-23s %s\n",
                         (fi == 0) ? "tcp" : "tcp6", laddr, raddr, sname);
        }
        fclose(f);
    }
}