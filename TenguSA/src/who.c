/*
 * who - list logged-in users from /var/run/utmp
 *
 * Uses raw file reading with known struct utmp offsets for Linux x86_64:
 *   total size  : 384 bytes
 *   ut_type     : offset 0  (short, 2 bytes) - 7 = USER_PROCESS
 *   ut_pid      : offset 4  (int,   4 bytes)
 *   ut_line[32] : offset 8  (tty name)
 *   ut_user[32] : offset 44 (username)
 *   ut_host[256]: offset 76 (remote host / display)
 */
#include <stdio.h>
#include <string.h>
#include "beacon.h"

#define UTMP_PATH    "/var/run/utmp"
#define UTMP_SIZE    384
#define OFF_TYPE     0
#define OFF_PID      4
#define OFF_LINE     8
#define OFF_USER     44
#define OFF_HOST     76
#define USER_PROCESS 7

typedef struct { char raw[UTMP_SIZE]; } utmp_rec;

static short get_short(const char* p) {
    unsigned char a = (unsigned char)p[0];
    unsigned char b = (unsigned char)p[1];
    return (short)(a | (b << 8));
}

void go(char* args, int len) {
    FILE*    f = fopen(UTMP_PATH, "rb");
    utmp_rec r;
    int      count = 0;

    if (!f) {
        BeaconPrintf(CALLBACK_ERROR, "failed to open %s\n", UTMP_PATH);
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "%-16s  %-12s  %s\n", "USER", "TTY", "FROM");

    while (fread(&r, UTMP_SIZE, 1, f) == 1) {
        short type = get_short(r.raw + OFF_TYPE);
        if (type != USER_PROCESS)
            continue;

        char user[33] = {0};
        char line[33] = {0};
        char host[257] = {0};

        memcpy(user, r.raw + OFF_USER, 32);
        memcpy(line, r.raw + OFF_LINE, 32);
        memcpy(host, r.raw + OFF_HOST, 256);

        BeaconPrintf(CALLBACK_OUTPUT, "%-16s  %-12s  %s\n", user, line, host);
        count++;
    }

    fclose(f);

    if (!count)
        BeaconPrintf(CALLBACK_OUTPUT, "(no logged-in users found)\n");
}
