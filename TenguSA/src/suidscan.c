/*
 * suidscan - find SUID/SGID binaries in common system paths
 *
 * Accepts an optional path argument (str), defaults to scanning:
 *   /usr/bin /usr/sbin /bin /sbin /usr/local/bin /usr/local/sbin
 */
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <dirent.h>
#include "beacon.h"


static void scan_dir(const char* dirpath, int* count) {
    DIR* d = opendir(dirpath);
    if (!d) return;

    struct dirent* ent;
    struct stat    st;
    char           path[512];

    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.')
            continue;

        snprintf(path, sizeof(path), "%s/%s", dirpath, ent->d_name);

        if (stat(path, &st) != 0)
            continue;

        if (!S_ISREG(st.st_mode))
            continue;

        if (st.st_mode & S_ISUID) {
            BeaconPrintf(CALLBACK_OUTPUT, "[SUID] %s (owner uid %d)\n",
                         path, (int)st.st_uid);
            (*count)++;
        } else if (st.st_mode & S_ISGID) {
            BeaconPrintf(CALLBACK_OUTPUT, "[SGID] %s (group gid %d)\n",
                         path, (int)st.st_gid);
            (*count)++;
        }
    }

    closedir(d);
}

static const char* DEFAULT_PATHS[] = {
    "/usr/bin",
    "/usr/sbin",
    "/bin",
    "/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
    NULL
};

void go(char* args, int len) {
    int   count     = 0;
    char  arg_path[512] = {0};
    char* custom    = NULL;

    /* optional: caller can pass a custom path to scan */
    if (len > 6) {
        datap parser;
        BeaconDataParse(&parser, args, len);
        char* s = BeaconDataExtract(&parser, NULL);
        if (s && s[0]) {
            strncpy(arg_path, s, sizeof(arg_path) - 1);
            custom = arg_path;
        }
    }

    if (custom) {
        BeaconPrintf(CALLBACK_OUTPUT, "Scanning %s for SUID/SGID binaries...\n\n", custom);
        scan_dir(custom, &count);
    } else {
        BeaconPrintf(CALLBACK_OUTPUT, "Scanning common paths for SUID/SGID binaries...\n\n");
        for (int i = 0; DEFAULT_PATHS[i]; i++)
            scan_dir(DEFAULT_PATHS[i], &count);
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n%d SUID/SGID binary(ies) found.\n", count);
}
