/*
 * capsdump - dump effective capabilities of all running processes
 *            from /proc/pid/status (CapEff field)
 *
 * Accepts an optional int argument: if non-zero, only show processes
 * with non-zero capabilities (default: all).
 *
 * Cap values are 40-bit hex masks. Known high-value caps:
 *   CAP_SYS_ADMIN   = bit 21
 *   CAP_NET_RAW     = bit 13
 *   CAP_SYS_PTRACE  = bit 19
 *   CAP_DAC_OVERRIDE= bit 1
 */
#include <stdio.h>
#include <string.h>
#include <dirent.h>
#include "beacon.h"

static int is_digit(char c) { return c >= '0' && c <= '9'; }

static void decode_caps(unsigned long long cap, char* out, int outsz) {
    static const char* cap_names[] = {
        "CHOWN","DAC_OVERRIDE","DAC_READ_SEARCH","FOWNER","FSETID",
        "KILL","SETGID","SETUID","SETPCAP","LINUX_IMMUTABLE",
        "NET_BIND_SERVICE","NET_BROADCAST","NET_ADMIN","NET_RAW",
        "IPC_LOCK","IPC_OWNER","SYS_MODULE","SYS_RAWIO","SYS_CHROOT",
        "SYS_PTRACE","SYS_PACCT","SYS_ADMIN","SYS_BOOT","SYS_NICE",
        "SYS_RESOURCE","SYS_TIME","SYS_TTY_CONFIG","MKNOD","LEASE",
        "AUDIT_WRITE","AUDIT_CONTROL","SETFCAP","MAC_OVERRIDE","MAC_ADMIN",
        "SYSLOG","WAKE_ALARM","BLOCK_SUSPEND","AUDIT_READ","PERFMON","BPF",NULL
    };
    out[0] = '\0';
    int first = 1;
    for (int i = 0; cap_names[i]; i++) {
        if (cap & (1ULL << i)) {
            if (!first) {
                int l = strlen(out);
                if (l + 2 < outsz) { out[l] = ','; out[l+1] = '\0'; }
            }
            int l = strlen(out);
            int nl = strlen(cap_names[i]);
            if (l + nl + 1 < outsz) {
                memcpy(out + l, cap_names[i], nl + 1);
            }
            first = 0;
        }
    }
    if (first)
        strncpy(out, "none", outsz - 1);
}

void go(char* args, int len) {
    int only_nonzero = 0;

    if (len > 6) {
        datap parser;
        BeaconDataParse(&parser, args, len);
        only_nonzero = BeaconDataInt(&parser);
    }

    DIR* proc = opendir("/proc");
    if (!proc) {
        BeaconPrintf(CALLBACK_ERROR, "failed to open /proc\n");
        return;
    }

    BeaconPrintf(CALLBACK_OUTPUT, "%-8s  %-20s  %s\n", "PID", "COMM", "CapEff");

    struct dirent* ent;
    char path[64];
    char line[512];
    int  found = 0;

    while ((ent = readdir(proc)) != NULL) {
        /* skip non-numeric entries */
        if (!is_digit(ent->d_name[0]))
            continue;

        snprintf(path, sizeof(path), "/proc/%s/status", ent->d_name);
        FILE* f = fopen(path, "r");
        if (!f) continue;

        char comm[64]         = {0};
        unsigned long long cap = 0;

        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "Name:", 5) == 0)
                sscanf(line + 5, " %63s", comm);
            if (strncmp(line, "CapEff:", 7) == 0) {
                sscanf(line + 7, " %llx", &cap);
                break;
            }
        }
        fclose(f);

        if (only_nonzero && cap == 0)
            continue;

        if (cap == 0) {
            BeaconPrintf(CALLBACK_OUTPUT, "%-8s  %-20s  0x0000000000000000\n",
                         ent->d_name, comm);
        } else {
            char capnames[256] = {0};
            decode_caps(cap, capnames, sizeof(capnames));
            BeaconPrintf(CALLBACK_OUTPUT, "%-8s  %-20s  0x%016llx  [%s]\n",
                         ent->d_name, comm, cap, capnames);
        }
        found++;
    }

    closedir(proc);
    BeaconPrintf(CALLBACK_OUTPUT, "\n%d process(es) listed.\n", found);
}
