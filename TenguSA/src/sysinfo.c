#include <stdio.h>
#include <string.h>
#include "beacon.h"

static void read_first_line(const char* path, char* buf, int sz) {
    FILE* f = fopen(path, "r");
    if (!f) { buf[0] = '\0'; return; }
    if (!fgets(buf, sz, f)) buf[0] = '\0';
    fclose(f);
    int n = strlen(buf);
    if (n > 0 && buf[n - 1] == '\n') buf[n - 1] = '\0';
}

void go(char* args, int len) {
    char hostname[256]  = {0};
    char version[512]   = {0};
    char uptime_raw[64] = {0};
    char memtotal[32]   = {0};
    char memavail[32]   = {0};
    char cpu_model[128] = {0};
    int  cpu_cores      = 0;
    FILE* f;
    char  line[256];

    /* hostname from /etc/hostname (avoids gethostname POSIX ext) */
    read_first_line("/etc/hostname", hostname, sizeof(hostname));

    /* kernel version string from /proc/version */
    read_first_line("/proc/version", version, sizeof(version));

    /* uptime: first field in /proc/uptime is seconds */
    read_first_line("/proc/uptime", uptime_raw, sizeof(uptime_raw));
    double up = 0.0;
    sscanf(uptime_raw, "%lf", &up);
    int days  = (int)(up / 86400);
    int hours = (int)((up - days * 86400) / 3600);
    int mins  = (int)((up - days * 86400 - hours * 3600) / 60);

    /* CPU model and core count from /proc/cpuinfo */
    f = fopen("/proc/cpuinfo", "r");
    if (f) {
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "model name", 10) == 0 && cpu_model[0] == '\0') {
                char* col = strchr(line, ':');
                if (col) {
                    col += 2; /* skip ": " */
                    strncpy(cpu_model, col, sizeof(cpu_model) - 1);
                    int l = strlen(cpu_model);
                    if (l > 0 && cpu_model[l - 1] == '\n') cpu_model[l - 1] = '\0';
                }
            }
            if (strncmp(line, "processor", 9) == 0)
                cpu_cores++;
        }
        fclose(f);
    }

    /* total and available RAM from /proc/meminfo (in kB) */
    f = fopen("/proc/meminfo", "r");
    if (f) {
        while (fgets(line, sizeof(line), f)) {
            long kb = 0;
            if (strncmp(line, "MemTotal:", 9) == 0) {
                sscanf(line + 9, "%ld", &kb);
                snprintf(memtotal, sizeof(memtotal), "%ld MB", kb / 1024);
            } else if (strncmp(line, "MemAvailable:", 13) == 0) {
                sscanf(line + 13, "%ld", &kb);
                snprintf(memavail, sizeof(memavail), "%ld MB", kb / 1024);
            }
        }
        fclose(f);
    }

    BeaconPrintf(CALLBACK_OUTPUT,
        "Hostname  : %s\n"
        "Kernel    : %s\n"
        "Uptime    : %dd %02dh%02dm\n"
        "CPU       : %s (%d cores)\n"
        "Memory    : %s total, %s available\n"
        "Root      : %s\n",
        hostname,
        version,
        days, hours, mins,
        cpu_model[0] ? cpu_model : "unknown",
        cpu_cores,
        memtotal[0] ? memtotal : "unknown",
        memavail[0] ? memavail : "unknown",
        BeaconIsAdmin() ? "yes" : "no"
    );
}
