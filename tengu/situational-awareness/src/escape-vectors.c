/*
 * escape-vectors - generic container escape preconditions (no CVE-specific exploits).
 * Complements nsdetect with actionable [VECTOR] lines for the operator.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include "beacon.h"

static int path_ok(const char* p)
{
    struct stat st;
    return stat(p, &st) == 0;
}

static int path_writable(const char* p)
{
    return access(p, W_OK) == 0;
}

static void cap_eff_from_status(void)
{
    FILE* f = fopen("/proc/self/status", "r");
    if (!f)
        return;

    char line[256];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "CapEff:", 7) != 0)
            continue;
        unsigned long long cap = 0;
        sscanf(line + 7, "%llx", &cap);
        BeaconPrintf(CALLBACK_OUTPUT, "CapEff: 0x%llx\n", cap);
        /* CAP_SYS_ADMIN = 21 -> bit 21 in capability mask */
        if (cap & (1ULL << 21))
            BeaconPrintf(CALLBACK_OUTPUT, "[VECTOR] CAP_SYS_ADMIN — cgroup/release_agent / mount tricks may apply\n");
        if (cap & (1ULL << 25))
            BeaconPrintf(CALLBACK_OUTPUT, "[VECTOR] CAP_SYS_PTRACE — nsenter/ptrace against host init possible\n");
        break;
    }
    fclose(f);
}

static void scan_mounts(void)
{
    FILE* f = fopen("/proc/self/mountinfo", "r");
    if (!f)
        return;

    char line[512];
    int  host_hint = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, " /proc ") || strstr(line, " /sys "))
            continue;
        if (strstr(line, "host") || strstr(line, "/etc/hostname")) {
            BeaconPrintf(CALLBACK_OUTPUT, "[MOUNT] %s", line);
            host_hint = 1;
        }
    }
    fclose(f);
    if (host_hint)
        BeaconPrintf(CALLBACK_OUTPUT, "[VECTOR] Host bind mounts visible — check for breakout via host paths\n");
}

void go(char* args, int len)
{
    (void)args;
    (void)len;

    BeaconPrintf(CALLBACK_OUTPUT, "=== Escape vectors (generic) ===\n\n");

    if (path_ok("/var/run/docker.sock")) {
        if (access("/var/run/docker.sock", R_OK | W_OK) == 0)
            BeaconPrintf(CALLBACK_OUTPUT,
                         "[VECTOR] docker.sock R/W — API escape (new priv container) often viable\n");
        else
            BeaconPrintf(CALLBACK_OUTPUT, "[*] docker.sock present but not accessible to this user\n");
    }

    if (path_ok("/run/containerd/containerd.sock")) {
        if (access("/run/containerd/containerd.sock", R_OK | W_OK) == 0)
            BeaconPrintf(CALLBACK_OUTPUT, "[VECTOR] containerd.sock accessible\n");
    }

    if (path_writable("/proc/sys/kernel/core_pattern"))
        BeaconPrintf(CALLBACK_OUTPUT,
                     "[VECTOR] core_pattern writable — kernel core_pattern hijack (needs priv trigger)\n");

    if (path_writable("/sys/fs/cgroup/cgroup.procs") || path_writable("/sys/fs/cgroup/release_agent"))
        BeaconPrintf(CALLBACK_OUTPUT, "[VECTOR] cgroup v2 release paths writable\n");

    if (path_writable("/sys/fs/cgroup/memory/release_agent"))
        BeaconPrintf(CALLBACK_OUTPUT, "[VECTOR] cgroup v1 memory/release_agent writable\n");

    cap_eff_from_status();
    scan_mounts();

    if (geteuid() == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "\n[*] euid=0 — already host root in this namespace context\n");
    else
        BeaconPrintf(CALLBACK_OUTPUT, "\n[*] No CVE-specific exploit run — use vectors with manual/tooling follow-up\n");
}