/*
 * nsdetect - detect container/namespace environment
 *
 * Checks for:
 *   - /.dockerenv             Docker container
 *   - /run/secrets/kubernetes.io  Kubernetes pod
 *   - /var/run/docker.sock    Docker socket (potential escape)
 *   - /proc/1/cgroup          cgroup hierarchy (docker/k8s/lxc)
 *   - /proc/self/cgroup       own cgroup
 *   - /proc/self/status       uid_map (user namespace)
 *   - /proc/1/ns/pid vs /proc/self/ns/pid  (pid namespace)
 */
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include "beacon.h"

static int file_exists(const char* path) {
    struct stat st;
    return stat(path, &st) == 0;
}

static int grep_file(const char* path, const char* needle) {
    FILE* f = fopen(path, "r");
    if (!f) return 0;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, needle)) {
            fclose(f);
            return 1;
        }
    }
    fclose(f);
    return 0;
}

/* read symlink target as string - uses readlink syscall */
static int read_ns_link(const char* path, char* out, int sz) {
    /* declare readlink manually to avoid POSIX feature macro requirement */
    extern long readlink(const char*, char*, long);
    long n = readlink(path, out, sz - 1);
    if (n < 0) return 0;
    out[n] = '\0';
    return 1;
}

void go(char* args, int len) {
    /* --- indicators --- */
    int in_docker = file_exists("/.dockerenv");
    int in_k8s    = file_exists("/run/secrets/kubernetes.io");
    int has_sock  = file_exists("/var/run/docker.sock");

    int cgroup_docker  = grep_file("/proc/1/cgroup",    "docker");
    int cgroup_k8s     = grep_file("/proc/1/cgroup",    "kubepods");
    int cgroup_lxc     = grep_file("/proc/1/cgroup",    "lxc");
    int cgroupv2       = file_exists("/sys/fs/cgroup/cgroup.controllers");

    /* compare pid namespace of init (pid 1) vs self */
    char ns_init[64] = {0};
    char ns_self[64] = {0};
    read_ns_link("/proc/1/ns/pid",    ns_init, sizeof(ns_init));
    read_ns_link("/proc/self/ns/pid", ns_self, sizeof(ns_self));
    int diff_pidns = ns_init[0] && ns_self[0] && strcmp(ns_init, ns_self) != 0;

    /* --- output --- */
    BeaconPrintf(CALLBACK_OUTPUT, "=== Container / Namespace Detection ===\n\n");

    BeaconPrintf(CALLBACK_OUTPUT,
        "/.dockerenv           : %s\n"
        "/run/secrets/k8s     : %s\n"
        "/var/run/docker.sock : %s\n"
        "cgroup Docker        : %s\n"
        "cgroup Kubernetes    : %s\n"
        "cgroup LXC           : %s\n"
        "cgroup v2 unified    : %s\n"
        "Different PID ns     : %s  (%s vs %s)\n",
        in_docker   ? "YES" : "no",
        in_k8s      ? "YES" : "no",
        has_sock    ? "YES (docker.sock accessible)" : "no",
        cgroup_docker ? "YES" : "no",
        cgroup_k8s    ? "YES" : "no",
        cgroup_lxc    ? "YES" : "no",
        cgroupv2      ? "yes" : "no",
        diff_pidns    ? "YES" : "no",
        ns_init[0]  ? ns_init : "?",
        ns_self[0]  ? ns_self : "?"
    );

    /* verdict */
    BeaconPrintf(CALLBACK_OUTPUT, "\n--- Verdict ---\n");
    if (!in_docker && !cgroup_docker && !in_k8s && !cgroup_k8s && !cgroup_lxc && !diff_pidns) {
        BeaconPrintf(CALLBACK_OUTPUT, "No container detected - likely bare metal or VM.\n");
    } else {
        if (in_docker || cgroup_docker)
            BeaconPrintf(CALLBACK_OUTPUT, "[*] Running inside a Docker container.\n");
        if (in_k8s || cgroup_k8s)
            BeaconPrintf(CALLBACK_OUTPUT, "[*] Running inside a Kubernetes pod.\n");
        if (cgroup_lxc)
            BeaconPrintf(CALLBACK_OUTPUT, "[*] Running inside an LXC container.\n");
        if (diff_pidns && !in_docker && !in_k8s && !cgroup_lxc)
            BeaconPrintf(CALLBACK_OUTPUT, "[*] Different PID namespace from init - possible container.\n");
        if (has_sock)
            BeaconPrintf(CALLBACK_OUTPUT, "[!] Docker socket accessible - container escape possible!\n");
    }
}
