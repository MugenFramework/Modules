/*
 * cron-list - list user/system cron jobs and systemd user units
 *
 * Does not install persistence (use Tengu `persist cron`).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <pwd.h>
#include <unistd.h>
#include "beacon.h"

static void dump_file(const char* path)
{
    FILE* f = fopen(path, "r");
    if (!f)
        return;

    BeaconPrintf(CALLBACK_OUTPUT, "  -- %s\n", path);
    char line[256];
    int  n = 0;
    while (fgets(line, sizeof(line), f) && n < 80) {
        BeaconPrintf(CALLBACK_OUTPUT, "%s", line);
        n++;
    }
    fclose(f);
    if (n == 0)
        BeaconPrintf(CALLBACK_OUTPUT, "  (empty)\n");
}

static void list_dir(const char* dir)
{
    DIR* d = opendir(dir);
    if (!d)
        return;

    BeaconPrintf(CALLBACK_OUTPUT, "  -- %s\n", dir);
    struct dirent* ent;
    int            any = 0;
    while ((ent = readdir(d)) != NULL) {
        if (ent->d_name[0] == '.')
            continue;
        BeaconPrintf(CALLBACK_OUTPUT, "     %s\n", ent->d_name);
        any = 1;
    }
    closedir(d);
    if (!any)
        BeaconPrintf(CALLBACK_OUTPUT, "     (empty)\n");
}

void go(char* args, int len)
{
    (void)args;
    (void)len;

    unsigned int euid = geteuid();
    struct passwd* pw = getpwuid(euid);
    const char* user = (pw && pw->pw_name) ? pw->pw_name : "?";

    BeaconPrintf(CALLBACK_OUTPUT, "=== Cron / timer inventory ===\n");
    BeaconPrintf(CALLBACK_OUTPUT, "euid=%d  user=%s\n\n", (int)euid, user);

    BeaconPrintf(CALLBACK_OUTPUT, "-- user crontab --\n");
    if (pw && pw->pw_name) {
        char p[256];
        snprintf(p, sizeof(p), "/var/spool/cron/crontabs/%s", pw->pw_name);
        dump_file(p);
        snprintf(p, sizeof(p), "/var/spool/cron/%s", pw->pw_name);
        dump_file(p);
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n-- /etc/crontab --\n");
    dump_file("/etc/crontab");

    BeaconPrintf(CALLBACK_OUTPUT, "\n-- /etc/cron.* --\n");
    list_dir("/etc/cron.d");
    list_dir("/etc/cron.daily");
    list_dir("/etc/cron.hourly");
    list_dir("/etc/cron.weekly");
    list_dir("/etc/cron.monthly");

    const char* home = getenv("HOME");
    if (!home && pw)
        home = pw->pw_dir;
    if (home && home[0]) {
        char p[512];
        BeaconPrintf(CALLBACK_OUTPUT, "\n-- systemd user --\n");
        snprintf(p, sizeof(p), "%s/.config/systemd/user", home);
        list_dir(p);
    }

    BeaconPrintf(CALLBACK_OUTPUT, "\n(install persist with: persist cron | persist systemd | persist bash)\n");
}
