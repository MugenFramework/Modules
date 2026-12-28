#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <ifaddrs.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include "beacon.h"

void go(char* args, int len) {
    (void)args;
    (void)len;

    struct ifaddrs* ifaddr = NULL;
    if (getifaddrs(&ifaddr) < 0) {
        BeaconPrintf(CALLBACK_ERROR, "getifaddrs failed\n");
        return;
    }

    const char* cur_if = NULL;
    for (struct ifaddrs* ifa = ifaddr; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr)
            continue;
        int family = ifa->ifa_addr->sa_family;
        if (family != AF_INET && family != AF_INET6)
            continue;

        if (!cur_if || strcmp(cur_if, ifa->ifa_name) != 0) {
            cur_if = ifa->ifa_name;
            BeaconPrintf(CALLBACK_OUTPUT, "%s:\n", ifa->ifa_name);
        }

        char addr_str[INET6_ADDRSTRLEN] = "";
        if (family == AF_INET) {
            struct sockaddr_in* sa4 = (struct sockaddr_in*)ifa->ifa_addr;
            inet_ntop(AF_INET, &sa4->sin_addr, addr_str, sizeof(addr_str));
            char mask_str[INET_ADDRSTRLEN] = "";
            if (ifa->ifa_netmask) {
                struct sockaddr_in* nm = (struct sockaddr_in*)ifa->ifa_netmask;
                inet_ntop(AF_INET, &nm->sin_addr, mask_str, sizeof(mask_str));
            }
            BeaconPrintf(CALLBACK_OUTPUT, "  inet %s  netmask %s\n", addr_str, mask_str);
        } else {
            struct sockaddr_in6* sa6 = (struct sockaddr_in6*)ifa->ifa_addr;
            inet_ntop(AF_INET6, &sa6->sin6_addr, addr_str, sizeof(addr_str));
            BeaconPrintf(CALLBACK_OUTPUT, "  inet6 %s\n", addr_str);
        }
    }
    freeifaddrs(ifaddr);
}