import os, sys
from havoc import Tengu, RegisterTenguCommand

_BOF_DIR = os.path.join(sys.path[0], "ObjectFiles")


def _bof(name):
    return f"{_BOF_DIR}/{name}.x64.o"


def sa_sysinfo(tenguID, *params):
    tengu  = Tengu(tenguID)
    taskID = tengu.ConsoleWrite(tengu.CONSOLE_TASK, "Tasked Tengu to gather system information")
    tengu.Command(taskID, f"bof {_bof('sysinfo')}")
    return taskID


def sa_who(tenguID, *params):
    tengu  = Tengu(tenguID)
    taskID = tengu.ConsoleWrite(tengu.CONSOLE_TASK, "Tasked Tengu to list logged-in users")
    tengu.Command(taskID, f"bof {_bof('who')}")
    return taskID


def sa_lsmod(tenguID, *params):
    tengu  = Tengu(tenguID)
    taskID = tengu.ConsoleWrite(tengu.CONSOLE_TASK, "Tasked Tengu to list loaded kernel modules")
    tengu.Command(taskID, f"bof {_bof('lsmod')}")
    return taskID


def sa_suidscan(tenguID, *params):
    tengu  = Tengu(tenguID)

    custom_path = ""
    if params:
        custom_path = params[0].strip()

    if custom_path:
        taskID = tengu.ConsoleWrite(tengu.CONSOLE_TASK,
                                    f"Tasked Tengu to scan {custom_path} for SUID/SGID binaries")
        tengu.Command(taskID, f"bof {_bof('suidscan')} str:{custom_path}")
    else:
        taskID = tengu.ConsoleWrite(tengu.CONSOLE_TASK,
                                    "Tasked Tengu to scan common paths for SUID/SGID binaries")
        tengu.Command(taskID, f"bof {_bof('suidscan')}")
    return taskID


def sa_capsdump(tenguID, *params):
    tengu  = Tengu(tenguID)

    only_nonzero = 0
    if params and params[0].strip() in ("1", "true", "yes", "nonzero", "only"):
        only_nonzero = 1

    if only_nonzero:
        taskID = tengu.ConsoleWrite(tengu.CONSOLE_TASK,
                                    "Tasked Tengu to dump capabilities (non-zero only)")
        tengu.Command(taskID, f"bof {_bof('capsdump')} int:1")
    else:
        taskID = tengu.ConsoleWrite(tengu.CONSOLE_TASK,
                                    "Tasked Tengu to dump capabilities of all processes")
        tengu.Command(taskID, f"bof {_bof('capsdump')} int:0")
    return taskID


def sa_nsdetect(tenguID, *params):
    tengu  = Tengu(tenguID)
    taskID = tengu.ConsoleWrite(tengu.CONSOLE_TASK,
                                "Tasked Tengu to detect container/namespace environment")
    tengu.Command(taskID, f"bof {_bof('nsdetect')}")
    return taskID


def sa_sshagent(tenguID, *params):
    tengu  = Tengu(tenguID)
    taskID = tengu.ConsoleWrite(tengu.CONSOLE_TASK,
                                "Tasked Tengu to enumerate SSH agent sockets")
    tengu.Command(taskID, f"bof {_bof('sshagent')}")
    return taskID


def sa_ssh_list(tenguID, *params):
    tengu  = Tengu(tenguID)
    home   = params[0].strip() if params else ""
    if home:
        taskID = tengu.ConsoleWrite(tengu.CONSOLE_TASK,
                                    f"Tasked Tengu to inventory {home}/.ssh")
        tengu.Command(taskID, f"bof {_bof('ssh-list')} str:{home}")
    else:
        taskID = tengu.ConsoleWrite(tengu.CONSOLE_TASK,
                                    "Tasked Tengu to inventory ~/.ssh")
        tengu.Command(taskID, f"bof {_bof('ssh-list')}")
    return taskID


def sa_cron_list(tenguID, *params):
    tengu  = Tengu(tenguID)
    taskID = tengu.ConsoleWrite(tengu.CONSOLE_TASK,
                                "Tasked Tengu to list cron jobs and user timers")
    tengu.Command(taskID, f"bof {_bof('cron-list')}")
    return taskID


# ---- command registration ----

RegisterTenguCommand(
    sa_sysinfo, "TenguSA", "sysinfo",
    "Gather system info: hostname, kernel, uptime, CPU, RAM, root status",
    0, "", ""
)

RegisterTenguCommand(
    sa_who, "TenguSA", "who",
    "List logged-in users from /var/run/utmp",
    0, "", ""
)

RegisterTenguCommand(
    sa_lsmod, "TenguSA", "lsmod",
    "List loaded kernel modules from /proc/modules",
    0, "", ""
)

RegisterTenguCommand(
    sa_suidscan, "TenguSA", "suidscan",
    "Find SUID/SGID binaries in common system paths",
    0, "[opt: path]", "/usr/bin"
)

RegisterTenguCommand(
    sa_capsdump, "TenguSA", "capsdump",
    "Dump effective capabilities of all running processes",
    0, "[opt: nonzero]", "nonzero"
)

RegisterTenguCommand(
    sa_nsdetect, "TenguSA", "nsdetect",
    "Detect Docker, Kubernetes, LXC container and namespace environment",
    0, "", ""
)

RegisterTenguCommand(
    sa_sshagent, "TenguSA", "sshagent",
    "Enumerate SSH agent sockets in /tmp and /proc/pid/environ",
    0, "", ""
)

RegisterTenguCommand(
    sa_ssh_list, "TenguSA", "ssh-list",
    "Inventory ~/.ssh (names, perms, authorized_keys comments, known_hosts). No private keys.",
    0, "[opt: home]", "/home/user"
)

RegisterTenguCommand(
    sa_cron_list, "TenguSA", "cron-list",
    "List user/system cron jobs and systemd user timers. Does not install persist.",
    0, "", ""
)
