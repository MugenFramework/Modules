# Modules

Python command packs and BOFs for Mugen (Havoc-compatible APIs).

## Layout (canonical)

All operator packs live under **`demon/`** (Windows / Demon sessions) or **`tengu/`** (Linux / Tengu sessions). Shared authoring helpers live under **`shared/`**.

```text
demon/
  situational-awareness/   Windows SA BOFs (TrustedSec CS-SA submodule + wrappers)
  remote-ops/
  nanodump/
  nanorobeus/
  …                        see demon/* for the full set

tengu/
  situational-awareness/   Linux ELF BOFs (TenguSA: sysinfo, harvest, portscan, …)

shared/
  template/                module authoring template (legacy Havoc Template)
```

Set **`MUGEN_MODULES`** to this repository root (or copy/symlink into `~/.mugen/modules`). The Mugen Qt client auto-loads:

- `demon/<pack>/*.py`
- `tengu/<pack>/*.py`

Flat `*.py` at the repo root is no longer used.

## Build

From the repo root (builds every pack with a makefile):

```bash
make
```

Individual pack:

```bash
make -C tengu/situational-awareness
```

## Pack index (demon)

| Pack | Role |
|------|------|
| `bofbelt` | Curated BOF bundles |
| `delegation` | LDAP delegation / SPN / ASREP |
| `domaininfo` | Domain enumeration |
| `invoke-assembly` | .NET in-process |
| `jump-exec` | Lateral (psexec, scshell, …) |
| `migrate` | WoW64 migrate |
| `mimidrv` | Driver-assisted ops |
| `nanodump` | LSASS dump variants |
| `nanorobeus` | Kerberos |
| `noconsolation` | Fork & run BOF host |
| `packer` | Payload packer helpers |
| `powerpick` | PowerShell pick |
| `remote-ops` | Remote operation BOFs |
| `samdump` | SAM hive dump |
| `situational-awareness` | SA BOF collection |

## Pack index (tengu)

| Pack | Role |
|------|------|
| `situational-awareness` | Linux SA, persist helpers, cred harvest, portscan BOFs |