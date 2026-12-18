# UniFi Identity Standard WireGuard Config Extractor

## Why this exists

Ubiquiti doesn't ship a UniFi Identity client for every host architecture, most
notably there's no client for ARM Linux (Raspberry Pi, ARM VPSes,
various SBCs), nor for a growing set of embedded, NAS, and router platforms.
If your target device has no official UniFi client, you're stuck, unless you
can pull the underlying WireGuard config and import it into the standard
`wg-quick` / `wireguard-tools` package, which *is* available on essentially
everything (ARM Linux, OpenWRT, pfSense/OPNsense, FreeBSD, Android/iOS via the
official WireGuard app, etc.).

UniFi Identity Standard embeds a fork of `wireguard-go-windows`
(`uid_wireguard.exe`) and speaks standard WireGuard on the wire. The server
side is just a WireGuard peer. So the credential is portable *in principle*;
the only reason it isn't portable *in practice* is that UniFi hides the
resolved `.conf` from the user.

This script recovers it so you can run the same tunnel on any WireGuard-capable
host, whatever its architecture.

## What it does

Extracts the active WireGuard tunnel configuration from UniFi Identity Standard
on Windows and emits a standard `.conf` file importable into any WireGuard
client.

UniFi Identity Standard never writes the resolved `.conf` to disk. Credentials
live in DPAPI-wrapped blobs at
`%LOCALAPPDATA%\UniFi\UniFi Identity Standard\data\*.dat`, encrypted in the
`IdentityService.exe` service's security context, not the interactive user's.

## Usage

Run from an **elevated** PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\Export-UniFiWireGuardConfig-v2.ps1
```

If the VPN is currently connected, path 1 (UAPI) returns everything in one shot
and writes `UID-VPN-<n>.conf` next to the script. Import that into any WireGuard
client as-is.

If the VPN is disconnected, the script falls back through DPAPI paths.

## How it works

Three paths, tried in order:

### Path 1: UAPI named pipe (live tunnel, admin required)

`uid_wireguard.exe` exposes the standard wireguard-go UAPI over a named pipe at:

```
\\.\pipe\ProtectedPrefix\Administrators\WireGuard\<tunnel-name>
```

The `ProtectedPrefix\Administrators\` prefix is a Windows ACL trick: only members
of `BUILTIN\Administrators` and `NT AUTHORITY\SYSTEM` can open it.

The protocol is line-based plaintext:

```
get=1
<blank line>
```

Response:

```
private_key=<64 hex chars>
listen_port=<n>
public_key=<peer pubkey hex>
preshared_key=<hex or zeros>
endpoint=<ip>:<port>
allowed_ip=<cidr>
allowed_ip=<cidr>
persistent_keepalive_interval=<n>
```

The script converts hex to base64 (WireGuard's `.conf` wants base64) and pulls
`Address` and `DNS` from the live adapter via `Get-NetIPAddress` and
`Get-DnsClientServerAddress`, since UAPI doesn't carry OS-level interface state.

### Path 2: DPAPI LocalMachine scope (disk, no tunnel needed)

The `.dat` files start with the DPAPI blob magic:

```
01 00 00 00 d0 8c 9d df 01 15 d1 11 8c 7a 00 c0 4f c2 97 eb
```

followed by the master-key GUID the blob needs. DPAPI master keys live in
`%APPDATA%\Microsoft\Protect\<SID>\` (CurrentUser) or
`%SYSTEMROOT%\System32\Microsoft\Protect\S-1-5-18\` (LocalMachine/SYSTEM).

`CurrentUser` scope fails because the blob wasn't encrypted by the interactive
user. `LocalMachine` scope tries the SYSTEM master key via admin. Rarely works
here but costs nothing.

### Path 3: DPAPI in SYSTEM context via scheduled task

If `IdentityService` encrypted the blob with `DataProtectionScope.CurrentUser`
while running as `NT AUTHORITY\SYSTEM`, only a process actually running as SYSTEM
can decrypt it. Admin elevation of a user account is not the same identity.

The script registers a one-shot scheduled task configured with:

```
-UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
```

starts it, lets the worker call `ProtectedData.Unprotect` in SYSTEM's security
context, then unregisters the task. Same primitive as `psexec -s` without
needing SysInternals.

## License

Personal use only. Don't extract someone else's VPN credentials.
