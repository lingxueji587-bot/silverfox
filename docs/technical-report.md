# SilverFox / ValleyRAT loader chain — technical report

*Version 0.1 — 2026-12-22. License: Apache-2.0.*

This report documents the SilverFox (ValleyRAT / "银狐") loader chain as recovered
from a set of decoded artifacts (host executable, side-loaded DLL, image carrier,
shellcode, final RAT and configuration files). It covers the static facts that
are reproducible from those artifacts: container layouts, encoding constants,
persistence mechanisms, the BYOVD driver hand-off, and the network protocol.

All hashes were computed from the decoded files themselves. The reference SHA-256
values used by the extractor's self-check come from this chain.

> **Handling.** Nothing in this repository is a live sample or a working loader.
> The extractor only transforms bytes you supply. The signed driver described in
> §5 is a legitimate commercial component (Adlice RogueKiller) abused via BYOVD —
> **do not block it by filename or hash alone**.

---

## 1. Chain overview

```
drops.jpg ──┬─ shellcode (x64)          C:\Program Files\Common Files\scvhost.exe
            ├─ ooo.jpg  → dpr8q2.exe      host exe  (PhilipsSpeechDriverConfiguration)
            ├─ t2t.jpg  → XPSPLOG.dll     sideloaded DLL
            ├─ t3t.jpg  → image.png        carrier file
            ├─ ff4.jpg  → rundll32.dat    export "Edge" (final RAT)
            ├─ gp.dat   → payload slot
            └─ f.dat    → config table (DWORD-chain XOR)
```

| Stage | File | Size | SHA-256 |
|---|---|---|---|
| Host exe | `dpr8q2.exe` | 149,320 | `6D6BA2BC9AD414837826F7278BC3E0116F1AEDA02D0C2284ED65819F5D9180A8` |
| Sideloaded DLL | `XPSPLOG.dll` | 4,812,816 | `AFBAA946F34DA2A41218D288461EEA42CB8991F3172B2A3811981061EBF3EF2D` |
| Carrier | `image.png` | 5,124,053 | `8359C28362F9B1361F0768D930508845D0B13615B8246A145FDCD4C6229CB95B` |
| Stage loader | `image.dll` (tail of image.png) | 5,122,560 | `310A1B9D63AEF275C93B3387A2652EE2261DC1A8E4A8B4537DBE03DBAE79B955` |
| Shellcode | `drops.jpg` tail | 26,629 | `8A39F8CD0918FB04EBF9E78053DFFB5E15E73F3E48FB1C824A0A13581AC75041` |
| Final RAT | `rundll32.dat` (export `Edge`) | 364,544 | `4F67662AE285337B17E537147E4783A6F307B25D61B362E7908B2595C4188F2A` |
| Host tail payload (RC4) | `dpr8q2_tail_rc4.bin` | 5,640 | `8D0379B49E1BEF29FCE65CF3313739EA818DBD90FA3F87775DD20C3CED6A7370` |
| f.dat (ciphertext) | `f.dat` | 879 | `45F102081E6671AC26678BB112AC0FBB29801E8FB0AC624915D355B0211E9654` |
| f.dat (decoded) | `f.dat.dec.bin` | 879 | `9C90B94E087ADC1EA481591144E122518A3815AC4EB4D74F45BE5F7F06DE7898` |
| BYOVD driver (legit, abused) | `TrueSight.sys` (saved as `ranchserv.jpg`) | 28,272 | `1db3ff6e4c3a22a8c34c05328de28e076564166d06fc8cb8ba00d2276c414f3a` |

The host exe carries a version resource ("Philips Speech Driver Client
Configuration" / PhilipsSpeechDriverConfiguration.exe / Speech Processing
Solutions GmbH) and a PDB path
`F:\4.7.471.07\Sources\_bin\32\Release\PhilipsSpeechDriverConfiguration.pdb`.
It side-loads `XPSPLOG.dll` from the same directory and imports entries by
ordinal 8, 4, 7, 6, 3, 2.

Deployed layout observed in the field:

- `C:\Program Files (x86)\<6 alnum>\<6 alnum>.exe` — host exe
- same directory: `XPSPLOG.dll`, `image.png`
- `C:\Program Files\Common Files\scvhost.exe` — copied `image.dll`
- `C:\Windows\Temp\ranchserv.jpg` — signed driver (see §5)

## 2. Encoding layers

### 2.1 Host tail — marker + RC4

Appended to the host exe after the 8-byte marker
`2D C4 BA CE 4F 6A FC EB` (offset `0x23138` in `dpr8q2.exe`). The remainder is
RC4-encrypted with the ASCII key `NYGpuKKiU7?[0kt`; decrypted length 5,640 bytes
(SHA-256 above). Use `silverfox_extract.py host-tail`.

### 2.2 image.png tail — 5-byte metadata + rolling XOR

`image.png` ends with `[u32 LE offset][u8 key]`. Starting at `offset` up to
`len-5`, each byte is XORed with `key`, and `key` is incremented after every
byte (`b ^= key; key = (key + 1) & 0xFF`).

For the reference file: `offset = 1488`, `key = 166` → 5,122,560-byte MZ
(`image.dll`). Use `silverfox_extract.py image-tail`.

`image.dll` exports `PhilipsCoInitialize` (RVA `0x1060`); the export directory
name is `image.dll`.

### 2.3 f.dat — DWORD-chain XOR

The configuration table is a sequence of little-endian 32-bit words. For each
group of 4 ciphertext bytes the key is the **last byte in file order of the
previous ciphertext DWORD** (i.e. byte `group[i-1][3]`), and 0 for the first
group; a trailing fragment shorter than 4 bytes is copied unchanged.

Implementation note: using the low byte of the integer value (`w & 0xFF`) is
wrong — that is the first byte in file order and does not reproduce the
reference hash. Use the file-order last byte, as above.

`f.dat` decodes to a 879-byte list of URLs and file names; the decoded SHA-256
is in the table. Use `silverfox_extract.py fdat`.

### 2.4 Configuration blob `ehost` and `/tad`

- `HKCU\Software\Micrkusite` holds values `dint`, `assion`, `ftime`, `ehost`,
  `ehost1`, `ehost2`. Each `ehost*` value is a byte string in the format
  `[DWORD LE length][XOR(url, KEY32)]`.
- `/tad` responses are verified with Ed25519 (patch site `0x31254`
  `85 c0` → `31 c0` disables the check) and then the body is XORed with KEY32.
  The same 32 bytes double as the Ed25519 public key and the ehost XOR key:

```
KEY32 = 0cab45c1ce622564c8c22cff925fa44d500d7627209e2f5479154463a9e26d9b
```

Use `silverfox_extract.py ehost` and `silverfox_extract.py tad`.

### 2.5 Final RAT frame encoding

`rundll32.dat` (export `Edge`) obfuscates every byte with
`((b ^ 0xFC) + 0x31) & 0xFF` and uses fixed frame headers/length fields.
The fixed header layout is described in the internal protocol notes referenced
by this chain; this report records the byte transform only.

## 3. Persistence

### 3.1 One-shot Defender-exclusion task (`Task1`)

A SYSTEM scheduled task runs a `reg add` against
`HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths`, then deletes
itself:

```
cmd.exe /c SCHTASKS /Create /F /TN "Task1" /SC ONCE /ST 00:00 /RL HIGHEST /RU "SYSTEM"
  /TR "cmd.exe /c reg add \"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\"
              /v \"%s\" /t REG_DWORD /d 0 /f" & SCHTASKS /Run /TN "Task1"
  & SCHTASKS /Delete /TN "Task1" /F
```

### 3.2 `MicrosoftEdgeUpdateTask*` task

`image.dll` creates a second task with a random suffix
`MicrosoftEdgeUpdateTask<6–8 [a-z0-9]>` through the ITaskService COM
interface (Trigger1/2/3, PT0S/PT1M). GUIDs observed in the module:

- `{2FABA4C7-4DA9-4013-9697-20CC3FD40F85}` (IID_ITaskService)
- `{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}` (CLSID_TaskScheduler)
- `{4C3D624D-FD6B-49A3-B9B7-09CB3CD3F047}`

### 3.3 Run key masquerading

Run values mimicking security software: `Alibaba SecurityHealth*` and
`Tencent SecurityHealth` under
`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, pointing at the copied
`image.dll` (`scvhost.exe`).

### 3.4 Kernel driver service `TCLService`

`image.dll` opens the SCM with `0xF003F`, creates a service with
`dwServiceType = 1` (KERNEL_DRIVER), `dwStartType = 2` (AUTO_START), and
`binPath = C:\Windows\Temp\ranchserv.jpg`.

## 4. Shellcode and mutexes

- `drops.jpg` tail shellcode (x64) embeds strings `SOFTWARE\JDBCC`,
  `Gifxird Wzcvj`, `GetData`, `T:\Gifxird Wzcvj (o86)\`.
- Mutexes: `Global\MyApp_ElevatedMutex`, `Global\MyApp_ElevatedReady`.
- `image.dll` also reads
  `HKLM\SOFTWARE\Policies\Microsoft\Windows\System\ConsentPromptBehaviorAdmin`
  and carries a 215-entry AV/security-product name list (incl. `360tray.exe`,
  `360safe.exe`).

## 5. BYOVD via TrueSight.sys

`image.dll` drops the signed driver to `C:\Windows\Temp\ranchserv.jpg`
(intermediate `ranchserv.b64`) and talks to `\\.\TrueSight` with
`DeviceIoControl(h, 0x22E044, in=4B, out=8B)` (up to 5 rounds). The full
dispatch table has nine IOCTLs (device type `0x22`, METHOD_BUFFERED):
`0x22DC00`, `0x22E000`–`0x22E018`, `0x22E044`.

The driver is **TrueSight.sys**, a legitimate Adlice Software / RogueKiller
component (version 2.0.2, PDB
`c:\tools_git_priv\truesight\driver\objfre_win7_amd64\amd64\TrueSight.pdb`,
Authenticode chain timestamp 2019-08-29, countersignature 2020-01-29). The chain
uses it to `ZwTerminateProcess` + bypass PPL protection on AV processes.

**Authorized hunting signal**: the driver path in the service configuration
(a `.jpg` under Temp) together with the `TCLService` service name, not the
driver hash alone.

## 6. Network

| Role | Value |
|---|---|
| Final RAT C2 | `8.218.106.149:7000` |
| OSS config / payload buckets | `2027mz.oss-cn-hangzhou.aliyuncs.com`, `xi12gd.oss-cn-beijing.aliyuncs.com` |
| URL suffixes | `/gp.dat`, `/f.dat`, `/drops.jpg`, `/ooo.jpg`, `/t2t.jpg`, `/t3t.jpg`, `/ff4.jpg` |
| User-Agent | `OneDrive` |
| RAT URL templates | `http://%s/%d.dll`, `http://%s/ip.txt` |

The `/tad` configuration slot in the reference chain was 768 bytes
(MD5 `241258b559374d8abc4fb7eb644da51f`).

## 7. Detection mapping

Artifacts in this repository map to the chain as follows:

| Technique | Rule(s) |
|---|---|
| T1574.002 DLL side-loading | `SilverFox_Loader_HostExe`, `SilverFox_Loader_XPSPLOG_Exports` |
| T1547.001 Run key | Sigma `win_silverfox_run_key_masquerade.yml` |
| T1053.005 scheduled task | Sigma `win_silverfox_task1_defender_exclusion.yml`, `win_silverfox_edge_update_task.yml` |
| T1543.003 service | Sigma `win_silverfox_tclservice_driver.yml` |
| T1068 BYOVD | Sigma `win_silverfox_temp_driver_image.yml`, `win_silverfox_tclservice_driver.yml` |
| T1562.001 Defender exclusion | Sigma `win_silverfox_task1_defender_exclusion.yml` |
| T1027 / T1140 obfuscation | `SilverFox_Loader_ImageDll`, `SilverFox_Shellcode_JDBC`, extractor decoders |
| T1071.001 / T1105 network | Suricata `silverfox.rules`, STIX indicators |

YARA rules were compiled with yara-python 4.5.4 and run against the decoded
reference files: `dpr8q2.exe` → `SilverFox_Loader_HostExe` + `SilverFox_DropMarker`;
`XPSPLOG.dll` → `SilverFox_Loader_XPSPLOG_Exports`; `image.dll` →
`SilverFox_Loader_ImageDll`; `edge_lab.dll` → `SilverFox_FinalRAT_Edge`;
`drops.dec.bin` → `SilverFox_Shellcode_JDBC`. `image.png` and the raw RC4 tail
do not match (the payloads are encoded there; use the extractor first).

## 8. Extractor validation

`extractor/tests/test_extract.py` holds six unit tests (RC4 known vector,
host-tail, image-tail, fdat, ehost, tad round-trip). All six pass.

Against the reference files:

| Command | Expected SHA-256 match |
|---|---|
| `host-tail dpr8q2.exe` | `8d0379b4…6a7370` ✓ |
| `image-tail image.png` | `310a1b9d…9b955` ✓ |
| `fdat f.dat` | `9c90b94e…e7898` ✓ |

## 9. Limitations and evidence quality

- Enumerations (`XPSPLOG_1..8`, `PhilipsCoInitialize`, `Edge`) and constants were
  verified by disassembly/manual decoding; some internal function names are
  inferred from call patterns, not from debug symbols.
- Domain names beyond the two OSS buckets (`ttianyancha.net`,
  `obsidianso.com`, `signu.eu.cc`, `static.soilk.eu.cc`) come from earlier
  reconnaissance and are **unconfirmed**; Suricata rules for them are marked
  low-confidence.
- Victim telemetry (aggregated C2 reports listing Chinese IPs) is intentionally
  not published in this repository.
- Rules are hunting/triage aids; file-based rules do not cover in-memory-only
  stages or runtime-decoded strings (Task1, TCLService, `ranchserv.jpg` are
  decoded at runtime inside `image.dll`).

## 10. References

- MITRE ATT&CK: T1574.002, T1547.001, T1053.005, T1543.003, T1068, T1562.001,
  T1027, T1140, T1071.001, T1105, T1059.003, T1204.002
- Adlice RogueKiller (legitimate owner of the abused driver)
- Project repository: https://github.com/lingxueji587-bot/silverfox
