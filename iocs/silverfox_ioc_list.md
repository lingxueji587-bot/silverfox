# SilverFox / ValleyRAT — IOC list (2026-12-22)

*License: Apache-2.0. Sanitized: no victim IP addresses are included.*

## 1. Sample hashes (SHA-256)

| Name | Size | SHA-256 |
|---|---|---|
| `dpr8q2.exe` — host exe (from ooo.jpg) | 149,320 | `6D6BA2BC9AD414837826F7278BC3E0116F1AEDA02D0C2284ED65819F5D9180A8` |
| `XPSPLOG.dll` — sideloaded DLL (from t2t.jpg) | 4,812,816 | `AFBAA946F34DA2A41218D288461EEA42CB8991F3172B2A3811981061EBF3EF2D` |
| `image.png` — carrier (from t3t.jpg) | 5,124,053 | `8359C28362F9B1361F0768D930508845D0B13615B8246A145FDCD4C6229CB95B` |
| `image.dll` — stage loader (decoded tail) | 5,122,560 | `310A1B9D63AEF275C93B3387A2652EE2261DC1A8E4A8B4537DBE03DBAE79B955` |
| `rundll32.dat` export `Edge` — final RAT (from ff4.jpg) | 364,544 | `4F67662AE285337B17E537147E4783A6F307B25D61B362E7908B2595C4188F2A` |
| `drops.jpg` tail x64 shellcode | 26,629 | `8A39F8CD0918FB04EBF9E78053DFFB5E15E73F3E48FB1C824A0A13581AC75041` |
| `dpr8q2_tail_rc4.bin` — host tail payload | 5,640 | `8D0379B49E1BEF29FCE65CF3313739EA818DBD90FA3F87775DD20C3CED6A7370` |
| `f.dat` — config ciphertext | 879 | `45F102081E6671AC26678BB112AC0FBB29801E8FB0AC624915D355B0211E9654` |
| `f.dat.dec.bin` — config decoded | 879 | `9C90B94E087ADC1EA481591144E122518A3815AC4EB4D74F45BE5F7F06DE7898` |
| `TrueSight.sys` — BYOVD driver (legitimate Adlice/RogueKiller component, abused) | 28,272 | `1db3ff6e4c3a22a8c34c05328de28e076564166d06fc8cb8ba00d2276c414f3a` |

> Note: the last entry is a signed legitimate driver. Do not block on the hash or
> name alone — use its placement (Temp `.jpg`, service `TCLService`) as the
> indicator.

## 2. Paths / file names

- `C:\Program Files (x86)\<6 alnum>\<6 alnum>.exe` — host exe directory also holds `XPSPLOG.dll`, `image.png`
- `C:\Windows\Temp\ranchserv.jpg` — `TCLService` driver path
- `C:\Windows\Temp\ranchserv.b64` — intermediate
- `C:\Program Files\Common Files\scvhost.exe` — copied `image.dll`
- `C:\Users\Public\ss-cn-hangzhou.aliyuncs.com\qd.d` — string in `image.dll` data
- `Music\destopbak.` — string in `image.dll` data (purpose unconfirmed)
- `T:\Gifxird Wzcvj (o86)\` — string inside shellcode
- Chain source file names: `drops.jpg` `ooo.jpg` `t2t.jpg` `t3t.jpg` `ff4.jpg` `gp.dat` `f.dat`

## 3. Registry

- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` → `Alibaba SecurityHealth*`, `Tencent SecurityHealth`
- `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths` — written by Task1
- `SOFTWARE\Microsoft\Windows\CurrentVersion\Run` — string in `rundll32.dat!Edge`
- `SOFTWARE\JDBCC` — shellcode string
- `HKLM\SOFTWARE\Policies\Microsoft\Windows\System\ConsentPromptBehaviorAdmin` — read by `image.dll` (0x1B82E70)
- `HKCU\Software\Micrkusite` → `dint` / `assion` / `ftime` / `ehost` / `ehost1` / `ehost2`

## 4. Service / scheduled tasks

- Service `TCLService` — KERNEL_DRIVER, AUTO_START, binPath `C:\Windows\Temp\ranchserv.jpg`
- Task `Task1` — `cmd.exe /c SCHTASKS /Create /F /TN "Task1" /SC ONCE /ST 00:00 /RL HIGHEST /RU "SYSTEM" /TR "cmd.exe /c reg add \"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\" /v \"%s\" /t REG_DWORD /d 0 /f" & SCHTASKS /Run /TN "Task1" & SCHTASKS /Delete /TN "Task1" /F`
- Task `MicrosoftEdgeUpdateTask<6–8 [a-z0-9]>` — ITaskService COM, Trigger1/2/3, PT0S/PT1M

## 5. Device / IOCTL

- `CreateFileW(L"\\\\.\\TrueSight", 0xC0000000, 0, 0, 3, 0x80, 0)`
- `DeviceIoControl(h, 0x22E044, in=4B, out=8B)` (up to 5 rounds)
- Full IOCTL set: `0x22DC00`, `0x22E000`–`0x22E018`, `0x22E044`

## 6. Network

- Final RAT: `8.218.106.149:7000` (frame `((b ^ 0xFC) + 0x31) & 0xFF`)
- OSS buckets: `2027mz.oss-cn-hangzhou.aliyuncs.com`, `xi12gd.oss-cn-beijing.aliyuncs.com`
- URL suffixes: `/gp.dat` `/f.dat` `/drops.jpg` `/ooo.jpg` `/t2t.jpg` `/t3t.jpg` `/ff4.jpg`
- User-Agent: `OneDrive`
- RAT URL templates: `http://%s/%d.dll`, `http://%s/ip.txt`
- `/tad` slot (reference): 768 B, MD5 `241258b559374d8abc4fb7eb644da51f`

## 7. Exports / strings / PDB

- `XPSPLOG.dll` exports: `XPSPLOG_1` … `XPSPLOG_8` (RVA 0x1F90 / 0x1FB0 / 0x1FC0); host imports by ordinal 8,4,7,6,3,2
- `image.dll` export: `PhilipsCoInitialize` (RVA 0x1060)
- `rundll32.dat` export: `Edge`
- PDB: `F:\4.7.471.07\Sources\_bin\32\Release\PhilipsSpeechDriverConfiguration.pdb`
- Version resource: `Philips Speech Driver Client Configuration` / `PhilipsSpeechDriverConfiguration.exe` / Speech Processing Solutions GmbH / DigiCert timestamp 2023
- Mutexes: `Global\MyApp_ElevatedMutex`, `Global\MyApp_ElevatedReady`
- AV list strings: 215 entries (e.g. `360tray.exe`, `360safe.exe`)

## 8. Encoding / decoding constants

- Image tail 5-byte metadata: `[u32 LE offset][u8 key]`, from offset: `b ^= key; key++`
- Host tail: marker `2D C4 BA CE 4F 6A FC EB`, RC4 key `NYGpuKKiU7?[0kt`
- f.dat: DWORD-chain XOR (key = last file-order byte of previous ciphertext DWORD)
- `/tad`: Ed25519 verify (patch `0x31254` `85c0` → `31c0`) + 32-byte XOR with
  `KEY32 = 0cab45c1ce622564c8c22cff925fa44d500d7627209e2f5479154463a9e26d9b`
  (same 32 bytes are the Ed25519 public key)
- Edge frame: `((b ^ 0xFC) + 0x31) & 0xFF`
- `0x1B866F0`: in-memory PE loader (bsearch `Edge`, calls export)

## 9. GUIDs

- `{2FABA4C7-4DA9-4013-9697-20CC3FD40F85}` IID_ITaskService @ 0x1BB5058
- `{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}` CLSID_TaskScheduler @ 0x1BB5068
- `{4C3D624D-FD6B-49A3-B9B7-09CB3CD3F047}` @ 0x1BB5078

## 10. Unconfirmed / hunting only

These names come from earlier reconnaissance and were not confirmed in the
decoded artifacts:

- `signu.eu.cc`, `static.soilk.eu.cc`, `ttianyancha.net`, `obsidianso.com`
- `104.224.129.217` (AS25820)

Machine-readable version: `iocs/stix/silverfox.stix.json` (STIX 2.1, 84 objects).
