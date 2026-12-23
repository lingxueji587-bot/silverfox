# SilverFox / ValleyRAT loader-chain detection & analysis kit

[![ci](https://github.com/lingxueji587-bot/silverfox/actions/workflows/ci.yml/badge.svg)](https://github.com/lingxueji587-bot/silverfox/actions/workflows/ci.yml)

Detection rules, an artifact decoder, IOC/STIX data and a technical write-up for
the SilverFox (ValleyRAT, "银狐") loader chain.

- **No live malware is included.** The extractor transforms bytes you supply.
- **License:** [Apache-2.0](LICENSE).

## Contents

| Path | Description |
|---|---|
| [`docs/technical-report.md`](docs/technical-report.md) | Chain anatomy, encoding constants (RC4 / rolling XOR / DWORD-chain XOR / KEY32), persistence, BYOVD, C2 protocol and limitations |
| [`extractor/silverfox_extract.py`](extractor/silverfox_extract.py) | Python 3 decoder: `host-tail`, `image-tail`, `fdat`, `ehost`, `tad`, `scan` |
| [`extractor/tests/`](extractor/tests) | 6 unit tests (all passing) |
| [`rules/yara/silverfox_chain.yar`](rules/yara/silverfox_chain.yar) | 12 YARA rules covering host exe, XPSPLOG.dll, image.dll, final RAT, persistence strings, BYOVD, shellcode, OSS slots, mutexes |
| [`rules/sigma/`](rules/sigma) | 6 Sigma rules: Task1 Defender exclusion, Run-key masquerade, Temp `.jpg` driver load, Edge update task, ranchserv drop, TCLService driver service |
| [`rules/suricata/silverfox.rules`](rules/suricata/silverfox.rules) | OSS bucket DNS, UA `OneDrive` `/tad` `/gp.dat` `/f.dat` fetches, C2 `8.218.106.149:7000`, plus low-confidence recon domains |
| [`iocs/silverfox_ioc_list.md`](iocs/silverfox_ioc_list.md) | Hash / path / registry / task / device / network / constant IOC list (sanitized) |
| [`iocs/stix/silverfox.stix.json`](iocs/stix/silverfox.stix.json) | STIX 2.1 bundle (84 objects: identity, malware, indicators, ATT&CK patterns, relationships) |
| [`detections/splunk/`](detections/splunk) | 6 Sigma-derived Splunk SPL queries (`splunk_windows` pipeline) |
| [`detections/defender-xdr/`](detections/defender-xdr) | 6 Sigma-derived Defender XDR KQL queries (`microsoft_xdr` pipeline) |
| [`detections/elastic-eql/`](detections/elastic-eql) | 6 Sigma-derived Elastic EQL queries (`ecs_windows` pipeline) |
| [`scripts/`](scripts) | `convert_sigma.py` (generate platform queries), `validate_rules.py` (rule / STIX gate), `build_release.py` (deterministic zip + manifest) |
| [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | CI: validate rules + unit tests + build artifact; re-check Sigma conversions |

## Quick start

```bash
# decode artifacts
python extractor/silverfox_extract.py host-tail  dpr8q2.exe   --out tail.bin
python extractor/silverfox_extract.py image-tail image.png    --out image.dll
python extractor/silverfox_extract.py fdat       f.dat        --out f.dat.dec

# run tests (no samples required)
python -m unittest discover -s extractor/tests

# scan a directory of artifacts
python extractor/silverfox_extract.py scan ./samples

# compile YARA rules (requires yara-python)
python -c "import yara; yara.compile(filepath='rules/yara/silverfox_chain.yar')"
```

## Chain at a glance

```
host exe (dpr8q2.exe, PhilipsSpeechDriverConfiguration)
  ├─ sideloads XPSPLOG.dll (exports XPSPLOG_1..8)
  ├─ tail: marker 2D C4 BA CE 4F 6A FC EB + RC4 ("NYGpuKKiU7?[0kt") → stage-2
  └─ image.png (tail: [u32 offset][u8 key] + rolling XOR) → image.dll
       ├─ export PhilipsCoInitialize
       ├─ persistence: Task1 (Defender exclusion via SYSTEM task),
       │               MicrosoftEdgeUpdateTask* (ITaskService COM),
       │               Run key "Alibaba SecurityHealth*" / "Tencent SecurityHealth"
       ├─ BYOVD: drops TrueSight.sys as C:\Windows\Temp\ranchserv.jpg,
       │         service TCLService, device \\.\TrueSight, IOCTL 0x22E044
       └─ f.dat (DWORD-chain XOR)  /  ehost / /tad config (KEY32, Ed25519)

rundll32.dat (export Edge) → C2 8.218.106.149:7000
  frames: ((b ^ 0xFC) + 0x31) & 0xFF
```

Key SHA-256 values (full list in the IOC document):

| Artifact | SHA-256 |
|---|---|
| host exe `dpr8q2.exe` | `6d6ba2bc9ad414837826f7278bc3e0116f1aeda02d0c2284ed65819f5d9180a8` |
| `XPSPLOG.dll` | `afbaa946f34da2a41218d288461eea42cb8991f3172b2a3811981061ebf3ef2d` |
| `image.png` | `8359c28362f9b1361f0768d930508845d0b13615b8246a145fdcd4c6229cb95b` |
| `image.dll` | `310a1b9d63aef275c93b3387a2652ee2261dc1a8e4a8b4537dbe03dbae79b955` |
| `rundll32.dat` (`Edge`) | `4f67662ae285337b17e537147e4783a6f307b25d61b362e7908b2595c4188f2a` |
| `drops.jpg` tail shellcode | `8a39f8cd0918fb04ebf9e78053dffb5e15e73f3e48fb1c824a0a13581ac75041` |

## Validation

- `extractor/tests` — 6/6 unittest OK; CLI on reference artifacts reproduces all
  three known hashes (`known_sha256_match: true`).
- YARA compiled with yara-python 4.5.4; against decoded reference files:
  `dpr8q2.exe` → `SilverFox_Loader_HostExe`, `SilverFox_DropMarker`;
  `XPSPLOG.dll` → `SilverFox_Loader_XPSPLOG_Exports`;
  `image.dll` → `SilverFox_Loader_ImageDll`;
  `rundll32.dat` → `SilverFox_FinalRAT_Edge`;
  `drops` shellcode → `SilverFox_Shellcode_JDBC`.
  `image.png` and the raw RC4 tail intentionally do not match (encoded).
- All six Sigma YAML files parse and all 12 YARA rules compile.

## Detection as code

Sigma rules are the source of truth for the platform queries. Regenerate and
verify them after editing `rules/sigma/`:

```bash
# requires:
#   pip install pyyaml "sigma-cli==4.2.0" "pySigma>=2.4,<3" \
#     "pySigma-backend-splunk==3.3.0" "pySigma-backend-elasticsearch==2.3.0"
#   pip install --no-deps "pySigma-backend-kusto==1.0.1" certifi
python scripts/convert_sigma.py            # write detections/
python scripts/convert_sigma.py --check    # CI mode, fails if stale
python scripts/validate_rules.py           # YARA/Sigma/Suricata/STIX gate
python scripts/build_release.py --out dist # deterministic zip + manifest.json
```

`validate_rules.py` compiles all YARA rules (via `yara-python`), parses the
Sigma YAML files and checks required metadata + ATT&CK tags, sanity-checks the
Suricata rules (unique `sid`, balanced parentheses) and validates the STIX
bundle (unique ids, indicator patterns). CI runs this gate, the extractor unit
tests, the release build and the Sigma conversion check on every push and PR.

## Scope and caution

- Rules target the specific loader chain; several strings (Task1, TCLService,
  `ranchserv.jpg`) are decoded at runtime and therefore only match unpacked or
  memory-extracted artifacts.
- **`TrueSight.sys` is a legitimate Adlice Software / RogueKiller driver** abused
  via BYOVD. Do not block it by filename or hash alone — see
  `docs/technical-report.md` §5 for the safer indicators.
- Four domains in the Suricata rule set (`signu.eu.cc`, `static.soilk.eu.cc`,
  `ttianyancha.net`, `obsidianso.com`) and IP `104.224.129.217` are unconfirmed
  reconnaissance hits and are marked low-confidence.
- Victim telemetry (victim IP addresses) is intentionally omitted.

## Contributing

Issues and pull requests with additional hashes, decoder variants or false-positive
reports are welcome. Please attach no live samples — describe artifacts by hash
and layout.

## References

- MITRE ATT&CK techniques: T1574.002, T1547.001, T1053.005, T1543.003, T1068,
  T1562.001, T1027, T1140, T1071.001, T1105, T1059.003, T1204.002
- Adlice RogueKiller (legitimate vendor of the abused TrueSight driver)
- Project repository: https://github.com/lingxueji587-bot/silverfox
