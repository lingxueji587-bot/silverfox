# silverfox_extract

Decode the SilverFox / ValleyRAT loader-chain artifacts. Pure Python 3 (no
third-party dependencies). It only transforms bytes you supply — no malware is
included.

## Subcommands

| Command | Input | What it does |
|---|---|---|
| `host-tail FILE [--out P]` | host exe (`dpr8q2.exe`) | finds marker `2D C4 BA CE 4F 6A FC EB`, RC4-decrypts the tail with key `NYGpuKKiU7?[0kt` |
| `image-tail FILE [--out P]` | `image.png` / `image.dll` carrier | reads the last 5 bytes `[u32 LE offset][u8 key]`, XORs from `offset` to `len-5` with a rolling key (`key++` per byte) |
| `fdat FILE [--out P]` | `f.dat` | DWORD-chain XOR; key for each 4-byte group is the file-order last byte of the previous ciphertext DWORD |
| `ehost FILE [--out P]` | `ehost*` registry blob (hex text or raw binary) | `[DWORD LE len][XOR(url, KEY32)]` |
| `tad FILE [--out P]` | `/tad` response body | splits 64-byte Ed25519 signature, XORs the body with `KEY32`, reports verification status |
| `scan DIR` | directory | runs `analyse_file` on every file, prints JSON list |

The JSON summary goes to stdout; decoded payloads are written only when
`--out` is given. Exit code 2 means the expected structure (e.g. marker) was not
found.

## Examples

```bash
python silverfox_extract.py host-tail dpr8q2.exe --out dpr8q2_tail.bin
python silverfox_extract.py image-tail image.png --out image.dll
python silverfox_extract.py fdat f.dat --out f.dat.dec
python silverfox_extract.py tad tad.bin --out payload.bin
python silverfox_extract.py scan ./samples
```

The output includes `payload_sha256` and `known_sha256_match` (compared with the
reference values in §1 of `docs/technical-report.md`), plus extracted
`ipv4` / `domain` / `url` candidates when applicable.

## Constants

Recovered from the chain (see `docs/technical-report.md` §2):

- `HOST_TAIL_MARKER = 2d c4 ba ce 4f 6a fc eb`
- `HOST_TAIL_KEY = NYGpuKKiU7?[0kt`
- `KEY32 = 0cab45c1ce622564c8c22cff925fa44d500d7627209e2f5479154463a9e26d9b`
  (used both as the XOR key and as the Ed25519 public key for `/tad`)

## Tests

```bash
python -m unittest discover -s tests
```

Six unit tests cover the RC4 vector, host tail, image tail, fdat, ehost and tad
round-trip.

## Limitations

- Decoders assume the reference layouts. Variants with different marker/key
  will return "not found" rather than guessing.
- `tad` needs the `cryptography` package to verify the Ed25519 signature;
  without it the tool still decodes the body and reports the signature as
  unchecked.
- This is a triage tool: do not run it on live memory dumps you have not
  collected according to your IR procedure.
