# Trial demo builds

Prebuilt trial binaries of the prototype in this repository, one per operating
system, for someone who wants to see the post-quantum round trip without
installing Python.

**Read this first.** These are trial builds of a research prototype. This is not
a wallet. It holds no funds and no keys, and it cannot send, receive or store
XMR or ZEC. Every key it makes exists only in memory and is gone when the program
exits. Nothing it does touches a network.

Each binary is built on the operating system it is published for, and the CI job
that builds it then runs it on that same machine and requires the line
`DEMO RESULT: PASS (5 of 5 checks)` in the output. A green build means the
artifact actually ran where it was built. The workflow is
`.github/workflows/demo-builds.yml`; every run and its smoke-test output are
under the repository's Actions tab.

## Download

Release page: <https://github.com/amrhamdy3/xzprv-pq/releases/tag/v0.1.0-demo.2>

The repository is private, so downloading needs the GitHub account that has
access to it. Download the file for your machine, plus `SHA256SUMS.txt`.

| your machine | file |
| --- | --- |
| Linux, Intel or AMD 64-bit | `xzprv-pq-demo-linux-x86_64` |
| Windows 10 or 11, 64-bit | `xzprv-pq-demo-windows-x64.exe` |
| macOS on Apple silicon (M1 and later) | `xzprv-pq-demo-macos-arm64` |
| macOS on an Intel Mac | `xzprv-pq-demo-macos-x86_64` |

## Check the checksum first

`SHA256SUMS.txt` lists one line per file: the SHA-256 hash, two spaces, the file
name. Check the file you downloaded against it.

Linux (in the download folder):

```sh
sha256sum -c SHA256SUMS.txt
```

macOS:

```sh
shasum -a 256 -c SHA256SUMS.txt
```

Windows PowerShell (prints the hash; compare it with the line in `SHA256SUMS.txt`):

```powershell
Get-FileHash .\xzprv-pq-demo-windows-x64.exe -Algorithm SHA256
```

The check reports an error if the file is not the one that was built.

## Run it

### Linux

```sh
chmod +x xzprv-pq-demo-linux-x86_64
./xzprv-pq-demo-linux-x86_64
```

The binary is built on Ubuntu 22.04, so it needs glibc 2.35 or newer (Ubuntu
22.04 and later, Debian 12 and later, Fedora 36 and later, and similar).

### Windows

Double-click `xzprv-pq-demo-windows-x64.exe`, or run it from PowerShell:

```powershell
.\xzprv-pq-demo-windows-x64.exe
```

Windows SmartScreen will say "Windows protected your PC" because the build is
not code-signed. Choose **More info**, then **Run anyway**. If a console window
opens and closes before you can read it, run it from PowerShell as above so the
output stays on screen.

### macOS

The binary is not signed or notarised, so a double-click is blocked by Gatekeeper.
Run it from Terminal instead, in the download folder:

```sh
chmod +x xzprv-pq-demo-macos-arm64
xattr -d com.apple.quarantine xzprv-pq-demo-macos-arm64
./xzprv-pq-demo-macos-arm64
```

On an Intel Mac use `xzprv-pq-demo-macos-x86_64`. If `xattr` answers "No such
xattr", the download did not carry the quarantine flag and there is nothing to
clear.

The Intel build is the slow row in CI, and the reason is worth knowing: the
`cryptography` package publishes no macOS x86_64 wheel, so that job compiles it
from source instead of downloading it, and takes minutes where the Linux,
Windows and Apple silicon jobs take seconds. A run's length is therefore bounded
by the Intel row. It is kept in the matrix because Intel Macs are a real
platform, and it does go green. If macOS still refuses the binary, the fallback that always works is
running the demo from source with the four commands in the next section.

## What you should see

Five checks, each with a PASS, and a final verdict:

```
[1/5] hybrid KEM keygen and agree (X25519 + ML-KEM-768)       PASS  32-byte secret, both sides equal
[2/5] tampered KEM ciphertext refused                         PASS  both halves rejected
[3/5] hybrid signature sign and verify (Ed25519 + ML-DSA-65)  PASS  3373-byte signature, verifies and stays bound to its message
[4/5] tampered signature refused                              PASS  both halves rejected
[5/5] measured sizes match the specification                  PASS  encoded KEM key 1230 B, ciphertext 1134 B, signature 3387 B

environment: <your OS and machine>, Python <version>, 64-bit

DEMO RESULT: PASS (5 of 5 checks)
Trial build of a prototype. Not a wallet. It holds no funds.
```

The exact machine, Python version and timings differ per build; the five PASS
lines and the final verdict do not.

## What it does

1. Generates a hybrid key agreement key: X25519 with ML-KEM-768.
2. Agrees a shared secret with itself and checks both sides match.
3. Flips one bit in each half of the ciphertext and checks the tampered value is
   refused instead of silently producing a wrong secret.
4. Generates a hybrid signing key: Ed25519 with ML-DSA-65, signs a fixed
   message, verifies it, and checks the signature does not verify against a
   different message.
5. Flips one bit in each half of the signature and checks both are refused.
6. Measures the encoded sizes and compares them with the numbers in
   `docs/spec.md`, which also proves the binary is running the real primitives.

## What it does not do

- It is not a wallet and not a security claim. No wallet code is involved.
- It never creates, reads, stores or spends XMR or ZEC keys or funds.
- It writes no files and makes no network connections.
- It is not audited, and it is not constant-time by claim.
- It does not prove that XMR or ZEC are post-quantum, or that this hybrid is
  what a wallet should ship. `docs/quantum-readiness.md` says what it does and
  does not prove.

## If it fails

Send back the whole output, including the `environment:` line, plus the file
name you ran, the SHA-256 you checked, and how you ran it (double-click,
Terminal, PowerShell). If it fails at the checksum step, say so and stop: that
means the download is not the artifact that was built.

## Run it from source instead

If the binary will not run on your machine, the same demo runs from a checkout
with Python 3.10 or newer:

```sh
git clone https://github.com/amrhamdy3/xzprv-pq && cd xzprv-pq
python3 -m venv .venv && . .venv/bin/activate
python3 -m pip install .
python3 demo.py
```

`python3 -m xzprv_pq` runs the shorter original demo, and
`python3 -m unittest discover -s tests -t . -v` runs the 52-test suite.
