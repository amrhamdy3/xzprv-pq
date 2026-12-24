# Trial demo builds

Prebuilt trial binaries of the prototype in this repository, one per operating
system, for someone who wants to see the post-quantum round trip without
installing Python.

**Read this first.** These are trial builds of a research prototype. This is not
a wallet. It holds no funds and no keys, and it cannot send, receive or store
any funds. Every key it makes exists only in memory and is gone when the program
exits. Nothing it does touches a network.

Each binary is built on the operating system it is published for, and the CI job
that builds it then runs it on that same machine and requires the line
`DEMO RESULT: PASS (8 of 8 checks)` in the output. A green build means the
artifact actually ran where it was built. The workflow is
`.github/workflows/demo-builds.yml`; every run and its smoke-test output are
under the repository's Actions tab.

## Every binary names its own source

Before the build, the job writes the commit SHA and the demo tag into
`xzprv_pq/_buildinfo.py`. The demo prints both in its banner and again beside the
verdict, and the same job then requires that commit SHA to appear in the output
it captured from the binary it just ran. So a downloaded asset can be tied to a
commit without trusting anyone's word for it: the banner and the workflow run
must name the same commit.

## Download

Release page: <https://github.com/amrhamdy3/xzprv-pq/releases/tag/v0.1.0-demo.3>

No account is needed: the files are attached to the public release page.
Download the file for your machine, plus `SHA256SUMS.txt`.

| your machine | file |
| --- | --- |
| Linux, Intel or AMD 64-bit | `xzprv-pq-demo-linux-x86_64` |
| Windows 10 or 11, 64-bit | `xzprv-pq-demo-windows-x64.exe` |
| macOS on Apple silicon (M1 and later) | `xzprv-pq-demo-macos-arm64` |
| macOS on an Intel Mac | `xzprv-pq-demo-macos-x86_64` |

## Check the checksum first

`SHA256SUMS.txt` lists one line per file: the SHA-256 hash, two spaces, the file
name. Check the file you downloaded against it.

The list covers every file in the release, so the check has to be told to skip
the ones you did not download.

Linux (in the download folder):

```sh
sha256sum -c --ignore-missing SHA256SUMS.txt
```

macOS:

```sh
shasum -a 256 -c --ignore-missing SHA256SUMS.txt
```

Windows PowerShell (prints the hash; compare it with the line in `SHA256SUMS.txt`):

```powershell
Get-FileHash .\xzprv-pq-demo-windows-x64.exe -Algorithm SHA256
```

Each file you downloaded prints `OK`; a file that does not match prints `FAILED`,
and that download is not the artifact that was built. One line of the published
list needs the caveat: the Windows entry in `SHA256SUMS.txt` ends with a carriage
return, so on Linux and macOS that one line is skipped rather than checked. Check
the `.exe` on Windows with `Get-FileHash` above.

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

Eight checks, each with a PASS, and a final verdict:

```
==============================================================
 XZprv post-quantum prototype -- TRIAL DEMO BUILD
==============================================================
 package    xzprv-pq 0.1.0
 demo tag   v0.1.0-demo.3
 commit     <the 40-character commit this build came from>
--------------------------------------------------------------
 This is a trial build of a research prototype. It is NOT a
 wallet. It holds no funds and no keys. It cannot send,
 receive or store XMR or ZEC. The keys below exist only in
 memory and are gone when this program exits.
==============================================================

[1/8] hybrid KEM keygen and agree (X25519 + ML-KEM-768)            PASS  32-byte secret, both sides equal
[2/8] tampered KEM ciphertext refused                              PASS  both halves rejected
[3/8] KEM ciphertext spliced from two sessions refused             PASS  spliced ciphertext gives neither session's secret
[4/8] published KEM vector reproduces (ciphertexts in transcript)  PASS  published vector reproduces: both ciphertexts and both keys are in the transcript
[5/8] hybrid signature sign and verify (Ed25519 + ML-DSA-65)       PASS  3373-byte signature, verifies and stays bound to its message
[6/8] tampered signature refused                                   PASS  both halves rejected
[7/8] spliced composite signing key refused                        PASS  spliced composite key and paired signatures refused
[8/8] measured sizes match the specification                       PASS  encoded KEM key 1230 B, ciphertext 1134 B, signature 3387 B

--------------------------------------------------------------
 What just happened: this build made a throwaway hybrid key,
 agreed a secret with itself, spliced two identities and two
 ciphertexts together and watched the library refuse them,
 signed a fixed message, and reproduced the published
 conformance vector from its ciphertext alone. Nothing was
 saved and nothing touched a network.
--------------------------------------------------------------

environment: <your OS and machine>, Python <version>, 64-bit
build: xzprv-pq 0.1.0, tag v0.1.0-demo.3, commit <the same commit as the banner>

DEMO RESULT: PASS (8 of 8 checks)
Trial build of a prototype. Not a wallet. It holds no funds.
```

The exact machine, Python version and timings differ per build; the eight PASS
lines, the commit in the banner and the final verdict do not.

The demo.3 binaries print "XMR or ZEC" on that line, as the block above shows:
they were built while this prototype still named a second chain. The source in
this repository now says "any funds", and the next tag will print that. Neither
build touches a wallet, a key or a network.

The same applies to two check names and to the closing block. The binaries say a
tampered ciphertext is "refused"; the source now says the tampered half "gives a
different secret", because the KEM has no error signal to refuse with, and the
next tag will print that. The check itself is unchanged: a flipped bit in either
half must not reproduce the real secret.

## What it does

- Generates a hybrid key agreement key: X25519 with ML-KEM-768, agrees a shared
  secret with itself and checks both sides match.
- Flips one bit in each half of the ciphertext and checks the tampered value
  never reproduces the real secret. The KEM has no error signal, so a different
  secret is the result to expect here, not an exception: this check is the
  reason the specification says a protocol built on the KEM must confirm the
  secret before it trusts a handshake.
- Slices a ciphertext together out of two separate sessions to the same key (the
  classical half from one, the post-quantum half from the other) and checks the
  result is not either session's secret.
- Recomputes the published conformance vector from `vectors.json`: one fixed
  ciphertext, one fixed key pair, and the 32-byte secret the implementation must
  derive from them.
- Generates a hybrid signing key (Ed25519 with ML-DSA-65), signs a fixed message,
  verifies it, and checks the signature does not verify against a different
  message.
- Flips one bit in each half of the signature and checks both are refused.
- Runs the actual splice attack on the composite signing key: Alice and Mallory
  each sign the same message, the attacker pairs Alice's classical public half
  with Mallory's post-quantum half and pairs the two signatures to match, and the
  check requires the verifier to say no.
- Measures the encoded sizes and compares them with the numbers in
  `docs/spec.md`, which also proves the binary is running the real primitives.

## What a PASS proves, and what it does not

Each check is a single experiment, and it is worth being exact about which one
covers which property.

| check | the property it demonstrates | what it would take to make it fail |
| --- | --- | --- |
| 1, 2 | the two halves agree, and a changed ciphertext does not silently produce the real secret | a broken agreement, or a decapsulation that ignores tampering |
| 3 | a ciphertext built from two sessions is not accepted as either session's secret | a combiner that would hand back a real session secret for a mixture |
| 4 | the combined secret is a transcript hash over both ciphertexts, both public keys and both shared secrets | any change to what the combiner covers: this vector's secret stops reproducing |
| 5, 6 | a signature verifies, stays bound to its message, and a changed half is refused | a signature that is not checked, or one that is not bound to the message |
| 7 | a composite signing key spliced from two identities cannot reuse the signatures of either | a signature that does not bind the composite public key |
| 8 | the binary is running the primitives whose sizes `docs/spec.md` states | a different or substituted implementation |

Checks 3, 4 and 7 exist because an earlier build of this demo printed PASS while
the construction underneath it was broken: that build's five checks passed with
the key-binding fix reverted and with the KEM combiner reverted. The new checks
were tested the same way they are meant to be trusted: each fix was reverted in a
scratch copy, the demo was rebuilt and run, and it failed. Reverting the
key-binding fix makes check 7 FAIL. Reverting the ciphertext binding makes check
4 FAIL. Check 3 alone does not catch that revert, because substituting a
ciphertext also changes the shared secret inside it; check 4 is the one with
teeth, and it is the reason the vector is embedded in the demo.

What a PASS does not prove:

- It is not an audit and not a security claim. Nothing here has been reviewed by
  anyone but its author.
- It does not show that the hybrid construction is safe to ship, only that these
  specific behaviours hold in this build.
- Checks 3 and 7 are single experiments, not proofs. They show the attack this
  demo implements is refused; they cannot show that no other attack exists.
- It does not prove that Monero is post-quantum, or that this hybrid is what
  a wallet should ship. `docs/quantum-readiness.md` says what it does and does
  not prove.
- It is not constant-time by claim, and no timing measurements are made.

## What it does not do

- It is not a wallet and not a security claim. No wallet code is involved.
- It never creates, reads, stores or spends wallet keys or funds.
- It writes no files and makes no network connections.

## If it fails

Send back the whole output, including the banner and the `environment:` and
`build:` lines, plus the file name you ran, the SHA-256 you checked, and how you
ran it (double-click, Terminal, PowerShell). If it fails at the checksum step,
say so and stop: that means the download is not the artifact that was built.

## Run it from source instead

If the binary will not run on your machine, the same demo runs from a checkout
with Python 3.10 or newer:

```sh
git clone https://github.com/amrhamdy3/xzprv-pq && cd xzprv-pq
python3 -m venv .venv && . .venv/bin/activate
python3 -m pip install .
python3 demo.py
```

Run from a checkout, the banner says the commit is unknown, because nothing
stamped it: that line is written by the build job. Everything else is the same.

`python3 -m xzprv_pq` runs the shorter original demo, and
`python3 -m unittest discover -s tests -t . -v` runs the test suite.
