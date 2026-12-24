Trial demo builds of the post-quantum prototype, for Linux, Windows and macOS.

**This is a trial build of a research prototype. It is not a wallet. It holds no
funds and no keys, and it cannot send, receive or store any funds.** Every key
it makes lives in memory and is gone when the program exits. It writes no files
and opens no network connections. It is not audited.

Each binary below was built on the operating system it is for, by
`.github/workflows/demo-builds.yml`. The same job then ran the test suite on that
machine, ran the built binary on it, and required `DEMO RESULT: PASS (8 of 8
checks)` in the output before the artifact was kept. The smoke-test output of
every build is attached to its workflow run under the repository's Actions tab.

Every binary names the commit it was built from. The build writes the commit SHA
and the demo tag into the binary, the banner prints both, and the build job
requires that same SHA in the output it captured from the binary it just ran. The
line under the verdict repeats it, so a downloaded file can be tied to a commit
without trusting this text.

What each binary does when you run it:

1. Hybrid key agreement, X25519 with ML-KEM-768: generate, agree, compare both sides.
2. Flip one bit in each half of the ciphertext and check the tampered value never
   reproduces the real secret. There is no error signal to check: a different
   secret is the expected result, and that is what the check requires.
3. Splice a ciphertext from two sessions to the same key and check it is not either
   session's secret.
4. Recompute the published conformance vector from `vectors.json`: one fixed
   ciphertext and the 32-byte secret the implementation must derive from it.
5. Hybrid signature, Ed25519 with ML-DSA-65: sign a fixed message and verify it.
6. Flip one bit in each half of the signature and check both are refused.
7. Run the actual splice attack on the composite signing key: two identities, the
   classical half of one paired with the post-quantum half of the other, and the
   signatures paired to match. The verifier must say no.
8. Measure the encoded sizes and compare them with the numbers in the specification.

Checks 3, 4 and 7 are new in this tag. They are here because the previous demo's
five checks all printed PASS with the key-binding fix reverted and with the KEM
combiner reverted: a PASS said nothing about either. Each new check was tested by
reverting the fix it covers in a scratch copy and confirming the demo fails.
Reverting the key binding makes check 7 fail; reverting the ciphertext binding
makes check 4 fail. `DEMO.md` states exactly what a PASS proves and what it does
not.

Which file to download:

| your machine | file |
| --- | --- |
| Linux, x86_64 | `xzprv-pq-demo-linux-x86_64` (built on Ubuntu 22.04; needs glibc 2.35 or newer) |
| Windows 10/11, x64 | `xzprv-pq-demo-windows-x64.exe` (unsigned: SmartScreen needs More info, then Run anyway) |
| macOS, Apple silicon | `xzprv-pq-demo-macos-arm64` (unsigned: `xattr -d com.apple.quarantine` first, or run from source) |
| macOS, Intel | `xzprv-pq-demo-macos-x86_64` (same Gatekeeper note; this is the slow build, see `DEMO.md`) |

Running it:

```sh
chmod +x xzprv-pq-demo-linux-x86_64      # Linux
./xzprv-pq-demo-linux-x86_64
```

```powershell
.\xzprv-pq-demo-windows-x64.exe          # Windows PowerShell
```

```sh
chmod +x xzprv-pq-demo-macos-arm64 && xattr -d com.apple.quarantine xzprv-pq-demo-macos-arm64
./xzprv-pq-demo-macos-arm64              # macOS
```

`DEMO.md` in the repository has the per-OS detail, the expected output, what to
send back if a build fails, and the four-command route that runs the same demo
from source if a binary will not start on your machine.

This release is not edited after it is published. Fixes and improvements go into
the next demo tag.

SHA-256 checksums of the published files:

(Appended by the publish workflow when the release is created; the same list
ships as `SHA256SUMS.txt` beside the binaries.)
