# 3DS Converter

A standalone, single-binary `.3ds` (CCI / cartridge image) -> `.cia` (installable
archive) converter for the Nintendo 3DS, written from scratch in modern C#.

- **No .NET runtime required** on the target machine -- Native AOT builds a
  single self-contained executable.
- **No 2 GB ceiling** -- fully streamed AES-CTR pipeline; happily converts a
  4 GB cart image in seconds with constant memory.
- **NCCH SeedCrypto** supported when the console's `seeddb.bin` is available;
  any non-SeedCrypto title runs fine without it.
- **Pluggable keys** -- boot9 / common-key / seeddb are passed at runtime.
  Nothing console-specific is baked into the source or shipped binary.

## Relationship to Project_CTR

This is a **clean-room C# rewrite**, not a fork or port, of the formats
documented and implemented in C/C++ by [3DSGuy/Project_CTR](https://github.com/3DSGuy/Project_CTR)
(`makerom`, `ctrtool`). Project_CTR was the canonical reference for the on-disk
NCCH / NCSD / CIA / TMD / Ticket / ExHeader layouts, the AES-CTR keystream
counter scheme, and the NCCH key scrambler. All of those facts live in the
upstream code; this project re-expresses them in modern C# (.NET 11, Native AOT,
streaming `Span<byte>` pipelines, xUnit-pinned invariants) and integrates the
end-to-end conversion into a single binary plus a one-script batch driver.

If you need feature parity with the original C/C++ tooling (e.g. building NCCHs
from ELF, RSF-driven configuration, low-level inspection), use
[Project_CTR](https://github.com/3DSGuy/Project_CTR). If you want to convert
.3ds dumps to installable .cia files in bulk on a modern toolchain, this
project is the smaller, self-contained answer.

## Quick start

### 1. Build and publish

```powershell
pwsh '3DS Converter\scripts\publish.ps1'
```

That runs `dotnet publish` with `PublishAot=true` and emits a single
self-contained executable at `publish\3ds2cia.exe` plus a copy of the
`run.ps1` wrapper next to it.

### 2. Provide your console keys

The converter is keyless by default -- you must supply your own dump.

| File | Where to put it | Required for |
| --- | --- | --- |
| `boot9.bin` (any name containing `boot9`) | `Resource\Key\<console-name>\` | All conversions (KeyX 0x3D for the eShop common key is auto-extracted) |
| `seeddb.bin` | same folder | Titles that use NCCH SeedCrypto (firmware >= 9.6) |

Both files come from your physical console (e.g. via GodMode9). They never
ship with the source: they are gitignored and the AOT binary contains zero
console-derived material.

### 3. Convert

```powershell
# batch: every .3ds under Resource\3DS\ -> Resource\CIA-Output\<name>.cia
pwsh .\publish\run.ps1

# single file
pwsh .\publish\run.ps1 path\to\game.3ds
pwsh .\publish\run.ps1 path\to\game.3ds path\to\out.cia

# explicit key paths (skips auto-discovery)
pwsh .\publish\run.ps1 -Key C:\boot9.bin -SeedDb C:\seeddb.bin
```

Failures get classified (`NeedSeeddb`, `SeedMissing`, `SeedWrong`,
`FixedKey`, ...) so the wrapper's batch summary tells you exactly what to fix.

## Architecture

```
3DS Converter/
+-- 3DS Converter.csproj          single project (net11.0, Native AOT)
+-- source/                        all C# source files
+-- scripts/
|   +-- run.ps1                    CLI / batch driver wrapper
|   +-- publish.ps1                AOT publish into ../../publish/
+-- tests/                         xUnit project (133 tests)
3DS Converter.slnx                  solution file
```

Pipeline overview (`StreamingNcchProcessor`):

1. Read the partition's NCCH header, ExHeader, and ExeFs header into RAM
   (these are tiny: <= 0x800 + 0x200 bytes each).
2. Parse the small headers, decrypt them with the primary key, patch
   `useOnSd` and recompute `exhdrHash`.
3. Build a sorted region plan (`Buffer` / `AesCtr` / `Verbatim` / `ZeroFill`).
4. Walk the plan in order, streaming bytes from the input file in chunks
   (4 MiB), running AES-CTR decryption per region with the appropriate key,
   writing to the output file, and feeding `IncrementalHash` for the SHA-256
   recorded in the TMD content record.
5. Build the CIA header / cert chain / Ticket / TMD / Meta from the captured
   metadata; patch them back into the output file.

All key derivation (NCCH KeyX scrambler, SeedCrypto `SHA256(KeyY||seed)[:16]`,
common key from boot9 KeyX 0x3D) lives in dedicated, unit-tested classes.

## What is and isn't bundled

Console-derived material is **never** in this repo or the published binary --
you provide it at runtime:

- `boot9.bin` (or any 16-byte common-key file) -- required for every conversion
- `seeddb.bin` -- optional, required only for SeedCrypto titles

What the source *does* embed are the public **format constants** every NCCH
parser needs and that the upstream Project_CTR (`makerom/src/pki/prod.h`) has
shipped openly for a decade -- NCCH KeyX 0x2C / 0x25 / 0x18 / 0x1B, the common
key KeyY 0x3D[0], the retail certificate chain bytes (CA + XS + CP), and the
3DS key-scrambler constant. They are not console-unique secrets; without them
no 3DS-format implementation could parse the files. Anyone who wants a fully
runtime-loaded keystore can replace these constants with config-file lookups
without changing any other code.

## License

MIT -- see [LICENSE](LICENSE).
