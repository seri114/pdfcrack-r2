# pdfcrack-r2

[![CI](https://github.com/YOUR_HANDLE/pdfcrack-r2/actions/workflows/ci.yml/badge.svg)](https://github.com/YOUR_HANDLE/pdfcrack-r2/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.88%2B-blue.svg)](Cargo.toml)

Fast brute-force password recovery for PDF files encrypted with the **Standard
Security Handler, Revision 2** (`/V 1 /R 2`): the 40-bit RC4 scheme that
Acrobat 3 and 4 introduced and that many Japanese payroll, banking and
government portals still emit today.

Given a mask describing the password's shape, it enumerates every candidate on
all CPU cores and verifies each one against the document's `/U` entry. When it
finds a match it prints the password and can write a decrypted copy.

```
$ pdfcrack-r2 payslip.pdf -m 'Hanako-?d?d?d?d?d?d?d?d?d'
Password: Hanako-482019357
found in 53.2s
```

## Why only Revision 2?

Revision 2 derives a **40-bit** key, but the search is really over the
human-chosen password, so what matters is the mask. RC4-128 (`/R 3`) and
AES-128/256 (`/R 4`–`/R 6`) use the same "derive a key, compare a hash" shape,
so this tool's verification code could be extended to them — but those files
almost always have strong, randomly generated passwords, and no mask will help.
`--info` tells you what a file uses:

```
$ pdfcrack-r2 modern.pdf --info
Security handler : Standard (/V 5 /R 6, 256-bit)
Supported        : no - only Revision 2 (RC4-40) can be brute-forced
```

## Install

**From source** (Rust 1.88 or newer):

```sh
cargo install --git https://github.com/YOUR_HANDLE/pdfcrack-r2
```

or clone and `cargo build --release`. The binary lands in
`target/release/pdfcrack-r2`.

## Usage

```
pdfcrack-r2 [OPTIONS] [PDF]

Arguments:
  [PDF]  Encrypted PDF file

Options:
  -m, --mask <MASK>           Candidate mask
  -1, --custom-charset1 <CS>  Charset for ?1 (may contain placeholders, e.g. '?l?d')
  -2, --custom-charset2 <CS>  Charset for ?2
  -3, --custom-charset3 <CS>  Charset for ?3
  -4, --custom-charset4 <CS>  Charset for ?4
      --increment             Try every prefix of the mask, shortest first
      --min-len <N>           Shortest prefix with --increment [default: 1]
      --max-len <N>           Longest prefix with --increment [default: mask length]
  -o, --output <FILE>         Write a decrypted copy once the password is found
  -t, --threads <N>           Worker threads [default: all cores]
  -v, --verbose               Show progress on stderr
      --info                  Only report which encryption the file uses
      --benchmark             Measure checks/s on this machine and exit
  -h, --help                  Print help (see mask syntax)
  -V, --version               Print version
```

### Masks

Masks use hashcat syntax. Each placeholder is one byte of the password; every
other byte is literal. The rightmost placeholder cycles fastest.

| Token | Charset                 | Size |
|-------|-------------------------|------|
| `?d`  | `0-9`                   | 10 |
| `?l`  | `a-z`                   | 26 |
| `?u`  | `A-Z`                   | 26 |
| `?h`  | `0-9a-f`                | 16 |
| `?H`  | `0-9A-F`                | 16 |
| `?s`  | punctuation and symbols | 32 |
| `?a`  | printable ASCII         | 95 |
| `?b`  | all 256 byte values     | 256 |
| `?1`–`?4` | custom charsets     | — |
| `??`  | literal `?`             | 1 |

Custom charsets are defined with `-1` … `-4` and may themselves reference
built-in placeholders: `-1 '?l?d'` means `a-z0-9`.

### Examples

```sh
# Any 8-digit number (birthday, employee number, postal code)
pdfcrack-r2 doc.pdf -m '?d?d?d?d?d?d?d?d'

# Unknown length: try 1..=10 digits, shortest first
pdfcrack-r2 doc.pdf -m '?d?d?d?d?d?d?d?d?d?d' --increment

# A known prefix followed by 9 digits
pdfcrack-r2 doc.pdf -m 'A123-?d?d?d?d?d?d?d?d?d'

# Capitalised six-letter word plus two digits, e.g. "Haruki42"
pdfcrack-r2 doc.pdf -m '?u?l?l?l?l?l?l?d?d'

# Eight characters from a-z0-9
pdfcrack-r2 doc.pdf -m '?1?1?1?1?1?1?1?1' -1 '?l?d'

# Find and immediately write an unencrypted copy
pdfcrack-r2 doc.pdf -m '1990?d?d?d?d' -o doc-decrypted.pdf
```

### Output and exit codes

The password is printed to stdout as `Password: <pw>` (hex bytes if the
password is not valid UTF-8). Diagnostics and timing go to stderr, so
`pdfcrack-r2 doc.pdf -m '...' | head -1` is script-friendly.

| Code | Meaning |
|------|---------|
| 0 | Password found |
| 1 | Keyspace exhausted, or `--info` on an unsupported file |
| 2 | Usage error, unreadable file, unsupported encryption |

## How it is fast

Each candidate costs one MD5 over 84 bytes, one RC4 key schedule and one or
two RC4 output bytes. Both MD5 and the RC4 key schedule are strictly serial
dependency chains, so a naive checker leaves most of the CPU idle.
`pdfcrack-r2` verifies four candidates per iteration with the independent
chains interleaved, letting the out-of-order engine fill the gaps, and folds
the MD5 round constants and rotations at compile time. The result is roughly
**19 million checks per second on an Apple M1** (8 cores), about 2× a
straightforward implementation and 20× a Python loop.

Run `pdfcrack-r2 --benchmark` to measure your machine.

## Limitations

- Only Revision 2 (`/V 1 /R 2`). The tool refuses other revisions with a clear
  message instead of silently doing nothing.
- Masks are ASCII. PDF passwords with non-Latin characters depend on the
  producer's encoding and are out of scope.
- Passwords are truncated to 32 bytes, as the PDF specification requires; masks
  longer than 32 bytes are rejected.

## Use responsibly

Recover passwords only for documents you own or are authorised to access, such
as your own family's tax or payroll documents. The tool does not break the
cipher; it guesses passwords you describe. Do not use it on files you are not
entitled to open.

## Development

```sh
cargo build --release
cargo test            # unit + end-to-end tests (builds encrypted fixtures)
target/release/pdfcrack-r2 --benchmark
cargo fmt --check && cargo clippy --all-targets -- -D warnings
```

`test-util` is a Cargo feature that exposes helpers for building Revision 2
and RC4-128 encrypted PDFs in memory. It is enabled automatically for the test
suite and is not part of the default build.

## License

MIT © 2026 YOUR_HANDLE. See [LICENSE](LICENSE).
