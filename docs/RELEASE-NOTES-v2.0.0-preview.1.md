# Cirreum.SignedRequest 2.0.0-preview.1 — the move to .NET 11

The first preview of Cirreum.SignedRequest 2.0.0.

## What's in this preview

**Targets `net11.0`.** `net10.0` applications stay on 1.x, which continues to be serviced.

**The API and the signed format are the same.** A request signed by 1.x verifies on 2.x, and the other way around.

**Still `hmac-sha256` only.** .NET 11 adds X25519, which is for key exchange, but no Ed25519 signatures.

## Compatibility

Breaking only in the target framework: see [MIGRATION-v2.md](MIGRATION-v2.md). This is a prerelease; the 2.0.0 surface may
still change before GA.

## See also

- [MIGRATION-v2.md](MIGRATION-v2.md)
- [CHANGELOG.md](CHANGELOG.md) — `[Unreleased]` collects every 2.0.0 change across the previews.
