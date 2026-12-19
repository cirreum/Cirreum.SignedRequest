# Cirreum.SignedRequest v1 → v2 Migration

## Why v2

v2 is the package's move to .NET 11. Nothing else changes.

## Breaking Changes — Find/Replace Table

| Removed or changed | Replace with |
|---|---|
| `net10.0` | `net11.0`. A `net10.0` application stays on 1.x. |

## Migration Walkthrough

Target `net11.0` and use the .NET 11 SDK. No code changes are needed.

## What Didn't Change

- The public API.
- The signed format. A request signed by 1.x verifies on 2.x, and the other way around, so a signer and a verifier can
  move one at a time.

## Downstream Package Impact

`Cirreum.Authentication.SignedRequest` and `Cirreum.Authentication.SignedRequest.Client` move to `net11.0` with their own
majors.
