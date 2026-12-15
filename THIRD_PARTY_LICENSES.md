# Third-party notices & license posture

This repository is an independent Rust implementation of the Directus API
experience, written against behavioral contracts (test suites, golden
captures, differential conformance) rather than translated source. No
TypeScript source files, code fragments, or file structure from the original
implementation were copied.

## License of this repository

MIT — the Rust code in this repository is original work licensed MIT.

## Reference implementation notice

The behavioral reference used during development is Directus, distributed
under the Monospace Sustainable Core License, Version 1.0 (MSCL-1.0-GPL),
Copyright 2026 Monospace Inc.
- No MSCL-licensed code is included in this repository.
- Per behavioral-conformance methodology, divergences from the reference are
  documented rather than absorbed (quirk ledger).
- If any portion of this repository were nonetheless deemed a derivative of
  the reference implementation, it is redistributed consistently with
  MSCL-1.0-GPL (Permitted Purpose: non-competing, no fee imposed; license
  text and notices preserved; grant of future GPL-3.0 acknowledged).
- No fees are charged for this repository or its builds. It exists as a
  free, self-hosting, post-quantum-hardenable implementation layer.

## Trademarks

"Directus" and related marks belong to Monospace Inc. This repository uses
them nominatively, solely to identify the behavioral reference and the
compatibility target. No logos or brand assets are reproduced.

## Ecosystem notices

Dependencies are MIT/Apache-2.0/BSD/ISC/Zlib/Unicode-class per `deny.toml`
(carriers reviewed in CI). The rig-core framework is MIT.
