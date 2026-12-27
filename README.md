# @harmoniclabs/pq-ts

Pure-TypeScript post-quantum signature schemes for the HarmonicLabs stack.

| Scheme | Standard | Export | Seed |
|---|---|---|---|
| ML-DSA-44/65/87 | FIPS 204 (CRYSTALS-Dilithium) | `ml_dsa44`, `ml_dsa65`, `ml_dsa87` | 32 B |
| SLH-DSA-SHA2 (128s, 128f, 192s, 192f, 256s, 256f) | FIPS 205 (SPHINCS+) | `slh_dsa_sha2_128s`, … | 48/96 B |

No runtime dependencies: SHA-3/SHAKE, SHA-2, HMAC and the lattice NTT live
in `src/hashes/`, `src/fft.ts` and `src/_crystals.ts`, adapted from
noble-post-quantum / noble-hashes / noble-curves (MIT, © 2024 Paul Miller).

The public API matches noble-post-quantum's shape, so consumers can swap the
import path without changing call sites:

```ts
import { ml_dsa44, slh_dsa_sha2_128s } from "@harmoniclabs/pq-ts";
const { publicKey, secretKey } = ml_dsa44.keygen(seed32);
const sig = ml_dsa44.sign(msg, secretKey, { extraEntropy: false });
if (!ml_dsa44.verify(sig, msg, publicKey)) throw new Error("bad sig");
```

Build: `bun run build` (tsc → `dist/`). Test: `bun test`.
