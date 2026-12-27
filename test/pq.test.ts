import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "../src/index";
import { slh_dsa_sha2_128s } from "../src/index";

const hex = (s: string): Uint8Array => new Uint8Array(Buffer.from(s, "hex"));
const toHex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const sha256 = (b: Uint8Array): string => createHash("sha256").update(b).digest("hex");

const cip = JSON.parse(
  readFileSync(new URL("./vectors/cip0206-test-vectors.json", import.meta.url), "utf8"),
) as {
  message: string;
  verification: Array<{ builtin: string; publicKey: string; message?: string; signature: string; expected: boolean | string }>;
};
const ref = JSON.parse(
  readFileSync(new URL("./vectors/noble-reference.json", import.meta.url), "utf8"),
) as {
  message: string;
  mlDsa: Record<string, { seed: string; seedSize: number; pkLen: number; sigLen: number; pkSha256: string; sigSha256: string }>;
  slhDsa: Record<string, { seed: string; seedSize: number; pkLen: number; sigLen: number; pkSha256: string; sigSha256: string }>;
};

const algOf = (objHex: string): number => parseInt(objHex.slice(2, 6), 16);
const schemes: Record<number, typeof ml_dsa44> = { 1: ml_dsa44, 2: ml_dsa65, 3: ml_dsa87 };
const vectors = cip.verification.filter((v) => v.builtin === "verifyMlDsaSignature" && typeof v.expected === "boolean");

describe("CIP-0206 ML-DSA verification vectors", () => {
  test("all 10 verification vectors", () => {
    expect(vectors.length).toBe(10);
    for (const v of vectors) {
      const pkObj = hex(v.publicKey);
      const sigObj = hex(v.signature);
      const scheme = schemes[algOf(v.publicKey)];
      expect(scheme).toBeDefined();
      const msg = v.message === undefined ? hex(cip.message) : hex(v.message);
      expect(scheme.verify(sigObj.subarray(4), msg, pkObj.subarray(4))).toBe(v.expected as boolean);
    }
  });
});

describe("ML-DSA deterministic reference parity (noble 0.8.0)", () => {
  const msg = hex(ref.message);
  for (const [name, dsa] of [
    ["ml_dsa44", ml_dsa44],
    ["ml_dsa65", ml_dsa65],
    ["ml_dsa87", ml_dsa87],
  ] as const) {
    test(name, () => {
      const r = ref.mlDsa[name];
      const seed = hex(r.seed);
      expect(seed.length).toBe(r.seedSize);
      const kp = dsa.keygen(seed);
      expect(kp.publicKey.length).toBe(r.pkLen);
      const sig = dsa.sign(msg, kp.secretKey, { extraEntropy: false });
      expect(sig.length).toBe(r.sigLen);
      expect(sha256(kp.publicKey)).toBe(r.pkSha256);
      expect(sha256(sig)).toBe(r.sigSha256);
      expect(toHex(dsa.sign(msg, kp.secretKey, { extraEntropy: false }))).toBe(toHex(sig));
      expect(dsa.verify(sig, msg, kp.publicKey)).toBe(true);
      const bad = msg.slice();
      bad[0] ^= 1;
      expect(dsa.verify(sig, bad, kp.publicKey)).toBe(false);
    });
  }
});

describe("SLH-DSA SHA2-128s deterministic reference parity (noble 0.8.0)", () => {
  test("slh_dsa_sha2_128s", () => {
    const r = ref.slhDsa.slh_dsa_sha2_128s;
    const dsa = slh_dsa_sha2_128s;
    const seed = hex(r.seed);
    expect(seed.length).toBe(r.seedSize);
    expect(dsa.lengths.seed).toBe(r.seedSize);
    const kp = dsa.keygen(seed);
    expect(kp.publicKey.length).toBe(r.pkLen);
    const msg = hex(ref.message);
    const sig = dsa.sign(msg, kp.secretKey, { extraEntropy: false });
    expect(sig.length).toBe(r.sigLen);
    expect(sha256(kp.publicKey)).toBe(r.pkSha256);
    expect(sha256(sig)).toBe(r.sigSha256);
    expect(dsa.verify(sig, msg, kp.publicKey)).toBe(true);
    const bad = msg.slice();
    bad[0] ^= 1;
    expect(dsa.verify(sig, bad, kp.publicKey)).toBe(false);
  });
});
