/*
 * Elliptic-curve cryptography in plain JavaScript (BigInt, no dependencies).
 *
 * Curves (short Weierstrass y^2 = x^3 + ax + b over GF(p), cofactor 1): NIST P-192, P-224, P-256,
 * P-384, P-521, secp256k1, brainpoolP256r1 / P384r1 / P512r1 and the Chinese SM2 curve
 * (sm2p256v1, GB/T 32918.5).
 *
 * Keys: generation, public-from-private, parsing of PEM / DER (SEC1 "EC PRIVATE KEY", PKCS#8,
 * SubjectPublicKeyInfo, named-curve OIDs or explicit parameters matching a known curve), raw hex
 * scalars and raw points; export to SEC1 / PKCS#8 / SPKI as PEM or DER.
 * Points: uncompressed (04||X||Y), compressed (02/03||X) and x-only encodings, with decompression
 * by modular square root (p = 3 mod 4 shortcut, p = 5 mod 8 Atkin, Tonelli-Shanks otherwise).
 * Signatures: ECDSA (random or RFC 6979 deterministic nonce, low-S, raw r||s or DER), EC-SDSA (the
 * EMV Book 2 A2.2 variant plus the ISO/IEC 14888-3 full and x-only variants), SM2 digital signature
 * with the ZA user-identity prefix. Encryption: SM2 public-key encryption (C1C3C2 or C1C2C3, C1
 * compressed or not, or the GM/T 0009 ASN.1 form). Key agreement: ECDH (shared x-coordinate).
 *
 * Hashes come from CryptoHash (public/lib/hashes.js), looked up when first needed.
 * Every public function returns a plain object; bad input gives { error } instead of throwing.
 * For test keys only: BigInt arithmetic is not constant time and not side-channel safe.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.EccCrypto = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // ---------- generic helpers ----------
  class InputError extends Error {}
  const fail = (msg) => { throw new InputError(msg); };

  function hexToBytes(v, what, opt) {
    if (v instanceof Uint8Array) return v;
    if (Array.isArray(v)) return Uint8Array.from(v);
    const s = String(v === undefined || v === null ? '' : v).replace(/0x/gi, '').replace(/[\s:,\-]/g, '');
    if (!/^[0-9a-fA-F]*$/.test(s)) fail((what || 'Value') + ': not hex (only 0-9, A-F and spaces are allowed)');
    if (s.length % 2) fail((what || 'Value') + ': odd number of hex digits (' + s.length + ')');
    if (!s.length && !(opt && opt.empty)) fail((what || 'Value') + ': empty');
    const out = new Uint8Array(s.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
    return out;
  }
  function toHex(b) {
    let s = '';
    for (let i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16);
    return s.toUpperCase();
  }
  function concat(...parts) {
    let n = 0;
    for (const p of parts) n += p.length;
    const o = new Uint8Array(n);
    let k = 0;
    for (const p of parts) { o.set(p, k); k += p.length; }
    return o;
  }
  function equal(a, b) {
    if (a.length !== b.length) return false;
    let d = 0;
    for (let i = 0; i < a.length; i++) d |= a[i] ^ b[i];
    return d === 0;
  }
  function utf8(s) {
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(s);
    return Uint8Array.from(unescape(encodeURIComponent(s)), (c) => c.charCodeAt(0));
  }
  // Message / data input: Uint8Array as is, { text } or a hex string.
  function dataBytes(v, what, text) {
    if (v instanceof Uint8Array) return v;
    if (text) return utf8(String(v === undefined || v === null ? '' : v));
    return hexToBytes(v, what, { empty: true });
  }
  function safe(fn) {
    return function (...args) {
      try { return fn.apply(null, args); } catch (e) { return { error: e instanceof InputError ? e.message : 'Internal error: ' + (e && e.message) }; }
    };
  }

  // Big-endian bytes <-> BigInt.
  function os2i(b) {
    let s = '';
    for (let i = 0; i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16);
    return s.length ? BigInt('0x' + s) : 0n;
  }
  function i2os(v, len) {
    if (v < 0n) fail('Negative integer');
    let s = v.toString(16);
    if (s.length % 2) s = '0' + s;
    if (len !== undefined) {
      if (s.length > len * 2) fail('Integer does not fit in ' + len + ' bytes');
      s = s.padStart(len * 2, '0');
    }
    return hexToBytes(s, 'int', { empty: true });
  }
  const bitLen = (v) => (v === 0n ? 0 : v.toString(2).length);
  const hexOf = (v, len) => toHex(i2os(v, len));

  function randomBytes(n) {
    const c = typeof globalThis !== 'undefined' ? globalThis.crypto : undefined;
    if (!c || !c.getRandomValues) fail('No secure random generator (crypto.getRandomValues) available');
    const b = new Uint8Array(n);
    for (let i = 0; i < n; i += 65536) c.getRandomValues(b.subarray(i, Math.min(n, i + 65536)));
    return b;
  }
  // Uniform integer in [1, n-1] by rejection sampling.
  function randomScalar(n) {
    const bits = bitLen(n), len = (bits + 7) >> 3;
    const mask = (1n << BigInt(bits)) - 1n;
    for (;;) {
      const k = os2i(randomBytes(len)) & mask;
      if (k > 0n && k < n) return k;
    }
  }

  // ---------- modular arithmetic ----------
  const mod = (a, m) => { const r = a % m; return r < 0n ? r + m : r; };
  function modInv(a, m) {
    a = mod(a, m);
    if (a === 0n) fail('No inverse of 0');
    let [r0, r1, s0, s1] = [m, a, 0n, 1n];
    while (r1 !== 0n) {
      const q = r0 / r1;
      [r0, r1] = [r1, r0 - q * r1];
      [s0, s1] = [s1, s0 - q * s1];
    }
    if (r0 !== 1n) fail('Value is not invertible');
    return mod(s0, m);
  }
  function modPow(b, e, m) {
    let r = 1n;
    b = mod(b, m);
    while (e > 0n) {
      if (e & 1n) r = (r * b) % m;
      b = (b * b) % m;
      e >>= 1n;
    }
    return r;
  }
  // Square root modulo an odd prime p, or null when a is a non-residue.
  function modSqrt(a, p) {
    a = mod(a, p);
    if (a === 0n) return 0n;
    if (modPow(a, (p - 1n) >> 1n, p) !== 1n) return null;
    let r;
    if (p % 4n === 3n) r = modPow(a, (p + 1n) >> 2n, p);
    else if (p % 8n === 5n) { // Atkin
      const v = modPow(2n * a, (p - 5n) >> 3n, p);
      const i = (2n * a * v * v) % p;
      r = (a * v * (i - 1n)) % p;
    } else { // Tonelli-Shanks
      let q = p - 1n, s = 0n;
      while (!(q & 1n)) { q >>= 1n; s++; }
      let z = 2n;
      while (modPow(z, (p - 1n) >> 1n, p) !== p - 1n) z++;
      let m = s, c = modPow(z, q, p), t = modPow(a, q, p);
      r = modPow(a, (q + 1n) >> 1n, p);
      while (t !== 1n) {
        let i = 0n, t2 = t;
        while (t2 !== 1n) { t2 = (t2 * t2) % p; i++; }
        const b = modPow(c, 1n << (m - i - 1n), p);
        m = i; c = (b * b) % p; t = (t * c) % p; r = (r * b) % p;
      }
    }
    r = mod(r, p);
    return (r * r) % p === a ? r : null;
  }

  // ---------- curve table (hex; all cofactor 1) ----------
  const CURVE_DEFS = [
    { name: 'P-192', aliases: ['secp192r1', 'prime192v1', 'nistp192'], oid: '1.2.840.10045.3.1.1',
      p: 'fffffffffffffffffffffffffffffffeffffffffffffffff', a: 'fffffffffffffffffffffffffffffffefffffffffffffffc',
      b: '64210519e59c80e70fa7e9ab72243049feb8deecc146b9b1',
      gx: '188da80eb03090f67cbf20eb43a18800f4ff0afd82ff1012', gy: '07192b95ffc8da78631011ed6b24cdd573f977a11e794811',
      n: 'ffffffffffffffffffffffff99def836146bc9b1b4d22831' },
    { name: 'P-224', aliases: ['secp224r1', 'nistp224'], oid: '1.3.132.0.33',
      p: 'ffffffffffffffffffffffffffffffff000000000000000000000001', a: 'fffffffffffffffffffffffffffffffefffffffffffffffffffffffe',
      b: 'b4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4',
      gx: 'b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21', gy: 'bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34',
      n: 'ffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d' },
    { name: 'P-256', aliases: ['secp256r1', 'prime256v1', 'nistp256'], oid: '1.2.840.10045.3.1.7',
      p: 'ffffffff00000001000000000000000000000000ffffffffffffffffffffffff', a: 'ffffffff00000001000000000000000000000000fffffffffffffffffffffffc',
      b: '5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b',
      gx: '6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296', gy: '4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5',
      n: 'ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551' },
    { name: 'P-384', aliases: ['secp384r1', 'nistp384'], oid: '1.3.132.0.34',
      p: 'fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff',
      a: 'fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc',
      b: 'b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef',
      gx: 'aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7',
      gy: '3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f',
      n: 'ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973' },
    { name: 'P-521', aliases: ['secp521r1', 'nistp521'], oid: '1.3.132.0.35',
      p: '01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
      a: '01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc',
      b: '0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00',
      gx: '00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66',
      gy: '011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650',
      n: '01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409' },
    { name: 'secp256k1', aliases: ['k-256', 'p-256k'], oid: '1.3.132.0.10',
      p: 'fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f', a: '00', b: '07',
      gx: '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798', gy: '483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8',
      n: 'fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141' },
    { name: 'brainpoolP256r1', aliases: ['bp256r1'], oid: '1.3.36.3.3.2.8.1.1.7',
      p: 'a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377', a: '7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330b5d9',
      b: '26dc5c6ce94a4b44f330b5d9bbd77cbf958416295cf7e1ce6bccdc18ff8c07b6',
      gx: '8bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262', gy: '547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997',
      n: 'a9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7' },
    { name: 'brainpoolP384r1', aliases: ['bp384r1'], oid: '1.3.36.3.3.2.8.1.1.11',
      p: '8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb71123acd3a729901d1a71874700133107ec53',
      a: '7bc382c63d8c150c3c72080ace05afa0c2bea28e4fb22787139165efba91f90f8aa5814a503ad4eb04a8c7dd22ce2826',
      b: '04a8c7dd22ce28268b39b55416f0447c2fb77de107dcd2a62e880ea53eeb62d57cb4390295dbc9943ab78696fa504c11',
      gx: '1d1c64f068cf45ffa2a63a81b7c13f6b8847a3e77ef14fe3db7fcafe0cbd10e8e826e03436d646aaef87b2e247d4af1e',
      gy: '8abe1d7520f9c2a45cb1eb8e95cfd55262b70b29feec5864e19c054ff99129280e4646217791811142820341263c5315',
      n: '8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b31f166e6cac0425a7cf3ab6af6b7fc3103b883202e9046565' },
    { name: 'brainpoolP512r1', aliases: ['bp512r1'], oid: '1.3.36.3.3.2.8.1.1.13',
      p: 'aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca703308717d4d9b009bc66842aecda12ae6a380e62881ff2f2d82c68528aa6056583a48f3',
      a: '7830a3318b603b89e2327145ac234cc594cbdd8d3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94ca',
      b: '3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94cadc083e67984050b75ebae5dd2809bd638016f723',
      gx: '81aee4bdd82ed9645a21322e9c4c6a9385ed9f70b5d916c1b43b62eef4d0098eff3b1f78e2d0d48d50d1687b93b97d5f7c6d5047406a5e688b352209bcb9f822',
      gy: '7dde385d566332ecc0eabfa9cf7822fdf209f70024a57b1aa000c55b881f8111b2dcde494a5f485e5bca4bd88a2763aed1ca2b2fa8f0540678cd1e0f3ad80892',
      n: 'aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca70330870553e5c414ca92619418661197fac10471db1d381085ddaddb58796829ca90069' },
    { name: 'SM2', aliases: ['sm2p256v1', 'sm2-p256', 'sm2p256'], oid: '1.2.156.10197.1.301',
      p: 'fffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff', a: 'fffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffc',
      b: '28e9fa9e9d9f5e344d5a9e4bcf6509a7f39789f515ab8f92ddbcbd414d940e93',
      gx: '32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7', gy: 'bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0',
      n: 'fffffffeffffffffffffffffffffffff7203df6b21c6052b53bbf40939d54123' },
  ];

  // EMV Book 2 B2.4 public-key algorithm suites for ECC.
  const EMV_SUITES = [
    { indicator: '10', mechanism: 'EC-SDSA', hash: 'sha256', curve: 'P-256' },
    { indicator: '11', mechanism: 'EC-SDSA', hash: 'sha512', curve: 'P-521' },
    { indicator: '12', mechanism: 'EC-SDSA', hash: 'sha3-256', curve: 'P-256', assigned: true },
    { indicator: '13', mechanism: 'EC-SDSA', hash: 'sha3-512', curve: 'P-521', assigned: true },
    { indicator: '80', mechanism: 'SM2-DSA', hash: 'sm3', curve: 'SM2' },
  ];

  // ---------- curve objects with Jacobian point arithmetic ----------
  // A Jacobian point is [X, Y, Z] meaning (X/Z^2, Y/Z^3); Z = 0 is the point at infinity.
  // Coordinates are kept in (-p, p) between steps and normalised when converting to affine.
  const INF = [1n, 1n, 0n];
  const curveCache = new Map();

  function makeCurve(def) {
    const p = BigInt('0x' + def.p), a = BigInt('0x' + def.a), b = BigInt('0x' + def.b), n = BigInt('0x' + def.n);
    const G = { x: BigInt('0x' + def.gx), y: BigInt('0x' + def.gy) };
    const aMinus3 = mod(a + 3n, p) === 0n, aZero = a === 0n;
    const fieldBytes = (bitLen(p) + 7) >> 3, orderBytes = (bitLen(n) + 7) >> 3;

    function dbl(P) {
      const [X, Y, Z] = P;
      if (Z === 0n || Y % p === 0n) return INF;
      const YY = (Y * Y) % p, S = (4n * X * YY) % p, ZZ = (Z * Z) % p;
      let M;
      if (aMinus3) M = (3n * ((X - ZZ) * (X + ZZ) % p)) % p;
      else if (aZero) M = (3n * X * X) % p;
      else M = (3n * X * X + a * ((ZZ * ZZ) % p)) % p;
      const X3 = (M * M - 2n * S) % p;
      const Y3 = (M * (S - X3) - 8n * ((YY * YY) % p)) % p;
      const Z3 = (2n * Y * Z) % p;
      return [X3, Y3, Z3];
    }
    function add(P, Q) {
      if (P[2] === 0n) return Q;
      if (Q[2] === 0n) return P;
      const [X1, Y1, Z1] = P, [X2, Y2, Z2] = Q;
      const Z1Z1 = (Z1 * Z1) % p;
      const U2 = (X2 * Z1Z1) % p, S2 = (Y2 * Z1 % p) * Z1Z1 % p;
      let U1 = X1, S1 = Y1, Z2Z2 = 1n;
      if (Z2 !== 1n) {
        Z2Z2 = (Z2 * Z2) % p;
        U1 = (X1 * Z2Z2) % p;
        S1 = (Y1 * Z2 % p) * Z2Z2 % p;
      }
      const H = (U2 - U1) % p, r = (S2 - S1) % p;
      if (H === 0n) return r === 0n ? dbl(P) : INF;
      const HH = (H * H) % p, HHH = (H * HH) % p, V = (U1 * HH) % p;
      const X3 = (r * r - HHH - 2n * V) % p;
      const Y3 = (r * (V - X3) - S1 * HHH) % p;
      let Z3 = (Z1 * H) % p;
      if (Z2 !== 1n) Z3 = (Z3 * Z2) % p;
      return [X3, Y3, Z3];
    }
    const neg = (P) => [P[0], -P[1], P[2]];
    function toAffine(P) {
      if (P[2] === 0n) return null;
      const zi = modInv(P[2], p), zi2 = (zi * zi) % p;
      return { x: mod(P[0] * zi2, p), y: mod(P[1] * zi2 % p * zi, p) };
    }
    const fromAffine = (A) => (A ? [A.x, A.y, 1n] : INF);

    // Width-w NAF digits, least significant first.
    function wnaf(k, w) {
      const out = [], W = 1n << BigInt(w), half = W >> 1n;
      while (k > 0n) {
        let d = 0n;
        if (k & 1n) {
          d = k & (W - 1n);
          if (d >= half) d -= W;
          k -= d;
        }
        out.push(Number(d));
        k >>= 1n;
      }
      return out;
    }
    // Odd multiples P, 3P, ..., (2^(w-1)-1)P; optionally normalised to affine (Z = 1) for mixed adds.
    function oddMultiples(P, w, affine) {
      const t = [P], P2 = dbl(P);
      for (let i = 1; i < (1 << (w - 2)); i++) t.push(add(t[i - 1], P2));
      if (!affine) return t;
      return t.map((q) => { const A = toAffine(q); return A ? [A.x, A.y, 1n] : INF; });
    }
    let gTable = null;
    const G_W = 7;
    function baseTable() { return gTable || (gTable = oddMultiples(fromAffine(G), G_W, true)); }

    // Sum of k_i * P_i (Shamir's trick over interleaved wNAF expansions).
    function multiMul(terms) {
      const ex = [];
      let len = 0;
      for (const [k0, P, w0, table0] of terms) {
        const k = mod(k0, n);
        if (k === 0n || P[2] === 0n) continue;
        const w = w0 || 5;
        const naf = wnaf(k, w);
        ex.push({ naf, table: table0 || oddMultiples(P, w, false) });
        if (naf.length > len) len = naf.length;
      }
      let R = INF;
      for (let i = len - 1; i >= 0; i--) {
        R = dbl(R);
        for (const e of ex) {
          const d = e.naf[i];
          if (d > 0) R = add(R, e.table[(d - 1) >> 1]);
          else if (d < 0) R = add(R, neg(e.table[(-d - 1) >> 1]));
        }
      }
      return R;
    }
    const mulG = (k) => toAffine(multiMul([[k, fromAffine(G), G_W, baseTable()]]));
    const mul = (k, A) => toAffine(multiMul([[k, fromAffine(A)]]));
    // k1*G + k2*A
    const mulAddG = (k1, k2, A) => toAffine(multiMul([[k1, fromAffine(G), G_W, baseTable()], [k2, fromAffine(A)]]));
    const addAffine = (A, B) => toAffine(add(fromAffine(A), fromAffine(B)));
    // Multiplication by an arbitrary (non-reduced) integer, used for the order check.
    function mulRaw(k, A) {
      let R = INF, Q = fromAffine(A);
      while (k > 0n) { if (k & 1n) R = add(R, Q); Q = dbl(Q); k >>= 1n; }
      return toAffine(R);
    }

    const rhs = (x) => mod(((x * x) % p) * x + a * x + b, p);
    const onCurve = (A) => !!A && A.x >= 0n && A.x < p && A.y >= 0n && A.y < p && mod(A.y * A.y, p) === rhs(A.x);

    return {
      name: def.name, aliases: def.aliases, oid: def.oid, p, a, b, n, h: 1n, G,
      bits: bitLen(p), orderBits: bitLen(n), fieldBytes, orderBytes,
      dbl, add, toAffine, fromAffine, multiMul, mulG, mul, mulAddG, addAffine, mulRaw, onCurve, rhs,
    };
  }

  const normName = (s) => String(s || '').toLowerCase().replace(/[\s_\-]/g, '');
  function getCurve(c) {
    if (c && typeof c === 'object' && c.p && c.mulG) return c;
    const want = normName(c);
    if (!want) fail('Curve: not given');
    for (const def of CURVE_DEFS) {
      if (normName(def.name) === want || def.oid === String(c).trim() || def.aliases.some((x) => normName(x) === want)) {
        if (!curveCache.has(def.name)) curveCache.set(def.name, makeCurve(def));
        return curveCache.get(def.name);
      }
    }
    fail('Unknown curve "' + c + '" (supported: ' + CURVE_DEFS.map((d) => d.name).join(', ') + ')');
  }
  const curveByOid = (oid) => { const d = CURVE_DEFS.find((x) => x.oid === oid); return d ? getCurve(d.name) : null; };

  // ---------- hashes (CryptoHash, resolved at call time) ----------
  let hashLib = null;
  function H() {
    if (typeof CryptoHash !== 'undefined') return CryptoHash; // eslint-disable-line no-undef
    if (hashLib) return hashLib;
    if (typeof require === 'function') { hashLib = require('./hashes.js'); return hashLib; }
    fail('Hash library (hashes.js) is not loaded');
  }
  function hashName(s) {
    let v = String(s || 'sha256').toLowerCase().replace(/\s+/g, '').replace(/_/g, '-');
    v = v.replace(/^sha-?2-(?=\d{3})/, 'sha').replace(/^sha-(\d)/, 'sha$1').replace(/\//g, '-');
    if (/^sha3(224|256|384|512)$/.test(v)) v = 'sha3-' + v.slice(4);
    if (/^sha512(224|256)$/.test(v)) v = 'sha512-' + v.slice(6);
    if (v === 'ripemd-160' || v === 'rmd160') v = 'ripemd160';
    if (v === 'sm-3') v = 'sm3';
    return v;
  }
  const asBytes = (r) => {
    if (r instanceof Uint8Array) return r;
    if (r && r.error) fail(r.error);
    if (r && r.bytes instanceof Uint8Array) return r.bytes;
    if (r && typeof r.hex === 'string') return hexToBytes(r.hex);
    if (r && (Array.isArray(r) || ArrayBuffer.isView(r))) return Uint8Array.from(r);
    fail('Hash library returned an unexpected value');
  };
  function hashCall(fn) {
    try { return asBytes(fn(H())); } catch (e) { if (e instanceof InputError) throw e; fail('Hash: ' + (e && e.message)); }
  }
  const digest = (name, data, outLen) => hashCall((L) => L.digest(hashName(name), data, outLen ? { outLen } : undefined));
  const hmac = (name, key, data) => hashCall((L) => L.hmac(hashName(name), key, data));
  const sm3 = (data) => digest('sm3', data);

  // ---------- minimal DER ----------
  function derLen(n) {
    if (n < 0x80) return Uint8Array.of(n);
    const b = i2os(BigInt(n));
    return concat(Uint8Array.of(0x80 | b.length), b);
  }
  const tlv = (tag, ...body) => { const c = concat(...body); return concat(Uint8Array.of(tag), derLen(c.length), c); };
  function derInt(v) {
    let b = i2os(v);
    if (!b.length) b = Uint8Array.of(0);
    if (b[0] & 0x80) b = concat(Uint8Array.of(0), b);
    return tlv(0x02, b);
  }
  function oidEncode(s) {
    const parts = s.split('.').map((x) => BigInt(x));
    const out = [];
    const push = (v) => {
      const t = [Number(v & 0x7fn)];
      v >>= 7n;
      while (v > 0n) { t.unshift(Number(v & 0x7fn) | 0x80); v >>= 7n; }
      out.push(...t);
    };
    push(parts[0] * 40n + parts[1]);
    for (let i = 2; i < parts.length; i++) push(parts[i]);
    return tlv(0x06, Uint8Array.from(out));
  }
  function oidDecode(b) {
    const vals = [];
    let v = 0n;
    for (const x of b) {
      v = (v << 7n) | BigInt(x & 0x7f);
      if (!(x & 0x80)) { vals.push(v); v = 0n; }
    }
    if (!vals.length) fail('Bad OID');
    const f = vals[0] < 80n ? vals[0] / 40n : 2n;
    return [f, vals[0] - f * 40n, ...vals.slice(1)].join('.');
  }
  // Parse one TLV at offset; returns { tag, start (of content), end, len, next }.
  function derRead(buf, off) {
    if (off + 2 > buf.length) fail('DER: truncated');
    const tag = buf[off];
    let len = buf[off + 1], p = off + 2;
    if (len & 0x80) {
      const nb = len & 0x7f;
      if (!nb || nb > 4 || p + nb > buf.length) fail('DER: bad length');
      len = 0;
      for (let i = 0; i < nb; i++) len = len * 256 + buf[p + i];
      p += nb;
    }
    if (p + len > buf.length) fail('DER: truncated');
    return { tag, start: p, end: p + len, value: buf.subarray(p, p + len), next: p + len };
  }
  function derChildren(buf, node) {
    const out = [];
    let o = node.start;
    while (o < node.end) { const c = derRead(buf, o); out.push(c); o = c.next; }
    return out;
  }
  const PEM_WRAP = (label, der) => {
    let b64 = '';
    if (typeof btoa === 'function') { let s = ''; for (const x of der) s += String.fromCharCode(x); b64 = btoa(s); }
    else b64 = Buffer.from(der).toString('base64');
    return '-----BEGIN ' + label + '-----\n' + b64.replace(/.{1,64}/g, '$&\n') + '-----END ' + label + '-----\n';
  };
  function b64decode(s) {
    const t = s.replace(/[^A-Za-z0-9+/=_-]/g, '').replace(/-/g, '+').replace(/_/g, '/');
    if (typeof atob === 'function') return Uint8Array.from(atob(t), (c) => c.charCodeAt(0));
    return new Uint8Array(Buffer.from(t, 'base64'));
  }

  // ---------- points ----------
  function decodePointRaw(C, bytes, opt) {
    const L = C.fieldBytes;
    const xOnlyRule = (opt && opt.xOnly) || 'min';
    if (bytes.length === 1 && bytes[0] === 0) fail('Point is the point at infinity');
    let x, y, fmt, candidates;
    if ((bytes[0] === 0x04 || bytes[0] === 0x06 || bytes[0] === 0x07) && bytes.length === 2 * L + 1) {
      x = os2i(bytes.subarray(1, L + 1)); y = os2i(bytes.subarray(L + 1));
      fmt = 'uncompressed';
      if (bytes[0] !== 0x04 && Number(y & 1n) !== (bytes[0] & 1)) fail('Hybrid point: prefix does not match y parity');
    } else if ((bytes[0] === 0x02 || bytes[0] === 0x03) && bytes.length === L + 1) {
      x = os2i(bytes.subarray(1));
      if (x >= C.p) fail('Point x-coordinate is not below p');
      const r = modSqrt(C.rhs(x), C.p);
      if (r === null) fail('No point on ' + C.name + ' has this x-coordinate');
      y = Number(r & 1n) === (bytes[0] & 1) ? r : mod(-r, C.p);
      fmt = 'compressed';
    } else if (bytes.length === L) {
      x = os2i(bytes);
      if (x >= C.p) fail('Point x-coordinate is not below p');
      const r = modSqrt(C.rhs(x), C.p);
      if (r === null) fail('No point on ' + C.name + ' has this x-coordinate');
      const r2 = mod(-r, C.p);
      const even = r & 1n ? r2 : r, odd = r & 1n ? r : r2;
      const lo = r < r2 ? r : r2, hi = r < r2 ? r2 : r;
      candidates = [lo, hi];
      if (xOnlyRule === 'even') y = even;
      else if (xOnlyRule === 'odd') y = odd;
      else if (xOnlyRule === 'max') y = hi;
      else y = lo;
      fmt = 'x-only';
    } else {
      fail('Point: expected ' + (2 * L + 1) + ' bytes (04||X||Y), ' + (L + 1) + ' bytes (02/03||X) or ' + L + ' bytes (X only) for ' + C.name + ', got ' + bytes.length);
    }
    const P = { x, y };
    if (!C.onCurve(P)) fail('Point is not on curve ' + C.name);
    return { P, fmt, candidates };
  }
  function encodePointRaw(C, P, fmt) {
    const L = C.fieldBytes;
    const f = String(fmt || 'uncompressed').toLowerCase();
    if (f === 'compressed' || f === 'c') return concat(Uint8Array.of(P.y & 1n ? 3 : 2), i2os(P.x, L));
    if (f === 'x-only' || f === 'x' || f === 'xonly') return i2os(P.x, L);
    if (f === 'uncompressed' || f === 'u') return concat(Uint8Array.of(4), i2os(P.x, L), i2os(P.y, L));
    fail('Point format must be uncompressed, compressed or x-only');
  }
  // Accept { x, y } (BigInt or hex), bytes or hex.
  function toPoint(C, v, opt) {
    if (v && typeof v === 'object' && !(v instanceof Uint8Array) && v.x !== undefined) {
      const P = { x: typeof v.x === 'bigint' ? v.x : os2i(hexToBytes(v.x, 'x')), y: typeof v.y === 'bigint' ? v.y : os2i(hexToBytes(v.y, 'y')) };
      if (!C.onCurve(P)) fail('Point is not on curve ' + C.name);
      return P;
    }
    return decodePointRaw(C, hexToBytes(v, (opt && opt.what) || 'Public key'), opt).P;
  }
  // Full public-key validation (SEC 1 3.2.2): on the curve, not infinity, in the order-n subgroup.
  function validateRaw(C, P) {
    if (!P) return 'Point at infinity';
    if (!C.onCurve(P)) return 'Point is not on curve ' + C.name;
    if (C.h !== 1n && C.mulRaw(C.n, P) !== null) return 'Point is not in the subgroup of order n';
    return null;
  }
  function pointInfo(C, P) {
    return {
      curve: C.name, x: hexOf(P.x, C.fieldBytes), y: hexOf(P.y, C.fieldBytes),
      uncompressed: toHex(encodePointRaw(C, P, 'uncompressed')), compressed: toHex(encodePointRaw(C, P, 'compressed')),
      xOnly: hexOf(P.x, C.fieldBytes), yParity: P.y & 1n ? 'odd' : 'even', yIsMin: P.y <= (C.p - 1n) / 2n,
    };
  }
  function privScalar(C, v) {
    if (typeof v === 'bigint') { if (v <= 0n || v >= C.n) fail('Private key must be in 1..n-1'); return v; }
    let b = v;
    if (typeof v === 'string') { // allow an odd number of hex digits for integers
      const t = v.replace(/0x/gi, '').replace(/[\s:,\-]/g, '');
      b = t.length % 2 ? '0' + t : t;
    }
    b = hexToBytes(b, 'Private key');
    if (b.length > C.orderBytes + 1) fail('Private key: ' + b.length + ' bytes, at most ' + C.orderBytes + ' expected for ' + C.name);
    const d = os2i(b);
    if (d <= 0n || d >= C.n) fail('Private key must be in 1..n-1 for ' + C.name);
    return d;
  }

  // ---------- keys: DER / PEM ----------
  const OID_EC_PUBLIC_KEY = '1.2.840.10045.2.1';
  const OID_PRIME_FIELD = '1.2.840.10045.1.1';
  const OID_SM2_ALG = '1.2.156.10197.1.301'; // some tools put the SM2 OID in the algorithm slot

  // ECParameters: named-curve OID, or explicit parameters matched against the table.
  function curveFromParams(buf, node) {
    if (node.tag === 0x06) {
      const oid = oidDecode(node.value);
      const C = curveByOid(oid);
      if (!C) fail('Unsupported curve OID ' + oid);
      return C;
    }
    if (node.tag === 0x30) {
      const kids = derChildren(buf, node);
      if (kids.length < 5) fail('Explicit EC parameters: malformed');
      const field = derChildren(buf, kids[1]);
      if (oidDecode(field[0].value) !== OID_PRIME_FIELD) fail('Only prime-field curves are supported');
      const p = os2i(field[1].value), n = os2i(kids[4].value);
      for (const def of CURVE_DEFS) {
        const C = getCurve(def.name);
        if (C.p !== p || C.n !== n) continue;
        try { const g = decodePointRaw(C, kids[3].value).P; if (g.x === C.G.x && g.y === C.G.y) return C; } catch (e) { /* try next */ }
      }
      fail('Explicit EC parameters do not match any supported curve');
    }
    if (node.tag === 0x05) fail('EC parameters: implicitCA (NULL) is not supported');
    fail('EC parameters: unexpected DER tag');
  }
  function parseSec1(buf, node, outerCurve) {
    const kids = derChildren(buf, node);
    if (kids.length < 2 || kids[0].tag !== 0x02 || kids[1].tag !== 0x04) fail('ECPrivateKey: malformed');
    let C = outerCurve || null, pub = null;
    for (const k of kids.slice(2)) {
      if (k.tag === 0xa0) C = curveFromParams(buf, derRead(buf, k.start));
      else if (k.tag === 0xa1) { const bs = derRead(buf, k.start); pub = bs.value.subarray(1); }
    }
    if (!C) fail('ECPrivateKey has no curve parameters');
    const d = privScalar(C, kids[1].value);
    return { C, d, pubBytes: pub };
  }
  function parseDer(der) {
    const top = derRead(der, 0);
    if (top.tag !== 0x30 || top.next !== der.length) fail('Not a DER SEQUENCE');
    const kids = derChildren(der, top);
    // SubjectPublicKeyInfo
    if (kids.length === 2 && kids[0].tag === 0x30 && kids[1].tag === 0x03) {
      const alg = derChildren(der, kids[0]);
      const aoid = oidDecode(alg[0].value);
      if (aoid !== OID_EC_PUBLIC_KEY && aoid !== OID_SM2_ALG) fail('SPKI: not an EC key (algorithm ' + aoid + ')');
      const C = alg[1] ? curveFromParams(der, alg[1]) : (aoid === OID_SM2_ALG ? getCurve('SM2') : fail('SPKI: no curve'));
      const P = decodePointRaw(C, kids[1].value.subarray(1)).P;
      return { kind: 'public', container: 'spki', C, P };
    }
    // PKCS#8 PrivateKeyInfo
    if (kids.length >= 3 && kids[0].tag === 0x02 && kids[1].tag === 0x30 && kids[2].tag === 0x04) {
      const alg = derChildren(der, kids[1]);
      const aoid = oidDecode(alg[0].value);
      if (aoid !== OID_EC_PUBLIC_KEY && aoid !== OID_SM2_ALG) fail('PKCS#8: not an EC key (algorithm ' + aoid + ')');
      const C = alg[1] ? curveFromParams(der, alg[1]) : (aoid === OID_SM2_ALG ? getCurve('SM2') : null);
      const inner = kids[2].value;
      const r = parseSec1(inner, derRead(inner, 0), C);
      return { kind: 'private', container: 'pkcs8', C: r.C, d: r.d, pubBytes: r.pubBytes };
    }
    // SEC1 ECPrivateKey
    if (kids.length >= 2 && kids[0].tag === 0x02 && kids[1].tag === 0x04 && os2i(kids[0].value) === 1n) {
      const r = parseSec1(der, top, null);
      return { kind: 'private', container: 'sec1', C: r.C, d: r.d, pubBytes: r.pubBytes };
    }
    if (kids.length === 2 && kids[0].tag === 0x02 && kids[1].tag === 0x02) fail('This is a DER ECDSA signature (r, s), not a key');
    fail('DER is not an EC key (SEC1, PKCS#8 or SPKI)');
  }

  function keyResult(C, r, extra) {
    const out = { curve: C.name, oid: C.oid, kind: r.kind, container: r.container };
    if (r.d !== undefined) {
      out.priv = hexOf(r.d, C.orderBytes);
      const P = C.mulG(r.d);
      if (r.pubBytes) {
        const given = decodePointRaw(C, r.pubBytes).P;
        if (given.x !== P.x || given.y !== P.y) out.warning = 'Embedded public key does not match the private key';
      }
      Object.assign(out, { pub: toHex(encodePointRaw(C, P, 'uncompressed')) }, prefixed(pointInfo(C, P)));
    } else {
      const err = validateRaw(C, r.P);
      if (err) fail(err);
      Object.assign(out, { pub: toHex(encodePointRaw(C, r.P, 'uncompressed')) }, prefixed(pointInfo(C, r.P)));
    }
    return Object.assign(out, extra || {});
  }
  const prefixed = (pi) => ({ pubX: pi.x, pubY: pi.y, pubCompressed: pi.compressed, yParity: pi.yParity, yIsMin: pi.yIsMin });

  // ---------- public API: curves and keys ----------
  function curves() {
    return CURVE_DEFS.map((d) => {
      const C = getCurve(d.name);
      return {
        name: C.name, aliases: C.aliases.slice(), oid: C.oid, bits: C.bits, fieldBytes: C.fieldBytes, orderBits: C.orderBits, orderBytes: C.orderBytes,
        p: hexOf(C.p, C.fieldBytes), a: hexOf(C.a, C.fieldBytes), b: hexOf(C.b, C.fieldBytes), gx: hexOf(C.G.x, C.fieldBytes), gy: hexOf(C.G.y, C.fieldBytes),
        n: hexOf(C.n, C.orderBytes), h: 1,
      };
    });
  }

  // opts.emv: make y the smaller root (EMV Book 2 B2.2.3: d := n - d when needed) so x alone identifies P.
  const generate = safe(function (curve, opts) {
    const C = getCurve(curve);
    let d = randomScalar(C.n);
    if (opts && opts.emv && C.mulG(d).y > (C.p - 1n) / 2n) d = C.n - d;
    return keyResult(C, { kind: 'private', container: 'raw', d });
  });

  const publicFromPrivate = safe(function (curve, priv) {
    const C = getCurve(curve);
    return keyResult(C, { kind: 'private', container: 'raw', d: privScalar(C, priv) });
  });

  // input: PEM text, DER (hex / base64 / bytes), raw hex private scalar or raw public point.
  // opts.curve is needed for raw input; opts.as = 'public' makes a field-length hex an x-only point.
  const parseKey = safe(function (input, opts) {
    const o = opts || {};
    if (typeof input === 'string' && /-----BEGIN /.test(input)) {
      const re = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
      let m, last = null;
      while ((m = re.exec(input))) {
        const label = m[1];
        if (label === 'EC PARAMETERS') continue;
        if (/ENCRYPTED/.test(label) || /Proc-Type:.*ENCRYPTED/.test(m[2])) fail('Encrypted private keys are not supported; decrypt first');
        if (!/^(EC PRIVATE KEY|PRIVATE KEY|PUBLIC KEY|SM2 PRIVATE KEY)$/.test(label)) { last = label; continue; }
        const r = parseDer(b64decode(m[2]));
        return keyResult(r.C, r, { pem: label });
      }
      fail(last ? 'PEM block "' + last + '" is not an EC key' : 'No PEM block found');
    }
    let bytes;
    if (input instanceof Uint8Array) bytes = input;
    else {
      const s = String(input || '').trim();
      if (!s) fail('Key: empty');
      if (/^[0-9a-fA-F\s:]+$/.test(s.replace(/0x/gi, ''))) bytes = hexToBytes(s, 'Key');
      else if (/^[A-Za-z0-9+/=\s_-]+$/.test(s)) bytes = b64decode(s);
      else fail('Key: expected PEM, hex or base64');
    }
    if (bytes[0] === 0x30 && bytes.length > 8) {
      let r = null;
      try { r = parseDer(bytes); } catch (e) { if (!o.curve) throw e; }
      if (r) return keyResult(r.C, r, { der: true });
    }
    if (!o.curve) fail('Raw key: choose the curve');
    const C = getCurve(o.curve);
    const L = C.fieldBytes;
    const isPoint = (bytes.length === 2 * L + 1 && bytes[0] === 4) || (bytes.length === L + 1 && (bytes[0] === 2 || bytes[0] === 3)) ||
      (o.as === 'public' && bytes.length === L);
    if (isPoint && o.as !== 'private') {
      const dp = decodePointRaw(C, bytes, o);
      return keyResult(C, { kind: 'public', container: 'raw-' + dp.fmt, P: dp.P }, dp.candidates ? { yCandidates: dp.candidates.map((y) => hexOf(y, L)) } : {});
    }
    return keyResult(C, { kind: 'private', container: 'raw', d: privScalar(C, bytes) });
  });

  // opts: { curve, priv?, pub?, format: 'sec1' | 'pkcs8' | 'spki', encoding: 'pem' | 'der', compressed }
  const exportKey = safe(function (opts) {
    const o = opts || {};
    const C = getCurve(o.curve);
    const format = String(o.format || (o.priv ? 'pkcs8' : 'spki')).toLowerCase();
    const enc = String(o.encoding || 'pem').toLowerCase();
    let d = null, P;
    if (o.priv !== undefined && o.priv !== null && o.priv !== '') { d = privScalar(C, o.priv); P = C.mulG(d); }
    else if (o.pub) P = toPoint(C, o.pub);
    else fail('Give a private or a public key');
    const point = encodePointRaw(C, P, o.compressed ? 'compressed' : 'uncompressed');
    const curveOid = oidEncode(C.oid);
    const algId = tlv(0x30, oidEncode(OID_EC_PUBLIC_KEY), curveOid);
    let der, label;
    if (format === 'spki') {
      der = tlv(0x30, algId, tlv(0x03, Uint8Array.of(0), point));
      label = 'PUBLIC KEY';
    } else {
      if (d === null) fail(format.toUpperCase() + ' needs the private key');
      const privOct = tlv(0x04, i2os(d, C.orderBytes));
      const pubBits = tlv(0xa1, tlv(0x03, Uint8Array.of(0), point));
      if (format === 'sec1') {
        der = tlv(0x30, derInt(1n), privOct, tlv(0xa0, curveOid), pubBits);
        label = 'EC PRIVATE KEY';
      } else if (format === 'pkcs8') {
        der = tlv(0x30, derInt(0n), algId, tlv(0x04, tlv(0x30, derInt(1n), privOct, pubBits)));
        label = 'PRIVATE KEY';
      } else fail('Format must be sec1, pkcs8 or spki');
    }
    return { curve: C.name, format, label, der: toHex(der), pem: PEM_WRAP(label, der), text: enc === 'der' ? toHex(der) : PEM_WRAP(label, der) };
  });

  // ---------- public API: points ----------
  const encodePoint = safe(function (curve, P, fmt) {
    const C = getCurve(curve);
    const Q = toPoint(C, P, { what: 'Point' });
    return { curve: C.name, format: fmt || 'uncompressed', hex: toHex(encodePointRaw(C, Q, fmt)) };
  });
  // opts.xOnly: which root to pick for an x-only point: 'min' (EMV Point4x, default), 'max', 'even', 'odd'.
  const decodePoint = safe(function (curve, bytes, opts) {
    const C = getCurve(curve);
    const r = decodePointRaw(C, hexToBytes(bytes, 'Point'), opts);
    const out = Object.assign({ format: r.fmt }, pointInfo(C, r.P));
    const err = validateRaw(C, r.P);
    out.valid = !err;
    if (err) out.problem = err;
    if (r.candidates) out.yCandidates = r.candidates.map((y) => hexOf(y, C.fieldBytes));
    return out;
  });
  const convertPoint = safe(function (curve, bytes, toFormat, opts) {
    const C = getCurve(curve);
    const r = decodePointRaw(C, hexToBytes(bytes, 'Point'), opts);
    const out = { curve: C.name, from: r.fmt, to: toFormat || 'uncompressed', hex: toHex(encodePointRaw(C, r.P, toFormat)) };
    if (r.candidates) out.yCandidates = r.candidates.map((y) => hexOf(y, C.fieldBytes));
    return out;
  });
  const validatePoint = safe(function (curve, bytes) {
    const C = getCurve(curve);
    let P;
    try { P = decodePointRaw(C, hexToBytes(bytes, 'Point')).P; } catch (e) { if (e instanceof InputError) return { valid: false, problem: e.message }; throw e; }
    const err = validateRaw(C, P);
    return err ? { valid: false, problem: err } : { valid: true, curve: C.name };
  });

  // ---------- ECDSA ----------
  // Leftmost orderBits bits of the hash, as an integer (SEC 1 4.1.3 step 5 / RFC 6979 bits2int).
  function bits2int(C, h) {
    let v = os2i(h);
    const excess = h.length * 8 - C.orderBits;
    if (excess > 0) v >>= BigInt(excess);
    return v;
  }
  function msgHash(o, hash) {
    const m = dataBytes(o.msg !== undefined ? o.msg : o.data, 'Message', o.text);
    if (o.prehashed) { if (!m.length) fail('Prehashed digest: empty'); return m; }
    return digest(hash, m);
  }
  // RFC 6979 section 3.2 deterministic k (HMAC with the same hash), with optional extra entropy.
  function rfc6979(C, d, h1, hash, extra) {
    const qlen = C.orderBits, rlen = C.orderBytes;
    const x = i2os(d, rlen);
    const h1i = mod(bits2int(C, h1), C.n);
    const h1o = i2os(h1i, rlen);
    const ex = extra && extra.length ? extra : new Uint8Array(0);
    const hl = hmac(hash, new Uint8Array(1), new Uint8Array(1)).length;
    let V = new Uint8Array(hl).fill(1), K = new Uint8Array(hl);
    K = hmac(hash, K, concat(V, Uint8Array.of(0), x, h1o, ex));
    V = hmac(hash, K, V);
    K = hmac(hash, K, concat(V, Uint8Array.of(1), x, h1o, ex));
    V = hmac(hash, K, V);
    for (;;) {
      let T = new Uint8Array(0);
      while (T.length * 8 < qlen) { V = hmac(hash, K, V); T = concat(T, V); }
      let k = os2i(T);
      if (T.length * 8 > qlen) k >>= BigInt(T.length * 8 - qlen);
      if (k >= 1n && k < C.n) return k;
      K = hmac(hash, K, concat(V, Uint8Array.of(0)));
      V = hmac(hash, K, V);
    }
  }
  function sigDer(r, s) { return tlv(0x30, derInt(r), derInt(s)); }
  // Accept DER SEQUENCE { r, s } or raw r||s; returns { r, s, format }.
  function parseSig(C, sig, rawLen) {
    const b = hexToBytes(sig, 'Signature');
    if (b[0] === 0x30) {
      try {
        const top = derRead(b, 0);
        if (top.next === b.length) {
          const k = derChildren(b, top);
          if (k.length === 2 && k[0].tag === 0x02 && k[1].tag === 0x02) return { r: os2i(k[0].value), s: os2i(k[1].value), format: 'der' };
        }
      } catch (e) { /* not DER: fall through to raw */ }
    }
    const L = rawLen || C.orderBytes;
    if (b.length !== 2 * L) fail('Signature: expected DER or raw r||s of ' + 2 * L + ' bytes, got ' + b.length);
    return { r: os2i(b.subarray(0, L)), s: os2i(b.subarray(L)), format: 'raw' };
  }
  // The verified (r, s) in both encodings, so a caller can show the signature normalised:
  // { r, s, raw: r || s (order-length each), der }. Values that do not fit the order length stay out.
  function sigForms(C, r, s) {
    if (r < 0n || s < 0n || r >> BigInt(8 * C.orderBytes) || s >> BigInt(8 * C.orderBytes)) return {};
    return { r: hexOf(r, C.orderBytes), s: hexOf(s, C.orderBytes), raw: toHex(concat(i2os(r, C.orderBytes), i2os(s, C.orderBytes))), der: toHex(sigDer(r, s)) };
  }
  function sigOut(C, r, s, extra) {
    const raw = concat(i2os(r, C.orderBytes), i2os(s, C.orderBytes));
    return Object.assign({ curve: C.name, r: hexOf(r, C.orderBytes), s: hexOf(s, C.orderBytes), raw: toHex(raw), der: toHex(sigDer(r, s)) }, extra);
  }

  // opts: { curve, priv, msg (hex) | text:true, hash, prehashed, deterministic, lowS, k (test nonce, hex), extraEntropy }
  const sign = safe(function (opts) {
    const o = opts || {};
    const C = getCurve(o.curve);
    const d = privScalar(C, o.priv);
    const hash = hashName(o.hash || 'sha256');
    const h = msgHash(o, hash);
    const e = mod(bits2int(C, h), C.n);
    let k = o.k ? privScalar(C, o.k) : o.deterministic ? rfc6979(C, d, h, hash, o.extraEntropy ? hexToBytes(o.extraEntropy) : null) : randomScalar(C.n);
    for (let tries = 0; tries < 64; tries++) {
      const R = C.mulG(k);
      const r = mod(R.x, C.n);
      if (r !== 0n) {
        let s = mod(modInv(k, C.n) * (e + r * d), C.n);
        if (s !== 0n) {
          let recovery = Number(R.y & 1n) | (R.x >= C.n ? 2 : 0);
          if (o.lowS && s > C.n >> 1n) { s = C.n - s; recovery ^= 1; }
          return sigOut(C, r, s, { hash: o.prehashed ? null : hash, digest: toHex(h), k: o.showK ? hexOf(k, C.orderBytes) : undefined, recovery });
        }
      }
      if (o.k || o.deterministic) fail('Nonce gives r = 0 or s = 0; choose another');
      k = randomScalar(C.n);
    }
    fail('Could not produce a signature');
  });

  // opts: { curve, pub | priv, msg, sig (DER or raw), hash, prehashed, requireLowS }
  const verify = safe(function (opts) {
    const o = opts || {};
    const C = getCurve(o.curve);
    const P = pubFromOpts(C, o);
    const hash = hashName(o.hash || 'sha256');
    const h = msgHash(o, hash);
    const { r, s, format } = parseSig(C, o.sig);
    const res = Object.assign({ curve: C.name, format, hash: o.prehashed ? null : hash, digest: toHex(h) }, sigForms(C, r, s));
    if (r <= 0n || r >= C.n || s <= 0n || s >= C.n) return Object.assign(res, { valid: false, reason: 'r or s out of range' });
    if (o.requireLowS && s > C.n >> 1n) return Object.assign(res, { valid: false, reason: 'High S value' });
    const e = mod(bits2int(C, h), C.n);
    const w = modInv(s, C.n);
    const R = C.mulAddG(e * w, r * w, P);
    const ok = !!R && mod(R.x, C.n) === r;
    return Object.assign(res, { valid: ok, highS: s > C.n >> 1n }, ok ? {} : { reason: 'Signature does not match' });
  });
  function pubFromOpts(C, o) {
    if (o.pub !== undefined && o.pub !== null && o.pub !== '') {
      if (typeof o.pub === 'string' && /-----BEGIN/.test(o.pub)) {
        const k = parseKey(o.pub);
        if (k.error) fail(k.error);
        if (k.curve !== C.name) fail('Key is on ' + k.curve + ', not ' + C.name);
        return toPoint(C, k.pub);
      }
      const P = toPoint(C, o.pub, { xOnly: o.xOnly });
      const err = validateRaw(C, P);
      if (err) fail(err);
      return P;
    }
    if (o.priv !== undefined && o.priv !== '') return C.mulG(privScalar(C, o.priv));
    fail('Public key: empty');
  }

  // ---------- EC-SDSA (Schnorr, ISO/IEC 14888-3; EMV Book 2 A2.2) ----------
  // Variants:
  //   'emv'     r = Hash(X(kG) || M), signature r || s with s as a field-length (NFIELD) string.
  //             Verification recomputes s*G - r*P. Public key may be given as x-only (EMV Point4x).
  //   'iso-opt' r = Hash(X(kG) || M), s as an order-length string (ISO/IEC 14888-3 EC-SDSA-opt).
  //   'iso'     r = Hash(X(kG) || Y(kG) || M), s as an order-length string (ISO/IEC 14888-3 EC-SDSA).
  // In all of them r' = OS2I(r) mod n and s = (k + r'd) mod n.
  function sdsaParams(C, variant) {
    const v = String(variant || 'emv').toLowerCase();
    if (v === 'emv') return { v, xy: false, sLen: C.fieldBytes };
    if (v === 'iso-opt' || v === 'opt' || v === 'x-only') return { v: 'iso-opt', xy: false, sLen: C.orderBytes };
    if (v === 'iso' || v === 'full' || v === 'xy') return { v: 'iso', xy: true, sLen: C.orderBytes };
    fail('EC-SDSA variant must be emv, iso or iso-opt');
  }
  function sdsaHashInput(C, Q, xy, m) {
    return xy ? concat(i2os(Q.x, C.fieldBytes), i2os(Q.y, C.fieldBytes), m) : concat(i2os(Q.x, C.fieldBytes), m);
  }
  const emvSuite = (ind) => EMV_SUITES.find((s) => s.indicator === String(ind).toUpperCase().padStart(2, '0'));

  // opts: { curve, priv, msg, hash, variant, k (test nonce), suite ('10' | '11' ... picks curve and hash) }
  const sdsaSign = safe(function (opts) {
    const o = Object.assign({}, opts);
    if (o.suite) { const s = emvSuite(o.suite); if (!s || s.mechanism !== 'EC-SDSA') fail('Unknown EC-SDSA suite ' + o.suite); o.curve = s.curve; o.hash = s.hash; }
    const C = getCurve(o.curve);
    const d = privScalar(C, o.priv);
    const hash = hashName(o.hash || 'sha256');
    const vp = sdsaParams(C, o.variant);
    const m = dataBytes(o.msg !== undefined ? o.msg : o.data, 'Message', o.text);
    for (let tries = 0; tries < 64; tries++) {
      const k = o.k ? privScalar(C, o.k) : randomScalar(C.n);
      const Q = C.mulG(k);
      const r = digest(hash, sdsaHashInput(C, Q, vp.xy, m));
      const rr = mod(os2i(r), C.n);
      const s = mod(k + rr * d, C.n);
      if (rr !== 0n && s !== 0n) {
        const sb = i2os(s, vp.sLen);
        return { curve: C.name, hash, variant: vp.v, r: toHex(r), s: toHex(sb), sig: toHex(concat(r, sb)), rLen: r.length, sLen: vp.sLen,
          kGx: hexOf(Q.x, C.fieldBytes) };
      }
      if (o.k) fail('Nonce gives r = 0 or s = 0; choose another');
    }
    fail('Could not produce a signature');
  });

  // opts: { curve, pub (point, compressed or x-only) | priv, msg, sig (r || s), hash, variant, suite, xOnly }
  const sdsaVerify = safe(function (opts) {
    const o = Object.assign({}, opts);
    if (o.suite) { const s = emvSuite(o.suite); if (!s || s.mechanism !== 'EC-SDSA') fail('Unknown EC-SDSA suite ' + o.suite); o.curve = s.curve; o.hash = s.hash; }
    const C = getCurve(o.curve);
    const hash = hashName(o.hash || 'sha256');
    const vp = sdsaParams(C, o.variant);
    const P = pubFromOpts(C, o);
    const m = dataBytes(o.msg !== undefined ? o.msg : o.data, 'Message', o.text);
    const S = hexToBytes(o.sig, 'Signature');
    const hl = digest(hash, new Uint8Array(0)).length;
    const res = { curve: C.name, hash, variant: vp.v };
    if (S.length !== hl + vp.sLen) return Object.assign(res, { valid: false, reason: 'Signature must be ' + (hl + vp.sLen) + ' bytes (' + hl + ' + ' + vp.sLen + '), got ' + S.length });
    const r = S.subarray(0, hl), s = os2i(S.subarray(hl));
    const rr = mod(os2i(r), C.n);
    if (s <= 0n || s >= C.n || rr === 0n) return Object.assign(res, { valid: false, reason: 's or r out of range' });
    const Q = C.mulAddG(s, C.n - rr, P); // s*G - r'*P
    if (!Q) return Object.assign(res, { valid: false, reason: 'Recovered point is infinity' });
    const v = digest(hash, sdsaHashInput(C, Q, vp.xy, m));
    const ok = equal(v, r);
    return Object.assign(res, { valid: ok, v: toHex(v), x2: hexOf(Q.x, C.fieldBytes) }, ok ? {} : { reason: 'Signature does not match' });
  });

  // ---------- SM2 (GB/T 32918) ----------
  const SM2_DEFAULT_ID = '1234567812345678';
  function sm2IdBytes(o) {
    if (o.idHex !== undefined) return hexToBytes(o.idHex, 'User ID', { empty: true });
    return utf8(o.id === undefined || o.id === null ? SM2_DEFAULT_ID : String(o.id));
  }
  function sm2ZaRaw(C, P, id) {
    const bits = id.length * 8;
    if (bits > 0xffff) fail('SM2 user ID too long');
    const L = C.fieldBytes;
    return sm3(concat(Uint8Array.of(bits >> 8, bits & 0xff), id, i2os(C.a, L), i2os(C.b, L), i2os(C.G.x, L), i2os(C.G.y, L), i2os(P.x, L), i2os(P.y, L)));
  }
  function sm2Curve(o) { return getCurve(o.curve || 'SM2'); }
  function sm2E(C, P, o) {
    const m = dataBytes(o.msg !== undefined ? o.msg : o.data, 'Message', o.text);
    if (o.prehashed) return { za: null, e: m };
    const za = sm2ZaRaw(C, P, sm2IdBytes(o));
    return { za, e: sm3(concat(za, m)) };
  }
  const sm2Za = safe(function (opts) {
    const o = opts || {};
    const C = sm2Curve(o);
    return { za: toHex(sm2ZaRaw(C, pubFromOpts(C, o), sm2IdBytes(o))) };
  });
  // opts: { priv, msg, id | idHex, k (test nonce), prehashed (msg is e) }
  const sm2Sign = safe(function (opts) {
    const o = opts || {};
    const C = sm2Curve(o);
    const d = privScalar(C, o.priv);
    if (d === C.n - 1n) fail('SM2 private key must be below n-1');
    const P = C.mulG(d);
    const { za, e } = sm2E(C, P, o);
    const ei = os2i(e);
    const dinv = modInv(1n + d, C.n);
    for (let tries = 0; tries < 64; tries++) {
      const k = o.k ? privScalar(C, o.k) : randomScalar(C.n);
      const Q = C.mulG(k);
      const r = mod(ei + Q.x, C.n);
      if (r !== 0n && r + k !== C.n) {
        const s = mod(dinv * (k - r * d), C.n);
        if (s !== 0n) return sigOut(C, r, s, { za: za ? toHex(za) : null, e: toHex(e) });
      }
      if (o.k) fail('Nonce gives r = 0 or s = 0; choose another');
    }
    fail('Could not produce a signature');
  });
  const sm2Verify = safe(function (opts) {
    const o = opts || {};
    const C = sm2Curve(o);
    const P = pubFromOpts(C, o);
    const { za, e } = sm2E(C, P, o);
    const { r, s, format } = parseSig(C, o.sig);
    const res = Object.assign({ curve: C.name, format, za: za ? toHex(za) : null, e: toHex(e) }, sigForms(C, r, s));
    if (r <= 0n || r >= C.n || s <= 0n || s >= C.n) return Object.assign(res, { valid: false, reason: 'r or s out of range' });
    const t = mod(r + s, C.n);
    if (t === 0n) return Object.assign(res, { valid: false, reason: 't = 0' });
    const Q = C.mulAddG(s, t, P);
    const ok = !!Q && mod(os2i(e) + Q.x, C.n) === r;
    return Object.assign(res, { valid: ok }, ok ? {} : { reason: 'Signature does not match' });
  });
  // KDF of GB/T 32918.4 5.4.3 (SM3, 32-bit big-endian counter from 1).
  function sm2Kdf(z, klen) {
    const out = new Uint8Array(klen);
    let off = 0;
    for (let ct = 1; off < klen; ct++) {
      const h = sm3(concat(z, Uint8Array.of(ct >>> 24, (ct >>> 16) & 255, (ct >>> 8) & 255, ct & 255)));
      out.set(h.subarray(0, Math.min(h.length, klen - off)), off);
      off += h.length;
    }
    return out;
  }
  // opts: { pub, msg | text, order: 'c1c3c2' (default) | 'c1c2c3' | 'der', compressed (C1), k (test nonce) }
  const sm2Encrypt = safe(function (opts) {
    const o = opts || {};
    const C = sm2Curve(o);
    const P = pubFromOpts(C, o);
    const m = dataBytes(o.msg !== undefined ? o.msg : o.data, 'Message', o.text);
    if (!m.length) fail('Message: empty');
    const order = String(o.order || 'c1c3c2').toLowerCase();
    const L = C.fieldBytes;
    for (let tries = 0; tries < 64; tries++) {
      const k = o.k ? privScalar(C, o.k) : randomScalar(C.n);
      const C1p = C.mulG(k);
      const S = C.mul(k, P);
      const x2 = i2os(S.x, L), y2 = i2os(S.y, L);
      const t = sm2Kdf(concat(x2, y2), m.length);
      if (t.some((x) => x !== 0)) {
        const c2 = m.map((x, i) => x ^ t[i]);
        const c3 = sm3(concat(x2, m, y2));
        const c1 = encodePointRaw(C, C1p, o.compressed ? 'compressed' : 'uncompressed');
        let ct;
        if (order === 'c1c2c3') ct = concat(c1, c2, c3);
        else if (order === 'der' || order === 'asn1') ct = tlv(0x30, derInt(C1p.x), derInt(C1p.y), tlv(0x04, c3), tlv(0x04, c2));
        else if (order === 'c1c3c2') ct = concat(c1, c3, c2);
        else fail('Order must be c1c3c2, c1c2c3 or der');
        return { order, c1: toHex(c1), c2: toHex(c2), c3: toHex(c3), hex: toHex(ct) };
      }
      if (o.k) fail('KDF output is all zero; choose another nonce');
    }
    fail('Could not encrypt');
  });
  // opts: { priv, data (ciphertext hex), order: 'c1c3c2' | 'c1c2c3' | 'der' (DER is detected automatically) }
  const sm2Decrypt = safe(function (opts) {
    const o = opts || {};
    const C = sm2Curve(o);
    const d = privScalar(C, o.priv);
    const b = hexToBytes(o.data !== undefined ? o.data : o.msg, 'Ciphertext');
    const L = C.fieldBytes;
    let order = String(o.order || 'c1c3c2').toLowerCase();
    let C1p, c2, c3;
    let isDer = false;
    if (b[0] === 0x30) {
      try {
        const top = derRead(b, 0);
        const k = top.next === b.length ? derChildren(b, top) : [];
        if (k.length === 4 && k[0].tag === 2 && k[1].tag === 2 && k[2].tag === 4 && k[3].tag === 4) {
          C1p = toPoint(C, { x: os2i(k[0].value), y: os2i(k[1].value) });
          c3 = k[2].value; c2 = k[3].value; isDer = true; order = 'der';
        }
      } catch (e) { if (!(e instanceof InputError)) throw e; }
    }
    if (!isDer) {
      const c1len = b[0] === 4 ? 2 * L + 1 : (b[0] === 2 || b[0] === 3) ? L + 1 : fail('Ciphertext must start with C1 (04, 02 or 03)');
      const hl = 32;
      if (b.length < c1len + hl + 1) fail('Ciphertext too short');
      C1p = decodePointRaw(C, b.subarray(0, c1len)).P;
      if (order === 'c1c2c3') { c2 = b.subarray(c1len, b.length - hl); c3 = b.subarray(b.length - hl); }
      else { c3 = b.subarray(c1len, c1len + hl); c2 = b.subarray(c1len + hl); }
    }
    const S = C.mul(d, C1p);
    const x2 = i2os(S.x, L), y2 = i2os(S.y, L);
    const t = sm2Kdf(concat(x2, y2), c2.length);
    if (!t.some((x) => x !== 0)) fail('KDF output is all zero');
    const m = c2.map((x, i) => x ^ t[i]);
    const u = sm3(concat(x2, m, y2));
    if (!equal(u, c3)) fail('C3 check failed: wrong key, wrong order (C1C3C2 / C1C2C3) or damaged ciphertext');
    return { order, hex: toHex(m), bytes: m };
  });

  // ---------- ECDH ----------
  // Shared secret = x-coordinate of d * Q (SEC 1 3.3.1), field-length bytes.
  const ecdh = safe(function (curve, priv, pub, opts) {
    const C = getCurve(curve);
    const d = privScalar(C, priv);
    const Q = toPoint(C, pub, opts);
    const err = validateRaw(C, Q);
    if (err) fail(err);
    const S = C.mul(d, Q);
    if (!S) fail('Shared point is infinity');
    return { curve: C.name, shared: hexOf(S.x, C.fieldBytes), sharedY: hexOf(S.y, C.fieldBytes) };
  });

  const raw = {
    getCurve, os2i, i2os, hexToBytes, toHex, modSqrt, modInv, modPow, randomScalar, decodePoint: decodePointRaw, encodePoint: encodePointRaw,
    bits2int, rfc6979, sm2Kdf, oidEncode, oidDecode, digest, hmac,
  };

  return {
    curves, emvSuites: () => EMV_SUITES.map((s) => Object.assign({}, s)),
    generate, publicFromPrivate, parseKey, exportKey,
    encodePoint, decodePoint, convertPoint, validatePoint,
    sign, verify, sdsaSign, sdsaVerify,
    sm2Za, sm2Sign, sm2Verify, sm2Encrypt, sm2Decrypt,
    ecdh, SM2_DEFAULT_ID, raw,
  };
});
