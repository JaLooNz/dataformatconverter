'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const SZ = require('../public/lib/sevenzip.js');

// ---- made-up fixture content (the archives below were made from exactly this
// with 7-Zip 23.01, every file mtime 2024-05-06T07:08:09Z) ----
function prng(seed) { let x = seed >>> 0 || 1; return () => { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; return x & 0xff; }; }
function fixtureFiles() {
  const enc = (s) => new TextEncoder().encode(s);
  const r = prng(7);
  const rand = new Uint8Array(700); for (let i = 0; i < rand.length; i++) rand[i] = r();
  const code = new Uint8Array(2400); const r2 = prng(99);
  for (let i = 0; i < code.length;) {
    const k = r2() % 4;
    if (k === 0 && i + 5 <= code.length) { const rel = (r2() % 64) * 16 - 512; code[i] = 0xe8; code[i + 1] = rel & 0xff; code[i + 2] = (rel >> 8) & 0xff; code[i + 3] = rel < 0 ? 0xff : 0; code[i + 4] = rel < 0 ? 0xff : 0; i += 5; }
    else if (k === 1 && i + 3 <= code.length) { code[i] = 0x48; code[i + 1] = 0x89; code[i + 2] = 0xe5; i += 3; }
    else code[i++] = [0x55, 0x90, 0xc3, 0x5d, 0x31, 0xc0][r2() % 6];
  }
  return [
    { name: 'hello.txt', data: enc('Hello, 7z!\n'.repeat(50)) },
    { name: 'sub/notes – café ☕.txt', data: enc('Ünïcödé text — 日本語 ✓\n'.repeat(3)) },
    { name: 'sub/empty.txt', data: new Uint8Array(0) },
    { name: 'emptydir', dir: true },
    { name: 'rand.bin', data: rand },
    { name: 'code.bin', data: code },
  ];
}
const EXPECTED = new Map(fixtureFiles().map((f) => [f.name, f]));
const MTIME = Date.UTC(2024, 4, 6, 7, 8, 9);

const FIX = {
  lzma:
    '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' +
    'ZDBYAAA=',
  lzma2:
    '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',
  copy:
    'N3q8ryccAARq1uDRjwIAAAAAAAACAQAAAAAAAAx4z7RIZWxsbywgN3ohCkhlbGxvLCA3eiEKSGVsbG8sIDd6IQpIZWxsbywgN3oh' +
    'CkhlbGxvLCA3eiEKSGVsbG8sIDd6IQpIZWxsbywgN3ohCkhlbGxvLCA3eiEKSGVsbG8sIDd6IQpIZWxsbywgN3ohCkhlbGxvLCA3' +
    'eiEKSGVsbG8sIDd6IQpIZWxsbywgN3ohCkhlbGxvLCA3eiEKSGVsbG8sIDd6IQpIZWxsbywgN3ohCkhlbGxvLCA3eiEKSGVsbG8s' +
    'IDd6IQpIZWxsbywgN3ohCkhlbGxvLCA3eiEKSGVsbG8sIDd6IQpIZWxsbywgN3ohCkhlbGxvLCA3eiEKSGVsbG8sIDd6IQpIZWxs' +
    'bywgN3ohCkhlbGxvLCA3eiEKSGVsbG8sIDd6IQpIZWxsbywgN3ohCkhlbGxvLCA3eiEKSGVsbG8sIDd6IQpIZWxsbywgN3ohCkhl' +
    'bGxvLCA3eiEKSGVsbG8sIDd6IQpIZWxsbywgN3ohCkhlbGxvLCA3eiEKSGVsbG8sIDd6IQpIZWxsbywgN3ohCkhlbGxvLCA3eiEK' +
    'SGVsbG8sIDd6IQpIZWxsbywgN3ohCkhlbGxvLCA3eiEKSGVsbG8sIDd6IQpIZWxsbywgN3ohCkhlbGxvLCA3eiEKSGVsbG8sIDd6' +
    'IQpIZWxsbywgN3ohCkhlbGxvLCA3eiEKSGVsbG8sIDd6IQpIZWxsbywgN3ohCkhlbGxvLCA3eiEKw5xuw69jw7Zkw6kgdGV4dCDi' +
    'gJQg5pel5pys6KqeIOKckwrDnG7Dr2PDtmTDqSB0ZXh0IOKAlCDml6XmnKzoqp4g4pyTCsOcbsOvY8O2ZMOpIHRleHQg4oCUIOaX' +
    'peacrOiqniDinJMKAQQGAAIJgiZpAAcLAgABAQABAQAMgiZpAAgKAX9uJnBTkW2JAAAFBQ4B4A8BIBkNAAAAAAAAAAAAAAAAABF5' +
    'AGUAbQBwAHQAeQBkAGkAcgAAAHMAdQBiAAAAcwB1AGIALwBlAG0AcAB0AHkALgB0AHgAdAAAAGgAZQBsAGwAbwAuAHQAeAB0AAAA' +
    'cwB1AGIALwBuAG8AdABlAHMAIAATICAAYwBhAGYA6QAgABUmLgB0AHgAdAAAABkCAAAUKgEAgJJsJoSf2gGAkmwmhJ/aAYCSbCaE' +
    'n9oBgJJsJoSf2gGAkmwmhJ/aARUWAQAQgO1BEIDtQSCApIEggKSBIICkgQAA',
  bcj:
    'N3q8ryccAASLDwqJnQgAAAAAAAAjAAAAAAAAADsatnwAJCJYsIRV4IR2u04CB1j4H0YMzCySGxxBIUrTa1lnh44WIBAJfEMvzV7Y' +
    'qOzZ60IH60i/dMYa/XJ5AxsvTHCwRKkxnKl+FgrLVEFsoc44zgd5bkxtqB7vdY4MvuclVFBWaUjqi5E12gxnPfEo1Lw/f2dDZ7KZ' +
    'n8SH4+UrwJSzb/1UimpSxNFLo5EAzbSddZD8D9SZo0eNMwMo/t7pYMtKXMb3K8aRHWSlPO1Cwgvl5brVmfjAUdJtNYZFdzFaHfcJ' +
    'sj9rGLx+ktaVHDEgR5ZsgNq72FkPOLFlfszFvsE07fjBj4Xuqndaj9i+fZpV+D1axRfKYmb2d6hrNDbT0AKmnbWekzG1EhAYZiyr' +
    'FE5/7ef3ZsLCiYZBOXvXQTHEugd9DKM3YajmPbrnzxSKaWsveoIgI9pIKVhpkTnBNzZ3A8lOEZMMSkBDl0gYI+SB3WU/tyfLhavH' +
    'l2gNlZYBFXW8BC/0vC/PsV6TrfYu7p1jkUcjxAfquhs/h5jLfgA7CR61YQUOeQE56WEwMiSSbk3oMvDW+x29/ekgrArq7vZXm+9c' +
    '6RC0YbSMMRM5nggFup0pSStM4geTKVPk1yIzrsBHF9Y88m2cTfSu0nxCb9Z4E7QxJZi3UstYdEknlYUDZVzQzJd4DzAB2m4f7QF4' +
    'wvzrtgO2qju0bemRgs1k3hRD81793XD5lo3xqcV2tHovc76Ozgq3JMKKyvlI7H+sMpwN4UQ7owtj8TQCSE0ZEUu/qOFpvXBMsL2s' +
    'lG/4GbEtyViKSYLAUg7suN4AI5VcYrgVKPYL3cjPc3kBjbtcEubFKJk18RqKNcXFmFenz5Y06xKo26Gs8LiX/Vzce8nCNb5YBGOJ' +
    'NslVPXBRMSpGswt80XmvlRBs02tvRW/GgigWyqtaReqF6CoLHKkErhIdHqA/z72wkuVXocKc9XEdJz60iWRW18Urhvw7NXxl6Cvt' +
    'Ari5Cv4J+bJlD3aNFjnIcxpuc3jujSD/9yoA1NyZTo8rjdzCeautVD3gFT5nVZLAjEzw37BYnzxL6IcTEq7/y/E+qhB0H31rq+QL' +
    'yD6QCu5lNTE8sQvbSkMAf6YFiAV6QduNi8kogqKCYWmYzqbvSVxAUi6U72v/wMV0Vz0PPgkWqt2WfWlpbhB/G/nBhmZPpnjbD6hX' +
    '8ulVta8lA4hjGijeDFcmIRax5g2xvCmFa60N31o6m4huXeFiuSEZpfdFRrh4ZSMiK3DJ3i3CU2TSP6L3QEda0Jzh3oBTs7vj+UCL' +
    'bOgYcsY9xFmEr0F1AiPOD88bDr/JNVo3GHSP/M6qsdn0d+mF5KsWdDojTVxQT3/GFtJOSD5OBzEwCk1WAPmcgVEP9o6ujZvRYx+c' +
    '1H5Ge53TpPho7U6CnxPWlFo9thCLBBBIIZq57Mkm2/QLdpzsDHXJ6RCbnf3l1NkjNPpKXvWzr9UPdGN+Kq4YUXDGRiXPuLRa0HtY' +
    'CQmZcVWrwN7si/WtZQzlc4TjBn9yzZdhPJ5Kt9yzLiohbpkjqDOuPWLdAB/2/oNSb3Pcj76h5Ya8d2hs61L0e8l/uyEao77VaYz/' +
    'E5nbl/sLC6ST3H5oiZMrmLRLl3038JzRwcTb6VorYlu7rcxQ2tSAjDWDtr1ScbFt6DhsZzQ1mNSvwyrZuzM1MUBFaGf4AueD5Pty' +
    'EwZYwxSzPm+gzyLjthhrNR1dnPHlko/Asi7L21U0n4w0uRMAEZaXSy5N72/8uCKwuBR1RxMyF8e1sgFmG2xWbZjiUbVpRnctn6Re' +
    '4VkeqdhQjcWmdAUPRzWrj68wo+iQriA8PVuzcWZZAk3zDHHzNAVVrOpToIuifAkOuoNf1D0YSmSlz/ncpFfaH/bEtEg1nLyhqN12' +
    'Qhyw+SygIBmYGPXNThxWhORcX1XQlFUKu9b5iJ1pCC/JuBc6pHXL4E2Jn4dPV8EBHNDf4buddspnxVfSpzye4EHih1fG6cYSxlwe' +
    'sy5k6lekOCJoKpdvsbBRx1qK/DgTb88B78oAwUmRFJ8XVyUZ4pQZ3PMzoqCfUCRuSsVjBpCxVDbF8LqPnpbSFyHmF6T6m3z5uMmM' +
    'kLEdKUwzQxOf703jXpMn7R0xk1RDHsobdJX+l1dz06BrPZpO612qNeftTqqeMOVUQ+OvGU8353XGkFW1+ERbIAf3mbwwBATYekMf' +
    '8HJ+PRKoY+BEEAUNkh/p1Z7jlUSlXPproiQxpaWenCSSlh9k4xoV+lJw5tWpjvZw2JqYumW4eHO9HjYC9aIn6XZRaN4U+p4LxD/H' +
    'gqVLMbEJbpDetEif+4Ts3vT7dVxFJVdVUb+t3TsGCJkJ8dYBwLPdazeSmpfVT6MY20sLRH+gUblK1UlsSmAaDXQCmr2dViUw4B4X' +
    'OHbKSGfKwERp2PpqpmFxybXh30mLisTwrlgNnWOQIaA4Eu7AAGwxt4dqVzA12p5kV+KlOrJWfVLdooDc7QqAzSOdJcuZ9HNsp5Em' +
    '9TBApzGzNiECa5JqRK7inAW8FHILZUTYBbdBXdcmwI4Ta7Pabeob0RktkXawfkHRKy/Maov/Q7MF6eaVBCyHp4N2BNiQ3Lhh01ts' +
    'prDyWnPodaCc6vOxBsxiA3CEiFdWN01MsJYryNiP2LnZP6rClrCdTM5V4cq++DM0o3wlg7NSZ5vsaYCbg9rBediX/jY9uUroh2sV' +
    '1CdabO2OUDGXAACBMweuD9V+fB2XJNHP4/5rOTm8WPR3yHaHPufvbby+fPRebZPob2lRCYmi1FcgPMK+yHSEi4ZUNA/4z6+A3J4j' +
    'BaTWo2eKvHabDM+qekNGoO9cGk7ZBp9Z37OJ+7+wuhbLset1ceMiAAGUZtDG06V+F7wcaQGetUE+uUWN/beGOmYpH9kjV8pDwZD3' +
    '+gatFnbYMRT6JHwK+doUZu8534DMpvbXFWlyhU2wooBETb1q54brEdyW5BPCdYHMgnA6wffza3sLl//wAAAXBofSAQmAywAHCwEA' +
    'ASMDAQEFXQAQAAAMgVoKAelJzA8AAA==',
  bcj2:
    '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',
  delta:
    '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' +
    'gUoKAcaz19IAAA==',
  deflate:
    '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',
  ppmd:
    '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',
  aes:
    'N3q8ryccAARhrZyfxgcAAAAAAAAjAAAAAAAAANw0j8R4W4z9nk1/1Anrik3oPcWnwgtn7KOwiaP26ULg0qM45twEjFue+EWEMKR5' +
    'IMgnMD4tPXk6RmHHu1RiEq9sad0S2L8ns5E+7CEjr+ozoGcgktInVUsTFgv3WNXz3biwx2QAI7MafGSBqIIAtpl2MCAifCSbXilm' +
    'yUDPWb2vgvU92rQoA4qmhMG379H5quDHs4PnB89lASz7YZc6b1/CC/1BzZ+F5NwoZqqscW3xdHvzUdhmSl52GQZXLKhnga9EsOoa' +
    'L7/G2q05+47qPlA/QAxIrP03+YWB4zPQzL5WfSgUBwq0jRB3gzJw8qsX5QoIicnr3rPU/LnSLPbCE3Ka65UMwb/aQWase76OVvRI' +
    'uVv+OmZv57DcEzCvlNxtazIsNzOdfLaXmn5pS2N5/b55ti2PQK0Q2iRhkNDxupLjkQeSRgbU7/E4B2IQaoCuSX5RhiBWSdPxA35F' +
    'O2oyxDegH4/MXbSoY54/lQlZZ6o93UuYu34bHWfO5UGvgkn4DJJMyT5kPrLml2yransbrqhVxdaBMTVz0dsTYMup9CdeaxEPBuDK' +
    '0b22NaABX+D8/8bi0oiNgfoi8tsapJgn4UPNaCB5al1tejWB0oCbvqpUWqWiSvA28GOkMcGIZAo7mA2S6+Pv9lOj1q/VHlMquPA2' +
    '+6Oeb9eK3XTk84u7VpUGuuiyYTJCITdbsATjiM31g9TJ3CZ7ZuVosX6yRj8KNwUqhQjtHl0KC3N0cIGYWlNtEna4ZgCjd4lEU0Be' +
    'NjewMCMY6DO10YrQY7xEewHPINT2HQuON6KIWatsv2N0CXumh7ZAwTa+vLleJc8qXjCpIKCouM8exNclhgJBS097KXNUlhDQWDbD' +
    '+Kl0Y2bKSwL2YtkAm3azl6jP/2VlNCrYL2xP0zZ5XRs11iQpG/DRQFyYK7/gPlrdkAgS1f34gCoBi3P6NJpn2ymsXzUX+YKMnYU6' +
    'tFmUT/3Dp8LmEyoNgHl3sMau01f/6LreyAiEo/+mX5xzG4UpEmDhKW4S4J5NbrKnglO9g3ZPTcWRwoXg93U2Yqx/kbcS1MzXqIV9' +
    'o6Mv7fzeSQTc/GK2p//4na9YGUbjs69p/lcUauFx3NfTwLX/xt3dfxRncVQ+Mo4OGxHgkGqXUp8jncJuK5NFckOTD1BcUuPdczRL' +
    'q8oJsaILYgO6+j8JM4+qtJ6nVpf6LhSohoXpMp5BX3SL16JLZLE20cFj8xa9HdLskIOwJwqN7O53/SYydYaMJqt+a9UD6CPYy33E' +
    'V/C+vouTISJ1eXe6gdpzP1Cbes9DpElTdfAqFWvRqjJcWjTXRmwhOlzrPH4WpDrhbWlS3g+QBU6c3Ur9fIb9v4yZ8nDX92WfLgrd' +
    'Ao1BOOfMK0F9afTKZYbT7SMgo9DkWtMok3x7flUqZZcrWWL8NLpNWQWP4olzrGcajS0zRGdmMaLJdOf936KxxTYMBVLTPexOdpyG' +
    'zn166p+WTTRTfreoLWBIjQGlCyQv3r8pCrt8Ybw+ZtaEjPLeYrTPSmAJBrfugc25qp9HcnTO6/I2743nK1+xbz3RtYEDkwHB8PQf' +
    'oZ56qI0oA82bYXDN10wuvB7q0ldioVgqoW60EzUih+2B1eA+0yFYooZqvtmnY4wrVU4i4RgkFblGqrvV5g7zqdFmLtRjvjHqTiGi' +
    'IwUNw/27rK4BhUzK8Dbvva1f0CZiZdE8+gOOjFXAkf3ysP0FKgivnZy4TQPOWRmcLMjajbrmAQ5qziUycq8R+ItFKNeeBzJ9qfV2' +
    'v+fHjyTKXqG3roU81/3LYQEGiPWBNaZs1opJdQ/eFov6BdnKssghiCGf32TvaET3Mh0erSz0/gCyN93E+z3s9an80f8W1GR8GxCf' +
    'vuTbfm7asDnQ0SYo2dYyZYChWB3SG7FNWhV4NNcz5sXCkzVhYrD9NtQJiPBFBZIY4qriYQcQMInwnS0BzLGCWllbTFlcljnjKZdJ' +
    '7Tvm1EaGXSZksbvEN4tPIqzETprFgR7LX8M0RQ5bnwA4Bmy8IucgHnWDGQK2dLkD+56R4c9t1T3xbYGD4wZfsfbehH3AYExD3K9N' +
    'myvDVWDQl/Ff4JADtUxNlnWcDmBILZa1b9qYIA35M7pV6oBivwK/dLXfLM+guGHNrBabFSJCRbRyPfyX1w44eA4X8w2YzFfexLHp' +
    'TJzWl2Htdr71ICjDNr4Lr64BfnYeo/C6SHt8ct/LXdWQTsXzDDPVtwjy2A/p3UI3a1EqzfaJJ+u+nbztssMW2s0xMGPYBKCb6VNp' +
    '05O+Yh9MOnsfdg/os4ERJrC8HZtNQFs+/pftReYvCgiKuRa2IsJk6HM6ckhB5pLO7p4V5UHZL5SyJdYKhrblNb3xevU1JE/Ks/Ql' +
    '48i0XAszD7sAAIEzB64P1XQlzhclRSgpSsXAAO4sN1PamIjJq6iI6sw/bK8JOlv4P8X1gWwAh9mYYbFM8i+IMgIJtYA11UHNUCIT' +
    'lupb8h1w0XFZLp8fz+TSz6XVs0BNvKVfFV8KjlIxuwG2JVIqDvzmIEBFAsDjivA3pIfBz1FhngDbRpvL4rtwPbgIu5Vn5KXbojXN' +
    '9BQWtbR7iSc5Ih8nM9u5iuNst1T/8h3LsPL0mEGYXNu9K5OrnYGBZS48j9FewoZZ/51BXFnrTkQVaKLHD7+/uHSidRyOgAAAFwaG' +
    '8AEJgNYABwsBAAEjAwEBBV0AEAAADIFaCgHsIfdgAAA=',
  aeshe:
    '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',
};
const fx = (n) => new Uint8Array(Buffer.from(FIX[n], 'base64'));
const eq = (a, b) => assert.ok(Buffer.from(a).equals(Buffer.from(b)), 'content differs');

function checkFixture(name, method, props) {
  const u8 = fx(name);
  assert.ok(SZ.isSevenZip(u8));
  const l = SZ.list(u8);
  assert.equal(l.version, '0.4');
  for (const k of Object.keys(props || {})) assert.equal(l[k], props[k], k);
  const all = SZ.extractAll(u8);
  assert.equal(all.length, l.entries.length);
  const names = l.entries.map((e) => e.name).sort();
  const want = [...EXPECTED.keys()].filter((n) => name !== 'copy' || !/rand|code/.test(n)).concat('sub').sort();
  assert.deepEqual(names, want);
  for (const e of l.entries) {
    const x = EXPECTED.get(e.name);
    assert.equal(e.error, null, e.name);
    assert.equal(e.mtime.getTime(), MTIME, e.name);
    if (!x) { assert.equal(e.dir, true); continue; } // 'sub'
    assert.equal(e.dir, !!x.dir, e.name);
    if (x.dir) { assert.equal(e.attributes & 0x10, 0x10); continue; }
    assert.equal(e.size, x.data.length, e.name);
    if (x.data.length) {
      assert.equal(e.crc32, SZ.crc32(x.data), e.name);
      assert.equal(e.method, method);
      assert.equal(e.encrypted, false);
    }
    eq(SZ.extract(u8, e.index), x.data);
    eq(all[e.index].data, x.data);
    assert.equal(all[e.index].name, e.name);
  }
  return l;
}

test('isSevenZip', () => {
  assert.equal(SZ.isSevenZip(fx('lzma')), true);
  assert.equal(SZ.isSevenZip(new Uint8Array([0x37, 0x7a, 0xbc, 0xaf, 0x27])), false);
  assert.equal(SZ.isSevenZip(new Uint8Array([0x50, 0x4b, 3, 4, 0, 0, 0, 0])), false);
  assert.equal(SZ.isSevenZip(null), false);
});

test('7-Zip fixtures: LZMA solid, encoded header', () => {
  const l = checkFixture('lzma', 'LZMA:12', { solid: true, headerEncoded: true, folders: 1 });
  const solidEntry = l.entries.find((e) => e.name === 'hello.txt');
  assert.equal(solidEntry.packedSize, null);
  assert.equal(solidEntry.folder, 0);
});
test('7-Zip fixtures: LZMA2 non-solid, plain header (incl. stored chunks)', () => {
  const l = checkFixture('lzma2', 'LZMA2:12', { solid: false, headerEncoded: false, folders: 4 });
  for (const e of l.entries) if (e.size) assert.ok(e.packedSize > 0);
});
test('7-Zip fixtures: Copy', () => { checkFixture('copy', 'Copy', { solid: false, headerEncoded: false }); });
test('7-Zip fixtures: BCJ + LZMA', () => { checkFixture('bcj', 'BCJ LZMA:12', { solid: true }); });
test('7-Zip fixtures: BCJ2 + 3 x LZMA', () => { checkFixture('bcj2', 'BCJ2 LZMA:12 LZMA:12 LZMA:12'); });
test('7-Zip fixtures: Delta + LZMA2', () => { checkFixture('delta', 'Delta:2 LZMA2:12'); });
test('7-Zip fixtures: Deflate', () => { checkFixture('deflate', 'Deflate'); });

test('unsupported methods are listed with a per-entry error', () => {
  const u8 = fx('ppmd');
  const l = SZ.list(u8);
  const hello = l.entries.find((e) => e.name === 'hello.txt');
  assert.equal(hello.error, 'method PPMd not supported');
  assert.match(hello.method, /^PPMD/);
  assert.equal(hello.size, 550);
  assert.throws(() => SZ.extract(u8, hello.index), /PPMd not supported/);
  const all = SZ.extractAll(u8);
  assert.equal(all[hello.index].error, 'method PPMd not supported');
  const empty = all.find((e) => e.name === 'sub/empty.txt');
  assert.equal(empty.data.length, 0);
  assert.equal(all.find((e) => e.name === 'emptydir').dir, true);
});

test('AES-encrypted archives', () => {
  const u8 = fx('aes');
  const l = SZ.list(u8);
  const hello = l.entries.find((e) => e.name === 'hello.txt');
  assert.equal(hello.encrypted, true);
  assert.equal(hello.error, 'encrypted with AES — not supported');
  assert.match(hello.method, /7zAES/);
  assert.throws(() => SZ.extract(u8, hello.index), /encrypted with AES/);
  assert.throws(() => SZ.list(fx('aeshe')), /headers are encrypted \(AES\)/);
});

test('CRC mismatch is reported', () => {
  const u8 = fx('copy');
  const l = SZ.list(u8);
  const hello = l.entries.find((e) => e.name === 'hello.txt');
  const bad = u8.slice();
  const at = bad.indexOf(0x48, 32); // 'H' of the stored "Hello"
  bad[at] ^= 1;
  assert.throws(() => SZ.extract(bad, hello.index), /CRC mismatch/);
  assert.match(SZ.extractAll(bad)[hello.index].error, /CRC mismatch/);
  assert.equal(SZ.extract(bad, hello.index, { verifyCrc: false }).length, 550);
});

test('malformed input throws clear errors and never hangs', () => {
  const u8 = fx('lzma2');
  assert.throws(() => SZ.list(new Uint8Array([1, 2, 3])), /not a 7z archive/);
  assert.throws(() => SZ.list(u8.subarray(0, 20)), /too short/);
  assert.throws(() => SZ.list(u8.subarray(0, u8.length - 10)), /truncated/);
  const b = u8.slice(); b[13] ^= 0xff;
  assert.throws(() => SZ.list(b), /start header CRC/);
  const c = u8.slice(); c[c.length - 5] ^= 0xff;
  assert.throws(() => SZ.list(c), /header CRC mismatch/);
  // random mutations with fixed-up CRCs: only Error instances, quickly
  let seed = 4242;
  const rnd = (n) => { seed = (Math.imul(seed, 1103515245) + 12345) >>> 0; return seed % n; };
  const fixCrcs = (x) => {
    const dv = new DataView(x.buffer);
    const off = Number(dv.getBigUint64(12, true)), size = Number(dv.getBigUint64(20, true));
    if (size > 0 && 32 + off + size <= x.length) dv.setUint32(28, SZ.crc32(x.subarray(32 + off, 32 + off + size)), true);
    dv.setUint32(8, SZ.crc32(x.subarray(12, 32)), true);
  };
  const t0 = Date.now();
  for (const name of ['lzma', 'lzma2', 'bcj2', 'deflate']) {
    const src = fx(name);
    for (let i = 0; i < 250; i++) {
      const x = src.slice();
      for (let k = 0, n = 1 + rnd(3); k < n; k++) x[12 + rnd(x.length - 12)] = rnd(256);
      fixCrcs(x);
      try { SZ.extractAll(x, { maxOutput: 1 << 24 }); } catch (e) { assert.ok(e instanceof Error); assert.match(e.message, /^7z: |inflate: /); }
    }
  }
  assert.ok(Date.now() - t0 < 20000);
});

test('output and entry limits (decompression bombs)', () => {
  const zeros = new Uint8Array(4 * 1024 * 1024);
  const a = SZ.create([{ name: 'zeros.bin', data: zeros }], { method: 'lzma' });
  assert.ok(a.length < 4096, 'zeros compress well: ' + a.length);
  assert.throws(() => SZ.extract(a, 0, { maxOutput: 1024 * 1024 }), /output limit/);
  assert.throws(() => SZ.extractAll(a, { maxOutput: 1024 * 1024 }), /output limit/);
  eq(SZ.extract(a, 0), zeros);
  const many = [];
  for (let i = 0; i < 50; i++) many.push({ name: 'f' + i, data: new Uint8Array(0) });
  const m = SZ.create(many);
  assert.equal(SZ.list(m).entries.length, 50);
  assert.throws(() => SZ.list(m, { maxEntries: 10 }), /too many/);
});

function roundTrip(opts) {
  const mt = new Date(Date.UTC(2023, 0, 2, 3, 4, 5, 678));
  const files = fixtureFiles().map((f) => Object.assign({ mtime: mt }, f));
  files.push({ name: 'big/text.txt', data: new TextEncoder().encode('lorem ipsum dolor sit amet '.repeat(4000)), mtime: mt });
  files.push({ name: 'no-time.bin', data: new Uint8Array([1, 2, 3]) });
  const a = SZ.create(files, opts);
  assert.ok(SZ.isSevenZip(a));
  const l = SZ.list(a);
  assert.equal(l.entries.length, files.length);
  const all = SZ.extractAll(a);
  for (const f of files) {
    const e = l.entries.find((x) => x.name === f.name);
    assert.ok(e, f.name);
    assert.equal(e.dir, !!f.dir, f.name);
    assert.equal(e.error, null);
    if (f.name === 'no-time.bin') assert.equal(e.mtime, null); else assert.equal(e.mtime.getTime(), mt.getTime(), f.name);
    if (!f.dir) {
      eq(SZ.extract(a, e.index), f.data);
      eq(all[e.index].data, f.data);
      if (f.data.length) assert.equal(e.crc32, SZ.crc32(f.data));
    }
  }
  return { a, l };
}

test('create: copy (solid and non-solid) round trip', () => {
  const s = roundTrip({});
  assert.equal(s.l.entries.find((e) => e.name === 'hello.txt').method, 'Copy');
  assert.equal(s.l.solid, true);
  const n = roundTrip({ method: 'copy', solid: false });
  assert.equal(n.l.solid, false);
  assert.equal(n.l.folders, 6);
});

test('create: LZMA (solid and non-solid) round trip', () => {
  const s = roundTrip({ method: 'lzma' });
  assert.match(s.l.entries[0].method, /^LZMA:/);
  assert.ok(s.a.length < 6000, 'compressed size ' + s.a.length);
  roundTrip({ method: 'lzma', solid: false, level: 1 });
  roundTrip({ method: 'lzma', level: 9 });
});

test('create: empty archive, only dirs / empty files, bad input', () => {
  const e = SZ.create([]);
  assert.deepEqual(SZ.list(e).entries, []);
  assert.deepEqual(SZ.extractAll(e), []);
  const d = SZ.create([{ name: 'a', dir: true }, { name: 'a/b.txt', data: new Uint8Array(0) }]);
  const l = SZ.list(d);
  assert.deepEqual(l.entries.map((x) => [x.name, x.dir, x.size]), [['a', true, 0], ['a/b.txt', false, 0]]);
  assert.equal(l.folders, 0);
  assert.throws(() => SZ.create([{ name: '', data: new Uint8Array(1) }]), /no name/);
  assert.throws(() => SZ.create([{ name: 'x', data: [1, 2] }]), /Uint8Array/);
  assert.throws(() => SZ.create([], { method: 'ppmd' }), /unsupported method/);
});

test('LZMA encoder / decoder round trip on varied data', () => {
  const r = prng(3);
  const cases = [new Uint8Array(0), new Uint8Array([7]), new Uint8Array([1, 1]), new Uint8Array(1000).fill(0x41)];
  const rnd = new Uint8Array(5000); for (let i = 0; i < rnd.length; i++) rnd[i] = r();
  cases.push(rnd);
  const mixed = new Uint8Array(300000);
  for (let i = 0; i < mixed.length;) {
    const k = r() & 3;
    if (k === 0 && i > 1000) { const d = 1 + ((r() << 8 | r()) % i); const n = 2 + (r() % 300); for (let j = 0; j < n && i < mixed.length; j++, i++) mixed[i] = mixed[i - d]; } else if (k === 1) { const n = r(); for (let j = 0; j < n && i < mixed.length; j++) mixed[i++] = 0; } else mixed[i++] = r() & (k === 2 ? 0x0f : 0xff);
  }
  cases.push(mixed);
  for (const c of cases) {
    const enc = SZ.lzmaEncode(c);
    eq(SZ.lzmaDecode(enc.data, enc.props, c.length), c);
  }
  assert.throws(() => SZ.lzmaDecode(new Uint8Array([0, 0, 0, 0, 0, 0]), new Uint8Array([0x5d, 0, 0, 1, 0]), 100), /LZMA/);
});

test('LZMA decoding is fast', () => {
  const text = new TextEncoder().encode(Array.from({ length: 120000 }, (_, i) => 'row ' + i + ' value ' + ((i * 7919) % 1000) + '\n').join(''));
  const enc = SZ.lzmaEncode(text, { level: 1 });
  const t = Date.now();
  eq(SZ.lzmaDecode(enc.data, enc.props, text.length), text);
  assert.ok(Date.now() - t < 3000, 'decode of ' + text.length + ' bytes took ' + (Date.now() - t) + ' ms');
});

test('LZMA2 chunks: stored, LZMA with dict reset, stored without reset', () => {
  const a = new TextEncoder().encode('stored chunk one|');
  const b = new TextEncoder().encode('lzma chunk lzma chunk lzma chunk|');
  const c = new TextEncoder().encode('stored two');
  const enc = SZ.lzmaEncode(b);
  const parts = [
    [1, 0, a.length - 1], a,
    [0xe0 | ((b.length - 1) >> 16), ((b.length - 1) >> 8) & 0xff, (b.length - 1) & 0xff, (enc.data.length - 1) >> 8, (enc.data.length - 1) & 0xff, 0x5d], enc.data,
    [2, 0, c.length - 1], c, [0],
  ];
  const stream = Uint8Array.from(parts.flatMap((p) => Array.from(p)));
  const out = SZ.lzma2Decode(stream, a.length + b.length + c.length);
  assert.equal(new TextDecoder().decode(out), 'stored chunk one|lzma chunk lzma chunk lzma chunk|stored two');
  assert.throws(() => SZ.lzma2Decode(Uint8Array.from([2, 0, 0, 65, 0]), 1), /dictionary reset/);
  assert.throws(() => SZ.lzma2Decode(Uint8Array.from([0x10]), 1), /control byte/);
  assert.throws(() => SZ.lzma2Decode(Uint8Array.from([1, 0, 0, 65]), 1), /end of data/);
});

test('BCJ x86 filter round trip', () => {
  const code = EXPECTED.get('code.bin').data;
  const f = SZ.bcjX86(code.slice(), true);
  assert.ok(!Buffer.from(f).equals(Buffer.from(code)), 'filter changed the calls');
  eq(SZ.bcjX86(f, false), code);
});
