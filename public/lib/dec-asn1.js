/*
 * ASN.1 BER / DER parser and certificate / key describer (X.509, PKCS#1/#7/#8/#10/#12, SEC1, CRL).
 * Browser: window.Asn1. Node: require('./dec-asn1.js'). No dependencies.
 *
 *   Asn1.parse(bytes, opts?)    -> { nodes, fields, issues, stats }   generic BER/DER tree
 *   Asn1.decode(bytes, opts?)   -> Field[]                            fields only
 *   Asn1.describe(bytes, opts?) -> { kind, title, summary, info, fields, nodes, issues, stats }
 *                                  same tree, nodes labelled for the recognised structure
 *   Asn1.looksLikeDer(bytes)    -> bool   cheap: one outer SEQUENCE spanning the whole buffer
 *   Asn1.pemToDer(text)         -> [{ label, bytes, headers?, error? }]
 *   Asn1.parseInput(text)       -> { format: 'pem'|'hex'|'base64'|'', blocks: [{label, bytes, error?}], error? }
 *   Asn1.oidName(oid)           -> friendly name or ''
 *
 * opts: { maxDepth: 64, maxNodes: 200000, now: Date (describe: validity check) }
 *
 * Fields follow docs/DECODER-CONTRACT.md. Every field carries absolute `offset` / `length`
 * (whole TLV) and `valueOffset` / `valueLength` (content). Malformed input never throws: the
 * bad element becomes a field with severity 'error' and parsing continues where possible.
 * DER rule violations (indefinite / non-minimal lengths, unsorted SET OF, ...) are 'warn'.
 * Parsing is linear in the input size: nesting is capped at maxDepth (encapsulated
 * BIT / OCTET STRING contents count as a level), the element count at maxNodes.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.Asn1 = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // ---------------------------------------------------------------- OIDs
  const OIDS = {
    // X.520 attribute types
    '2.5.4.3': 'commonName', '2.5.4.4': 'surname', '2.5.4.5': 'serialNumber', '2.5.4.6': 'countryName',
    '2.5.4.7': 'localityName', '2.5.4.8': 'stateOrProvinceName', '2.5.4.9': 'streetAddress',
    '2.5.4.10': 'organizationName', '2.5.4.11': 'organizationalUnitName', '2.5.4.12': 'title',
    '2.5.4.13': 'description', '2.5.4.15': 'businessCategory', '2.5.4.17': 'postalCode',
    '2.5.4.41': 'name', '2.5.4.42': 'givenName', '2.5.4.43': 'initials', '2.5.4.44': 'generationQualifier',
    '2.5.4.45': 'x500UniqueIdentifier', '2.5.4.46': 'dnQualifier', '2.5.4.65': 'pseudonym', '2.5.4.97': 'organizationIdentifier',
    '0.9.2342.19200300.100.1.1': 'userId', '0.9.2342.19200300.100.1.25': 'domainComponent',
    '1.3.6.1.4.1.311.60.2.1.1': 'jurisdictionLocalityName', '1.3.6.1.4.1.311.60.2.1.2': 'jurisdictionStateOrProvinceName',
    '1.3.6.1.4.1.311.60.2.1.3': 'jurisdictionCountryName',
    // X.509 extensions
    '2.5.29.9': 'subjectDirectoryAttributes', '2.5.29.14': 'subjectKeyIdentifier', '2.5.29.15': 'keyUsage',
    '2.5.29.16': 'privateKeyUsagePeriod', '2.5.29.17': 'subjectAltName', '2.5.29.18': 'issuerAltName',
    '2.5.29.19': 'basicConstraints', '2.5.29.20': 'cRLNumber', '2.5.29.21': 'cRLReason', '2.5.29.23': 'holdInstructionCode',
    '2.5.29.24': 'invalidityDate', '2.5.29.27': 'deltaCRLIndicator', '2.5.29.28': 'issuingDistributionPoint',
    '2.5.29.29': 'certificateIssuer', '2.5.29.30': 'nameConstraints', '2.5.29.31': 'cRLDistributionPoints',
    '2.5.29.32': 'certificatePolicies', '2.5.29.32.0': 'anyPolicy', '2.5.29.33': 'policyMappings',
    '2.5.29.35': 'authorityKeyIdentifier', '2.5.29.36': 'policyConstraints', '2.5.29.37': 'extKeyUsage',
    '2.5.29.37.0': 'anyExtendedKeyUsage', '2.5.29.46': 'freshestCRL', '2.5.29.54': 'inhibitAnyPolicy',
    '1.3.6.1.5.5.7.1.1': 'authorityInfoAccess', '1.3.6.1.5.5.7.1.3': 'qcStatements', '1.3.6.1.5.5.7.1.11': 'subjectInfoAccess',
    '1.3.6.1.5.5.7.1.24': 'tlsFeature', '1.3.6.1.4.1.11129.2.4.2': 'signedCertificateTimestampList (CT)',
    '1.3.6.1.4.1.11129.2.4.3': 'precertificatePoison (CT)', '2.16.840.1.113730.1.1': 'netscapeCertType',
    '2.16.840.1.113730.1.13': 'netscapeComment', '1.3.6.1.4.1.311.20.2': 'certificateTemplateName (Microsoft)',
    '1.3.6.1.4.1.311.21.7': 'certificateTemplate (Microsoft)', '1.3.6.1.4.1.311.21.10': 'applicationCertPolicies (Microsoft)',
    '1.3.6.1.5.5.7.48.1': 'OCSP', '1.3.6.1.5.5.7.48.2': 'caIssuers', '1.3.6.1.5.5.7.48.1.1': 'OCSP basic response',
    '1.3.6.1.5.5.7.48.1.2': 'OCSP nonce', '1.3.6.1.5.5.7.48.1.5': 'OCSP noCheck', '1.3.6.1.5.5.7.48.5': 'caRepository',
    '1.3.6.1.5.5.7.2.1': 'CPS qualifier', '1.3.6.1.5.5.7.2.2': 'userNotice qualifier',
    '2.23.140.1.1': 'CA/B EV', '2.23.140.1.2.1': 'CA/B domain validated', '2.23.140.1.2.2': 'CA/B organization validated',
    '2.23.140.1.2.3': 'CA/B individual validated',
    // Extended key usage purposes
    '1.3.6.1.5.5.7.3.1': 'serverAuth', '1.3.6.1.5.5.7.3.2': 'clientAuth', '1.3.6.1.5.5.7.3.3': 'codeSigning',
    '1.3.6.1.5.5.7.3.4': 'emailProtection', '1.3.6.1.5.5.7.3.5': 'ipsecEndSystem', '1.3.6.1.5.5.7.3.6': 'ipsecTunnel',
    '1.3.6.1.5.5.7.3.7': 'ipsecUser', '1.3.6.1.5.5.7.3.8': 'timeStamping', '1.3.6.1.5.5.7.3.9': 'OCSPSigning',
    '1.3.6.1.5.5.7.3.17': 'ipsecIKE', '1.3.6.1.4.1.311.10.3.3': 'serverGatedCrypto (Microsoft)',
    '1.3.6.1.4.1.311.10.3.4': 'encryptedFileSystem (Microsoft)', '1.3.6.1.4.1.311.20.2.2': 'smartcardLogon (Microsoft)',
    '1.3.6.1.4.1.311.10.3.12': 'documentSigning (Microsoft)', '1.3.6.1.5.2.3.5': 'pkInitKDC',
    '2.16.840.1.113730.4.1': 'serverGatedCrypto (Netscape)',
    // Public key algorithms
    '1.2.840.113549.1.1.1': 'rsaEncryption', '1.2.840.113549.1.1.7': 'RSAES-OAEP', '1.2.840.113549.1.1.8': 'MGF1',
    '1.2.840.113549.1.1.9': 'pSpecified', '1.2.840.113549.1.1.10': 'RSASSA-PSS',
    '1.2.840.10045.2.1': 'ecPublicKey', '1.3.132.1.12': 'ecDH', '1.3.132.1.13': 'ecMQV',
    '1.2.840.10040.4.1': 'dsa', '1.2.840.10046.2.1': 'dhpublicnumber', '1.2.840.113549.1.3.1': 'dhKeyAgreement',
    '1.3.101.110': 'X25519', '1.3.101.111': 'X448', '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448',
    '1.2.643.7.1.1.1.1': 'GOST R 34.10-2012 256', '1.2.643.7.1.1.1.2': 'GOST R 34.10-2012 512', '1.2.156.10197.1.301': 'SM2',
    // EC curves
    '1.2.840.10045.3.1.7': 'prime256v1 (P-256)', '1.3.132.0.34': 'secp384r1 (P-384)', '1.3.132.0.35': 'secp521r1 (P-521)',
    '1.3.132.0.10': 'secp256k1', '1.2.840.10045.3.1.1': 'prime192v1 (P-192)', '1.3.132.0.33': 'secp224r1 (P-224)',
    '1.3.36.3.3.2.8.1.1.7': 'brainpoolP256r1', '1.3.36.3.3.2.8.1.1.11': 'brainpoolP384r1', '1.3.36.3.3.2.8.1.1.13': 'brainpoolP512r1',
    // Signature algorithms
    '1.2.840.113549.1.1.2': 'md2WithRSAEncryption', '1.2.840.113549.1.1.4': 'md5WithRSAEncryption',
    '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption', '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
    '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption', '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
    '1.2.840.113549.1.1.14': 'sha224WithRSAEncryption', '1.2.840.113549.1.1.15': 'sha512-224WithRSAEncryption',
    '1.2.840.113549.1.1.16': 'sha512-256WithRSAEncryption',
    '1.2.840.10045.4.1': 'ecdsa-with-SHA1', '1.2.840.10045.4.3.1': 'ecdsa-with-SHA224', '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
    '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384', '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
    '1.2.840.10040.4.3': 'dsa-with-sha1', '2.16.840.1.101.3.4.3.1': 'dsa-with-sha224', '2.16.840.1.101.3.4.3.2': 'dsa-with-sha256',
    '2.16.840.1.101.3.4.3.9': 'ecdsa-with-SHA3-224', '2.16.840.1.101.3.4.3.10': 'ecdsa-with-SHA3-256',
    '2.16.840.1.101.3.4.3.11': 'ecdsa-with-SHA3-384', '2.16.840.1.101.3.4.3.12': 'ecdsa-with-SHA3-512',
    '2.16.840.1.101.3.4.3.14': 'id-rsassa-pkcs1-v1_5-with-sha3-256', '1.2.156.10197.1.501': 'SM2-with-SM3',
    '2.16.840.1.101.3.4.3.17': 'ML-DSA-44', '2.16.840.1.101.3.4.3.18': 'ML-DSA-65', '2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
    '2.16.840.1.101.3.4.4.1': 'ML-KEM-512', '2.16.840.1.101.3.4.4.2': 'ML-KEM-768', '2.16.840.1.101.3.4.4.3': 'ML-KEM-1024',
    // Hash / MAC algorithms
    '1.2.840.113549.2.5': 'md5', '1.3.14.3.2.26': 'sha1', '2.16.840.1.101.3.4.2.1': 'sha256', '2.16.840.1.101.3.4.2.2': 'sha384',
    '2.16.840.1.101.3.4.2.3': 'sha512', '2.16.840.1.101.3.4.2.4': 'sha224', '2.16.840.1.101.3.4.2.8': 'sha3-256',
    '2.16.840.1.101.3.4.2.9': 'sha3-384', '2.16.840.1.101.3.4.2.10': 'sha3-512',
    '1.2.840.113549.2.7': 'hmacWithSHA1', '1.2.840.113549.2.9': 'hmacWithSHA256', '1.2.840.113549.2.10': 'hmacWithSHA384',
    '1.2.840.113549.2.11': 'hmacWithSHA512',
    // Symmetric ciphers
    '2.16.840.1.101.3.4.1.2': 'aes128-CBC', '2.16.840.1.101.3.4.1.22': 'aes192-CBC', '2.16.840.1.101.3.4.1.42': 'aes256-CBC',
    '2.16.840.1.101.3.4.1.6': 'aes128-GCM', '2.16.840.1.101.3.4.1.46': 'aes256-GCM', '1.2.840.113549.3.7': 'des-ede3-cbc',
    '1.3.14.3.2.7': 'des-cbc', '1.2.840.113549.3.2': 'rc2-cbc',
    // PKCS#5
    '1.2.840.113549.1.5.3': 'pbeWithMD5AndDES-CBC', '1.2.840.113549.1.5.10': 'pbeWithSHA1AndDES-CBC',
    '1.2.840.113549.1.5.12': 'PBKDF2', '1.2.840.113549.1.5.13': 'PBES2', '1.2.840.113549.1.5.14': 'PBMAC1',
    // PKCS#7 / CMS
    '1.2.840.113549.1.7.1': 'data', '1.2.840.113549.1.7.2': 'signedData', '1.2.840.113549.1.7.3': 'envelopedData',
    '1.2.840.113549.1.7.4': 'signedAndEnvelopedData', '1.2.840.113549.1.7.5': 'digestedData', '1.2.840.113549.1.7.6': 'encryptedData',
    '1.2.840.113549.1.9.16.1.4': 'TSTInfo (timestamp token)', '1.2.840.113549.1.9.16.1.9': 'compressedData',
    '1.2.840.113549.1.9.16.1.2': 'authData', '1.2.840.113549.1.9.16.1.23': 'authEnvelopedData',
    // PKCS#9
    '1.2.840.113549.1.9.1': 'emailAddress', '1.2.840.113549.1.9.2': 'unstructuredName', '1.2.840.113549.1.9.3': 'contentType',
    '1.2.840.113549.1.9.4': 'messageDigest', '1.2.840.113549.1.9.5': 'signingTime', '1.2.840.113549.1.9.6': 'countersignature',
    '1.2.840.113549.1.9.7': 'challengePassword', '1.2.840.113549.1.9.8': 'unstructuredAddress',
    '1.2.840.113549.1.9.14': 'extensionRequest', '1.2.840.113549.1.9.15': 'smimeCapabilities', '1.2.840.113549.1.9.20': 'friendlyName',
    '1.2.840.113549.1.9.21': 'localKeyID', '1.2.840.113549.1.9.22.1': 'x509Certificate (PKCS#12 bag)',
    '1.2.840.113549.1.9.23.1': 'x509CRL (PKCS#12 bag)', '1.2.840.113549.1.9.16.2.12': 'signingCertificate',
    '1.2.840.113549.1.9.16.2.47': 'signingCertificateV2', '1.2.840.113549.1.9.16.2.14': 'timeStampToken',
    '1.2.840.113549.1.9.52': 'cmsAlgorithmProtection', '1.3.6.1.4.1.311.17.1': 'MS CSP name', '1.3.6.1.4.1.311.17.2': 'MS local machine keyset',
    // PKCS#12
    '1.2.840.113549.1.12.1.1': 'pbeWithSHAAnd128BitRC4', '1.2.840.113549.1.12.1.3': 'pbeWithSHAAnd3-KeyTripleDES-CBC',
    '1.2.840.113549.1.12.1.6': 'pbeWithSHAAnd40BitRC2-CBC', '1.2.840.113549.1.12.10.1.1': 'keyBag',
    '1.2.840.113549.1.12.10.1.2': 'pkcs8ShroudedKeyBag', '1.2.840.113549.1.12.10.1.3': 'certBag',
    '1.2.840.113549.1.12.10.1.4': 'crlBag', '1.2.840.113549.1.12.10.1.5': 'secretBag', '1.2.840.113549.1.12.10.1.6': 'safeContentsBag',
    // PKIX misc
    '1.3.6.1.5.5.7.0': 'PKIX', '1.3.6.1.5.5.7.8.9': 'SmtpUTF8Mailbox', '1.3.6.1.4.1.311.20.2.3': 'userPrincipalName (Microsoft)',
  };
  const SHORT_ATTR = {
    '2.5.4.3': 'CN', '2.5.4.6': 'C', '2.5.4.7': 'L', '2.5.4.8': 'ST', '2.5.4.9': 'STREET', '2.5.4.10': 'O', '2.5.4.11': 'OU',
    '2.5.4.4': 'SN', '2.5.4.5': 'serialNumber', '2.5.4.12': 'title', '2.5.4.42': 'GN', '0.9.2342.19200300.100.1.1': 'UID',
    '0.9.2342.19200300.100.1.25': 'DC', '1.2.840.113549.1.9.1': 'emailAddress', '2.5.4.17': 'postalCode', '2.5.4.97': 'organizationIdentifier',
  };
  const CURVES = {
    '1.2.840.10045.3.1.7': ['P-256', 256], '1.3.132.0.34': ['P-384', 384], '1.3.132.0.35': ['P-521', 521],
    '1.3.132.0.10': ['secp256k1', 256], '1.2.840.10045.3.1.1': ['P-192', 192], '1.3.132.0.33': ['P-224', 224],
    '1.3.36.3.3.2.8.1.1.7': ['brainpoolP256r1', 256], '1.3.36.3.3.2.8.1.1.11': ['brainpoolP384r1', 384],
    '1.3.36.3.3.2.8.1.1.13': ['brainpoolP512r1', 512],
  };
  const oidName = (oid) => (Object.prototype.hasOwnProperty.call(OIDS, oid) ? OIDS[oid] : '');

  // ---------------------------------------------------------------- small helpers
  const HEXD = '0123456789ABCDEF';
  function hex(b, s, e) {
    let out = '';
    for (let i = s; i < e; i++) out += HEXD[b[i] >> 4] + HEXD[b[i] & 15];
    return out;
  }
  function colonHex(h) {
    let out = '';
    for (let i = 0; i < h.length; i += 2) out += (i ? ':' : '') + h.slice(i, i + 2);
    return out;
  }
  const plural = (n, w) => n + ' ' + w + (n === 1 ? '' : 's');
  const HEX_MAX = 512; // content bytes copied into Field.hex
  const TEXT_MAX = 2000;

  const UNIVERSAL = {
    0: 'End-of-contents', 1: 'BOOLEAN', 2: 'INTEGER', 3: 'BIT STRING', 4: 'OCTET STRING', 5: 'NULL', 6: 'OBJECT IDENTIFIER',
    7: 'ObjectDescriptor', 8: 'EXTERNAL', 9: 'REAL', 10: 'ENUMERATED', 11: 'EMBEDDED PDV', 12: 'UTF8String', 13: 'RELATIVE-OID',
    14: 'TIME', 16: 'SEQUENCE', 17: 'SET', 18: 'NumericString', 19: 'PrintableString', 20: 'T61String', 21: 'VideotexString',
    22: 'IA5String', 23: 'UTCTime', 24: 'GeneralizedTime', 25: 'GraphicString', 26: 'VisibleString', 27: 'GeneralString',
    28: 'UniversalString', 29: 'CHARACTER STRING', 30: 'BMPString', 31: 'DATE', 32: 'TIME-OF-DAY', 33: 'DATE-TIME', 34: 'DURATION',
  };
  const CLASS = ['UNIVERSAL', 'APPLICATION', 'CONTEXT', 'PRIVATE'];
  const STRING_TYPES = { 12: 1, 18: 1, 19: 1, 20: 1, 21: 1, 22: 1, 25: 1, 26: 1, 27: 1, 28: 1, 30: 1 };

  function typeName(n) {
    if (n.cls === 0) return UNIVERSAL[n.num] || 'UNIVERSAL ' + n.num;
    if (n.cls === 2) return '[' + n.num + ']';
    return '[' + CLASS[n.cls] + ' ' + n.num + ']';
  }

  // Display text: control characters escaped, long text cut.
  function showText(s) {
    let out = '';
    const n = Math.min(s.length, TEXT_MAX);
    for (let i = 0; i < n; i++) {
      const c = s.charCodeAt(i);
      out += c < 0x20 || c === 0x7f ? '\\x' + HEXD[c >> 4] + HEXD[c & 15] : s[i];
    }
    return s.length > TEXT_MAX ? out + '… (' + s.length + ' characters)' : out;
  }

  let utf8Dec = null;
  function utf8(b, s, e) {
    if (!utf8Dec && typeof TextDecoder !== 'undefined') utf8Dec = new TextDecoder('utf-8', { fatal: true });
    if (!utf8Dec) { let o = ''; for (let i = s; i < e; i++) o += String.fromCharCode(b[i]); return { text: o, ok: true }; }
    try { return { text: utf8Dec.decode(b.subarray(s, e)), ok: true }; } catch (err) {
      return { text: new TextDecoder('utf-8').decode(b.subarray(s, e)), ok: false };
    }
  }
  function latin1(b, s, e) {
    let o = '';
    for (let i = s; i < e; i++) o += String.fromCharCode(b[i]);
    return o;
  }

  // ---------------------------------------------------------------- parser
  const ABORT = { abort: true }; // internal: an encapsulation attempt failed (never escapes the module)

  function issue(P, node, sev, msg) {
    if (P.strict && (sev === 'error' || !P.allowWarn)) throw ABORT;
    (node.issues || (node.issues = [])).push({ severity: sev, message: msg });
  }

  function readTag(b, pos, end) {
    if (pos >= end) return { error: 'Truncated: missing tag' };
    const b0 = b[pos];
    const t = { cls: b0 >> 6, cons: (b0 & 0x20) !== 0, num: b0 & 0x1f, size: 1, warn: null };
    if (t.num !== 0x1f) return t;
    let num = 0;
    let i = pos + 1;
    if (i < end && b[i] === 0x80) t.warn = 'Tag number has a leading 0x80 byte (not minimal)';
    for (;;) {
      if (i >= end) return { error: 'Truncated: multi-byte tag number runs past the end' };
      if (i - pos > 5) return { error: 'Tag number too large (more than 5 bytes)' };
      num = num * 128 + (b[i] & 0x7f);
      if (!(b[i++] & 0x80)) break;
    }
    t.num = num;
    t.size = i - pos;
    if (num < 31 && !t.warn) t.warn = 'Tag number ' + num + ' uses the long form; DER requires the short form below 31';
    return t;
  }

  function readLen(b, pos, end) {
    if (pos >= end) return { error: 'Truncated: missing length' };
    const l0 = b[pos];
    if (l0 < 0x80) return { len: l0, size: 1 };
    if (l0 === 0x80) return { len: -1, size: 1 };
    if (l0 === 0xff) return { error: 'Length byte FF is reserved' };
    const n = l0 & 0x7f;
    if (pos + 1 + n > end) return { error: 'Truncated: length needs ' + n + ' more bytes' };
    let len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + b[pos + 1 + i];
    if (n > 8 || len > Number.MAX_SAFE_INTEGER) return { error: 'Length (' + n + ' bytes) is too large' };
    const r = { len, size: 1 + n };
    if (b[pos + 1] === 0) r.warn = 'Length has leading zero bytes (DER requires the minimal form)';
    else if (len < 0x80) r.warn = 'Length ' + len + ' uses the long form; DER requires the short form below 128';
    return r;
  }

  function errNode(P, pos, end, msg) {
    const n = { cls: -1, num: -1, cons: false, offset: pos, hdr: 0, cOff: pos, cLen: end - pos, end, fatal: true, bad: true };
    n.issues = [{ severity: 'error', message: msg }];
    n.field = {
      name: 'Malformed data', severity: 'error', note: msg, offset: pos, length: end - pos,
      hex: hex(P.b, pos, Math.min(end, pos + 64)),
      value: plural(end - pos, 'byte') + ' not decoded',
    };
    return n;
  }

  function parseList(P, start, end, depth, indef) {
    const out = [];
    let pos = start;
    while (pos < end) {
      if (indef && pos + 1 < end && P.b[pos] === 0 && P.b[pos + 1] === 0) {
        out.push(eocNode(P, pos));
        return { nodes: out, pos: pos + 2, eoc: true };
      }
      const n = parseOne(P, pos, end, depth);
      out.push(n);
      pos = n.end;
      if (n.fatal) break;
    }
    return { nodes: out, pos, eoc: false };
  }

  function eocNode(P, pos) {
    P.count++;
    const n = { cls: 0, num: 0, cons: false, offset: pos, hdr: 2, cOff: pos + 2, cLen: 0, end: pos + 2, eoc: true };
    n.field = { name: 'End-of-contents', tag: '00', hex: '', offset: pos, length: 2, valueOffset: pos + 2, valueLength: 0 };
    return n;
  }

  function parseOne(P, pos, end, depth) {
    if (++P.count > P.maxNodes) {
      if (P.strict) throw ABORT;
      P.limited = true;
      return errNode(P, pos, end, 'Element limit (' + P.maxNodes + ') reached; the remaining ' + plural(end - pos, 'byte') + ' were not decoded');
    }
    const b = P.b;
    const t = readTag(b, pos, end);
    if (t.error) { if (P.strict) throw ABORT; return errNode(P, pos, end, t.error); }
    const l = readLen(b, pos + t.size, end);
    if (l.error) { if (P.strict) throw ABORT; return errNode(P, pos, end, l.error); }
    const hdr = t.size + l.size;
    const n = { cls: t.cls, cons: t.cons, num: t.num, offset: pos, hdr, cOff: pos + hdr, cLen: 0, end: 0, tagHex: hex(b, pos, pos + t.size) };
    if (t.warn) issue(P, n, 'warn', t.warn);
    if (l.warn) issue(P, n, 'warn', l.warn);
    const cOff = pos + hdr;
    if (l.len < 0) {
      n.indefinite = true;
      if (!t.cons) {
        issue(P, n, 'error', 'Indefinite length is only allowed for constructed encodings');
        n.end = end; n.cLen = end - cOff; n.fatal = true;
      } else if (depth >= P.maxDepth) {
        issue(P, n, 'error', 'Nesting deeper than ' + P.maxDepth + ' levels; the remaining ' + plural(end - cOff, 'byte') + ' were not decoded');
        n.end = end; n.cLen = end - cOff; n.fatal = true;
      } else {
        issue(P, n, 'warn', 'Indefinite length (BER only; DER requires definite lengths)');
        const r = parseList(P, cOff, end, depth + 1, true);
        n.children = r.nodes;
        n.end = r.pos;
        n.cLen = (r.eoc ? r.pos - 2 : r.pos) - cOff;
        if (!r.eoc) { issue(P, n, 'error', 'Missing end-of-contents (00 00) for the indefinite length'); n.fatal = true; }
      }
    } else {
      let cEnd = cOff + l.len;
      if (cEnd > end) {
        issue(P, n, 'error', 'Length ' + l.len + ' exceeds the ' + plural(end - cOff, 'byte') + ' available');
        cEnd = end;
        n.fatal = true;
      }
      n.end = cEnd;
      n.cLen = cEnd - cOff;
      if (t.cons) {
        if (depth >= P.maxDepth) issue(P, n, 'error', 'Nesting deeper than ' + P.maxDepth + ' levels; contents not decoded');
        else n.children = parseList(P, cOff, cEnd, depth + 1, false).nodes;
      } else {
        primitive(P, n, depth);
      }
    }
    if (t.cons && n.cls === 0) {
      if (n.num === 17 && n.children) checkSetOrder(P, n);
      else if (n.num !== 16 && n.num !== 8 && n.num !== 11 && n.num !== 29) issue(P, n, 'warn', 'Constructed encoding of ' + typeName(n) + ' (BER only; DER requires primitive)');
    }
    if (!t.cons && n.cls === 0 && (n.num === 16 || n.num === 17)) issue(P, n, 'error', typeName(n) + ' must be constructed');
    buildField(P, n);
    return n;
  }

  // DER 11.6: SET OF components in ascending order of their encodings.
  function checkSetOrder(P, n) {
    const k = n.children.filter((c) => !c.eoc);
    if (k.length < 2) return;
    const tag0 = k[0].tagHex;
    for (const c of k) if (c.tagHex !== tag0 || c.bad) return; // SET with different types: not checked
    const b = P.b;
    for (let i = 1; i < k.length; i++) {
      const a = k[i - 1];
      const c = k[i];
      const la = a.end - a.offset;
      const lc = c.end - c.offset;
      const m = Math.min(la, lc);
      let cmp = 0;
      for (let j = 0; j < m && !cmp; j++) cmp = b[a.offset + j] - b[c.offset + j];
      if (!cmp && la > lc) {
        for (let j = m; j < la && !cmp; j++) cmp = b[a.offset + j];
      }
      if (cmp > 0) { issue(P, n, 'warn', 'SET OF elements are not in ascending order (DER 11.6)'); return; }
    }
  }

  function intInfo(b, s, e) {
    const len = e - s;
    const neg = len > 0 && (b[s] & 0x80) !== 0;
    let i = s;
    while (i < e - 1 && b[i] === 0) i++;
    const mag = e - i;
    const bits = len === 0 ? 0 : mag * 8 - Math.clz32(b[i]) + 24;
    const r = { neg, len, bits: neg ? len * 8 : bits, num: null, dec: null };
    if (len <= 6) {
      let v = 0;
      for (let j = s; j < e; j++) v = v * 256 + b[j];
      if (neg) v -= Math.pow(2, 8 * len);
      r.num = v;
      r.dec = String(v);
    } else if (len <= 40 && typeof BigInt === 'function') {
      let v = BigInt(0);
      for (let j = s; j < e; j++) v = (v << BigInt(8)) | BigInt(b[j]);
      if (neg) v -= BigInt(1) << BigInt(8 * len);
      r.dec = v.toString();
    }
    return r;
  }

  function decodeOid(b, s, e, relative) {
    const arcs = [];
    let i = s;
    let err = null;
    while (i < e) {
      if (b[i] === 0x80) err = 'Sub-identifier with a leading 0x80 byte (not minimal)';
      const st = i;
      while (i < e && (b[i] & 0x80)) i++;
      if (i >= e) { err = 'Truncated sub-identifier (last byte has bit 8 set)'; break; }
      i++;
      const n = i - st;
      let v;
      if (n <= 7) { v = 0; for (let j = st; j < i; j++) v = v * 128 + (b[j] & 0x7f); } else {
        v = BigInt(0);
        for (let j = st; j < i; j++) v = (v << BigInt(7)) | BigInt(b[j] & 0x7f);
      }
      if (!relative && !arcs.length) {
        if (typeof v === 'bigint') { arcs.push('2', (v - BigInt(80)).toString()); } else if (v < 40) arcs.push('0', String(v));
        else if (v < 80) arcs.push('1', String(v - 40));
        else arcs.push('2', String(v - 80));
      } else arcs.push(String(v));
      if (arcs.length > 200) { err = 'Too many sub-identifiers'; break; }
    }
    return { oid: arcs.join('.'), error: err };
  }

  function parseTime(text, generalized) {
    let m;
    if (text.length > 40) return null;
    let y, mo, d, h, mi, sec = 0, frac = '', zone;
    if (generalized) {
      m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})?(\d{2})?([.,]\d{1,9})?(Z|[+-]\d{4})?$/.exec(text);
      if (!m) return null;
      y = +m[1]; mo = +m[2]; d = +m[3]; h = +m[4]; mi = m[5] ? +m[5] : 0; sec = m[6] ? +m[6] : 0; frac = m[7] || ''; zone = m[8];
    } else {
      m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(Z|[+-]\d{4})?$/.exec(text);
      if (!m) return null;
      y = +m[1]; y += y < 50 ? 2000 : 1900; mo = +m[2]; d = +m[3]; h = +m[4]; mi = +m[5]; sec = m[6] ? +m[6] : 0; zone = m[7];
    }
    if (mo < 1 || mo > 12 || d < 1 || d > 31 || h > 23 || mi > 59 || sec > 60) return null;
    let t = Date.UTC(y, mo - 1, d, h, mi, Math.min(sec, 59));
    const chk = new Date(t);
    if (chk.getUTCDate() !== d) return null;
    if (zone && zone !== 'Z') {
      const off = (+zone.slice(1, 3) * 60 + +zone.slice(3, 5)) * 60000;
      t += zone[0] === '+' ? -off : off;
    }
    const warn = [];
    if (zone !== 'Z') warn.push(zone ? 'time zone offset' : 'no time zone (local time)');
    if (!m[6]) warn.push('seconds missing');
    if (frac && (/[,]/.test(frac) || /0$/.test(frac))) warn.push('fraction not in DER form');
    const date = new Date(t);
    let iso = date.toISOString().replace('.000Z', 'Z');
    if (frac) iso = iso.replace(/(\.\d+)?Z$/, '.' + frac.slice(1) + 'Z');
    return { date, iso: zone ? iso : iso.replace(/Z$/, ' (local)'), warn };
  }

  function primitive(P, n, depth) {
    const b = P.b;
    const s = n.cOff;
    const e = n.end;
    const len = e - s;
    if (n.cls !== 0) {
      // Context / application / private primitive: show printable text when it is text.
      if (len > 0 && len <= TEXT_MAX) {
        let printable = true;
        for (let i = s; i < e && printable; i++) printable = b[i] >= 0x20 && b[i] < 0x7f;
        if (printable) n.value = latin1(b, s, e);
      }
      return;
    }
    switch (n.num) {
      case 0:
        if (len) issue(P, n, 'error', 'End-of-contents must have length 0');
        else issue(P, n, 'warn', 'End-of-contents outside an indefinite-length encoding');
        n.eoc = true;
        break;
      case 1:
        if (len !== 1) { issue(P, n, 'error', 'BOOLEAN must be 1 byte, found ' + len); break; }
        n.bool = b[s] !== 0;
        n.value = n.bool ? 'TRUE' : 'FALSE';
        if (b[s] !== 0 && b[s] !== 0xff) issue(P, n, 'warn', 'TRUE must be encoded as FF in DER');
        break;
      case 2: case 10: {
        if (!len) { issue(P, n, 'error', typeName(n) + ' with no content bytes'); break; }
        if (len > 1 && ((b[s] === 0 && !(b[s + 1] & 0x80)) || (b[s] === 0xff && (b[s + 1] & 0x80)))) {
          issue(P, n, 'warn', 'Integer is not minimally encoded (redundant leading byte)');
        }
        const ii = intInfo(b, s, e);
        n.int = ii;
        if (ii.dec !== null && len <= 8) n.value = ii.dec + (ii.num !== null && Math.abs(ii.num) > 9 ? ' (0x' + hex(b, s, e) + ')' : '');
        else if (ii.dec !== null) n.value = ii.dec;
        else n.value = ii.bits + '-bit integer';
        break;
      }
      case 3: {
        if (!len) { issue(P, n, 'error', 'BIT STRING with no content bytes (missing unused-bits byte)'); break; }
        const unused = b[s];
        n.unused = unused;
        if (unused > 7) { issue(P, n, 'error', 'Unused-bits count ' + unused + ' is more than 7'); break; }
        if (len === 1 && unused) { issue(P, n, 'error', 'Empty BIT STRING must have 0 unused bits'); break; }
        if (unused && (b[e - 1] & ((1 << unused) - 1))) issue(P, n, 'warn', 'Unused bits are not zero (DER requires zero)');
        const nbits = (len - 1) * 8 - unused;
        n.value = plural(nbits, 'bit') + (unused ? ' (' + unused + ' unused)' : '');
        if (len - 1 <= 4 && nbits > 0) {
          let bs = '';
          for (let i = 0; i < nbits; i++) bs += (b[s + 1 + (i >> 3)] >> (7 - (i & 7))) & 1;
          n.value += ': ' + bs;
        }
        if (!unused && len > 2 && (b[s + 1] === 0x30 || b[s + 1] === 0x31)) tryEncap(P, n, s + 1, e, depth, false);
        break;
      }
      case 4: {
        n.value = plural(len, 'byte');
        let printable = len > 0 && len <= 200;
        for (let i = s; i < e && printable; i++) printable = b[i] >= 0x20 && b[i] < 0x7f;
        if (printable) n.value = '"' + latin1(b, s, e) + '" (' + n.value + ')';
        if (len > 1 && (b[s] === 0x30 || b[s] === 0x31)) tryEncap(P, n, s, e, depth, false);
        break;
      }
      case 5:
        if (len) issue(P, n, 'error', 'NULL must have length 0');
        break;
      case 6: case 13: {
        if (!len) { issue(P, n, 'error', 'Empty ' + typeName(n)); break; }
        const o = decodeOid(b, s, e, n.num === 13);
        if (o.error) issue(P, n, 'error', o.error);
        n.oid = o.oid;
        const nm = n.num === 6 ? oidName(o.oid) : '';
        n.value = o.oid + (nm ? ' (' + nm + ')' : '');
        break;
      }
      case 23: case 24: {
        const text = latin1(b, s, e);
        const tm = parseTime(text, n.num === 24);
        if (!tm) { issue(P, n, 'error', 'Invalid ' + typeName(n) + ' "' + showText(text) + '"'); n.value = showText(text); break; }
        n.date = tm.date;
        n.value = tm.iso;
        if (tm.warn.length) issue(P, n, 'warn', 'Not DER form: ' + tm.warn.join(', '));
        break;
      }
      default:
        if (STRING_TYPES[n.num]) decodeString(P, n, s, e);
        else if (len) n.value = plural(len, 'byte');
    }
  }

  function decodeString(P, n, s, e) {
    const b = P.b;
    let text;
    switch (n.num) {
      case 12: {
        const r = utf8(b, s, e);
        if (!r.ok) issue(P, n, 'error', 'Invalid UTF-8');
        text = r.text;
        break;
      }
      case 30: {
        if ((e - s) % 2) issue(P, n, 'error', 'BMPString length is odd');
        text = '';
        for (let i = s; i + 1 < e; i += 2) text += String.fromCharCode((b[i] << 8) | b[i + 1]);
        break;
      }
      case 28: {
        if ((e - s) % 4) issue(P, n, 'error', 'UniversalString length is not a multiple of 4');
        text = '';
        for (let i = s; i + 3 < e; i += 4) {
          const cp = ((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0;
          text += cp <= 0x10ffff ? String.fromCodePoint(cp) : '\ufffd';
        }
        break;
      }
      default: {
        text = latin1(b, s, e);
        let bad = false;
        if (n.num === 19) bad = !/^[A-Za-z0-9 '()+,\-./:=?]*$/.test(text);
        else if (n.num === 18) bad = !/^[0-9 ]*$/.test(text);
        else if (n.num === 22 || n.num === 26) { for (let i = s; i < e && !bad; i++) bad = b[i] > 0x7f; }
        if (bad) issue(P, n, 'warn', 'Characters not allowed in ' + typeName(n));
      }
    }
    n.text = text;
    n.value = showText(text);
  }

  // Try to parse content [s, e) as DER (encapsulated in a BIT / OCTET STRING).
  // allowWarn: accept BER-only constructs (used when the structure says the content is DER).
  function tryEncap(P, n, s, e, depth, allowWarn) {
    if (depth + 1 >= P.maxDepth) return false;
    const saved = { strict: P.strict, allowWarn: P.allowWarn, count: P.count };
    P.strict = true;
    P.allowWarn = allowWarn;
    try {
      const r = parseList(P, s, e, depth + 1, false);
      if (r.pos !== e) throw ABORT;
      n.children = r.nodes;
      n.encap = true;
      return true;
    } catch (err) {
      if (err !== ABORT) throw err;
      P.count = saved.count;
      return false;
    } finally {
      P.strict = saved.strict;
      P.allowWarn = saved.allowWarn;
    }
  }

  function buildField(P, n) {
    const f = { name: typeName(n), tag: n.tagHex, offset: n.offset, length: n.end - n.offset, valueOffset: n.cOff, valueLength: n.cLen };
    if (!n.cons) {
      const hl = Math.min(n.cLen, HEX_MAX);
      f.hex = hex(P.b, n.cOff, n.cOff + hl);
      if (n.cLen > HEX_MAX) f.note = 'Hex shows the first ' + HEX_MAX + ' of ' + n.cLen + ' bytes.';
    }
    if (n.value !== undefined) f.value = n.value;
    else if (n.cons && n.children) f.value = plural(n.children.filter((c) => !c.eoc).length, 'element') + (n.indefinite ? ', indefinite length' : '');
    if (n.encap) f.value = (f.value ? f.value + ', ' : '') + 'encapsulates DER';
    if (n.children) f.children = n.children.map((c) => c.field);
    n.field = f;
    applyIssues(n);
  }

  const SEV = { info: 1, warn: 2, error: 3 };
  function applyIssues(n) {
    const f = n.field;
    if (!n.issues || !n.issues.length) return;
    let sev = f.severity;
    const notes = [];
    for (const i of n.issues) {
      if (!sev || SEV[i.severity] > SEV[sev]) sev = i.severity;
      notes.push(i.message);
    }
    f.severity = sev;
    f.note = notes.join('; ') + (f.note ? '. ' + f.note : '');
  }

  function newParser(bytes, opts) {
    const o = opts || {};
    return {
      b: bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0),
      maxDepth: o.maxDepth > 0 ? Math.min(o.maxDepth, 256) : 64,
      maxNodes: o.maxNodes > 0 ? o.maxNodes : 200000,
      count: 0, strict: false, allowWarn: false, limited: false,
    };
  }

  function collect(nodes) {
    const issues = [];
    const stats = { nodes: 0, errors: 0, warnings: 0, maxDepth: 0, ber: false };
    const stack = nodes.map((n) => [n, 1]);
    while (stack.length) {
      const [n, d] = stack.pop();
      stats.nodes++;
      if (d > stats.maxDepth) stats.maxDepth = d;
      if (n.indefinite) stats.ber = true;
      for (const i of n.issues || []) {
        issues.push({ severity: i.severity, message: i.message, offset: n.offset, name: n.field.name });
        if (i.severity === 'error') stats.errors++; else if (i.severity === 'warn') stats.warnings++;
      }
      if (n.children) for (let i = n.children.length - 1; i >= 0; i--) stack.push([n.children[i], d + 1]);
    }
    issues.sort((a, b) => a.offset - b.offset);
    return { issues, stats };
  }

  function parse(bytes, opts) {
    const P = newParser(bytes, opts);
    const r = parseList(P, 0, P.b.length, 0, false);
    const c = collect(r.nodes);
    c.stats.limited = P.limited;
    return { nodes: r.nodes, fields: r.nodes.map((n) => n.field), issues: c.issues, stats: c.stats, _P: P };
  }
  const decode = (bytes, opts) => parse(bytes, opts).fields;

  function looksLikeDer(bytes) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    if (b.length < 2 || b[0] !== 0x30) return false;
    const l = readLen(b, 1, b.length);
    if (l.error) return false;
    if (l.len < 0) return b.length >= 4 && b[b.length - 1] === 0 && b[b.length - 2] === 0;
    return 1 + l.size + l.len === b.length;
  }

  // ---------------------------------------------------------------- PEM / text input
  const B64 = new Int16Array(256).fill(-1);
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'.split('').forEach((c, i) => { B64[c.charCodeAt(0)] = i; });
  B64[45] = 62; B64[95] = 63; // URL-safe - _
  function base64Decode(str) {
    const out = new Uint8Array(Math.floor(str.length * 3 / 4) + 3);
    let acc = 0, bits = 0, o = 0, pad = 0;
    for (let i = 0; i < str.length; i++) {
      const c = str.charCodeAt(i);
      if (c === 32 || c === 9 || c === 10 || c === 13) continue;
      if (c === 61) { pad++; continue; }
      const v = c < 256 ? B64[c] : -1;
      if (v < 0 || pad) return null;
      acc = (acc << 6) | v;
      bits += 6;
      if (bits >= 8) { bits -= 8; out[o++] = (acc >> bits) & 0xff; }
    }
    if (bits >= 6) return null;
    return out.slice(0, o);
  }

  function pemToDer(text) {
    const s = String(text || '');
    const out = [];
    let pos = 0;
    for (;;) {
      const bi = s.indexOf('-----BEGIN ', pos);
      if (bi < 0) break;
      const le = s.indexOf('-----', bi + 11);
      const nl = s.indexOf('\n', bi);
      if (le < 0 || (nl >= 0 && le > nl) || le - bi - 11 > 100) {
        out.push({ label: '', bytes: new Uint8Array(0), error: 'Malformed BEGIN line' });
        pos = bi + 11;
        continue;
      }
      const label = s.slice(bi + 11, le).trim();
      const endMark = '-----END ' + label + '-----';
      const ei = s.indexOf(endMark, le + 5);
      if (ei < 0) {
        out.push({ label, bytes: new Uint8Array(0), error: 'Missing "' + endMark + '"' });
        break; // no later END can be found either: stop (keeps this linear)
      }
      let body = s.slice(le + 5, ei);
      const headers = {};
      if (body.indexOf(':') >= 0) {
        // RFC 1421 encapsulated headers (e.g. Proc-Type / DEK-Info) up to the first blank line
        const lines = body.split(/\r?\n/);
        let i = 0;
        while (i < lines.length && !lines[i].trim()) i++;
        while (i < lines.length && lines[i].indexOf(':') > 0) {
          const k = lines[i].slice(0, lines[i].indexOf(':')).trim();
          headers[k] = lines[i].slice(lines[i].indexOf(':') + 1).trim();
          i++;
        }
        body = lines.slice(i).join('\n');
      }
      const bytes = base64Decode(body);
      const item = { label, bytes: bytes || new Uint8Array(0) };
      if (Object.keys(headers).length) item.headers = headers;
      if (!bytes) item.error = 'Invalid Base64 in the PEM body';
      else if (headers['Proc-Type'] && /ENCRYPTED/i.test(headers['Proc-Type'])) item.error = 'Encrypted PEM (' + (headers['DEK-Info'] || 'legacy encryption') + '): the body is ciphertext';
      out.push(item);
      pos = ei + endMark.length;
    }
    return out;
  }

  function parseInput(text) {
    const s = String(text || '');
    if (s.indexOf('-----BEGIN ') >= 0) {
      const blocks = pemToDer(s);
      return { format: 'pem', blocks, error: blocks.length ? '' : 'No PEM block found' };
    }
    const t = s.trim();
    if (!t) return { format: '', blocks: [], error: '' };
    // Hex: digits with optional spaces, colons, commas or 0x prefixes.
    const h = t.replace(/0x/gi, '').replace(/[\s:,]/g, '');
    if (/^[0-9a-fA-F]*$/.test(h) && h.length % 2 === 0) {
      const u = new Uint8Array(h.length / 2);
      for (let i = 0; i < u.length; i++) u[i] = parseInt(h.substr(i * 2, 2), 16);
      return { format: 'hex', blocks: [{ label: '', bytes: u }], error: '' };
    }
    const b = base64Decode(t);
    if (b) return { format: 'base64', blocks: [{ label: '', bytes: b }], error: '' };
    return { format: '', blocks: [], error: 'Input is not PEM, hex or Base64' };
  }

  // ---------------------------------------------------------------- semantic layer
  const kids = (n) => (n && n.children ? n.children.filter((c) => !c.eoc) : []);
  const isU = (n, num) => !!n && n.cls === 0 && n.num === num && !n.bad;
  const isSeq = (n) => isU(n, 16) && n.cons;
  const isSet = (n) => isU(n, 17) && n.cons;
  const isInt = (n) => isU(n, 2) && !n.cons && !!n.int;
  const isOid = (n) => isU(n, 6) && !!n.oid;
  const isBits = (n) => isU(n, 3) && !n.cons;
  const isOcts = (n) => isU(n, 4) && !n.cons;
  const isTime = (n) => (isU(n, 23) || isU(n, 24)) && !!n.date;
  const isCtx = (n, k) => !!n && n.cls === 2 && n.num === k;

  function lab(n, name, value, note) {
    if (!n || !n.field) return;
    const f = n.field;
    f.name = name + ' (' + typeName(n) + ')';
    if (value !== undefined && value !== null && value !== '') f.value = String(value);
    if (note) addNote(n, note);
  }
  function addNote(n, note, sev) {
    const f = n.field;
    f.note = f.note ? f.note + '; ' + note : note;
    if (sev) {
      (n.issues || (n.issues = [])).push({ severity: sev, message: note });
      if (!f.severity || SEV[sev] > SEV[f.severity]) f.severity = sev;
    }
  }
  function intHex(n) { return hex(n._P.b, n.cOff, n.end); }
  function intNum(n) { return n && n.int && n.int.num !== null ? n.int.num : null; }

  // Re-parse a primitive BIT / OCTET STRING whose content the structure says is DER.
  function forceEncap(D, n) {
    if (!n || n.encap || n.cons || !n.field) return !!(n && n.encap);
    const s = n.num === 3 ? n.cOff + 1 : n.cOff;
    if (n.num === 3 && D.P.b[n.cOff] !== 0) return false;
    if (s >= n.end) return false;
    const depth = n.depth || 0;
    if (!tryEncap(D.P, n, s, n.end, depth, true)) return false;
    D.newNodes = true;
    setDepth(n.children, depth + 1);
    attachP(D, n.children);
    n.field.children = n.children.map((c) => c.field);
    n.field.value = (n.field.value ? n.field.value + ', ' : '') + 'encapsulates DER';
    return true;
  }
  function setDepth(nodes, d) {
    const st = nodes.map((x) => [x, d]);
    while (st.length) {
      const [x, dd] = st.pop();
      x.depth = dd;
      if (x.children) for (const c of x.children) st.push([c, dd + 1]);
    }
  }
  function attachP(D, nodes) {
    const st = nodes.slice();
    while (st.length) {
      const x = st.pop();
      Object.defineProperty(x, '_P', { value: D.P, enumerable: false, configurable: true });
      if (x.children) for (const c of x.children) st.push(c);
    }
  }

  function algName(n) {
    const k = kids(n);
    if (!isSeq(n) || !isOid(k[0])) return '';
    return oidName(k[0].oid) || k[0].oid;
  }
  function labelAlg(n, label) {
    const k = kids(n);
    const nm = algName(n);
    lab(n, label, nm);
    if (isOid(k[0])) lab(k[0], 'algorithm', k[0].field.value);
    if (k[1]) {
      if (isU(k[1], 5)) lab(k[1], 'parameters', 'none');
      else if (isOid(k[1])) lab(k[1], 'parameters', k[1].field.value);
      else lab(k[1], 'parameters');
    }
    if (k[0] && k[0].oid === '1.2.840.113549.1.1.10' && isSeq(k[1])) {
      // RSASSA-PSS-params: [0] hash, [1] mgf, [2] saltLength, [3] trailerField
      for (const p of kids(k[1])) {
        const pk = kids(p)[0];
        if (isCtx(p, 0)) lab(p, 'hashAlgorithm', algName(pk));
        else if (isCtx(p, 1)) lab(p, 'maskGenAlgorithm', algName(pk) + (isSeq(kids(pk)[1]) ? ' / ' + algName(kids(pk)[1]) : ''));
        else if (isCtx(p, 2)) lab(p, 'saltLength', intNum(pk));
        else if (isCtx(p, 3)) lab(p, 'trailerField', intNum(pk));
      }
    }
    return nm;
  }

  function escRdn(v) {
    let s = v.replace(/[\\,+"<>;=]/g, (c) => '\\' + c);
    if (/^[ #]/.test(s)) s = '\\' + s;
    if (/ $/.test(s)) s = s.slice(0, -1) + '\\ ';
    return s;
  }
  function attrValue(v) {
    if (!v) return '';
    if (v.text !== undefined) return v.text;
    return '#' + hex(v._P.b, v.offset, v.end);
  }
  // Name ::= SEQUENCE OF RelativeDistinguishedName (SET OF AttributeTypeAndValue)
  function labelName(D, n, label) {
    if (!isSeq(n)) { if (n) lab(n, label); return ''; }
    const rdns = [];
    let cn = '';
    for (const rdn of kids(n)) {
      if (!isSet(rdn)) continue;
      const parts = [];
      for (const atv of kids(rdn)) {
        const [t, v] = kids(atv);
        if (!isSeq(atv) || !isOid(t)) continue;
        const short = SHORT_ATTR[t.oid] || oidName(t.oid) || t.oid;
        const val = attrValue(v);
        lab(atv, short, showText(val));
        lab(t, 'type', t.field.value);
        if (v) lab(v, 'value', v.field.value);
        parts.push(short + '=' + escRdn(val));
        if (t.oid === '2.5.4.3' && !cn) cn = val;
      }
      lab(rdn, 'RDN', parts.join('+'));
      if (parts.length) rdns.push(parts.join('+'));
    }
    const dn = rdns.slice().reverse().join(', ');
    lab(n, label, dn ? showText(dn) : '(empty)');
    n.dn = dn;
    n.cn = cn;
    return dn;
  }

  function fmtDate(d) { return d.toISOString().slice(0, 10); }

  function labelValidity(D, n, info) {
    const [nb, na] = kids(n);
    if (!isSeq(n) || !isTime(nb) || !isTime(na)) { lab(n, 'validity'); return; }
    lab(nb, 'notBefore');
    lab(na, 'notAfter');
    info.notBefore = nb.date;
    info.notAfter = na.date;
    const now = D.now.getTime();
    const days = Math.floor((na.date.getTime() - now) / 86400000);
    let state;
    if (now > na.date.getTime()) {
      state = 'expired';
      addNote(na, 'Expired ' + plural(Math.floor((now - na.date.getTime()) / 86400000), 'day') + ' ago (checked against ' + D.now.toISOString().slice(0, 16).replace('T', ' ') + ' UTC)', 'warn');
    } else if (now < nb.date.getTime()) {
      state = 'not yet valid';
      addNote(nb, 'Not valid yet: starts in ' + plural(Math.ceil((nb.date.getTime() - now) / 86400000), 'day'), 'warn');
    } else {
      state = 'valid, ' + plural(days, 'day') + ' left';
    }
    if (na.date.getTime() < nb.date.getTime()) addNote(n, 'notAfter is before notBefore', 'error');
    info.validity = state;
    lab(n, 'validity', fmtDate(nb.date) + ' → ' + fmtDate(na.date) + ' (' + state + ')');
  }

  function bitLen(n) {
    if (!isInt(n)) return 0;
    return n.int.bits;
  }

  // SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
  function labelSpki(D, n, label) {
    const [alg, key] = kids(n);
    const out = { type: '', bits: 0, text: '' };
    if (!isSeq(n) || !isSeq(alg) || !isBits(key)) { lab(n, label || 'subjectPublicKeyInfo'); return out; }
    labelAlg(alg, 'algorithm');
    const ak = kids(alg);
    const oid = isOid(ak[0]) ? ak[0].oid : '';
    lab(key, 'subjectPublicKey');
    if (oid === '1.2.840.113549.1.1.1' || oid === '1.2.840.113549.1.1.10') {
      forceEncap(D, key);
      const rk = kids(key)[0];
      const [mod, exp] = kids(rk);
      if (isSeq(rk) && isInt(mod) && isInt(exp)) {
        out.type = oid === '1.2.840.113549.1.1.10' ? 'RSA-PSS' : 'RSA';
        out.bits = bitLen(mod);
        lab(rk, 'RSAPublicKey', 'RSA ' + out.bits + ' bits');
        lab(mod, 'modulus', out.bits + '-bit modulus');
        lab(exp, 'publicExponent');
        if (out.bits < 2048) addNote(mod, 'RSA keys below 2048 bits are considered weak', 'warn');
      }
    } else if (oid === '1.2.840.10045.2.1') {
      const curve = isOid(ak[1]) ? CURVES[ak[1].oid] : null;
      out.type = 'EC';
      out.curve = curve ? curve[0] : isOid(ak[1]) ? ak[1].oid : 'explicit parameters';
      out.bits = curve ? curve[1] : 0;
      const b = D.P.b;
      const f = b[key.cOff + 1];
      const form = f === 4 ? 'uncompressed' : f === 2 || f === 3 ? 'compressed' : 'unknown form';
      lab(key, 'subjectPublicKey', 'EC point (' + form + ', ' + (key.cLen - 1) + ' bytes)');
    } else if (oid === '1.3.101.112' || oid === '1.3.101.113' || oid === '1.3.101.110' || oid === '1.3.101.111') {
      out.type = oidName(oid);
      out.bits = oid === '1.3.101.112' || oid === '1.3.101.110' ? 256 : 448;
      lab(key, 'subjectPublicKey', out.type + ' public key (' + (key.cLen - 1) + ' bytes)');
    } else if (oid === '1.2.840.10040.4.1') {
      out.type = 'DSA';
      const p = kids(ak[1])[0];
      out.bits = bitLen(p);
      forceEncap(D, key);
    } else {
      out.type = oid ? oidName(oid) || oid : 'unknown';
    }
    out.text = out.type + (out.curve ? ' ' + out.curve : out.bits ? ' ' + out.bits : '');
    lab(n, label || 'subjectPublicKeyInfo', out.text);
    return out;
  }

  const KU_BITS = ['digitalSignature', 'nonRepudiation (contentCommitment)', 'keyEncipherment', 'dataEncipherment', 'keyAgreement',
    'keyCertSign', 'cRLSign', 'encipherOnly', 'decipherOnly'];
  const NS_BITS = ['SSL client', 'SSL server', 'S/MIME', 'Object signing', 'Reserved', 'SSL CA', 'S/MIME CA', 'Object signing CA'];

  function bitRows(D, n, names) {
    const b = D.P.b;
    const nbits = (n.cLen - 1) * 8 - (n.unused || 0);
    const rows = [];
    const set = [];
    for (let i = 0; i < Math.max(nbits, 0); i++) {
      const byteIdx = i >> 3;
      const mask = 0x80 >> (i & 7);
      const on = (b[n.cOff + 1 + byteIdx] & mask) !== 0;
      let pat = '';
      for (let j = 7; j >= 0; j--) pat += (1 << j) === mask ? (on ? '1' : '0') : '.';
      const text = names[i] || 'bit ' + i + ' (unknown)';
      rows.push({ byte: byteIdx + 2, mask, pattern: pat, value: on ? mask : 0, set: on, text, offset: n.cOff + 1 + byteIdx });
      if (on) set.push(names[i] ? names[i].split(' ')[0] : 'bit ' + i);
    }
    n.field.bits = rows;
    return set;
  }

  function generalName(D, g) {
    if (!g || g.cls !== 2) return '';
    const v = g.text !== undefined ? g.text : g.value;
    const b = D.P.b;
    switch (g.num) {
      case 0: {
        const [t, val] = kids(g);
        const inner = val && kids(val)[0];
        const s = (isOid(t) ? oidName(t.oid) || t.oid : 'otherName') + ':' + (inner && inner.text !== undefined ? inner.text : '…');
        lab(g, 'otherName', s);
        return s;
      }
      case 1: lab(g, 'rfc822Name', v); return 'email:' + (v || '');
      case 2: lab(g, 'dNSName', v); return 'DNS:' + (v || '');
      case 4: {
        const dn = labelName(D, kids(g)[0], 'directoryName') || '';
        lab(g, 'directoryName', dn);
        return 'DirName:' + dn;
      }
      case 6: lab(g, 'uniformResourceIdentifier', v); return 'URI:' + (v || '');
      case 7: {
        let ip = '';
        if (g.cLen === 4 || g.cLen === 8) {
          ip = [0, 1, 2, 3].map((i) => b[g.cOff + i]).join('.');
          if (g.cLen === 8) ip += '/' + [4, 5, 6, 7].map((i) => b[g.cOff + i]).join('.');
        } else if (g.cLen === 16 || g.cLen === 32) {
          const parts = [];
          for (let i = 0; i < 16; i += 2) parts.push(((b[g.cOff + i] << 8) | b[g.cOff + i + 1]).toString(16));
          ip = parts.join(':').replace(/(^|:)0(:0)+(:|$)/, '::');
          if (g.cLen === 32) ip += '/…';
        } else ip = hex(b, g.cOff, g.end);
        lab(g, 'iPAddress', ip);
        return 'IP:' + ip;
      }
      case 8: {
        const o = decodeOid(b, g.cOff, g.end, false);
        lab(g, 'registeredID', o.oid);
        return 'RID:' + o.oid;
      }
      default: lab(g, 'GeneralName [' + g.num + ']'); return '';
    }
  }
  function generalNames(D, n, label) {
    const list = [];
    for (const g of kids(n)) { const s = generalName(D, g); if (s) list.push(s); }
    lab(n, label, list.join(', '));
    return list;
  }

  function labelExtension(D, ext, info) {
    const [id, a, b] = kids(ext);
    if (!isSeq(ext) || !isOid(id)) return;
    const critical = isU(a, 1) ? a.bool : false;
    const val = isU(a, 1) ? b : a;
    const name = oidName(id.oid) || id.oid;
    lab(id, 'extnID', id.field.value);
    if (isU(a, 1)) lab(a, 'critical');
    if (!isOcts(val)) { lab(ext, name); return; }
    lab(val, 'extnValue');
    forceEncap(D, val);
    const inner = kids(val)[0];
    let summary = '';
    try {
      switch (id.oid) {
        case '2.5.29.19': { // basicConstraints
          const k = kids(inner);
          let ca = false;
          let path = null;
          for (const x of k) {
            if (isU(x, 1)) { ca = x.bool; lab(x, 'cA'); } else if (isInt(x)) { path = intNum(x); lab(x, 'pathLenConstraint'); }
          }
          summary = 'CA:' + (ca ? 'TRUE' : 'FALSE') + (path !== null ? ', pathlen:' + path : '');
          lab(inner, 'BasicConstraints', summary);
          info.isCA = ca;
          break;
        }
        case '2.5.29.15': case '2.16.840.1.113730.1.1': { // keyUsage, netscapeCertType
          if (!isBits(inner)) break;
          const set = bitRows(D, inner, id.oid === '2.5.29.15' ? KU_BITS : NS_BITS);
          summary = set.join(', ');
          lab(inner, id.oid === '2.5.29.15' ? 'KeyUsage' : 'NetscapeCertType', summary);
          if (id.oid === '2.5.29.15') info.keyUsage = set;
          break;
        }
        case '2.5.29.37': { // extKeyUsage
          const list = [];
          for (const o of kids(inner)) if (isOid(o)) { list.push(oidName(o.oid) || o.oid); lab(o, 'KeyPurposeId', o.field.value); }
          summary = list.join(', ');
          lab(inner, 'ExtKeyUsageSyntax', summary);
          info.extKeyUsage = list;
          break;
        }
        case '2.5.29.17': case '2.5.29.18': {
          const list = generalNames(D, inner, 'GeneralNames');
          summary = list.join(', ');
          if (id.oid === '2.5.29.17') info.subjectAltNames = list;
          break;
        }
        case '2.5.29.14': {
          if (!isOcts(inner)) break;
          summary = colonHex(hex(D.P.b, inner.cOff, inner.end));
          lab(inner, 'SubjectKeyIdentifier', summary);
          info.subjectKeyId = summary;
          break;
        }
        case '2.5.29.35': {
          const parts = [];
          for (const x of kids(inner)) {
            if (isCtx(x, 0) && !x.cons) { const kid = colonHex(hex(D.P.b, x.cOff, x.end)); lab(x, 'keyIdentifier', kid); parts.push('keyid:' + kid); info.authorityKeyId = kid; }
            else if (isCtx(x, 1)) parts.push('issuer:' + generalNames(D, x, 'authorityCertIssuer').join(', '));
            else if (isCtx(x, 2)) { const sn = colonHex(hex(D.P.b, x.cOff, x.end)); lab(x, 'authorityCertSerialNumber', sn); parts.push('serial:' + sn); }
          }
          summary = parts.join(', ');
          lab(inner, 'AuthorityKeyIdentifier', summary);
          break;
        }
        case '1.3.6.1.5.5.7.1.1': case '1.3.6.1.5.5.7.1.11': { // AIA / SIA
          const parts = [];
          for (const ad of kids(inner)) {
            const [m, loc] = kids(ad);
            if (!isOid(m)) continue;
            const s = (oidName(m.oid) || m.oid) + ' - ' + (loc ? generalName(D, loc) : '');
            lab(ad, 'AccessDescription', s);
            parts.push(s);
          }
          summary = parts.join(', ');
          lab(inner, 'AuthorityInfoAccessSyntax', summary);
          break;
        }
        case '2.5.29.31': case '2.5.29.46': { // CRL distribution points
          const uris = [];
          for (const dp of kids(inner)) {
            for (const x of kids(dp)) {
              if (isCtx(x, 0)) for (const fn of kids(x)) if (isCtx(fn, 0)) uris.push(...generalNames(D, fn, 'fullName'));
            }
            lab(dp, 'DistributionPoint');
          }
          summary = uris.join(', ');
          lab(inner, 'CRLDistributionPoints', summary);
          break;
        }
        case '2.5.29.32': {
          const pols = [];
          for (const pi of kids(inner)) {
            const o = kids(pi)[0];
            if (isOid(o)) { pols.push(oidName(o.oid) || o.oid); lab(pi, 'PolicyInformation', oidName(o.oid) || o.oid); }
          }
          summary = pols.join(', ');
          lab(inner, 'CertificatePolicies', summary);
          break;
        }
        case '2.5.29.20': summary = isInt(inner) ? inner.int.dec || '' : ''; lab(inner, 'CRLNumber'); break;
        case '2.5.29.21': {
          const R = ['unspecified', 'keyCompromise', 'cACompromise', 'affiliationChanged', 'superseded', 'cessationOfOperation',
            'certificateHold', '', 'removeFromCRL', 'privilegeWithdrawn', 'aACompromise'];
          if (isU(inner, 10)) { summary = R[intNum(inner)] || String(intNum(inner)); lab(inner, 'CRLReason', summary); }
          break;
        }
        default: break;
      }
    } catch (e) {
      addNote(ext, 'Could not interpret this extension', 'warn');
    }
    lab(ext, name, (critical ? 'critical' + (summary ? ', ' : '') : '') + summary);
    (info.extensions || (info.extensions = [])).push({ oid: id.oid, name, critical, value: summary });
  }

  function labelExtensions(D, seq, info) {
    lab(seq, 'Extensions', plural(kids(seq).length, 'extension'));
    const seen = {};
    for (const ext of kids(seq)) {
      labelExtension(D, ext, info);
      const id = kids(ext)[0];
      if (isOid(id)) { if (seen[id.oid]) addNote(ext, 'Duplicate extension (RFC 5280 4.2)', 'warn'); seen[id.oid] = 1; }
    }
  }

  function labelSignature(D, sig, algNode) {
    if (!isBits(sig)) { if (sig) lab(sig, 'signatureValue'); return; }
    const an = algName(algNode);
    if (/ecdsa|dsa-with|SM2/i.test(an)) {
      forceEncap(D, sig);
      const s = kids(sig)[0];
      const [r, ss] = kids(s);
      if (isSeq(s) && isInt(r) && isInt(ss)) { lab(s, 'Ecdsa-Sig-Value'); lab(r, 'r'); lab(ss, 's'); }
    }
    lab(sig, 'signatureValue', plural(sig.cLen - 1, 'byte') + (an ? ' (' + an + ')' : ''));
  }

  // ---- X.509 certificate (RFC 5280 4.1)
  function looksLikeCert(n) {
    const [tbs, alg, sig] = kids(n);
    if (!isSeq(n) || kids(n).length !== 3 || !isSeq(tbs) || !isSeq(alg) || !isBits(sig)) return false;
    const t = kids(tbs);
    let i = isCtx(t[0], 0) ? 1 : 0;
    return isInt(t[i]) && isSeq(t[i + 1]) && isSeq(t[i + 2]) && isSeq(t[i + 3]) && isTime(kids(t[i + 3])[0]);
  }
  function describeCert(D, n) {
    const info = { kind: 'certificate' };
    const [tbs, alg, sig] = kids(n);
    const t = kids(tbs);
    let i = 0;
    info.version = 1;
    if (isCtx(t[0], 0)) {
      const v = kids(t[0])[0];
      const vn = intNum(v);
      info.version = vn !== null ? vn + 1 : '?';
      lab(t[0], 'version', 'v' + info.version);
      if (v) lab(v, 'version', 'v' + info.version + ' (' + vn + ')');
      i++;
    }
    const serial = t[i++];
    info.serial = colonHex(hex(D.P.b, serial.cOff, serial.end));
    lab(serial, 'serialNumber', info.serial + (serial.int.dec && serial.cLen > 8 ? ' (' + serial.int.dec + ')' : ''));
    if (serial.int.neg) addNote(serial, 'Serial number is negative (RFC 5280 4.1.2.2)', 'warn');
    if (serial.cLen > 20) addNote(serial, 'Serial number longer than 20 bytes (RFC 5280 4.1.2.2)', 'warn');
    const tbsAlg = t[i++];
    labelAlg(tbsAlg, 'signature');
    info.issuer = labelName(D, t[i++], 'issuer');
    labelValidity(D, t[i++], info);
    const subj = t[i++];
    info.subject = labelName(D, subj, 'subject');
    info.subjectCN = subj && subj.cn;
    info.key = labelSpki(D, t[i++], 'subjectPublicKeyInfo');
    for (; i < t.length; i++) {
      const x = t[i];
      if (isCtx(x, 1)) lab(x, 'issuerUniqueID');
      else if (isCtx(x, 2)) lab(x, 'subjectUniqueID');
      else if (isCtx(x, 3)) { lab(x, 'extensions'); const s = kids(x)[0]; if (isSeq(s)) labelExtensions(D, s, info); }
      else addNote(x, 'Unexpected element in tbsCertificate', 'warn');
    }
    lab(tbs, 'tbsCertificate');
    const an = labelAlg(alg, 'signatureAlgorithm');
    if (algName(alg) !== algName(tbsAlg)) addNote(alg, 'Differs from tbsCertificate.signature (RFC 5280 4.1.1.2)', 'warn');
    labelSignature(D, sig, alg);
    info.signatureAlgorithm = an;
    info.selfIssued = !!info.issuer && info.issuer === info.subject;
    lab(n, 'Certificate', info.subjectCN ? 'CN=' + info.subjectCN : info.subject);
    const parts = ['X.509 v' + info.version + ' certificate'];
    if (info.key && info.key.text) parts.push(info.key.text);
    parts.push(info.subjectCN ? 'CN=' + info.subjectCN : info.subject || '(no subject)');
    if (info.isCA) parts.push('CA');
    if (info.selfIssued) parts.push('self-signed');
    if (info.notAfter) parts.push((info.validity === 'expired' ? 'expired ' : 'expires ') + fmtDate(info.notAfter));
    if (info.validity === 'not yet valid') parts.push('not yet valid');
    info.summary = parts.join(', ');
    info.title = 'X.509 certificate';
    return info;
  }

  // ---- CRL (RFC 5280 5.1)
  function looksLikeCrl(n) {
    const [tbs, alg, sig] = kids(n);
    if (!isSeq(n) || kids(n).length !== 3 || !isSeq(tbs) || !isSeq(alg) || !isBits(sig)) return false;
    const t = kids(tbs);
    const i = isInt(t[0]) ? 1 : 0;
    return isSeq(t[i]) && isSeq(t[i + 1]) && isTime(t[i + 2]);
  }
  function describeCrl(D, n) {
    const info = { kind: 'crl', title: 'Certificate revocation list' };
    const [tbs, alg, sig] = kids(n);
    const t = kids(tbs);
    let i = 0;
    if (isInt(t[0])) { info.version = intNum(t[0]) + 1; lab(t[0], 'version', 'v' + info.version); i++; } else info.version = 1;
    labelAlg(t[i++], 'signature');
    info.issuer = labelName(D, t[i++], 'issuer');
    const tu = t[i++];
    lab(tu, 'thisUpdate');
    info.thisUpdate = tu.date;
    if (isTime(t[i])) {
      const nu = t[i++];
      lab(nu, 'nextUpdate');
      info.nextUpdate = nu.date;
      if (D.now.getTime() > nu.date.getTime()) addNote(nu, 'nextUpdate has passed: this CRL is out of date', 'warn');
    }
    info.revoked = 0;
    if (isSeq(t[i])) {
      const rc = t[i++];
      for (const r of kids(rc)) {
        const [sn, when] = kids(r);
        if (!isInt(sn)) continue;
        info.revoked++;
        const s = colonHex(hex(D.P.b, sn.cOff, sn.end));
        lab(sn, 'userCertificate', s);
        if (isTime(when)) lab(when, 'revocationDate');
        const ex = kids(r)[2];
        if (isSeq(ex)) labelExtensions(D, ex, {});
        lab(r, 'revoked', s + (isTime(when) ? ' on ' + when.field.value : ''));
      }
      lab(rc, 'revokedCertificates', plural(info.revoked, 'entry'));
    }
    for (; i < t.length; i++) {
      if (isCtx(t[i], 0)) { lab(t[i], 'crlExtensions'); const s = kids(t[i])[0]; if (isSeq(s)) labelExtensions(D, s, info); }
    }
    lab(tbs, 'tbsCertList');
    info.signatureAlgorithm = labelAlg(alg, 'signatureAlgorithm');
    labelSignature(D, sig, alg);
    lab(n, 'CertificateList', info.issuer);
    info.summary = 'CRL v' + info.version + ', issuer ' + (info.issuer || '?') + ', ' + plural(info.revoked, 'revoked certificate') +
      (info.nextUpdate ? ', next update ' + fmtDate(info.nextUpdate) : '');
    return info;
  }

  // ---- PKCS#10 CSR (RFC 2986)
  function looksLikeCsr(n) {
    const [cri, alg, sig] = kids(n);
    if (!isSeq(n) || kids(n).length !== 3 || !isSeq(cri) || !isSeq(alg) || !isBits(sig)) return false;
    const t = kids(cri);
    return isInt(t[0]) && isSeq(t[1]) && isSeq(t[2]) && isBits(kids(t[2])[1]);
  }
  function describeCsr(D, n) {
    const info = { kind: 'csr', title: 'PKCS#10 certificate signing request' };
    const [cri, alg, sig] = kids(n);
    const t = kids(cri);
    lab(t[0], 'version', 'v' + (intNum(t[0]) + 1));
    info.subject = labelName(D, t[1], 'subject');
    info.subjectCN = t[1].cn;
    info.key = labelSpki(D, t[2], 'subjectPKInfo');
    const attrs = t[3];
    if (isCtx(attrs, 0)) {
      lab(attrs, 'attributes', plural(kids(attrs).length, 'attribute'));
      for (const a of kids(attrs)) {
        const [o, vals] = kids(a);
        if (!isOid(o)) continue;
        lab(a, oidName(o.oid) || o.oid);
        lab(o, 'type', o.field.value);
        if (o.oid === '1.2.840.113549.1.9.14' && isSet(vals)) {
          lab(vals, 'values');
          const ex = kids(vals)[0];
          if (isSeq(ex)) labelExtensions(D, ex, info);
        } else if (vals) {
          lab(vals, 'values', kids(vals).map((v) => (v.text !== undefined ? v.text : v.field.value || '')).join(', '));
        }
      }
    }
    lab(cri, 'certificationRequestInfo');
    info.signatureAlgorithm = labelAlg(alg, 'signatureAlgorithm');
    labelSignature(D, sig, alg);
    lab(n, 'CertificationRequest', info.subjectCN ? 'CN=' + info.subjectCN : info.subject);
    const parts = ['PKCS#10 CSR'];
    if (info.key && info.key.text) parts.push(info.key.text);
    parts.push(info.subjectCN ? 'CN=' + info.subjectCN : info.subject || '(no subject)');
    if (info.subjectAltNames) parts.push(info.subjectAltNames.join(' '));
    info.summary = parts.join(', ');
    return info;
  }

  // ---- keys
  function looksLikeSpki(n) {
    const [alg, key] = kids(n);
    return isSeq(n) && kids(n).length === 2 && isSeq(alg) && isOid(kids(alg)[0]) && isBits(key);
  }
  function describeSpki(D, n) {
    const key = labelSpki(D, n, 'SubjectPublicKeyInfo');
    return { kind: 'spki', title: 'Public key (SubjectPublicKeyInfo)', key, summary: 'Public key (SPKI), ' + (key.text || 'unknown type') };
  }

  const RSA_PRIV = ['version', 'modulus', 'publicExponent', 'privateExponent', 'prime1', 'prime2', 'exponent1', 'exponent2', 'coefficient'];
  function looksLikeRsaPriv(n) {
    const k = kids(n);
    return isSeq(n) && k.length >= 9 && k.slice(0, 9).every(isInt) && intNum(k[0]) !== null && intNum(k[0]) <= 1;
  }
  function labelRsaPriv(D, n, label) {
    const k = kids(n);
    k.slice(0, 9).forEach((x, i) => lab(x, RSA_PRIV[i], i === 1 ? bitLen(x) + '-bit modulus' : undefined));
    if (k[9]) lab(k[9], 'otherPrimeInfos');
    const bits = bitLen(k[1]);
    lab(n, label, 'RSA ' + bits);
    return { type: 'RSA', bits, text: 'RSA ' + bits };
  }

  function looksLikeSec1(n) {
    const k = kids(n);
    return isSeq(n) && k.length >= 2 && isInt(k[0]) && intNum(k[0]) === 1 && isOcts(k[1]) && (k.length === 2 || isCtx(k[2], 0) || isCtx(k[2], 1));
  }
  function labelSec1(D, n, label, curveOid) {
    const k = kids(n);
    lab(k[0], 'version');
    lab(k[1], 'privateKey', plural(k[1].cLen, 'byte'));
    let oid = curveOid || '';
    for (const x of k.slice(2)) {
      if (isCtx(x, 0)) { const o = kids(x)[0]; if (isOid(o)) oid = o.oid; lab(x, 'parameters', o ? o.field.value : ''); }
      else if (isCtx(x, 1)) { const p = kids(x)[0]; lab(x, 'publicKey'); if (isBits(p)) lab(p, 'publicKey', 'EC point (' + (p.cLen - 1) + ' bytes)'); }
    }
    const c = CURVES[oid];
    const key = { type: 'EC', curve: c ? c[0] : oid || 'unknown curve', bits: c ? c[1] : k[1].cLen * 8 };
    key.text = 'EC ' + key.curve;
    lab(n, label, key.text);
    return key;
  }

  function looksLikePkcs8(n) {
    const k = kids(n);
    return isSeq(n) && k.length >= 3 && isInt(k[0]) && intNum(k[0]) !== null && intNum(k[0]) <= 1 && isSeq(k[1]) && isOid(kids(k[1])[0]) && isOcts(k[2]);
  }
  function describePkcs8(D, n) {
    const k = kids(n);
    lab(k[0], 'version', intNum(k[0]) === 1 ? 'v2 (OneAsymmetricKey)' : 'v1');
    labelAlg(k[1], 'privateKeyAlgorithm');
    const ak = kids(k[1]);
    const oid = ak[0].oid;
    const pk = k[2];
    lab(pk, 'privateKey', plural(pk.cLen, 'byte'));
    forceEncap(D, pk);
    const inner = kids(pk)[0];
    let key = { type: oidName(oid) || oid, bits: 0, text: oidName(oid) || oid };
    if ((oid === '1.2.840.113549.1.1.1' || oid === '1.2.840.113549.1.1.10') && looksLikeRsaPriv(inner)) key = labelRsaPriv(D, inner, 'RSAPrivateKey');
    else if (oid === '1.2.840.10045.2.1' && looksLikeSec1(inner)) key = labelSec1(D, inner, 'ECPrivateKey', isOid(ak[1]) ? ak[1].oid : '');
    else if (/^1\.3\.101\.11[0-3]$/.test(oid) && isOcts(inner)) {
      lab(inner, 'CurvePrivateKey', plural(inner.cLen, 'byte'));
      key = { type: oidName(oid), bits: inner.cLen * 8, text: oidName(oid) };
    } else if (oid === '1.2.840.10040.4.1' && isInt(inner)) {
      lab(inner, 'DSA private key x');
      key = { type: 'DSA', bits: bitLen(kids(ak[1])[0]), text: 'DSA ' + bitLen(kids(ak[1])[0]) };
    }
    for (const x of k.slice(3)) {
      if (isCtx(x, 0)) lab(x, 'attributes');
      else if (isCtx(x, 1)) lab(x, 'publicKey');
    }
    lab(n, 'PrivateKeyInfo', key.text, 'Unencrypted private key: keep it secret');
    return { kind: 'pkcs8', title: 'PKCS#8 private key', key, summary: 'PKCS#8 private key (unencrypted), ' + key.text };
  }
  function looksLikeEncPkcs8(n) {
    const k = kids(n);
    return isSeq(n) && k.length === 2 && isSeq(k[0]) && isOid(kids(k[0])[0]) && isOcts(k[1]) &&
      /^1\.2\.840\.113549\.1\.(5|12)\./.test(kids(k[0])[0].oid);
  }
  function describeEncPkcs8(D, n) {
    const k = kids(n);
    const an = labelAlg(k[0], 'encryptionAlgorithm');
    const p = kids(kids(k[0])[1]);
    let detail = an;
    if (kids(k[0])[0].oid === '1.2.840.113549.1.5.13' && p.length === 2) {
      // PBES2-params: keyDerivationFunc, encryptionScheme
      const kdf = labelAlg(p[0], 'keyDerivationFunc');
      const enc = labelAlg(p[1], 'encryptionScheme');
      const kp = kids(kids(p[0])[1]);
      if (isOcts(kp[0])) lab(kp[0], 'salt');
      if (isInt(kp[1])) lab(kp[1], 'iterationCount');
      detail += ' (' + kdf + (isInt(kp[1]) ? ' ' + kp[1].int.dec + ' iterations' : '') + ', ' + enc + ')';
    }
    lab(k[1], 'encryptedData', plural(k[1].cLen, 'byte'));
    lab(n, 'EncryptedPrivateKeyInfo', detail);
    return { kind: 'pkcs8-encrypted', title: 'Encrypted PKCS#8 private key', summary: 'Encrypted PKCS#8 private key, ' + detail };
  }

  function looksLikeRsaPub(n) {
    const k = kids(n);
    return isSeq(n) && k.length === 2 && isInt(k[0]) && isInt(k[1]) && bitLen(k[0]) >= 512 && !k[0].int.neg && k[1].cLen <= 8;
  }

  // ---- PKCS#7 / CMS ContentInfo (RFC 5652) and PKCS#12 PFX (RFC 7292)
  function looksLikeContentInfo(n) {
    const k = kids(n);
    return isSeq(n) && k.length >= 1 && k.length <= 2 && isOid(k[0]) && /^1\.2\.840\.113549\.1\.(7\.|9\.16\.1\.)/.test(k[0].oid) && (!k[1] || isCtx(k[1], 0));
  }
  function describeContentInfo(D, n, depth) {
    const [ct, content] = kids(n);
    const type = oidName(ct.oid) || ct.oid;
    lab(ct, 'contentType', ct.field.value);
    const info = { kind: 'pkcs7', title: 'PKCS#7 / CMS ' + type, contentType: type, certificates: [] };
    const inner = content && kids(content)[0];
    if (content) lab(content, 'content');
    if (ct.oid === '1.2.840.113549.1.7.2' && isSeq(inner)) {
      const k = kids(inner);
      let i = 0;
      if (isInt(k[i])) lab(k[i++], 'version');
      if (isSet(k[i])) { lab(k[i], 'digestAlgorithms', kids(k[i]).map(algName).join(', ')); for (const a of kids(k[i])) labelAlg(a, 'DigestAlgorithmIdentifier'); i++; }
      if (isSeq(k[i])) {
        const eci = k[i++];
        const [ect, ec] = kids(eci);
        if (isOid(ect)) lab(ect, 'eContentType', ect.field.value);
        if (ec) lab(ec, 'eContent');
        lab(eci, 'encapContentInfo', isOid(ect) ? oidName(ect.oid) || ect.oid : '');
        if (!ec) info.detached = true;
      }
      for (; i < k.length; i++) {
        const x = k[i];
        if (isCtx(x, 0)) {
          lab(x, 'certificates');
          for (const c of kids(x)) if (looksLikeCert(c)) info.certificates.push(describeCert(D, c));
          x.field.value = plural(info.certificates.length, 'certificate');
        } else if (isCtx(x, 1)) {
          lab(x, 'crls');
          for (const c of kids(x)) if (looksLikeCrl(c)) describeCrl(D, c);
        } else if (isSet(x)) {
          lab(x, 'signerInfos', plural(kids(x).length, 'signer'));
          for (const si of kids(x)) {
            const sk = kids(si);
            for (const y of sk) {
              if (isSeq(y) && isOid(kids(y)[0])) continue;
              if (isSeq(y) && isSeq(kids(y)[0])) { labelName(D, kids(y)[0], 'issuer'); lab(y, 'issuerAndSerialNumber'); }
              else if (isCtx(y, 0) && y.cons) lab(y, 'signedAttrs');
              else if (isOcts(y)) lab(y, 'signature', plural(y.cLen, 'byte'));
            }
            if (isSeq(sk[2])) labelAlg(sk[2], 'digestAlgorithm');
            if (isSeq(sk[3]) && isOid(kids(sk[3])[0])) labelAlg(sk[3], 'signatureAlgorithm');
            else if (isSeq(sk[4])) labelAlg(sk[4], 'signatureAlgorithm');
            lab(si, 'SignerInfo');
          }
        }
      }
      lab(inner, 'SignedData');
    } else if (ct.oid === '1.2.840.113549.1.7.1' && inner && depth < 4) {
      lab(inner, 'data', inner.cons ? 'constructed (BER)' : plural(inner.cLen, 'byte'));
    }
    lab(n, 'ContentInfo', type);
    info.summary = 'PKCS#7 / CMS ' + type + (info.certificates.length ? ', ' + plural(info.certificates.length, 'certificate') + ': ' +
      info.certificates.map((c) => (c.subjectCN ? 'CN=' + c.subjectCN : c.subject)).join('; ') : '') + (info.detached ? ', detached content' : '');
    return info;
  }
  function looksLikePfx(n) {
    const k = kids(n);
    return isSeq(n) && k.length >= 2 && isInt(k[0]) && intNum(k[0]) === 3 && looksLikeContentInfo(k[1]);
  }
  function describePfx(D, n) {
    const k = kids(n);
    lab(k[0], 'version');
    describeContentInfo(D, k[1], 1);
    lab(k[1], 'authSafe');
    if (isSeq(k[2])) {
      const mk = kids(k[2]);
      lab(k[2], 'macData');
      if (isSeq(mk[0])) { lab(mk[0], 'mac'); if (isSeq(kids(mk[0])[0])) labelAlg(kids(mk[0])[0], 'digestAlgorithm'); }
      if (isOcts(mk[1])) lab(mk[1], 'macSalt');
      if (isInt(mk[2])) lab(mk[2], 'iterations');
    }
    lab(n, 'PFX');
    return { kind: 'pkcs12', title: 'PKCS#12 (PFX) container', summary: 'PKCS#12 (PFX) container' + (isSeq(k[2]) ? ', password-integrity MAC' : '') };
  }

  function describe(bytes, opts) {
    const o = opts || {};
    const r = parse(bytes, o);
    const D = { P: r._P, now: o.now instanceof Date ? o.now : new Date(), newNodes: false };
    setDepth(r.nodes, 0);
    attachP(D, r.nodes);
    let info = { kind: 'unknown', title: 'ASN.1 data', summary: '' };
    const top = r.nodes[0];
    try {
      if (!top || top.bad) info.summary = top ? 'Not valid BER/DER' : 'Empty input';
      else if (looksLikeCert(top)) info = describeCert(D, top);
      else if (looksLikeCrl(top)) info = describeCrl(D, top);
      else if (looksLikeCsr(top)) info = describeCsr(D, top);
      else if (looksLikeSpki(top)) info = describeSpki(D, top);
      else if (looksLikePkcs8(top)) info = describePkcs8(D, top);
      else if (looksLikeEncPkcs8(top)) info = describeEncPkcs8(D, top);
      else if (looksLikeRsaPriv(top)) { const key = labelRsaPriv(D, top, 'RSAPrivateKey'); info = { kind: 'pkcs1-private', title: 'PKCS#1 RSA private key', key, summary: 'PKCS#1 RSA private key, ' + key.text }; }
      else if (looksLikeSec1(top)) { const key = labelSec1(D, top, 'ECPrivateKey'); info = { kind: 'sec1', title: 'SEC1 EC private key', key, summary: 'SEC1 EC private key, ' + key.text }; }
      else if (looksLikeRsaPub(top)) {
        const [m, e] = kids(top);
        const bits = bitLen(m);
        lab(m, 'modulus', bits + '-bit modulus'); lab(e, 'publicExponent'); lab(top, 'RSAPublicKey', 'RSA ' + bits);
        info = { kind: 'pkcs1-public', title: 'PKCS#1 RSA public key', key: { type: 'RSA', bits, text: 'RSA ' + bits }, summary: 'PKCS#1 RSA public key, RSA ' + bits };
      } else if (looksLikePfx(top)) info = describePfx(D, top);
      else if (looksLikeContentInfo(top)) info = describeContentInfo(D, top, 0);
    } catch (e) {
      info = { kind: 'unknown', title: 'ASN.1 data', summary: 'Structure not fully recognised' };
    }
    if (!info.summary) {
      info.summary = top ? 'ASN.1 ' + top.field.name + ' (no known structure), ' + plural(r.stats.nodes, 'element') + ' in total' : 'Empty input';
    }
    const extra = [];
    if (r.nodes.length > 1) extra.push(plural(r.nodes.length - 1, 'more top-level element'));
    if (r.stats.ber) extra.push('BER (indefinite lengths)');
    if (r.stats.errors) extra.push(plural(r.stats.errors, 'error'));
    if (extra.length) info.summary += ' — ' + extra.join(', ');
    const c = collect(r.nodes); // again: the semantic layer may add issues and encapsulated nodes
    c.stats.limited = r.stats.limited;
    info.fields = r.nodes.map((n) => n.field);
    info.nodes = r.nodes;
    info.issues = c.issues;
    info.stats = c.stats;
    return info;
  }

  return { parse, decode, describe, looksLikeDer, pemToDer, parseInput, oidName, OIDS, typeName, _base64Decode: base64Decode };
});
