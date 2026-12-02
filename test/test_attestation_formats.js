//
// test/test_attestation_formats.js - Integration tests for FIDO2 attestation statement formats
//
// Tests generation and verification of:
//   - fido-u2f (ECDSA-SHA256 over 0x00 || rpIdHash || clientDataHash || credId || 04||x||y)
//   - packed (ECDSA-SHA256 over authData || clientDataHash with attestation certificate in x5c)
//   - packed-self (ECDSA-SHA256 over authData || clientDataHash signed by the credential private key)
//   - tpm (TPM 2.0 certInfo / pubArea structures and RSASSA-PKCS1-v1_5 signature)
//   - none (empty attestation statement)
//

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const cbor = require('cbor');

const fidoutils = require('../fidoutils.js');
const mykeyutil = require('../mykeyutil.js');
const enc = require('../myencodingutil.js');

// Ensure mykeyutil is initialized
test.before(async () => {
    await fidoutils.init();
});

// Helper to construct a standard CredentialCreationOptions request
function makeCCO(rpId = 'example.ibm.com', alg = -7) {
    return {
        publicKey: {
            rp: {
                name: 'Example RP',
                id: rpId
            },
            user: {
                id: [1, 2, 3, 4, 5, 6, 7, 8],
                name: 'testuser',
                displayName: 'Test User'
            },
            challenge: [10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25],
            pubKeyCredParams: [
                { type: 'public-key', alg: alg }
            ],
            timeout: 60000,
            attestation: 'direct'
        }
    };
}

// Generate self-contained test fixtures for U2F, Packed and TPM
function generateTestConfig() {
    // 1. EC P-256 key pair and self-signed certificate for U2F
    const u2fKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const u2fJwk = u2fKeys.privateKey.export({ format: 'jwk' });
    const u2fPrivHex = enc.bytesToHex(enc.b64uToBytes(u2fJwk.d));
    const u2fPubHex = '04' + enc.bytesToHex(enc.b64uToBytes(u2fJwk.x)) + enc.bytesToHex(enc.b64uToBytes(u2fJwk.y));
    const u2fCert = new crypto.X509Certificate(createSelfSignedCert(u2fKeys, 'U2F-Attestation'));

    // 2. EC P-256 key pair and self-signed certificate for Packed
    const packedKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const packedJwk = packedKeys.privateKey.export({ format: 'jwk' });
    const packedPrivHex = enc.bytesToHex(enc.b64uToBytes(packedJwk.d));
    const packedPubHex = '04' + enc.bytesToHex(enc.b64uToBytes(packedJwk.x)) + enc.bytesToHex(enc.b64uToBytes(packedJwk.y));
    const packedCert = new crypto.X509Certificate(createSelfSignedCert(packedKeys, 'Packed-Attestation'));

    // 3. RSA key pairs for TPM leaf and intermediate
    const tpmInterKeys = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const tpmInterCertDer = createSelfSignedCert(tpmInterKeys, 'TPM-Intermediate-CA', true);

    const tpmLeafKeys = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const tpmLeafCertDer = createIssuedCert(tpmLeafKeys.publicKey, tpmInterKeys.privateKey, 'TPM-Intermediate-CA', 'TPM-Leaf');

    return {
        origin: 'https://example.ibm.com:9443',
        encryptionPassphrase: 'test-passphrase',
        'fido-u2f': {
            privateKeyHex: '00' + u2fPrivHex, // test with leading '00' byte
            publicKeyHex: u2fPubHex,
            cert: enc.bytesToB64(u2fCert.raw),
            certObj: u2fCert
        },
        packed: {
            aaguid: '37c4c2cf41544c5791039c9bdcca5b2b',
            privateKeyHex: packedPrivHex,
            publicKeyHex: packedPubHex,
            cert: enc.bytesToB64(packedCert.raw),
            certObj: packedCert
        },
        'packed-self': {
            aaguid: '1811ec8b8a91459299f217f35d53242e'
        },
        tpm: {
            aaguid: '00112233445566778899aabbccddeeff',
            privateKeyPEM: tpmLeafKeys.privateKey.export({ type: 'pkcs8', format: 'pem' }),
            publicKeyPEM: tpmLeafKeys.publicKey.export({ type: 'spki', format: 'pem' }),
            cert: enc.bytesToB64(tpmLeafCertDer),
            tpmIntercert: enc.bytesToB64(tpmInterCertDer),
            leafCertObj: new crypto.X509Certificate(tpmLeafCertDer),
            interCertObj: new crypto.X509Certificate(tpmInterCertDer)
        }
    };
}

// Minimal ASN.1 DER helpers to generate X.509 cert DER in pure JS
function derLength(len) {
    if (len < 0x80) {
        return Buffer.from([len]);
    }
    const bytes = [];
    while (len > 0) {
        bytes.unshift(len & 0xff);
        len = Math.floor(len / 256);
    }
    return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function tlv(tag, ...contents) {
    const content = Buffer.concat(contents);
    return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

function derSequence(...contents) { return tlv(0x30, ...contents); }
function derSet(...contents) { return tlv(0x31, ...contents); }
function derBoolean(v) { return tlv(0x01, Buffer.from([v ? 0xff : 0x00])); }
function derOctetString(buf) { return tlv(0x04, buf); }
function derBitString(buf, unusedBits = 0) { return tlv(0x03, Buffer.from([unusedBits]), buf); }

function derInteger(buf) {
    let i = 0;
    while (i < buf.length - 1 && buf[i] === 0) { i++; }
    buf = buf.subarray(i);
    return tlv(0x02, (buf[0] & 0x80) ? Buffer.concat([Buffer.from([0]), buf]) : buf);
}

function derOID(oid) {
    const parts = oid.split('.').map((p) => parseInt(p, 10));
    const bytes = [parts[0] * 40 + parts[1]];
    for (const p of parts.slice(2)) {
        const encBytes = [p & 0x7f];
        for (let v = Math.floor(p / 128); v > 0; v = Math.floor(v / 128)) {
            encBytes.unshift((v & 0x7f) | 0x80);
        }
        bytes.push(...encBytes);
    }
    return tlv(0x06, Buffer.from(bytes));
}

function derTime(d) {
    const p = (n) => String(n).padStart(2, '0');
    const rest = p(d.getUTCMonth() + 1) + p(d.getUTCDate()) + p(d.getUTCHours()) + p(d.getUTCMinutes()) + p(d.getUTCSeconds()) + 'Z';
    const year = d.getUTCFullYear();
    return (year < 2050)
        ? tlv(0x17, Buffer.from(p(year % 100) + rest, 'ascii'))
        : tlv(0x18, Buffer.from(String(year) + rest, 'ascii'));
}

function derCNName(cn) {
    return derSequence(
        derSet(
            derSequence(
                derOID('2.5.4.3'), // commonName
                tlv(0x0c, Buffer.from(cn, 'utf8')) // UTF8String
            )
        )
    );
}

function createSelfSignedCert(keyPair, cn, isCA = false) {
    return createIssuedCert(keyPair.publicKey, keyPair.privateKey, cn, cn, isCA);
}

function createIssuedCert(subjectPubKey, issuerPrivKey, issuerCN, subjectCN, isCA = false) {
    const spki = subjectPubKey.export({ type: 'spki', format: 'der' });
    const serial = crypto.randomBytes(16);
    serial[0] &= 0x7f;

    const notBefore = new Date();
    const notAfter = new Date();
    notAfter.setFullYear(notAfter.getFullYear() + 10);

    const isEC = issuerPrivKey.asymmetricKeyType === 'ec';
    const sigAlg = isEC
        ? derSequence(derOID('1.2.840.10045.4.3.2')) // ecdsa-with-SHA256
        : derSequence(derOID('1.2.840.113549.1.1.11'), tlv(0x05, Buffer.alloc(0))); // sha256WithRSAEncryption with NULL param

    let extList = [];
    if (isCA) {
        extList.push(derSequence(
            derOID('2.5.29.19'), // basicConstraints
            derBoolean(true),    // critical
            derOctetString(derSequence(derBoolean(true))) // cA: true
        ));
    }

    let extensions = extList.length > 0 ? tlv(0xa3, derSequence(...extList)) : Buffer.alloc(0);

    const tbsCertificate = derSequence(
        tlv(0xa0, derInteger(Buffer.from([2]))), // version v3
        derInteger(serial),
        sigAlg,
        derCNName(issuerCN),
        derSequence(derTime(notBefore), derTime(notAfter)),
        derCNName(subjectCN),
        spki,
        extensions
    );

    const signature = crypto.sign('sha256', tbsCertificate, issuerPrivKey);
    return derSequence(tbsCertificate, sigAlg, derBitString(signature));
}

// Convert a COSE key map (from CBOR decode) to an EC public CryptoKey/KeyObject
function coseKeyToPublicKeyObject(cose) {
    const x = cose.get ? cose.get(-2) : cose['-2'];
    const y = cose.get ? cose.get(-3) : cose['-3'];
    const jwk = {
        kty: 'EC',
        crv: 'P-256',
        x: enc.bytesToB64u(x),
        y: enc.bytesToB64u(y)
    };
    return crypto.createPublicKey({ key: jwk, format: 'jwk' });
}

// Helper to decode attestationObject
function decodeAttestation(spkc) {
    const rawAttObj = Buffer.from(enc.b64uToBytes(spkc.response.attestationObject));
    const decoded = cbor.decodeFirstSync(rawAttObj);
    const authData = Buffer.from(decoded.authData);
    const unpacked = fidoutils.unpackAuthData(Array.from(authData));
    const clientDataJSON = Buffer.from(enc.b64uToBytes(spkc.response.clientDataJSON));
    const clientDataHash = crypto.createHash('sha256').update(clientDataJSON).digest();

    return {
        fmt: decoded.fmt,
        attStmt: decoded.attStmt,
        authData: authData,
        unpacked: unpacked,
        clientDataJSON: clientDataJSON,
        clientDataHash: clientDataHash
    };
}

test('attestation format: none produces empty attStmt', async () => {
    const cfg = generateTestConfig();
    fidoutils.setFidoUtilsConfig(cfg);

    const cco = makeCCO();
    const cred = await fidoutils.processCredentialCreationOptions(cco, 'none');
    const att = decodeAttestation(cred.spkc);

    assert.equal(att.fmt, 'none');
    assert.deepEqual(att.attStmt, {});
    assert.equal(att.unpacked.status, true);
    assert.equal(att.unpacked.attestedCredData.aaguid.every(b => b === 0), true);
});

test('attestation format: fido-u2f generates valid signature and x5c', async () => {
    const cfg = generateTestConfig();
    fidoutils.setFidoUtilsConfig(cfg);

    const cco = makeCCO('example.ibm.com', -7);
    const cred = await fidoutils.processCredentialCreationOptions(cco, 'fido-u2f');
    const att = decodeAttestation(cred.spkc);

    assert.equal(att.fmt, 'fido-u2f');
    assert.ok(att.attStmt.sig, 'signature must be present');
    assert.ok(att.attStmt.x5c && att.attStmt.x5c.length === 1, 'x5c must contain 1 cert');

    // Verify x5c certificate matches configured cert
    const certDer = Buffer.from(att.attStmt.x5c[0]);
    assert.deepEqual(certDer, Buffer.from(cfg['fido-u2f'].certObj.raw));

    // Extract credential public key (04 || x || y, 65 bytes)
    const cose = att.unpacked.attestedCredData.credentialPublicKey;
    const x = Buffer.from(cose.get ? cose.get(-2) : cose['-2']);
    const y = Buffer.from(cose.get ? cose.get(-3) : cose['-3']);
    assert.equal(x.length, 32);
    assert.equal(y.length, 32);
    const pubKeyBytes = Buffer.concat([Buffer.from([0x04]), x, y]);

    // Build sigBase = 0x00 || rpIdHash (32) || clientDataHash (32) || credIdBytes || pubKeyBytes (65)
    const rpIdHash = att.authData.subarray(0, 32);
    const credIdBytes = Buffer.from(att.unpacked.attestedCredData.credentialId);
    const sigBase = Buffer.concat([
        Buffer.from([0x00]),
        rpIdHash,
        att.clientDataHash,
        credIdBytes,
        pubKeyBytes
    ]);

    // Verify ECDSA signature against attestation cert
    const x509 = new crypto.X509Certificate(certDer);
    const sigBytes = Buffer.from(att.attStmt.sig);
    const valid = crypto.verify('sha256', sigBase, x509.publicKey, sigBytes);
    assert.equal(valid, true, 'U2F signature must verify against attestation cert');
});

test('attestation format: packed (with cert) generates valid signature and x5c', async () => {
    const cfg = generateTestConfig();
    fidoutils.setFidoUtilsConfig(cfg);

    const cco = makeCCO('example.ibm.com', -7);
    const cred = await fidoutils.processCredentialCreationOptions(cco, 'packed');
    const att = decodeAttestation(cred.spkc);

    assert.equal(att.fmt, 'packed');
    assert.equal(att.attStmt.alg, -7);
    assert.ok(att.attStmt.sig, 'signature must be present');
    assert.ok(att.attStmt.x5c && att.attStmt.x5c.length === 1, 'x5c must contain 1 cert');

    const certDer = Buffer.from(att.attStmt.x5c[0]);
    assert.deepEqual(certDer, Buffer.from(cfg.packed.certObj.raw));

    // sigBase = authData || clientDataHash
    const sigBase = Buffer.concat([att.authData, att.clientDataHash]);

    // Verify ECDSA signature against attestation cert
    const x509 = new crypto.X509Certificate(certDer);
    const sigBytes = Buffer.from(att.attStmt.sig);
    const valid = crypto.verify('sha256', sigBase, x509.publicKey, sigBytes);
    assert.equal(valid, true, 'Packed signature must verify against attestation cert');
});

test('attestation format: packed-self (self-attestation) signs with credential private key', async () => {
    const cfg = generateTestConfig();
    fidoutils.setFidoUtilsConfig(cfg);

    const cco = makeCCO('example.ibm.com', -7);
    const cred = await fidoutils.processCredentialCreationOptions(cco, 'packed-self');
    const att = decodeAttestation(cred.spkc);

    assert.equal(att.fmt, 'packed');
    assert.equal(att.attStmt.alg, -7);
    assert.ok(att.attStmt.sig, 'signature must be present');
    assert.equal(att.attStmt.x5c, undefined, 'packed-self must not have x5c');

    // sigBase = authData || clientDataHash
    const sigBase = Buffer.concat([att.authData, att.clientDataHash]);

    // Verify signature using credential public key from authData
    const credPub = coseKeyToPublicKeyObject(att.unpacked.attestedCredData.credentialPublicKey);
    const sigBytes = Buffer.from(att.attStmt.sig);
    const valid = crypto.verify('sha256', sigBase, credPub, sigBytes);
    assert.equal(valid, true, 'Packed-self signature must verify against credential public key');
});

test('attestation format: packed-self with RS256 (-257) signs with RSA credential private key', async () => {
    const cfg = generateTestConfig();
    fidoutils.setFidoUtilsConfig(cfg);

    const cco = makeCCO('example.ibm.com', -257);
    const cred = await fidoutils.processCredentialCreationOptions(cco, 'packed-self');
    const att = decodeAttestation(cred.spkc);

    assert.equal(att.fmt, 'packed');
    assert.equal(att.attStmt.alg, -257);
    assert.ok(att.attStmt.sig, 'signature must be present');
    assert.equal(att.attStmt.x5c, undefined, 'packed-self must not have x5c');

    const sigBase = Buffer.concat([att.authData, att.clientDataHash]);

    // Extract RSA public key from COSE
    const cose = att.unpacked.attestedCredData.credentialPublicKey;
    const n = cose.get ? cose.get(-1) : cose['-1'];
    const e = cose.get ? cose.get(-2) : cose['-2'];
    const jwk = {
        kty: 'RSA',
        n: enc.bytesToB64u(n),
        e: enc.bytesToB64u(e)
    };
    const credPub = crypto.createPublicKey({ key: jwk, format: 'jwk' });
    const sigBytes = Buffer.from(att.attStmt.sig);
    const valid = crypto.verify(
        'sha256',
        sigBase,
        { key: credPub, padding: crypto.constants.RSA_PKCS1_PADDING },
        sigBytes
    );
    assert.equal(valid, true, 'Packed-self RS256 signature must verify against credential public key');
});

test('attestation format: tpm generates valid pubArea, certInfo, x5c and signature', async () => {
    const cfg = generateTestConfig();
    fidoutils.setFidoUtilsConfig(cfg);

    const cco = makeCCO('example.ibm.com', -7);
    const cred = await fidoutils.processCredentialCreationOptions(cco, 'tpm');
    const att = decodeAttestation(cred.spkc);

    assert.equal(att.fmt, 'tpm');
    assert.equal(att.attStmt.ver, '2.0');
    assert.equal(att.attStmt.alg, -257);
    assert.ok(att.attStmt.sig, 'signature must be present');
    assert.ok(att.attStmt.x5c && att.attStmt.x5c.length === 2, 'x5c must contain leaf and intermediate certs');

    // Verify x5c certificates
    const leafDer = Buffer.from(att.attStmt.x5c[0]);
    const interDer = Buffer.from(att.attStmt.x5c[1]);
    assert.deepEqual(leafDer, Buffer.from(cfg.tpm.leafCertObj.raw));
    assert.deepEqual(interDer, Buffer.from(cfg.tpm.interCertObj.raw));

    const pubArea = Buffer.from(att.attStmt.pubArea);
    const certInfo = Buffer.from(att.attStmt.certInfo);

    // 1. Verify signature on certInfo using leaf certificate public key (RSASSA-PKCS1-v1_5 SHA-256)
    const valid = crypto.verify(
        'sha256',
        certInfo,
        { key: cfg.tpm.leafCertObj.publicKey, padding: crypto.constants.RSA_PKCS1_PADDING },
        Buffer.from(att.attStmt.sig)
    );
    assert.equal(valid, true, 'TPM signature over certInfo must verify');

    // 2. Parse and verify pubArea structure
    let paIdx = 0;
    const paType = pubArea.readUInt16BE(paIdx); paIdx += 2;
    assert.equal(paType, 0x0023, 'pubArea type must be TPM_ALG_ECC (0x0023)');

    const paNameAlg = pubArea.readUInt16BE(paIdx); paIdx += 2;
    assert.equal(paNameAlg, 0x000B, 'pubArea nameAlg must be TPM_ALG_SHA256 (0x000B)');

    const paObjAttr = pubArea.readUInt32BE(paIdx); paIdx += 4;
    assert.equal(paObjAttr, 0x60472);

    const paAuthPolicyLen = pubArea.readUInt16BE(paIdx); paIdx += 2 + paAuthPolicyLen;
    assert.equal(paAuthPolicyLen, 0);

    // Parameters: symmetric, scheme, curveID, kdf (4 x 2 bytes)
    paIdx += 8;

    // Unique: x and y coordinates
    const xLen = pubArea.readUInt16BE(paIdx); paIdx += 2;
    const xBytes = pubArea.subarray(paIdx, paIdx + xLen); paIdx += xLen;
    const yLen = pubArea.readUInt16BE(paIdx); paIdx += 2;
    const yBytes = pubArea.subarray(paIdx, paIdx + yLen); paIdx += yLen;

    const cose = att.unpacked.attestedCredData.credentialPublicKey;
    const credX = Buffer.from(cose.get ? cose.get(-2) : cose['-2']);
    const credY = Buffer.from(cose.get ? cose.get(-3) : cose['-3']);
    assert.deepEqual(xBytes, credX, 'pubArea x coordinate must match credential public key');
    assert.deepEqual(yBytes, credY, 'pubArea y coordinate must match credential public key');

    // 3. Parse and verify certInfo structure
    let ciIdx = 0;
    const magic = certInfo.readUInt32BE(ciIdx); ciIdx += 4;
    assert.equal(magic, 0xff544347, 'certInfo magic must be TPM_GENERATED (0xff544347)');

    const ciType = certInfo.readUInt16BE(ciIdx); ciIdx += 2;
    assert.equal(ciType, 0x8017, 'certInfo type must be TPM_ST_ATTEST_CERTIFY (0x8017)');

    const qualifiedSignerLen = certInfo.readUInt16BE(ciIdx); ciIdx += 2 + qualifiedSignerLen;
    assert.equal(qualifiedSignerLen, 0);

    const extraDataLen = certInfo.readUInt16BE(ciIdx); ciIdx += 2;
    const extraData = certInfo.subarray(ciIdx, ciIdx + extraDataLen); ciIdx += extraDataLen;

    const expectedExtraData = crypto.createHash('sha256')
        .update(Buffer.concat([att.authData, att.clientDataHash]))
        .digest();
    assert.deepEqual(extraData, expectedExtraData, 'certInfo extraData must equal sha256(authData || clientDataHash)');

    // clockInfo (17 bytes: 8 clock, 4 resetCount, 4 restartCount, 1 safe)
    ciIdx += 17;
    // firmwareVersion (8 bytes)
    ciIdx += 8;

    // attested: TPMS_CERTIFY_INFO -> TPM2B_NAME name
    const nameLen = certInfo.readUInt16BE(ciIdx); ciIdx += 2;
    const nameDigestAlg = certInfo.readUInt16BE(ciIdx);
    const nameDigest = certInfo.subarray(ciIdx + 2, ciIdx + nameLen); ciIdx += nameLen;

    assert.equal(nameDigestAlg, 0x000B, 'name digest algorithm must be TPM_ALG_SHA256 (0x000B)');
    const expectedPubAreaDigest = crypto.createHash('sha256').update(pubArea).digest();
    assert.deepEqual(nameDigest, expectedPubAreaDigest, 'name digest must match sha256(pubArea)');
});

test('fidoutils source code does not contain jsrsasign', () => {
    const fs = require('node:fs');
    const path = require('node:path');
    const fidoutilsSrc = fs.readFileSync(path.join(__dirname, '../fidoutils.js'), 'utf8');
    assert.equal(fidoutilsSrc.includes('jsrsasign'), false, 'fidoutils.js must have no references to jsrsasign');
});
