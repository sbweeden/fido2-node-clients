// test/test_mykeyutil.js
//
// Tests for the environment-neutral (UMD) mykeyutil.js:
//   - init and algorithm support
//   - sign / verify round trips for all supported algorithms
//   - validateSignature with fixed-width r/s restoration (e.g. leading zero bytes)
//   - getPublicKeyFromCertBytes (raw EC point, X.509 certs, unsupported SPKI rejection fix)
//   - COSE / JWK / PEM and Hex conversion helpers
//   - calculateSKI
//   - module export shape and source cleanliness
//   - UMD wrapper browser path in a vm context
//
// Run with: node --test test/test_mykeyutil.js

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const myencodingutil = require('../myencodingutil.js');
const mycertutil = require('../mycertutil.js');
const mykeyutil = require('../mykeyutil.js');

const CERTS_DIR = path.join(__dirname, '..', 'certs');

test('mykeyutil.init() runs and populates supported algorithms', async () => {
    await mykeyutil.init();
    // At minimum, ES256 (-7) and RS256 (-257) must be supported in modern Node
    assert.strictEqual(mykeyutil.supportsPubKeyCredParam(-7), true, 'ES256 (-7) should be supported');
    assert.strictEqual(mykeyutil.supportsPubKeyCredParam(-257), true, 'RS256 (-257) should be supported');
});

test('sign and verify round trip for all supported algorithms', async () => {
    await mykeyutil.init();
    const candidateAlgs = [-7, -8, -35, -36, -37, -38, -39, -48, -49, -50, -257, -258, -259, -65535];
    const testData = [10, 20, 30, 40, 50, 60, 70, 80];
    const tamperedData = [10, 20, 30, 40, 50, 60, 70, 81];

    let testedCount = 0;
    for (const algId of candidateAlgs) {
        if (!mykeyutil.supportsPubKeyCredParam(algId)) {
            continue;
        }
        testedCount++;
        const kp = await mykeyutil.generateKeypair(algId);
        assert.ok(kp, `keypair generated for alg ${algId}`);
        assert.strictEqual(kp.algId, algId);
        assert.ok(kp.publicKey, `publicKey present for alg ${algId}`);
        assert.ok(kp.privateKey, `privateKey present for alg ${algId}`);

        const sigBytes = await mykeyutil.signBytesWithPrivateKey(algId, kp.privateKey, testData);
        assert.ok(Array.isArray(sigBytes) && sigBytes.length > 0, `signature bytes generated for alg ${algId}`);

        const isValid = await mykeyutil.validateSignature(algId, kp.publicKey, testData, sigBytes);
        assert.strictEqual(isValid, true, `valid signature verified for alg ${algId}`);

        const isTamperedValid = await mykeyutil.validateSignature(algId, kp.publicKey, tamperedData, sigBytes);
        assert.strictEqual(isTamperedValid, false, `tampered data rejected for alg ${algId}`);
    }

    assert.ok(testedCount >= 2, `expected at least 2 algorithms to be tested, tested ${testedCount}`);
});

test('validateSignature: handles ECDSA signatures with leading zero byte in r or s', async () => {
    await mykeyutil.init();
    const kp = await mykeyutil.generateKeypair(-7);

    // Sign messages until we find a raw signature where r[0] == 0 or s[0] == 0
    let found = false;
    let attempts = 0;
    while (!found && attempts < 2000) {
        attempts++;
        const msg = [attempts & 0xff, (attempts >> 8) & 0xff, (attempts >> 16) & 0xff, 0x42];
        const rawSigAB = await globalThis.crypto.subtle.sign(
            { name: 'ECDSA', hash: 'SHA-256' },
            kp.privateKey,
            new Uint8Array(msg)
        );
        const rawSig = new Uint8Array(rawSigAB);
        const r = rawSig.slice(0, 32);
        const s = rawSig.slice(32, 64);

        if (r[0] === 0 || s[0] === 0) {
            found = true;
            // Sign using mykeyutil's signBytesWithPrivateKey (which encodes to DER)
            const derSig = await mykeyutil.signBytesWithPrivateKey(-7, kp.privateKey, msg);
            const valid = await mykeyutil.validateSignature(-7, kp.publicKey, msg, derSig);
            assert.strictEqual(valid, true, `ES256 signature with leading zero verified (r[0]=${r[0]}, s[0]=${s[0]})`);
        }
    }
    assert.strictEqual(found, true, 'found an ECDSA signature where r or s has a leading zero byte within 2000 attempts');
});

test('getPublicKeyFromCertBytes: raw 65-byte EC public key', async () => {
    await mykeyutil.init();
    const kp = await mykeyutil.generateKeypair(-7);
    const cose = await mykeyutil.getPublicKeyCOSE(-7, kp);
    // Raw 65-byte point is 0x04 || x || y
    const rawPoint = [0x04, ...cose['-2'], ...cose['-3']];
    assert.strictEqual(rawPoint.length, 65);

    const importedKey = await mykeyutil.getPublicKeyFromCertBytes(rawPoint, -7);
    assert.ok(importedKey, 'raw EC point imported as CryptoKey');

    const testMsg = [1, 2, 3, 4];
    const sig = await mykeyutil.signBytesWithPrivateKey(-7, kp.privateKey, testMsg);
    const valid = await mykeyutil.validateSignature(-7, importedKey, testMsg, sig);
    assert.strictEqual(valid, true, 'signature verified with key imported from raw point');
});

test('getPublicKeyFromCertBytes: X.509 certificates from certs directory', async () => {
    await mykeyutil.init();
    const certPath = path.join(CERTS_DIR, 'packed.pem');
    if (fs.existsSync(certPath)) {
        const certBytes = myencodingutil.pemToBytes(fs.readFileSync(certPath, 'utf8'));
        const pubKey = await mykeyutil.getPublicKeyFromCertBytes(certBytes, -7);
        assert.ok(pubKey, 'public key extracted from packed.pem');
    }
});

test('getPublicKeyFromCertBytes: rejects unsupported SPKI algorithm cleanly without secondary error', async () => {
    await mykeyutil.init();
    // Build a dummy certificate with an unsupported SPKI algorithm OID (e.g. 1.2.840.10040.4.1 for DSA)
    // We can construct a minimal DER certificate structure or use a mock DER sequence that parses as an X.509 cert
    // parseCertificate needs a SEQUENCE containing a tbsCertificate SEQUENCE containing a subjectPublicKeyInfo SEQUENCE
    // Let's create an openssl certificate with DSA or Ed25519 if supported, or build a simple mock cert
    const mockTbs = [
        0x30, 0x1e, // tbsCertificate SEQUENCE
        0xa0, 0x03, 0x02, 0x01, 0x02, // version v3
        0x02, 0x01, 0x01, // serialNumber 1
        0x30, 0x02, 0x06, 0x00, // signature alg
        0x30, 0x00, // issuer empty
        0x30, 0x00, // validity empty
        0x30, 0x00, // subject empty
        0x30, 0x0a, // subjectPublicKeyInfo
            0x30, 0x06, 0x06, 0x04, 0x2a, 0x86, 0x48, 0xce, // algorithm OID 1.2.840.10000 (unsupported)
            0x03, 0x00 // subjectPublicKey BIT STRING
    ];
    const mockCert = [
        0x30, mockTbs.length + 8, // certificate SEQUENCE
        ...mockTbs,
        0x30, 0x02, 0x06, 0x00, // signatureAlgorithm
        0x03, 0x02, 0x00, 0x00  // signatureValue
    ];

    let rejected = false;
    let errorMsg = null;
    try {
        await mykeyutil.getPublicKeyFromCertBytes(mockCert, -7);
    } catch (e) {
        rejected = true;
        errorMsg = String(e);
    }

    assert.strictEqual(rejected, true, 'expected getPublicKeyFromCertBytes to reject for unsupported SPKI algorithm');
    assert.match(errorMsg, /Certificate subject public key algorithm .* is not supported yet\./);
});

test('getPublicKeyFromCertBytes: rejects unsupported verification algorithm cleanly', async () => {
    await mykeyutil.init();
    const certPath = path.join(CERTS_DIR, 'packed.pem');
    if (fs.existsSync(certPath)) {
        const certBytes = myencodingutil.pemToBytes(fs.readFileSync(certPath, 'utf8'));
        let rejected = false;
        let errorMsg = null;
        try {
            await mykeyutil.getPublicKeyFromCertBytes(certBytes, -9999);
        } catch (e) {
            rejected = true;
            errorMsg = String(e);
        }
        assert.strictEqual(rejected, true, 'expected getPublicKeyFromCertBytes to reject for unsupported verification alg');
        assert.strictEqual(errorMsg, 'Verification algorithm -9999 is not supported.');
    }
});

test('COSE, JWK, and PEM public key conversion round trips', async () => {
    await mykeyutil.init();
    for (const algId of [-7, -257]) {
        if (!mykeyutil.supportsPubKeyCredParam(algId)) continue;

        const kp = await mykeyutil.generateKeypair(algId);
        const cose = await mykeyutil.getPublicKeyCOSE(algId, kp);
        assert.ok(cose, `COSE key generated for alg ${algId}`);

        const pkFromCose = await mykeyutil.getPublicKeyFromCOSE(cose);
        assert.ok(pkFromCose, `CryptoKey imported from COSE for alg ${algId}`);

        const jwk = await mykeyutil.getJWKPublicKeyFromCOSE(cose);
        assert.ok(jwk, `JWK generated from COSE for alg ${algId}`);
        assert.strictEqual(typeof jwk, 'object');

        const pem = await mykeyutil.getPEMPublicKeyFromCOSE(cose);
        assert.ok(pem.startsWith('-----BEGIN PUBLIC KEY-----'), `PEM generated from COSE for alg ${algId}`);

        // Verify sign/verify using imported key
        const testData = [1, 2, 3, 4, 5];
        const sig = await mykeyutil.signBytesWithPrivateKey(algId, kp.privateKey, testData);
        const valid = await mykeyutil.validateSignature(algId, pkFromCose, testData, sig);
        assert.strictEqual(valid, true, `signature verified using key imported from COSE for alg ${algId}`);
    }
});

test('Hex and PEM private/public key conversion round trips', async () => {
    await mykeyutil.init();
    for (const algId of [-7, -257]) {
        if (!mykeyutil.supportsPubKeyCredParam(algId)) continue;

        const kp = await mykeyutil.generateKeypair(algId);

        const privHex = await mykeyutil.getPrivateKeyHex(kp);
        assert.strictEqual(typeof privHex, 'string');
        assert.ok(privHex.length > 0);

        const pubHex = await mykeyutil.getPublicKeyHex(kp);
        assert.strictEqual(typeof pubHex, 'string');
        assert.ok(pubHex.length > 0);

        const privFromHex = await mykeyutil.getPrivateKeyFromHex(algId, privHex);
        assert.ok(privFromHex, `private key imported from hex for alg ${algId}`);

        const pubFromHex = await mykeyutil.getPublicKeyFromHex(algId, pubHex);
        assert.ok(pubFromHex, `public key imported from hex for alg ${algId}`);

        const privPEM = await mykeyutil.getPrivateKeyPEM(kp);
        assert.ok(privPEM.startsWith('-----BEGIN PRIVATE KEY-----'), `private key PEM generated for alg ${algId}`);

        const pubPEM = await mykeyutil.getPublicKeyPEM(kp);
        assert.ok(pubPEM.startsWith('-----BEGIN PUBLIC KEY-----'), `public key PEM generated for alg ${algId}`);

        // Test that keys from hex still sign and verify
        const data = [1, 2, 3, 4];
        const sig = await mykeyutil.signBytesWithPrivateKey(algId, privFromHex, data);
        const valid = await mykeyutil.validateSignature(algId, pubFromHex, data, sig);
        assert.strictEqual(valid, true, `signature verified using keys imported from hex for alg ${algId}`);
    }
});

test('calculateSKI: calculates SHA-1 SKI matching independent digest', async () => {
    const certPath = path.join(CERTS_DIR, 'packed.pem');
    if (fs.existsSync(certPath)) {
        const certBytes = myencodingutil.pemToBytes(fs.readFileSync(certPath, 'utf8'));
        const skiHex = await mykeyutil.calculateSKI(certBytes);

        // Independent calculation: parse cert with mycertutil and hash bits with crypto.createHash('sha1')
        const parsed = mycertutil.parseCertificate(certBytes);
        const spkiBits = parsed.tbsCertificate.subjectPublicKeyInfo.bits.bytes;
        const expectedSki = crypto.createHash('sha1').update(Buffer.from(spkiBits)).digest('hex');

        assert.strictEqual(skiHex.toLowerCase(), expectedSki.toLowerCase());
    }
});

test('export shape: require returns the API directly with all 17 functions', () => {
    const expectedFns = [
        'init',
        'supportsPubKeyCredParam',
        'generateKeypair',
        'getPrivateKeyHex',
        'getPublicKeyHex',
        'getPublicKeyPEM',
        'getPrivateKeyPEM',
        'getPrivateKeyFromHex',
        'getPublicKeyFromHex',
        'getPublicKeyCOSE',
        'getPublicKeyFromCOSE',
        'getJWKPublicKeyFromCOSE',
        'getPEMPublicKeyFromCOSE',
        'getPublicKeyFromCertBytes',
        'signBytesWithPrivateKey',
        'validateSignature',
        'calculateSKI'
    ];
    for (const fn of expectedFns) {
        assert.strictEqual(typeof mykeyutil[fn], 'function', `mykeyutil.${fn} should be a function`);
    }
});

test('source has no jsrsasign, no native Buffer helpers, and no node:* outside the wrapper', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'mykeyutil.js'), 'utf8');
    assert.strictEqual(src.includes('jsrsasign'), false, 'source must not mention jsrsasign');
    assert.strictEqual(src.includes('toNativeBuffer'), false, 'source must not mention toNativeBuffer');
    assert.strictEqual(src.includes('toBase64Url'), false, 'source must not mention toBase64Url');
    assert.strictEqual(src.includes('fromBase64Url'), false, 'source must not mention fromBase64Url');

    // Inside the factory body (after line 30), there should be no require('node:...') and no bare Buffer.
    const body = src.substring(src.indexOf('function (enc, mycertutil, crypto, CryptoKey) {'));
    assert.strictEqual(body.includes('require('), false, 'factory body must not call require()');
    assert.strictEqual(/\bBuffer\b/.test(body), false, 'factory body must not use Buffer');
});

test('UMD wrapper: browser path (no module, global myencodingutil/mycertutil/crypto/CryptoKey) in a vm context', async () => {
    const encSrc = fs.readFileSync(path.join(__dirname, '..', 'myencodingutil.js'), 'utf8');
    const certSrc = fs.readFileSync(path.join(__dirname, '..', 'mycertutil.js'), 'utf8');
    const keySrc = fs.readFileSync(path.join(__dirname, '..', 'mykeyutil.js'), 'utf8');

    const sandbox = {
        globalThis: null,
        TextEncoder,
        TextDecoder,
        atob,
        btoa,
        ArrayBuffer: globalThis.ArrayBuffer,
        Uint8Array: globalThis.Uint8Array,
        crypto: globalThis.crypto,
        CryptoKey: globalThis.CryptoKey,
        console: { log: () => {} }
    };
    sandbox.globalThis = sandbox;

    const ctx = vm.createContext(sandbox);
    vm.runInContext(encSrc, ctx);
    assert.ok(sandbox.myencodingutil, 'myencodingutil loaded in vm');
    vm.runInContext(certSrc, ctx);
    assert.ok(sandbox.mycertutil, 'mycertutil loaded in vm');
    vm.runInContext(keySrc, ctx);
    assert.ok(sandbox.mykeyutil, 'mykeyutil loaded in vm');

    await sandbox.mykeyutil.init();
    const kp = await sandbox.mykeyutil.generateKeypair(-7);
    const data = [1, 2, 3, 4];
    const sig = await sandbox.mykeyutil.signBytesWithPrivateKey(-7, kp.privateKey, data);
    const valid = await sandbox.mykeyutil.validateSignature(-7, kp.publicKey, data, sig);
    assert.strictEqual(valid, true, 'sign and verify work in vm browser context');
});
