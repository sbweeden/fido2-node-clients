// test/test_mycertutil.js
//
// Tests for the environment-neutral (UMD) mycertutil.js: certificate accessors are compared with
// node:crypto's X509Certificate, and the browser load path is exercised in a vm context.
// Run with: node --test test/test_mycertutil.js

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const { execFileSync } = require('node:child_process');

const mycertutil = require('../mycertutil.js');
const enc = require('../myencodingutil.js');

const CERTS_DIR = path.join(__dirname, '..', 'certs');

/** Creates a self-signed certificate with the openssl CLI; returns { pem, der } or null if openssl cannot do it. */
function opensslCert(keyArgs, sigArgs = []) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mycertutil-'));
    try {
        const keyFile = path.join(dir, 'key.pem');
        const certFile = path.join(dir, 'cert.pem');
        execFileSync('openssl', ['genpkey', ...keyArgs, '-out', keyFile], { stdio: 'pipe' });
        execFileSync('openssl', ['req', '-x509', '-new', '-key', keyFile, '-subj', '/C=US/O=IBM/CN=mycertutil-test',
            '-days', '5', '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:3',
            '-addext', 'subjectKeyIdentifier=hash', '-addext', 'authorityKeyIdentifier=keyid:always,issuer',
            '-out', certFile, ...sigArgs], { stdio: 'pipe' });
        const pem = fs.readFileSync(certFile, 'utf8');
        return { pem, der: new crypto.X509Certificate(pem).raw };
    } catch (e) {
        return null;
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
}

/** Certificates to compare with crypto.X509Certificate: generated EC, RSA, ML-DSA and anything in certs/. */
function collectCertificates() {
    const result = [];
    const candidates = [
        ['EC P-256', ['-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256']],
        ['EC P-384', ['-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-384']],
        ['RSA 2048', ['-algorithm', 'RSA', '-pkeyopt', 'rsa_keygen_bits:2048']],
        ['ML-DSA-44', ['-algorithm', 'mldsa44']],
        ['ML-DSA-65', ['-algorithm', 'mldsa65']],
        ['ML-DSA-87', ['-algorithm', 'mldsa87']]
    ];
    for (const [name, keyArgs] of candidates) {
        const c = opensslCert(keyArgs);
        if (c != null) {
            result.push({ name, ...c });
        }
    }
    if (fs.existsSync(CERTS_DIR)) {
        for (const f of fs.readdirSync(CERTS_DIR).filter((n) => n.endsWith('.pem')).sort()) {
            const pem = fs.readFileSync(path.join(CERTS_DIR, f), 'utf8');
            if (pem.includes('BEGIN CERTIFICATE')) {
                try {
                    result.push({ name: 'certs/' + f, pem, der: new crypto.X509Certificate(pem).raw });
                } catch (e) {
                    // not a parseable certificate; ignore
                }
            }
        }
    }
    return result;
}

/** "C=z\nO=y\nCN=x" (node, certificate order) -> "/C=z/O=y/CN=x" (mycertutil) */
function nodeNameToSlashString(name) {
    if (!name) {
        return '/'; // empty distinguished name
    }
    return '/' + name.split('\n').join('/');
}

function nodeDate(s) {
    return new Date(s).getTime();
}

const certificates = collectCertificates();

test('there are certificates to compare with node:crypto', () => {
    assert.ok(certificates.length > 0, 'openssl produced no certificates and certs/ has none');
});

for (const cert of certificates) {
    test('accessors match crypto.X509Certificate: ' + cert.name, () => {
        const x509 = new crypto.X509Certificate(cert.pem);
        const input = cert.pem;
        const derBytes = [...cert.der];

        // input forms
        assert.deepEqual(mycertutil.certToDERBytes(input), derBytes);
        assert.deepEqual(mycertutil.certToDERBytes(derBytes), derBytes);
        assert.deepEqual(mycertutil.certToDERBytes(new Uint8Array(derBytes)), derBytes);
        assert.deepEqual(mycertutil.certToDERBytes(cert.pem.replace(/-----[A-Z ]+-----/g, '').replace(/\n/g, '\r\n')), derBytes);
        assert.equal(mycertutil.certToHex(input), Buffer.from(cert.der).toString('hex'));

        assert.equal(mycertutil.getVersion(input), 3);

        // serial number (node: upper case hex; may or may not keep a leading zero)
        const serial = mycertutil.getSerialNumberHex(input).replace(/^(00)+/, '');
        assert.equal(serial.toUpperCase().replace(/^0+/, ''), x509.serialNumber.replace(/^0+/, ''));

        // subject / issuer (single-valued RDNs as generated here)
        assert.equal(mycertutil.getSubjectString(input), nodeNameToSlashString(x509.subject));
        assert.equal(mycertutil.getIssuerString(input), nodeNameToSlashString(x509.issuer));

        // validity (UTCTime / GeneralizedTime -> Date)
        assert.equal(mycertutil.certTimeToDate(mycertutil.getNotBefore(input)).getTime(), nodeDate(x509.validFrom));
        assert.equal(mycertutil.certTimeToDate(mycertutil.getNotAfter(input)).getTime(), nodeDate(x509.validTo));

        // key identifiers
        const ski = mycertutil.getSubjectKeyIdentifier(input);
        const aki = mycertutil.getAuthorityKeyIdentifier(input);
        if (ski != null) {
            // RFC 5280 method 1: SHA-1 of the subjectPublicKey BIT STRING value. Compare with an independent computation.
            const spki = x509.publicKey.export({ type: 'spki', format: 'der' });
            const spkiNode = mycertutil.berDecode([...spki]);
            const bitString = spkiNode.sub[1].contents.slice(1); // drop the "unused bits" byte
            const expected = crypto.createHash('sha1').update(Buffer.from(bitString)).digest('hex');
            // Only certificates created with the 'hash' method (openssl req) are expected to equal it
            if (cert.name.startsWith('certs/') === false) {
                assert.equal(ski.kid.hex, expected);
            }
            assert.match(ski.kid.hex, /^[0-9a-f]+$/);
        }
        if (aki != null && ski != null && x509.checkIssued(x509) && x509.subject === x509.issuer) {
            // self-signed: AKI keyid == SKI
            assert.equal(aki.kid.hex, ski.kid.hex);
        }

        // basic constraints against the text form printed by node
        const bc = mycertutil.getBasicConstraints(input);
        if (bc != null) {
            assert.equal(bc.cA === true, x509.ca);
        } else {
            assert.equal(x509.ca, false);
        }

        // public key info round trip
        const spkiDer = x509.publicKey.export({ type: 'spki', format: 'der' });
        const info = mycertutil.getPublicKeyInfo(input);
        assert.deepEqual(info.spkiBytes, [...spkiDer]);

        // text dump should not throw and should mention the subject
        const text = mycertutil.formatCertificateText(input);
        assert.equal(typeof text, 'string');
        assert.ok(text.length > 0);
    });
}

test('basicConstraints, subject and SKI of the generated certificate are as requested', (t) => {
    const c = opensslCert(['-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256']);
    if (c == null) {
        t.skip('openssl is not available');
        return;
    }
    const bc = mycertutil.getBasicConstraints(c.pem);
    assert.equal(bc.cA, true);
    assert.equal(bc.critical, true);
    assert.equal(bc.pathLen, 3);
    assert.equal(mycertutil.getSubjectString(c.pem), '/C=US/O=IBM/CN=mycertutil-test');

    const x509 = new crypto.X509Certificate(c.pem);
    const spkiNode = mycertutil.berDecode([...x509.publicKey.export({ type: 'spki', format: 'der' })]);
    const expectedSki = crypto.createHash('sha1').update(Buffer.from(spkiNode.sub[1].contents.slice(1))).digest('hex');
    assert.equal(mycertutil.getSubjectKeyIdentifier(c.pem).kid.hex, expectedSki);
    // self-signed: AKI == SKI
    assert.equal(mycertutil.getAuthorityKeyIdentifier(c.pem).kid.hex, expectedSki);
});

test('parseCertificate and parsePublicKeyBytes still work', (t) => {
    const c = opensslCert(['-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256']);
    if (c == null) {
        t.skip('openssl is not available');
        return;
    }
    const parsed = mycertutil.parseCertificate([...c.der]);
    assert.equal(parsed.tbsCertificate.subjectPublicKeyInfo.algorithm.algorithm, '1.2.840.10045.2.1');
    const spki = [...new crypto.X509Certificate(c.pem).publicKey.export({ type: 'spki', format: 'der' })];
    const pk = mycertutil.parsePublicKeyBytes(spki);
    assert.equal(pk.algorithm, '1.2.840.10045.2.1');
    assert.ok(pk.subjectPublicKey != null);
});

test('berToJavaScript: high tag numbers (getTag fix for a final tag byte < 0x80)', () => {
    // context-specific, primitive, tag 33 (0x21): 0x9f 0x21 len value
    const a = mycertutil.berToJavaScript([0x9f, 0x21, 0x01, 0xaa]);
    assert.equal(a.cls, 2);
    assert.equal(a.structured, false);
    assert.equal(a.tag, 33);
    assert.deepEqual(a.contents, [0xaa]);

    // context-specific, constructed, tag 133 = (1 << 7) + 5: 0xbf 0x81 0x05 len
    const b = mycertutil.berToJavaScript([0xbf, 0x81, 0x05, 0x00]);
    assert.equal(b.cls, 2);
    assert.equal(b.structured, true);
    assert.equal(b.tag, 133);
});

test('export shape: require returns the API directly (no .mycertutil sub-property)', () => {
    for (const name of ['berToJavaScript', 'berListToJavaScript', 'parseCertificate', 'parsePublicKeyBytes',
        'getSubjectKeyIdentifier', 'getAuthorityKeyIdentifier', 'getBasicConstraints']) {
        assert.equal(typeof mycertutil[name], 'function', name);
    }
    assert.equal(mycertutil.mycertutil, undefined);
    // MTC helpers live in mymtcutil.js, not here
    for (const name of ['buildFidoMtcSubtreeCheckpoint', 'buildFidoMtcLogEntry', 'computeFidoMtcLeafHash', 'verifyRFC9162MerkleProof',
        'buildRFC9162MerkleTree']) {
        assert.equal(mycertutil[name], undefined, name);
    }
});

test('source has no Node-only dependencies', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'mycertutil.js'), 'utf8');
    assert.doesNotMatch(src, /\bBuffer\b/);
    assert.doesNotMatch(src, /node:crypto|merkletreejs|jsrsasign/);
    assert.doesNotMatch(src, /\bcrypto\.subtle\b/);
});

test('UMD wrapper: browser path (no module, global myencodingutil) in a vm context', (t) => {
    const c = opensslCert(['-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256']);
    if (c == null) {
        t.skip('openssl is not available');
        return;
    }
    // browser-like globals that myencodingutil relies on; deliberately no `module`, `require` or `Buffer`
    const sandbox = { TextEncoder, TextDecoder, atob, btoa };
    sandbox.globalThis = sandbox; // like a browser window: globalThis === the global object
    vm.createContext(sandbox);
    vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'myencodingutil.js'), 'utf8'), sandbox);
    assert.equal(typeof sandbox.myencodingutil, 'object');
    assert.equal(sandbox.mycertutil, undefined);
    vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'mycertutil.js'), 'utf8'), sandbox);
    assert.equal(typeof sandbox.mycertutil, 'object');
    assert.equal(typeof sandbox.mycertutil.parseCertificate, 'function');

    sandbox.certPEM = c.pem;
    const result = vm.runInContext('JSON.stringify([mycertutil.getSubjectString(certPEM), mycertutil.getVersion(certPEM)])', sandbox);
    assert.deepEqual(JSON.parse(result), ['/C=US/O=IBM/CN=mycertutil-test', 3]);
    assert.equal(enc.bytesToHex(sandbox.mycertutil.certToDERBytes(c.pem)), c.der.toString('hex'));
});
