//
// test/test_generate_certs.js - runs certs/generate_attestation_certs.js in a scratch directory and checks the
// certificates, metadata and FIDO2_CLIENT_CONFIG it produces, then uses that config to build U2F, packed and TPM
// attestations with fidoutils.js and verifies them independently with node:crypto.
//

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const fidoutils = require('../fidoutils.js');
const mycertutil = require('../mycertutil.js');
const myasn1util = require('../myasn1util.js');
const enc = require('../myencodingutil.js');

const GENERATOR = path.join(__dirname, '..', 'certs', 'generate_attestation_certs.js');
const ICON = path.join(__dirname, '..', 'certs', 'icon.txt');

let dir;
let config;
let output;

function runGenerator() {
    const stdout = execFileSync(process.execPath, [GENERATOR], { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    const line = stdout.split('\n').find((l) => l.startsWith('FIDO2_CLIENT_CONFIG='));
    assert.ok(line, 'generator must print FIDO2_CLIENT_CONFIG=');
    return { stdout, config: JSON.parse(line.substring('FIDO2_CLIENT_CONFIG='.length)) };
}

function readPEM(name) {
    return new crypto.X509Certificate(fs.readFileSync(path.join(dir, name)));
}

test.before(async () => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gencerts-'));
    fs.copyFileSync(ICON, path.join(dir, 'icon.txt'));
    output = runGenerator();
    config = output.config;
    await fidoutils.init();
});

test.after(() => {
    fs.rmSync(dir, { recursive: true, force: true });
});

function makeCCO(alg = -7) {
    return {
        publicKey: {
            rp: { name: 'Example RP', id: 'example.ibm.com' },
            user: { id: [1, 2, 3, 4, 5, 6, 7, 8], name: 'testuser', displayName: 'Test User' },
            challenge: [10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25],
            pubKeyCredParams: [{ type: 'public-key', alg: alg }],
            timeout: 60000,
            attestation: 'direct'
        }
    };
}

function decodeAttestation(spkc) {
    const cbor = require('cbor');
    const decoded = cbor.decodeFirstSync(Buffer.from(enc.b64uToBytes(spkc.response.attestationObject)));
    const authData = Buffer.from(decoded.authData);
    const clientDataJSON = Buffer.from(enc.b64uToBytes(spkc.response.clientDataJSON));
    return {
        fmt: decoded.fmt,
        attStmt: decoded.attStmt,
        authData: authData,
        unpacked: fidoutils.unpackAuthData(Array.from(authData)),
        clientDataHash: crypto.createHash('sha256').update(clientDataJSON).digest()
    };
}

test('generator: certificate chain verifies (root -> u2f / packed / tpm intermediate -> tpm)', () => {
    const root = readPEM('rootCA.pem');
    const u2f = readPEM('u2f.pem');
    const packed = readPEM('packed.pem');
    const inter = readPEM('tpminter.pem');
    const tpm = readPEM('tpm.pem');

    assert.ok(root.verify(root.publicKey), 'root is self-signed');
    for (const c of [u2f, packed, inter]) {
        assert.ok(c.checkIssued(root) && c.verify(root.publicKey), 'issued by the root CA');
    }
    assert.ok(tpm.checkIssued(inter) && tpm.verify(inter.publicKey), 'tpm cert issued by the TPM intermediate');
    assert.equal(root.subject, 'C=US\nO=IBM\nCN=FIDOTEST');
    assert.equal(u2f.subject, 'C=US\nO=IBM\nCN=U2F-SIGNER');
    assert.equal(packed.subject, 'C=US\nO=IBM\nOU=Authenticator Attestation\nCN=PACKED-SIGNER');
    assert.equal(inter.subject, 'CN=FIDOTEST-TPM-INTERMEDIATE');
    assert.ok(!tpm.subject, 'empty subject DN for the TPM attestation certificate');
});

test('generator: extensions (SKI/AKI, basicConstraints, keyUsage, AAGUID, TPM SAN)', () => {
    const files = ['rootCA.pem', 'u2f.pem', 'packed.pem', 'tpminter.pem', 'tpm.pem'];
    const certs = {};
    for (const f of files) {
        certs[f] = fs.readFileSync(path.join(dir, f), 'utf8');
    }
    const ski = (pem) => mycertutil.getSubjectKeyIdentifier(pem).kid.hex;
    const aki = (pem) => mycertutil.getAuthorityKeyIdentifier(pem).kid.hex;

    // SKI is the SHA-1 of the subjectPublicKey bits (computed independently with openssl's SPKI export)
    for (const f of files) {
        const spki = new crypto.X509Certificate(certs[f]).publicKey.export({ type: 'spki', format: 'der' });
        const bits = myasn1util.berToJavaScript(Array.from(spki)).contents;
        const parsed = myasn1util.berListToJavaScript(bits);
        const keyBits = Buffer.from(parsed[1].contents.slice(1));
        assert.equal(ski(certs[f]), crypto.createHash('sha1').update(keyBits).digest('hex'), f + ' SKI');
    }
    assert.equal(aki(certs['rootCA.pem']), ski(certs['rootCA.pem']));
    for (const f of ['u2f.pem', 'packed.pem', 'tpminter.pem']) {
        assert.equal(aki(certs[f]), ski(certs['rootCA.pem']), f + ' AKI');
    }
    assert.equal(aki(certs['tpm.pem']), ski(certs['tpminter.pem']));

    assert.deepEqual(mycertutil.getBasicConstraints(certs['rootCA.pem']), { critical: true, cA: true });
    assert.equal(mycertutil.getBasicConstraints(certs['u2f.pem']), null);
    assert.deepEqual(mycertutil.getBasicConstraints(certs['packed.pem']), { critical: true, cA: false });
    assert.deepEqual(mycertutil.getBasicConstraints(certs['tpminter.pem']), { critical: true, cA: true, pathLen: 0 });
    assert.deepEqual(mycertutil.getBasicConstraints(certs['tpm.pem']), { critical: true, cA: false });

    // keyUsage (2.5.29.15): TPM intermediate digitalSignature+keyCertSign+cRLSign, TPM leaf digitalSignature
    assert.deepEqual(mycertutil.getExtension(certs['tpminter.pem'], '2.5.29.15').valueTLVBytes, [0x03, 0x02, 0x01, 0x86]);
    assert.deepEqual(mycertutil.getExtension(certs['tpm.pem'], '2.5.29.15').valueTLVBytes, [0x03, 0x02, 0x07, 0x80]);
    assert.equal(mycertutil.getExtension(certs['tpminter.pem'], '2.5.29.15').critical, true);

    // extendedKeyUsage (2.5.29.37)
    assert.equal(enc.bytesToHex(mycertutil.getExtension(certs['tpminter.pem'], '2.5.29.37').valueTLVBytes),
        '301206092b060104018237152406056781050803');
    assert.equal(enc.bytesToHex(mycertutil.getExtension(certs['tpm.pem'], '2.5.29.37').valueTLVBytes), '300706056781050803');

    // FIDO AAGUID extension: OCTET STRING with the 16 byte AAGUID
    const packedAaguid = enc.bytesToHex(mycertutil.getExtension(certs['packed.pem'], '1.3.6.1.4.1.45724.1.1.4').valueBytes);
    assert.equal(packedAaguid, config.packed.aaguid.replaceAll('-', ''));
    const tpmAaguid = enc.bytesToHex(mycertutil.getExtension(certs['tpm.pem'], '1.3.6.1.4.1.45724.1.1.4').valueBytes);
    assert.equal(tpmAaguid, config.tpm.aaguid.replaceAll('-', ''));

    // TPM subjectAltName: critical, DER identical to the value used by generate_attestation_certs.sh
    const san = mycertutil.getExtension(certs['tpm.pem'], '2.5.29.17');
    assert.equal(san.critical, true);
    assert.equal(enc.bytesToHex(san.valueTLVBytes),
        '303ca43a30383136300d060567810502030c0469643a31300f060567810502020c0649424d54504d3014060567810502010c0b69643a4646464646314430');
});

test('generator: serial numbers are positive and validity spans 9999 days', () => {
    for (const f of ['rootCA.pem', 'u2f.pem', 'packed.pem', 'tpminter.pem', 'tpm.pem']) {
        const c = readPEM(f);
        assert.ok(/^[0-7]/.test(c.serialNumber), f + ' serial must be positive: ' + c.serialNumber);
        const days = (new Date(c.validTo) - new Date(c.validFrom)) / 86400000;
        assert.ok(Math.abs(days - 9999) <= 1, f + ' validity days ' + days);
    }
});

test('generator: metadata and FIDO2_CLIENT_CONFIG content', () => {
    const rootB64 = enc.bytesToB64(readPEM('rootCA.pem').raw);
    const u2fMeta = JSON.parse(fs.readFileSync(path.join(dir, 'fidotest-u2f.json'), 'utf8'));
    assert.deepEqual(u2fMeta.attestationRootCertificates, [rootB64]);
    assert.deepEqual(u2fMeta.attestationCertificateKeyIdentifiers,
        [mycertutil.getSubjectKeyIdentifier(readPEM('u2f.pem').raw).kid.hex]);
    assert.match(u2fMeta.attestationCertificateKeyIdentifiers[0], /^[0-9a-f]{40}$/);

    assert.match(config.encryptionPassphrase, /^[0-9a-f]{40}$/);
    assert.equal(fs.readFileSync(path.join(dir, 'encpass.txt'), 'utf8'), config.encryptionPassphrase);

    for (const [name, file] of [['fido-u2f', 'u2f.pem'], ['packed', 'packed.pem']]) {
        assert.equal(config[name].cert, enc.bytesToB64(readPEM(file).raw), name + ' cert is base64 DER');
        assert.match(config[name].privateKeyHex, /^[0-9a-f]{64}$/);
        assert.match(config[name].publicKeyHex, /^04[0-9a-f]{128}$/);
        // the private scalar and the public point belong together
        const jwk = {
            kty: 'EC', crv: 'P-256',
            d: enc.bytesToB64u(enc.hexToBytes(config[name].privateKeyHex)),
            x: enc.bytesToB64u(enc.hexToBytes(config[name].publicKeyHex.substring(2, 66))),
            y: enc.bytesToB64u(enc.hexToBytes(config[name].publicKeyHex.substring(66)))
        };
        const priv = crypto.createPrivateKey({ key: jwk, format: 'jwk' });
        assert.deepEqual(crypto.createPublicKey(priv).export({ format: 'der', type: 'spki' }),
            readPEM(file).publicKey.export({ format: 'der', type: 'spki' }));
    }
    assert.equal(config.tpm.cert, enc.bytesToB64(readPEM('tpm.pem').raw));
    assert.equal(config.tpm.tpmIntercert, enc.bytesToB64(readPEM('tpminter.pem').raw));
    assert.match(config.tpm.privateKeyPEM, /^-----BEGIN PRIVATE KEY-----/);
    assert.match(config.tpm.publicKeyPEM, /^-----BEGIN PUBLIC KEY-----/);
    assert.ok(config.mtc && typeof config.mtc === 'object');
});

test('generator: re-running against existing files reuses them and gives the same config', () => {
    const second = runGenerator();
    assert.deepEqual(second.config, output.config);
});

test('generator: output attestations are accepted by an independent verifier (fido-u2f, packed, tpm)', async () => {
    fidoutils.setFidoUtilsConfig(Object.assign({ origin: 'https://example.ibm.com:9443' }, config));

    // fido-u2f
    let att = decodeAttestation((await fidoutils.processCredentialCreationOptions(makeCCO(), 'fido-u2f')).spkc);
    let cose = att.unpacked.attestedCredData.credentialPublicKey;
    let sigBase = Buffer.concat([
        Buffer.from([0x00]), att.authData.subarray(0, 32), att.clientDataHash,
        Buffer.from(att.unpacked.attestedCredData.credentialId),
        Buffer.from([0x04]), Buffer.from(cose.get ? cose.get(-2) : cose['-2']), Buffer.from(cose.get ? cose.get(-3) : cose['-3'])
    ]);
    assert.equal(att.fmt, 'fido-u2f');
    assert.equal(crypto.verify('sha256', sigBase, readPEM('u2f.pem').publicKey, Buffer.from(att.attStmt.sig)), true, 'u2f signature');
    assert.deepEqual(Buffer.from(att.attStmt.x5c[0]), readPEM('u2f.pem').raw);

    // packed
    att = decodeAttestation((await fidoutils.processCredentialCreationOptions(makeCCO(), 'packed')).spkc);
    assert.equal(att.fmt, 'packed');
    sigBase = Buffer.concat([att.authData, att.clientDataHash]);
    assert.equal(crypto.verify('sha256', sigBase, readPEM('packed.pem').publicKey, Buffer.from(att.attStmt.sig)), true, 'packed signature');
    assert.deepEqual(Buffer.from(att.attStmt.x5c[0]), readPEM('packed.pem').raw);

    // tpm: certInfo signed by the TPM attestation key, chain tpm -> intermediate -> root
    att = decodeAttestation((await fidoutils.processCredentialCreationOptions(makeCCO(), 'tpm')).spkc);
    assert.equal(att.fmt, 'tpm');
    const certInfo = Buffer.from(att.attStmt.certInfo);
    assert.equal(crypto.verify('sha256', certInfo,
        { key: readPEM('tpm.pem').publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, Buffer.from(att.attStmt.sig)), true, 'tpm signature');
    assert.deepEqual(Buffer.from(att.attStmt.x5c[0]), readPEM('tpm.pem').raw);
    assert.deepEqual(Buffer.from(att.attStmt.x5c[1]), readPEM('tpminter.pem').raw);
    // the extraData in certInfo is sha256(authData || clientDataHash)
    const expected = crypto.createHash('sha256').update(Buffer.concat([att.authData, att.clientDataHash])).digest();
    assert.ok(certInfo.includes(expected), 'certInfo contains sha256(authData || clientDataHash)');
});

test('generator source has no jsrsasign references', () => {
    const src = fs.readFileSync(GENERATOR, 'utf8');
    assert.equal(src.includes('jsrsasign'), false);
});
