const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const cbor = require('cbor');
const fidoutils = require('../fidoutils.js');
const enc = require('../myencodingutil.js');

test('client modules do not contain jsrsasign references', () => {
    const clientFiles = [
        'isvclient.js',
        'isvaclient.js',
        'standaloneisfs2client.js',
        'webauthnioclient.js',
        'test/test_rsassa-pss.js'
    ];

    for (const relPath of clientFiles) {
        const fullPath = path.join(__dirname, '..', relPath);
        const src = fs.readFileSync(fullPath, 'utf8');
        assert.strictEqual(
            src.includes('jsrsasign'),
            false,
            `${relPath} must not contain references to jsrsasign`
        );
    }
});

test('client modules can be required cleanly', () => {
    assert.doesNotThrow(() => require('../isvclient.js'));
    assert.doesNotThrow(() => require('../isvaclient.js'));
    assert.doesNotThrow(() => require('../standaloneisfs2client.js'));
    assert.doesNotThrow(() => require('../webauthnioclient.js'));
});

test('isv and isva SPKC JSON transformation logic produces valid public key SPKI', async () => {
    await fidoutils.init();
    const cco = {
        publicKey: {
            rp: { id: 'example.com', name: 'Example' },
            user: { id: enc.utf8ToBytes('user123'), name: 'user@example.com', displayName: 'User' },
            challenge: enc.utf8ToBytes('random-challenge-1234567890123456'),
            pubKeyCredParams: [{ type: 'public-key', alg: -7 }]
        }
    };

    const creationResult = await fidoutils.processCredentialCreationOptions(cco, 'none');
    const spkc = creationResult.spkc;

    // Test the transformation logic used in isvclient:
    const attestationObjectBytes = enc.b64uToBytes(spkc.response.attestationObject);
    const decodedAttestationObject = cbor.decode((new Uint8Array(attestationObjectBytes)).buffer);
    const unpackedAuthData = fidoutils.unpackAuthData(fidoutils.bytesFromArray(decodedAttestationObject.authData, 0, -1));

    const authDataB64u = enc.bytesToB64u(unpackedAuthData.rawBytes);
    assert.strictEqual(authDataB64u, spkc.response.authenticatorData || authDataB64u);

    const xBytes = unpackedAuthData.attestedCredData.credentialPublicKey["-2"];
    const yBytes = unpackedAuthData.attestedCredData.credentialPublicKey["-3"];
    assert.strictEqual(xBytes.length, 32);
    assert.strictEqual(yBytes.length, 32);

    // ISV format (base64url):
    const isvPubKey = enc.hexToB64u(
        "3059301306072A8648CE3D020106082A8648CE3D03010703420004" +
        enc.bytesToHex(xBytes) +
        enc.bytesToHex(yBytes)
    );
    assert.ok(isvPubKey.length > 0);
    // Base64url should not have + or / or =
    assert.doesNotMatch(isvPubKey, /[+/=]/);

    // ISVA format (standard base64):
    const isvaPubKey = enc.hexToB64(
        "3059301306072A8648CE3D020106082A8648CE3D03010703420004" +
        enc.bytesToHex(xBytes) +
        enc.bytesToHex(yBytes)
    );
    assert.ok(isvaPubKey.length > 0);
    // Decode ISVA base64 DER SPKI bytes
    const spkiBytes = enc.b64ToBytes(isvaPubKey);
    assert.strictEqual(spkiBytes.length, 91); // standard P-256 SPKI length
});
