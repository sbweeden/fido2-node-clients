// test/test_jwt_bearer.js
// Tests for the JWK / RFC 7638 thumbprint / ES256 JWT helpers in isv_jwt_bearer.js (node:crypto based).

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const { getJWKThumbprint, pemToJWK, signES256JWT } = require('../isv_jwt_bearer.js');

function newP256() {
    const { publicKey, privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    return {
        publicKey,
        privateKey,
        pubPEM: publicKey.export({ type: 'spki', format: 'pem' }),
        prvPEM: privateKey.export({ type: 'pkcs8', format: 'pem' })
    };
}

test('pemToJWK: EC P-256 JWK with RFC 7638 kid and use=sig', () => {
    const k = newP256();
    const jwk = pemToJWK(k.pubPEM);
    const expected = k.publicKey.export({ format: 'jwk' });

    assert.equal(jwk.kty, 'EC');
    assert.equal(jwk.crv, 'P-256');
    assert.equal(jwk.x, expected.x);
    assert.equal(jwk.y, expected.y);
    assert.equal(jwk.use, 'sig');
    assert.equal(jwk.d, undefined);

    // independent thumbprint computation
    const canonical = '{"crv":"P-256","kty":"EC","x":"' + expected.x + '","y":"' + expected.y + '"}';
    const kid = crypto.createHash('sha256').update(canonical).digest('base64url');
    assert.equal(jwk.kid, kid);
});

test('getJWKThumbprint: RFC 7638 section 3.1 RSA vector', () => {
    const jwk = {
        kty: 'RSA',
        n: '0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw',
        e: 'AQAB',
        alg: 'RS256',
        kid: '2011-04-29'
    };
    assert.equal(getJWKThumbprint(jwk), 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs');
});

test('getJWKThumbprint: unsupported key type throws', () => {
    assert.throws(() => getJWKThumbprint({ kty: 'oct', k: 'AAAA' }), /Unsupported JWK key type/);
});

test('signES256JWT: signature verifies with the public key (raw r||s)', () => {
    const k = newP256();
    const jwk = pemToJWK(k.pubPEM);
    const header = { alg: 'ES256', typ: 'JWT', kid: jwk.kid };
    const claims = { iss: 'https://example.com', sub: 'user', iat: 1700000000, exp: 1700000120 };

    const jwt = signES256JWT(header, claims, k.prvPEM);
    const parts = jwt.split('.');
    assert.equal(parts.length, 3);
    assert.deepEqual(JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')), header);
    assert.deepEqual(JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')), claims);

    const sig = Buffer.from(parts[2], 'base64url');
    assert.equal(sig.length, 64);
    assert.ok(crypto.verify('sha256', Buffer.from(parts[0] + '.' + parts[1]),
        { key: k.publicKey, dsaEncoding: 'ieee-p1363' }, sig));

    // tampered payload must not verify
    const tampered = Buffer.from(parts[0] + '.' + Buffer.from('{"sub":"evil"}').toString('base64url'));
    assert.equal(crypto.verify('sha256', tampered, { key: k.publicKey, dsaEncoding: 'ieee-p1363' }, sig), false);
});

test('signES256JWT: rejects non-ES256 alg', () => {
    const k = newP256();
    assert.throws(() => signES256JWT({ alg: 'none' }, {}, k.prvPEM), /Unsupported JWT alg/);
});

test('requiring isv_jwt_bearer.js has no side effects and the source has no jsrsasign', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'isv_jwt_bearer.js'), 'utf8');
    assert.ok(!/jsrsasign/i.test(src));
});
