// test/test_myasn1util.js
//
// Tests for the environment-neutral (UMD) myasn1util.js: BER/DER decoding and encoding primitives,
// SPKI extraction, and the browser load path in a vm context.
// Run with: node --test test/test_myasn1util.js

const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const myasn1util = require('../myasn1util.js');
const enc = require('../myencodingutil.js');

test('berToJavaScript: parses primitive and constructed elements', () => {
    // UTF8String (tag 12, primitive): "test"
    const utf8 = myasn1util.berToJavaScript([0x0c, 0x04, 0x74, 0x65, 0x73, 0x74]);
    assert.equal(utf8.cls, 0);
    assert.equal(utf8.structured, false);
    assert.equal(utf8.tag, 12);
    assert.equal(utf8.byteLength, 6);
    assert.deepEqual(utf8.contents, [0x74, 0x65, 0x73, 0x74]);

    // SEQUENCE (tag 16, constructed) containing an INTEGER 5: [0x30, 0x03, 0x02, 0x01, 0x05]
    const seq = myasn1util.berToJavaScript([0x30, 0x03, 0x02, 0x01, 0x05]);
    assert.equal(seq.cls, 0);
    assert.equal(seq.structured, true);
    assert.equal(seq.tag, 16);
    assert.equal(seq.byteLength, 5);
    assert.deepEqual(seq.contents, [0x02, 0x01, 0x05]);
});

test('berToJavaScript: high tag numbers (getTag fix for a final tag byte < 0x80)', () => {
    // context-specific, primitive, tag 33 (0x21): 0x9f 0x21 len value
    const a = myasn1util.berToJavaScript([0x9f, 0x21, 0x01, 0xaa]);
    assert.equal(a.cls, 2);
    assert.equal(a.structured, false);
    assert.equal(a.tag, 33);
    assert.deepEqual(a.contents, [0xaa]);

    // context-specific, constructed, tag 133 = (1 << 7) + 5: 0xbf 0x81 0x05 len
    const b = myasn1util.berToJavaScript([0xbf, 0x81, 0x05, 0x00]);
    assert.equal(b.cls, 2);
    assert.equal(b.structured, true);
    assert.equal(b.tag, 133);
});

test('berListToJavaScript and berDecode: recursive tree decoding', () => {
    // SEQUENCE of two INTEGERs: 1 and 258 (0x0102)
    const der = [0x30, 0x07, 0x02, 0x01, 0x01, 0x02, 0x02, 0x01, 0x02];
    const list = myasn1util.berListToJavaScript(der.slice(2));
    assert.equal(list.length, 2);
    assert.equal(list[0].tag, 2);
    assert.deepEqual(list[0].contents, [1]);
    assert.equal(list[1].tag, 2);
    assert.deepEqual(list[1].contents, [1, 2]);

    const tree = myasn1util.berDecode(der);
    assert.equal(tree.tag, 16);
    assert.ok(Array.isArray(tree.sub));
    assert.equal(tree.sub.length, 2);
    assert.equal(tree.sub[0].tag, 2);
    assert.equal(tree.sub[0].sub, null);
    assert.equal(myasn1util.berTypeName(tree), 'SEQUENCE');
    assert.equal(myasn1util.berTypeName(tree.sub[0]), 'INTEGER');
});

test('berTypeName: names universal, context-specific, application and private tags', () => {
    assert.equal(myasn1util.berTypeName({ cls: 0, tag: 16 }), 'SEQUENCE');
    assert.equal(myasn1util.berTypeName({ cls: 0, tag: 4 }), 'OCTET_STRING');
    assert.equal(myasn1util.berTypeName({ cls: 0, tag: 6 }), 'OBJECT_IDENTIFIER');
    assert.equal(myasn1util.berTypeName({ cls: 0, tag: 99 }), 'Universal_99');
    assert.equal(myasn1util.berTypeName({ cls: 1, tag: 3 }), 'Application_3');
    assert.equal(myasn1util.berTypeName({ cls: 2, tag: 0 }), '[0]');
    assert.equal(myasn1util.berTypeName({ cls: 2, tag: 3 }), '[3]');
    assert.equal(myasn1util.berTypeName({ cls: 3, tag: 1 }), 'Private_1');
});

test('berBitStringValue and berObjectIdentifierValue: decodes values correctly', () => {
    // BIT STRING with 0 unused bits
    const bitVal = myasn1util.berBitStringValue([0x00, 0xaa, 0xbb]);
    assert.equal(bitVal.unusedBits, 0);
    assert.deepEqual(bitVal.bytes, [0xaa, 0xbb]);

    // OID 1.2.840.10045.2.1 (EC public key)
    const ecOidBytes = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    assert.equal(myasn1util.berObjectIdentifierValue(ecOidBytes), '1.2.840.10045.2.1');
});

test('DER encoders: derLength, derInteger, derOID, derBoolean, derSequence, derOctetString, derBitString', () => {
    // derLength
    assert.deepEqual(myasn1util.derLength(0), [0x00]);
    assert.deepEqual(myasn1util.derLength(127), [0x7f]);
    assert.deepEqual(myasn1util.derLength(128), [0x81, 0x80]);
    assert.deepEqual(myasn1util.derLength(256), [0x82, 0x01, 0x00]);

    // derInteger
    assert.deepEqual(myasn1util.derInteger([0]), [0x02, 0x01, 0x00]);
    assert.deepEqual(myasn1util.derInteger([0, 0, 5]), [0x02, 0x01, 0x05]);
    assert.deepEqual(myasn1util.derInteger([0x80]), [0x02, 0x02, 0x00, 0x80]);
    assert.deepEqual(myasn1util.derInteger([0x7f]), [0x02, 0x01, 0x7f]);

    // derOID
    const ecOidDer = myasn1util.derOID('1.2.840.10045.2.1');
    assert.equal(ecOidDer[0], 0x06);
    assert.equal(myasn1util.berObjectIdentifierValue(ecOidDer.slice(2)), '1.2.840.10045.2.1');

    // derBoolean
    assert.deepEqual(myasn1util.derBoolean(true), [0x01, 0x01, 0xff]);
    assert.deepEqual(myasn1util.derBoolean(false), [0x01, 0x01, 0x00]);

    // derOctetString
    assert.deepEqual(myasn1util.derOctetString([1, 2, 3]), [0x04, 0x03, 1, 2, 3]);

    // derBitString
    assert.deepEqual(myasn1util.derBitString([0xaa], 0), [0x03, 0x02, 0x00, 0xaa]);

    // derSequence
    assert.deepEqual(myasn1util.derSequence([0x01, 0x01, 0xff]), [0x30, 0x03, 0x01, 0x01, 0xff]);
});

test('getCertificateSPKI: extracts SPKI and algorithm OID from X.509 certs', () => {
    const certPath = path.join(__dirname, '..', 'certs', 'packed.pem');
    if (fs.existsSync(certPath)) {
        const certPem = fs.readFileSync(certPath, 'utf8');
        const spkiInfo = myasn1util.getCertificateSPKI(certPem);
        assert.equal(spkiInfo.algorithm, '1.2.840.10045.2.1');
        assert.ok(spkiInfo.spkiBytes.length > 0);
        assert.ok(spkiInfo.keyBitsBytes.length > 0);
    }
});

test('export shape: require returns the API directly with all functions', () => {
    const expected = [
        'bytesFromArray',
        'berToJavaScript',
        'berListToJavaScript',
        'berDecode',
        'berTypeName',
        'berBitStringValue',
        'berObjectIdentifierValue',
        'isSequence',
        'certToDERBytes',
        'getCertificateSPKI',
        'derLength',
        'tlv',
        'derSequence',
        'derSet',
        'derBoolean',
        'derOctetString',
        'derBitString',
        'derInteger',
        'derOID'
    ];
    for (const name of expected) {
        assert.equal(typeof myasn1util[name], 'function', name);
    }
});

test('source has no Node-only dependencies and no Buffer', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'myasn1util.js'), 'utf8');
    assert.doesNotMatch(src, /\bBuffer\b/);
    assert.doesNotMatch(src, /node:crypto|merkletreejs|jsrsasign/);
    assert.doesNotMatch(src, /\bcrypto\.subtle\b/);
});

test('UMD wrapper: browser path in a vm context (depends only on myencodingutil)', () => {
    const sandbox = { TextEncoder, TextDecoder, atob, btoa };
    sandbox.globalThis = sandbox;
    vm.createContext(sandbox);
    vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'myencodingutil.js'), 'utf8'), sandbox);
    assert.equal(typeof sandbox.myencodingutil, 'object');
    assert.equal(sandbox.myasn1util, undefined);
    vm.runInContext(fs.readFileSync(path.join(__dirname, '..', 'myasn1util.js'), 'utf8'), sandbox);
    assert.equal(typeof sandbox.myasn1util, 'object');
    assert.equal(typeof sandbox.myasn1util.berToJavaScript, 'function');
    assert.equal(typeof sandbox.myasn1util.derSequence, 'function');
});
