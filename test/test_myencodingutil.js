// test/test_myencodingutil.js
/*
 * Tests for myencodingutil.js.
 *
 * Run:  node test/test_myencodingutil.js   (exits non-zero on failure)
 *
 * Fixed known vectors (RFC 4648 etc.), input-tolerance rules, return types, and round trips on random byte
 * arrays (lengths 0-300, deterministic PRNG), multi-byte UTF-8 / emoji strings and padding edge cases.
 */

function testmyencodingutil() {
    var enc = require('../myencodingutil.js');

    var passed = 0;
    var failed = 0;

    function show(v) {
        try { return JSON.stringify(v); } catch (e) { return String(v); }
    }
    function check(name, actual, expected) {
        if (show(actual) === show(expected)) {
            passed++;
        } else {
            failed++;
            console.log('FAIL: ' + name + '\n   actual:   ' + show(actual).substring(0, 300) + '\n   expected: ' + show(expected).substring(0, 300));
        }
    }
    function checkThrows(name, f) {
        try {
            f();
        } catch (e) {
            passed++;
            return;
        }
        failed++;
        console.log('FAIL: ' + name + ' (expected an exception)');
    }
    function isPlainArray(a) {
        return Array.isArray(a) && !(a instanceof Uint8Array);
    }

    // deterministic PRNG (mulberry32) so failures are reproducible
    var seed = 0x5EED1234;
    function rnd() {
        seed = (seed + 0x6D2B79F5) | 0;
        var t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    }
    function randBytes(n) {
        var a = [];
        for (var i = 0; i < n; i++) { a.push(Math.floor(rnd() * 256)); }
        return a;
    }
    function randString(maxLen) {
        var n = Math.floor(rnd() * (maxLen + 1));
        var s = '';
        for (var i = 0; i < n; i++) {
            var r = rnd();
            var cp;
            if (r < 0.4) { cp = Math.floor(rnd() * 0x80); }
            else if (r < 0.6) { cp = 0x80 + Math.floor(rnd() * (0x800 - 0x80)); }
            else if (r < 0.8) {
                cp = 0x800 + Math.floor(rnd() * (0x10000 - 0x800));
                if (cp >= 0xD800 && cp <= 0xDFFF) { cp = 0x20AC; }
            }
            else { cp = 0x10000 + Math.floor(rnd() * (0x110000 - 0x10000)); }
            s += String.fromCodePoint(cp);
        }
        return s;
    }

    // ------------------------------------------------------------------ fixed known vectors
    var rfc4648 = [
        ['', '', '', ''],
        ['f', '66', 'Zg==', 'Zg'],
        ['fo', '666f', 'Zm8=', 'Zm8'],
        ['foo', '666f6f', 'Zm9v', 'Zm9v'],
        ['foob', '666f6f62', 'Zm9vYg==', 'Zm9vYg'],
        ['fooba', '666f6f6261', 'Zm9vYmE=', 'Zm9vYmE'],
        ['foobar', '666f6f626172', 'Zm9vYmFy', 'Zm9vYmFy']
    ];
    rfc4648.forEach(function (v) {
        var bytes = Array.from(v[0]).map(function (c) { return c.charCodeAt(0); });
        check('vector bytesToHex ' + v[0], enc.bytesToHex(bytes), v[1]);
        check('vector hexToBytes ' + v[0], enc.hexToBytes(v[1]), bytes);
        check('vector bytesToB64 ' + v[0], enc.bytesToB64(bytes), v[2]);
        check('vector bytesToB64u ' + v[0], enc.bytesToB64u(bytes), v[3]);
        check('vector b64ToBytes ' + v[0], enc.b64ToBytes(v[2]), bytes);
        check('vector b64uToBytes ' + v[0], enc.b64uToBytes(v[3]), bytes);
        check('vector b64uToBytes(padded) ' + v[0], enc.b64uToBytes(v[2]), bytes);
        check('vector hexToB64 ' + v[0], enc.hexToB64(v[1]), v[2]);
        check('vector hexToB64u ' + v[0], enc.hexToB64u(v[1]), v[3]);
        check('vector b64ToHex ' + v[0], enc.b64ToHex(v[2]), v[1]);
        check('vector b64uToHex ' + v[0], enc.b64uToHex(v[3]), v[1]);
        check('vector b64ToB64u ' + v[0], enc.b64ToB64u(v[2]), v[3]);
        check('vector b64uToB64 ' + v[0], enc.b64uToB64(v[3]), v[2]);
        check('vector utf8ToBytes ' + v[0], enc.utf8ToBytes(v[0]), bytes);
        check('vector bytesToUtf8 ' + v[0], enc.bytesToUtf8(bytes), v[0]);
        check('vector utf8ToHex ' + v[0], enc.utf8ToHex(v[0]), v[1]);
        check('vector hexToUtf8 ' + v[0], enc.hexToUtf8(v[1]), v[0]);
        check('vector utf8ToB64 ' + v[0], enc.utf8ToB64(v[0]), v[2]);
        check('vector utf8ToB64u ' + v[0], enc.utf8ToB64u(v[0]), v[3]);
        check('vector b64ToUtf8 ' + v[0], enc.b64ToUtf8(v[2]), v[0]);
        check('vector b64uToUtf8 ' + v[0], enc.b64uToUtf8(v[3]), v[0]);
    });

    // url alphabet
    check('vector b64u alphabet', enc.hexToB64u('fbff'), '-_8');
    check('vector b64 alphabet', enc.hexToB64('fbff'), '+/8=');
    check('vector b64uToB64 alphabet', enc.b64uToB64('-_8'), '+/8=');
    check('vector b64ToB64u alphabet', enc.b64ToB64u('+/8='), '-_8');
    check('vector b64uToHex alphabet', enc.b64uToHex('-_8'), 'fbff');
    check('vector b64uToBytes alphabet', enc.b64uToBytes('-_8'), [0xfb, 0xff]);

    // multi-byte UTF-8
    var euro = ['\u20ac', 'e282ac', '4oKs', '4oKs'];
    var smile = ['\ud83d\ude00', 'f09f9880', '8J+YgA==', '8J-YgA'];
    var mixed = ['\u20ac\ud83d\ude00a\u00e9', 'e282acf09f988061c3a9', '4oKs8J+YgGHDqQ==', '4oKs8J-YgGHDqQ'];
    [euro, smile, mixed].forEach(function (v) {
        check('vector utf8ToHex ' + v[1], enc.utf8ToHex(v[0]), v[1]);
        check('vector hexToUtf8 ' + v[1], enc.hexToUtf8(v[1]), v[0]);
        check('vector utf8ToB64 ' + v[1], enc.utf8ToB64(v[0]), v[2]);
        check('vector b64ToUtf8 ' + v[1], enc.b64ToUtf8(v[2]), v[0]);
        check('vector utf8ToB64u ' + v[1], enc.utf8ToB64u(v[0]), v[3]);
        check('vector b64uToUtf8 ' + v[1], enc.b64uToUtf8(v[3]), v[0]);
        check('vector utf8ToBytes ' + v[1], enc.utf8ToBytes(v[0]), enc.hexToBytes(v[1]));
        check('vector bytesToUtf8 ' + v[1], enc.bytesToUtf8(enc.hexToBytes(v[1])), v[0]);
    });

    // PEM
    var pemVec = '-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n';
    check('vector bytesToPem short', enc.bytesToPem([1, 2, 3]), pemVec);
    check('vector bytesToPem label', enc.bytesToPem([1, 2, 3], 'PUBLIC KEY'), '-----BEGIN PUBLIC KEY-----\nAQID\n-----END PUBLIC KEY-----\n');
    check('vector hexToPem', enc.hexToPem('010203'), pemVec);
    check('vector bytesToPem empty', enc.bytesToPem([]), '-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n');
    var pem48 = enc.bytesToPem(new Array(48).fill(0));   // 64 base64 chars: exactly one full line
    check('vector bytesToPem 64 col', pem48, '-----BEGIN CERTIFICATE-----\n' + 'A'.repeat(64) + '\n-----END CERTIFICATE-----\n');
    var pem49 = enc.bytesToPem(new Array(49).fill(0));   // 68 base64 chars: 64 + 4
    check('vector bytesToPem wraps', pem49, '-----BEGIN CERTIFICATE-----\n' + 'A'.repeat(64) + '\nAA==\n-----END CERTIFICATE-----\n');
    check('vector pemToHex', enc.pemToHex(pemVec), '010203');
    check('vector pemToBytes', enc.pemToBytes(pemVec), [1, 2, 3]);
    check('vector pemToHex crlf', enc.pemToHex(pemVec.replace(/\n/g, '\r\n')), '010203');
    check('vector pemToHex indented', enc.pemToHex('  -----BEGIN CERTIFICATE-----\n  AQID\n  -----END CERTIFICATE-----'), '010203');
    check('vector pemToHex other label', enc.pemToHex('-----BEGIN PUBLIC KEY-----\nAQID\n-----END PUBLIC KEY-----'), '010203');
    check('vector pemToHex first of two', enc.pemToHex(pemVec + enc.bytesToPem([4, 5, 6])), '010203');
    check('vector pemToHex label select', enc.pemToHex(enc.bytesToPem([9, 9], 'PUBLIC KEY') + pemVec, 'CERTIFICATE'), '010203');
    checkThrows('pemToHex without PEM block', function () { enc.pemToHex('AQID'); });
    checkThrows('pemToHex empty', function () { enc.pemToHex(''); });
    checkThrows('pemToHex missing label', function () { enc.pemToHex(pemVec, 'PUBLIC KEY'); });

    // ------------------------------------------------------------------ input tolerance (see plan 4.2)
    check('tolerance b64 newline/CRLF/space', enc.b64ToBytes('AQ\nID\r\n'), [1, 2, 3]);
    check('tolerance b64 interior space', enc.b64ToBytes('A Q I D'), [1, 2, 3]);
    check('tolerance b64 missing padding (2 chars)', enc.b64ToBytes('AQ'), [1]);
    check('tolerance b64 missing padding (3 chars)', enc.b64ToBytes('AQI'), [1, 2]);
    check('tolerance b64 padding present', enc.b64ToBytes('AQI='), [1, 2]);
    check('tolerance b64 stops at =', enc.b64ToBytes('AQ==x'), [1]);
    check('tolerance b64 extra padding', enc.b64ToBytes('AQID===='), [1, 2, 3]);
    check('tolerance b64 skips illegal chars', enc.b64ToBytes('A!QI'), [1, 2]);
    check('tolerance b64 url chars ignored by b64ToBytes', enc.b64ToBytes('-_-_'), []);
    check('tolerance b64 empty', enc.b64ToBytes(''), []);
    check('tolerance b64u accepts std alphabet', enc.b64uToBytes('+/8='), [0xfb, 0xff]);
    check('tolerance b64u skips whitespace', enc.b64uToBytes('-_\n8'), [0xfb, 0xff]);
    check('tolerance b64u empty', enc.b64uToBytes(''), []);
    check('tolerance b64ToHex missing padding', enc.b64ToHex('AQI'), '0102');
    check('tolerance b64uToHex padded', enc.b64uToHex('-_8='), 'fbff');
    check('tolerance b64uToHex std alphabet', enc.b64uToHex('+/8'), 'fbff');
    check('tolerance hex upper case', enc.hexToBytes('ABCDEF'), [0xab, 0xcd, 0xef]);
    check('tolerance hex upper case -> b64', enc.hexToB64('ABCDEF'), 'q83v');
    check('tolerance hex output is lower case', enc.bytesToHex([0xab, 0xcd, 0xef]), 'abcdef');
    check('tolerance hex odd length is left padded', enc.hexToBytes('abc'), [0x0a, 0xbc]);
    check('tolerance hex odd length -> b64u', enc.hexToB64u('fbf'), 'D78');
    check('tolerance hex odd length -> b64', enc.hexToB64('01020'), 'ABAg');
    check('tolerance hex whitespace', enc.hexToBytes('01 02\n03'), [1, 2, 3]);
    check('tolerance hex empty', enc.hexToBytes(''), []);
    check('tolerance hex empty -> b64', enc.hexToB64(''), '');
    checkThrows('hex with invalid character', function () { enc.hexToBytes('zz'); });
    checkThrows('hex with 0x prefix', function () { enc.hexToBytes('0x01'); });
    check('tolerance b64uToB64 pad 2', enc.b64uToB64('AQ'), 'AQ==');
    check('tolerance b64uToB64 pad 3', enc.b64uToB64('AQI'), 'AQI=');
    check('tolerance b64uToB64 padded input untouched', enc.b64uToB64('AQ=='), 'AQ==');
    check('tolerance b64ToB64u strips padding', enc.b64ToB64u('AQ=='), 'AQ');
    check('tolerance b64ToB64u empty', enc.b64ToB64u(''), '');
    check('tolerance utf8 BOM kept on decode', enc.bytesToUtf8([0xef, 0xbb, 0xbf, 0x41]), '\ufeffA');
    checkThrows('utf8 decode malformed (lone continuation)', function () { enc.bytesToUtf8([0xff]); });
    checkThrows('utf8 decode truncated sequence', function () { enc.hexToUtf8('e282'); });
    checkThrows('utf8 encode lone high surrogate', function () { enc.utf8ToBytes('\ud800'); });
    checkThrows('utf8 encode lone low surrogate', function () { enc.utf8ToBytes('a\udc00'); });
    checkThrows('non-string to b64ToBytes', function () { enc.b64ToBytes(null); });
    checkThrows('non-string to hexToBytes', function () { enc.hexToBytes(undefined); });
    checkThrows('non-bytes to bytesToHex', function () { enc.bytesToHex(5); });

    // ------------------------------------------------------------------ return types and accepted inputs
    check('returns plain Array (b64ToBytes)', isPlainArray(enc.b64ToBytes('AQID')), true);
    check('returns plain Array (b64uToBytes)', isPlainArray(enc.b64uToBytes('AQID')), true);
    check('returns plain Array (hexToBytes)', isPlainArray(enc.hexToBytes('0102')), true);
    check('returns plain Array (utf8ToBytes)', isPlainArray(enc.utf8ToBytes('abc')), true);
    check('returns plain Array (pemToBytes)', isPlainArray(enc.pemToBytes(pemVec)), true);
    check('returns plain Array (arrayBufferToBytes)', isPlainArray(enc.arrayBufferToBytes(new Uint8Array([1]))), true);
    check('returns plain Array (concatBytes)', isPlainArray(enc.concatBytes([1], new Uint8Array([2]))), true);
    check('Array result supports concat', enc.b64ToBytes('AQI=').concat(enc.b64ToBytes('Aw==')), [1, 2, 3]);
    check('Array result JSON', JSON.stringify(enc.b64ToBytes('AQI=')), '[1,2]');
    check('input Uint8Array -> hex', enc.bytesToHex(new Uint8Array([1, 171, 255])), '01abff');
    check('input ArrayBuffer -> hex', enc.bytesToHex(new Uint8Array([1, 171, 255]).buffer), '01abff');
    check('input Uint8Array subarray -> hex', enc.bytesToHex(new Uint8Array([9, 1, 171, 255, 9]).subarray(1, 4)), '01abff');
    check('input DataView -> hex', enc.bytesToHex(new DataView(new Uint8Array([1, 2]).buffer)), '0102');
    check('input Uint8Array -> b64', enc.bytesToB64(new Uint8Array([1, 2, 3])), 'AQID');
    check('input ArrayBuffer -> b64u', enc.bytesToB64u(new Uint8Array([0xfb, 0xff]).buffer), '-_8');
    check('input Uint8Array -> pem', enc.bytesToPem(new Uint8Array([1, 2, 3])), pemVec);
    check('input ArrayBuffer -> utf8', enc.bytesToUtf8(new Uint8Array([0xe2, 0x82, 0xac]).buffer), '\u20ac');
    check('bytesToHex empty', enc.bytesToHex([]), '');
    check('bytesToB64 empty', enc.bytesToB64([]), '');
    check('bytesToArrayBuffer type', enc.bytesToArrayBuffer([1, 2, 3]) instanceof ArrayBuffer, true);
    check('bytesToArrayBuffer content', Array.from(new Uint8Array(enc.bytesToArrayBuffer([1, 2, 3]))), [1, 2, 3]);
    var src = new Uint8Array([7, 8, 9, 10]).subarray(1, 3);
    var copy = enc.bytesToArrayBuffer(src);
    check('bytesToArrayBuffer copies only the view', Array.from(new Uint8Array(copy)), [8, 9]);
    check('arrayBufferToBytes from buffer', enc.arrayBufferToBytes(new Uint8Array([1, 2]).buffer), [1, 2]);
    check('concatBytes mixed', enc.concatBytes([1, 2], new Uint8Array([3]), new Uint8Array([4, 5]).buffer, []), [1, 2, 3, 4, 5]);
    check('concatBytes none', enc.concatBytes(), []);
    check('equalBytes equal mixed', enc.equalBytes([1, 2, 3], new Uint8Array([1, 2, 3])), true);
    check('equalBytes different value', enc.equalBytes([1, 2, 3], [1, 2, 4]), false);
    check('equalBytes different length', enc.equalBytes([1, 2], [1, 2, 3]), false);
    check('equalBytes empty', enc.equalBytes([], new Uint8Array(0)), true);

    // ------------------------------------------------------------------ round trips on random data, all lengths 0-300, plus large inputs
    var i, n;
    for (n = 0; n <= 300; n++) {
        var rb = randBytes(n);
        check('roundtrip hex len ' + n, enc.hexToBytes(enc.bytesToHex(rb)), rb);
        check('roundtrip b64 len ' + n, enc.b64ToBytes(enc.bytesToB64(rb)), rb);
        check('roundtrip b64u len ' + n, enc.b64uToBytes(enc.bytesToB64u(rb)), rb);
        check('roundtrip b64u->b64->bytes len ' + n, enc.b64ToBytes(enc.b64uToB64(enc.bytesToB64u(rb))), rb);
        check('roundtrip pem len ' + n, enc.pemToBytes(enc.bytesToPem(rb)), rb);
        check('b64 padding len ' + n, enc.bytesToB64(rb).length, 4 * Math.ceil(n / 3));
        check('b64u has no padding/alphabet len ' + n, /^[A-Za-z0-9_-]*$/.test(enc.bytesToB64u(rb)), true);
    }
    var big = new Uint8Array(3000000);
    for (i = 0; i < big.length; i++) { big[i] = (i * 31 + (i >> 8)) & 255; }
    var bigHex = enc.bytesToHex(big);
    var bigB64 = enc.bytesToB64(big);
    check('large (3 MB) hex length', bigHex.length, big.length * 2);
    check('large (3 MB) b64 length', bigB64.length, 4 * Math.ceil(big.length / 3));
    var bigBack = enc.b64ToBytes(bigB64);
    check('large (3 MB) b64 round trip', bigBack.length === big.length && enc.equalBytes(bigBack, big), true);
    check('large (3 MB) hex round trip', enc.equalBytes(enc.hexToBytes(bigHex), big), true);
    check('large (3 MB) b64 equals hexToB64', enc.hexToB64(bigHex) === bigB64, true);
    check('large (3 MB) concatBytes length', enc.concatBytes(big, big).length, big.length * 2);
    var bigStr = 'a\u20ac\ud83d\ude00'.repeat(500000);
    check('large (1.5M chars) utf8 round trip', enc.bytesToUtf8(enc.utf8ToBytes(bigStr)) === bigStr, true);

    // ------------------------------------------------------------------ UTF-8 round trips and rejection of malformed input
    var strings = ['', 'a', 'abc', 'caf\u00e9', '\u20ac', '\u20ac\u20ac', '\ud83d\ude00', '\ud83d\ude00\ud83d\ude80\ud83e\udd84',
        '\u00e9\u00e8\u00ea', '\u4e2d\u6587\u6d4b\u8bd5', '\u0645\u0631\u062d\u0628\u0627', 'a\u0000b', 'Zero\u200bWidth', '\u00a0',
        '\ufeff', 'line1\nline2\r\n', '~?>>><<<', '\u07ff\u0800\uffff', '\ud83d\udc68\u200d\ud83d\udc69\u200d\ud83d\udc67',
        'x'.repeat(1000) + '\u20ac'];
    for (i = 0; i < 300; i++) { strings.push(randString(40)); }
    strings.forEach(function (s, idx) {
        var label = 'utf8 #' + idx;
        var hex = enc.utf8ToHex(s);
        var bytes = enc.utf8ToBytes(s);
        check(label + ' utf8ToHex == bytesToHex(utf8ToBytes)', hex, enc.bytesToHex(bytes));
        check(label + ' hexToUtf8', enc.hexToUtf8(hex), s);
        check(label + ' hexToUtf8 (upper-case input)', enc.hexToUtf8(hex.toUpperCase()), s);
        check(label + ' bytesToUtf8', enc.bytesToUtf8(bytes), s);
        check(label + ' b64ToUtf8 round trip', enc.b64ToUtf8(enc.utf8ToB64(s)), s);
        check(label + ' b64uToUtf8 round trip', enc.b64uToUtf8(enc.utf8ToB64u(s)), s);
        check(label + ' utf8ToB64 == bytesToB64(utf8ToBytes)', enc.utf8ToB64(s), enc.bytesToB64(bytes));
        check(label + ' utf8ToB64u == bytesToB64u(utf8ToBytes)', enc.utf8ToB64u(s), enc.bytesToB64u(bytes));
    });
    ['ff', 'e282', 'c080', 'eda080'].forEach(function (badHex) {
        checkThrows('malformed utf8 rejected: ' + badHex, function () { enc.hexToUtf8(badHex); });
    });

    // padding edge cases (length mod 3 = 0, 1, 2), including fill bytes that produce the url-specific characters
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 63, 64, 65, 66, 100, 255, 256, 257].forEach(function (len) {
        [0x00, 0xff, 0xfb, 0x3e, 0x3f].forEach(function (fill) {
            var bytes = new Array(len).fill(fill);
            var hex = enc.bytesToHex(bytes);
            check('pad hexToB64 == bytesToB64 len ' + len + ' fill ' + fill, enc.hexToB64(hex), enc.bytesToB64(bytes));
            check('pad hexToB64u == bytesToB64u len ' + len + ' fill ' + fill, enc.hexToB64u(hex), enc.bytesToB64u(bytes));
            check('pad b64uToBytes len ' + len + ' fill ' + fill, enc.b64uToBytes(enc.hexToB64u(hex)), bytes);
            check('pad b64ToBytes len ' + len + ' fill ' + fill, enc.b64ToBytes(enc.hexToB64(hex)), bytes);
            check('pad b64ToB64u len ' + len + ' fill ' + fill, enc.b64ToB64u(enc.bytesToB64(bytes)), enc.bytesToB64u(bytes));
            check('pad b64uToB64 len ' + len + ' fill ' + fill, enc.b64uToB64(enc.bytesToB64u(bytes)), enc.bytesToB64(bytes));
        });
    });

    // ------------------------------------------------------------------ hashing and randomBytes
    var crypto = require('node:crypto');
    var testData = enc.utf8ToBytes('The quick brown fox jumps over the lazy dog');
    var expectedSha1 = crypto.createHash('sha1').update(Buffer.from(testData)).digest('hex');
    var expectedSha256 = crypto.createHash('sha256').update(Buffer.from(testData)).digest('hex');
    var expectedSha384 = crypto.createHash('sha384').update(Buffer.from(testData)).digest('hex');
    var expectedSha512 = crypto.createHash('sha512').update(Buffer.from(testData)).digest('hex');

    Promise.all([
        enc.sha1(testData).then(function (res) {
            check('sha1 result is plain Array', isPlainArray(res), true);
            check('sha1 hash vector', enc.bytesToHex(res), expectedSha1);
        }),
        enc.sha256(testData).then(function (res) {
            check('sha256 result is plain Array', isPlainArray(res), true);
            check('sha256 hash vector', enc.bytesToHex(res), expectedSha256);
        }),
        enc.sha384(testData).then(function (res) {
            check('sha384 result is plain Array', isPlainArray(res), true);
            check('sha384 hash vector', enc.bytesToHex(res), expectedSha384);
        }),
        enc.sha512(testData).then(function (res) {
            check('sha512 result is plain Array', isPlainArray(res), true);
            check('sha512 hash vector', enc.bytesToHex(res), expectedSha512);
        }),
        enc.digest('SHA-256', testData).then(function (res) {
            check('digest SHA-256', enc.bytesToHex(res), expectedSha256);
        })
    ]).then(function () {
        var r0 = enc.randomBytes(0);
        check('randomBytes(0) is plain array', isPlainArray(r0), true);
        check('randomBytes(0) length', r0.length, 0);

        var r32 = enc.randomBytes(32);
        check('randomBytes(32) is plain array', isPlainArray(r32), true);
        check('randomBytes(32) length', r32.length, 32);

        var r70k = enc.randomBytes(70000);
        check('randomBytes(70000) length (exceeds 64KB quota)', r70k.length, 70000);

        checkThrows('randomBytes negative length', function () { enc.randomBytes(-1); });
        checkThrows('randomBytes non-integer', function () { enc.randomBytes(1.5); });
        checkThrows('randomBytes non-number', function () { enc.randomBytes('10'); });

        console.log('myencodingutil tests: ' + passed + ' passed, ' + failed + ' failed');
        if (failed > 0) {
            process.exitCode = 1;
        }
    });

    return { passed: passed, failed: failed };
}

testmyencodingutil();
