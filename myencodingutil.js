// myencodingutil.js

/**
 * Encoding / conversion utilities (base64, base64url, hex, UTF-8, PEM, byte arrays).
 *
 * Built only on standard primitives (atob/btoa, TextEncoder/TextDecoder, typed arrays); no Buffer, no window,
 * no third-party code.
 *
 * Works as a browser global (`myencodingutil`) and as a Node module (`require('./myencodingutil.js')`).
 *
 * Conventions
 *  - "bytes" outputs are plain JS Arrays of integers 0-255, because
 *    existing callers use .concat(), new Uint8Array(arr), JSON.stringify, etc.
 *  - "bytes" inputs may be a plain Array / array-like of integers, a Uint8Array (or any typed array /
 *    DataView, viewed as raw bytes) or an ArrayBuffer. Values are taken modulo 256.
 *  - hex output is lower-case; hex input may be upper or lower case.
 *  - Non-string input where a string is required throws TypeError.
 *
 * Input tolerance:
 *  - base64 decoders skip every character outside the alphabet (whitespace, newlines, ...), stop at the
 *    first '=', and accept missing padding.
 *  - base64url decoders additionally accept the standard alphabet ('+', '/') and padding.
 *  - hex decoders ignore whitespace, accept upper/lower case, left-pad an odd-length string with '0'.
 */
(function (root, factory) {
    if (typeof module === 'object' && module.exports) {
        module.exports = factory();
    } else {
        root.myencodingutil = factory();
    }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
    'use strict';

    // Chunk size used with String.fromCharCode.apply; must be a multiple of 3 so that base64 of
    // consecutive chunks can simply be concatenated.
    var CHUNK = 0x3000;

    var HEX_CHARS = '0123456789abcdef';
    var HEX_TABLE = [];
    (function () {
        for (var i = 0; i < 256; i++) {
            HEX_TABLE.push(HEX_CHARS.charAt(i >> 4) + HEX_CHARS.charAt(i & 15));
        }
    })();

    var textEncoder = new TextEncoder();
    var textDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

    function requireString(s, name) {
        if (typeof s !== 'string') {
            throw new TypeError(name + ': expected a string');
        }
        return s;
    }

    /**
     * Normalises any supported "bytes" input to a Uint8Array (may share memory with the input).
     */
    function toUint8Array(b) {
        if (b instanceof Uint8Array) {
            return b;
        }
        if (b instanceof ArrayBuffer) {
            return new Uint8Array(b);
        }
        if (ArrayBuffer.isView(b)) {
            return new Uint8Array(b.buffer, b.byteOffset, b.byteLength);
        }
        if (b != null && typeof b === 'object' && typeof b.length === 'number') {
            return Uint8Array.from(b);
        }
        throw new TypeError('expected a byte array, Uint8Array or ArrayBuffer');
    }

    function u8ToBinaryString(u8) {
        var parts = [];
        for (var i = 0; i < u8.length; i += CHUNK) {
            parts.push(String.fromCharCode.apply(null, u8.subarray(i, i + CHUNK)));
        }
        return parts.join('');
    }

    function binaryStringToU8(bin) {
        var u8 = new Uint8Array(bin.length);
        for (var i = 0; i < bin.length; i++) {
            u8[i] = bin.charCodeAt(i);
        }
        return u8;
    }

    function u8ToB64(u8) {
        var parts = [];
        for (var i = 0; i < u8.length; i += CHUNK) {
            parts.push(btoa(String.fromCharCode.apply(null, u8.subarray(i, i + CHUNK))));
        }
        return parts.join('');
    }

    /**
     * Decodes base64 text, tolerant of sloppy input: characters outside the alphabet are
     * skipped, decoding stops at the first '=', padding is optional. A single trailing base64 character
     * (6 bits, cannot form a byte) is dropped.
     */
    function b64ToU8(s, allowUrlAlphabet) {
        requireString(s, 'base64');
        var end = s.indexOf('=');
        if (end >= 0) {
            s = s.substring(0, end);
        }
        if (allowUrlAlphabet) {
            s = s.replace(/-/g, '+').replace(/_/g, '/');
        }
        s = s.replace(/[^A-Za-z0-9+\/]/g, '');
        var rem = s.length % 4;
        if (rem === 1) {
            s = s.substring(0, s.length - 1);
        } else if (rem === 2) {
            s += '==';
        } else if (rem === 3) {
            s += '=';
        }
        return binaryStringToU8(atob(s));
    }

    function hexToU8(hex) {
        requireString(hex, 'hex');
        hex = hex.replace(/\s+/g, '');
        if (/[^0-9a-fA-F]/.test(hex)) {
            throw new Error('hex: invalid character');
        }
        if (hex.length % 2 === 1) {
            hex = '0' + hex;
        }
        var u8 = new Uint8Array(hex.length / 2);
        for (var i = 0; i < u8.length; i++) {
            u8[i] = parseInt(hex.substr(2 * i, 2), 16);
        }
        return u8;
    }

    function u8ToHex(u8) {
        var parts = new Array(u8.length);
        for (var i = 0; i < u8.length; i++) {
            parts[i] = HEX_TABLE[u8[i]];
        }
        return parts.join('');
    }

    function u8ToUtf8(u8) {
        // throws TypeError on malformed UTF-8
        return textDecoder.decode(u8);
    }

    function utf8ToU8(s) {
        requireString(s, 'utf8');
        // TextEncoder would silently replace lone surrogates with U+FFFD, so throw instead.
        for (var i = 0; i < s.length; i++) {
            var c = s.charCodeAt(i);
            if (c >= 0xD800 && c <= 0xDBFF) {
                var d = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
                if (d < 0xDC00 || d > 0xDFFF) {
                    throw new Error('utf8: malformed string (lone surrogate)');
                }
                i++;
            } else if (c >= 0xDC00 && c <= 0xDFFF) {
                throw new Error('utf8: malformed string (lone surrogate)');
            }
        }
        return textEncoder.encode(s);
    }

    function toArray(u8) {
        return Array.from(u8);
    }

    // ---------------------------------------------------------------- bytes <-> base64 / hex

    /** base64 string -> plain Array of bytes. */
    function b64ToBytes(b64) { return toArray(b64ToU8(b64, false)); }

    /** base64url (or base64) string -> plain Array of bytes. */
    function b64uToBytes(b64u) { return toArray(b64ToU8(b64u, true)); }

    /** bytes -> base64 string with padding. */
    function bytesToB64(bytes) { return u8ToB64(toUint8Array(bytes)); }

    /** bytes -> base64url string without padding. */
    function bytesToB64u(bytes) { return b64ToB64u(bytesToB64(bytes)); }

    /** hex string -> plain Array of bytes. */
    function hexToBytes(hex) { return toArray(hexToU8(hex)); }

    /** bytes -> lower-case hex string. */
    function bytesToHex(bytes) { return u8ToHex(toUint8Array(bytes)); }

    // ---------------------------------------------------------------- string <-> string

    /** hex -> base64 with padding. */
    function hexToB64(hex) { return u8ToB64(hexToU8(hex)); }

    /** hex -> base64url without padding. */
    function hexToB64u(hex) { return b64ToB64u(hexToB64(hex)); }

    /** base64 -> lower-case hex. */
    function b64ToHex(b64) { return u8ToHex(b64ToU8(b64, false)); }

    /** base64url (or base64) -> lower-case hex. */
    function b64uToHex(b64u) { return u8ToHex(b64ToU8(b64u, true)); }

    /**
     * base64 -> base64url: removes '=' and maps '+' '/' to '-' '_'.
     * Pure string transform; other characters (e.g. newlines) are left untouched.
     */
    function b64ToB64u(b64) {
        requireString(b64, 'base64');
        return b64.replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
    }

    /**
     * base64url -> base64: maps '-' '_' to '+' '/' and adds '=' padding when the
     * length is not a multiple of 4. Pure string transform; other characters are left untouched.
     */
    function b64uToB64(b64u) {
        requireString(b64u, 'base64url');
        var r = b64u;
        if (r.length % 4 === 2) {
            r += '==';
        } else if (r.length % 4 === 3) {
            r += '=';
        }
        return r.replace(/-/g, '+').replace(/_/g, '/');
    }

    // ---------------------------------------------------------------- UTF-8

    /** string -> UTF-8 bytes (plain Array). */
    function utf8ToBytes(s) { return toArray(utf8ToU8(s)); }

    /** UTF-8 bytes -> string. Throws on malformed UTF-8. A leading BOM is preserved. */
    function bytesToUtf8(bytes) { return u8ToUtf8(toUint8Array(bytes)); }

    /** hex of UTF-8 bytes -> string. */
    function hexToUtf8(hex) { return u8ToUtf8(hexToU8(hex)); }

    /** base64 of UTF-8 bytes -> string. */
    function b64ToUtf8(b64) { return u8ToUtf8(b64ToU8(b64, false)); }

    /** base64url of UTF-8 bytes -> string. */
    function b64uToUtf8(b64u) { return u8ToUtf8(b64ToU8(b64u, true)); }

    /** string -> lower-case hex of its UTF-8 bytes. */
    function utf8ToHex(s) { return u8ToHex(utf8ToU8(s)); }

    /** string -> base64 of its UTF-8 bytes. */
    function utf8ToB64(s) { return u8ToB64(utf8ToU8(s)); }

    /** string -> base64url of its UTF-8 bytes. */
    function utf8ToB64u(s) { return b64ToB64u(utf8ToB64(s)); }

    // ---------------------------------------------------------------- PEM

    /**
     * Returns the base64 body of the first PEM block in `pem`. If `label` (e.g. "CERTIFICATE") is given,
     * the first block with that label is used. Throws when no matching block is found.
     */
    function pemBody(pem, label) {
        requireString(pem, 'pem');
        var re = label === undefined
            ? /-----BEGIN ([^-]+)-----([^]*?)-----END \1-----/
            : new RegExp('-----BEGIN ' + label.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '-----([^]*?)-----END '
                + label.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '-----');
        var m = re.exec(pem);
        if (m === null) {
            throw new Error("can't find PEM block" + (label === undefined ? '' : ': ' + label));
        }
        return label === undefined ? m[2] : m[1];
    }

    /** PEM text -> plain Array of DER bytes. */
    function pemToBytes(pem, label) { return toArray(b64ToU8(pemBody(pem, label), false)); }

    /** PEM text -> lower-case hex of the DER bytes. */
    function pemToHex(pem, label) { return u8ToHex(b64ToU8(pemBody(pem, label), false)); }

    /**
     * bytes -> PEM text: "-----BEGIN <label>-----\n", base64 in lines of 64 characters, "-----END <label>-----\n"
     * (same layout as fidotools.certToPEM). `label` defaults to "CERTIFICATE".
     */
    function bytesToPem(bytes, label) {
        if (label === undefined) {
            label = 'CERTIFICATE';
        }
        var b64 = bytesToB64(bytes);
        var result = '-----BEGIN ' + label + '-----\n';
        for (var i = 0; i < b64.length; i += 64) {
            result += b64.substring(i, i + 64) + '\n';
        }
        return result + '-----END ' + label + '-----\n';
    }

    /** hex of DER bytes -> PEM text (see bytesToPem). */
    function hexToPem(hex, label) { return bytesToPem(hexToU8(hex), label); }

    // ---------------------------------------------------------------- generic helpers

    /** ArrayBuffer / Uint8Array / typed array / array-like -> plain Array of bytes. */
    function arrayBufferToBytes(buf) { return toArray(toUint8Array(buf)); }

    /** bytes -> a new ArrayBuffer containing a copy of the bytes. */
    function bytesToArrayBuffer(bytes) { return toUint8Array(bytes).slice().buffer; }

    /** Concatenates any number of byte inputs into one plain Array. */
    function concatBytes() {
        var result = [];
        for (var i = 0; i < arguments.length; i++) {
            var u8 = toUint8Array(arguments[i]);
            for (var j = 0; j < u8.length; j++) {
                result.push(u8[j]);
            }
        }
        return result;
    }

    /** True when both byte inputs hold the same bytes. */
    function equalBytes(a, b) {
        var x = toUint8Array(a);
        var y = toUint8Array(b);
        if (x.length !== y.length) {
            return false;
        }
        for (var i = 0; i < x.length; i++) {
            if (x[i] !== y[i]) {
                return false;
            }
        }
        return true;
    }

    // ---------------------------------------------------------------- hashing and random bytes

    /**
     * Returns the WebCrypto object (browsers, Node 19+). Looked up lazily, so that this file still loads in an
     * environment without it; only a call to digest() / randomBytes() throws.
     */
    function getCrypto() {
        var c = typeof globalThis !== 'undefined' ? globalThis.crypto : undefined;
        if (!c || typeof c.getRandomValues !== 'function') {
            throw new Error('WebCrypto (crypto) is not available in this environment');
        }
        return c;
    }

    /**
     * Hash of `bytes` using WebCrypto. `algorithmName` is a WebCrypto name: "SHA-1", "SHA-256", "SHA-384" or
     * "SHA-512". Returns a Promise of a plain Array of bytes.
     */
    function digest(algorithmName, bytes) {
        return new Promise(function (resolve) {
            var c = getCrypto();
            if (!c.subtle || typeof c.subtle.digest !== 'function') {
                throw new Error('WebCrypto (crypto.subtle) is not available in this environment');
            }
            var u8 = toUint8Array(bytes);
            resolve(c.subtle.digest(algorithmName, u8.slice()));
        }).then(function (result) {
            // new Uint8Array(buffer) also works for an ArrayBuffer from another realm (e.g. a vm sandbox)
            return toArray(new Uint8Array(result));
        });
    }

    /** SHA-1 of bytes; Promise of a plain Array. */
    function sha1(bytes) { return digest('SHA-1', bytes); }

    /** SHA-256 of bytes; Promise of a plain Array. */
    function sha256(bytes) { return digest('SHA-256', bytes); }

    /** SHA-384 of bytes; Promise of a plain Array. */
    function sha384(bytes) { return digest('SHA-384', bytes); }

    /** SHA-512 of bytes; Promise of a plain Array. */
    function sha512(bytes) { return digest('SHA-512', bytes); }

    // crypto.getRandomValues accepts at most 65536 bytes per call
    var RANDOM_QUOTA = 65536;

    /**
     * `n` cryptographically secure random bytes (synchronous), as a plain Array. `n` must be a non-negative
     * integer.
     */
    function randomBytes(n) {
        if (typeof n !== 'number' || !isFinite(n) || Math.floor(n) !== n || n < 0) {
            throw new TypeError('randomBytes: expected a non-negative integer length');
        }
        var c = getCrypto();
        var u8 = new Uint8Array(n);
        for (var i = 0; i < n; i += RANDOM_QUOTA) {
            c.getRandomValues(u8.subarray(i, Math.min(i + RANDOM_QUOTA, n)));
        }
        return toArray(u8);
    }

    return {
        // bytes <-> base64 / base64url / hex
        b64ToBytes: b64ToBytes,
        b64uToBytes: b64uToBytes,
        bytesToB64: bytesToB64,
        bytesToB64u: bytesToB64u,
        hexToBytes: hexToBytes,
        bytesToHex: bytesToHex,
        // string <-> string
        hexToB64: hexToB64,
        hexToB64u: hexToB64u,
        b64ToHex: b64ToHex,
        b64uToHex: b64uToHex,
        b64ToB64u: b64ToB64u,
        b64uToB64: b64uToB64,
        // UTF-8
        utf8ToBytes: utf8ToBytes,
        bytesToUtf8: bytesToUtf8,
        hexToUtf8: hexToUtf8,
        b64ToUtf8: b64ToUtf8,
        b64uToUtf8: b64uToUtf8,
        utf8ToHex: utf8ToHex,
        utf8ToB64: utf8ToB64,
        utf8ToB64u: utf8ToB64u,
        // PEM
        pemToBytes: pemToBytes,
        pemToHex: pemToHex,
        bytesToPem: bytesToPem,
        hexToPem: hexToPem,
        // generic
        arrayBufferToBytes: arrayBufferToBytes,
        bytesToArrayBuffer: bytesToArrayBuffer,
        concatBytes: concatBytes,
        equalBytes: equalBytes,
        // hashing (async, WebCrypto) and random bytes
        digest: digest,
        sha1: sha1,
        sha256: sha256,
        sha384: sha384,
        sha512: sha512,
        randomBytes: randomBytes
    };
});
