// myasn1util.js

/**
 * Generic ASN.1 / BER / DER primitives shared by mykeyutil.js and mycertutil.js.
 *
 * Environment-neutral (UMD) module; depends only on myencodingutil.js and the JavaScript language itself.
 * This file is shared, byte-for-byte identical, between fido2-node-clients, fido2viewer and the CMS.
 *
 * Node:    const myasn1util = require('./myasn1util.js');
 * Browser: <script src="myencodingutil.js"></script> first, then <script src="myasn1util.js"></script> => global `myasn1util`
 *
 * Browser script order for the shared utilities:
 *   myencodingutil.js, myasn1util.js, mykeyutil.js, mycertutil.js
 */
(function (root, factory) {
    if (typeof module === 'object' && module.exports) {
        module.exports = factory(require('./myencodingutil.js'));
    } else {
        root.myasn1util = factory(root.myencodingutil);
    }
})(typeof globalThis !== 'undefined' ? globalThis : this, function (enc) {

/**
 * Extracts the bytes from an array beginning at index start, and continuing until
 * index end-1 or the end of the array is reached. Pass -1 for end if you want to
 * parse till the end of the array.
 */
function bytesFromArray(o, start, end) {
	// o may be a normal array of bytes, or it could be a JSON encoded Uint8Array
	let len = o.length;
	if (len == null) {
		len = Object.keys(o).length;
	}

	let result = [];
	for (let i = start; (end == -1 || i < end) && i < len; i++) {
		result.push(o[i]);
	}
	return result;
}

function berToJavaScript(byteArray) {
    "use strict";
    var result = {};
    var position = 0;

    result.cls              = getClass();
    result.structured       = getStructured();
    result.tag              = getTag();
    var length              = getLength(); // As encoded, which may be special value 0

    if (length === 0x80) {
        length = 0;
        while (byteArray[position + length] !== 0 || byteArray[position + length + 1] !== 0) {
            length += 1;
        }
        result.byteLength   = position + length + 2;
        result.contents     = bytesFromArray(byteArray, position, position + length);
    } else {
        result.byteLength   = position + length;
        result.contents     = bytesFromArray(byteArray, position, result.byteLength);
    }

    result.raw              = bytesFromArray(byteArray,0, result.byteLength); // May not be the whole input array
    return result;

    function getClass() {
        var cls = (byteArray[position] & 0xc0) / 64;
        // Consumes no bytes
        return cls;
    }

    function getStructured() {
        var structured = ((byteArray[0] & 0x20) === 0x20);
        // Consumes no bytes
        return structured;
    }

    function getTag() {
        var tag = byteArray[0] & 0x1f;
        position += 1;
        if (tag === 0x1f) {
            tag = 0;
            while (byteArray[position] >= 0x80) {
                tag = tag * 128 + byteArray[position] - 0x80;
                position += 1;
            }
            tag = tag * 128 + (byteArray[position] & 0x7f);
            position += 1;
        }
        return tag;
    }

    function getLength() {
        var length = 0;

        if (byteArray[position] < 0x80) {
            length = byteArray[position];
            position += 1;
        } else {
            var numberOfDigits = byteArray[position] & 0x7f;
            position += 1;
            length = 0;
            for (var i=0; i<numberOfDigits; i++) {
                length = length * 256 + byteArray[position];
                position += 1;
            }
        }
        return length;
    }
}

function berListToJavaScript(byteArray) {
    var result = new Array();
    var nextPosition = 0;
    while (nextPosition < byteArray.length) {
        var nextPiece = berToJavaScript(bytesFromArray(byteArray,nextPosition, -1));
        result.push(nextPiece);
        nextPosition += nextPiece.byteLength;
    }
    return result;
}

/**
 * Decodes one BER/DER TLV and, recursively, everything inside its constructed elements.
 * @param {number[]} byteArray the TLV bytes (anything after the first complete TLV is ignored)
 * @returns {{cls: number, structured: boolean, tag: number, byteLength: number, contents: number[], raw: number[], sub: Array|null}}
 *   the berToJavaScript result with an extra `sub`: the decoded children (in order) of a constructed element, or null for a
 *   primitive one. Use berTypeName(node) for a readable name, and node.contents for the V bytes.
 */
function berDecode(byteArray) {
    return berDecodeTree(berToJavaScript(byteArray));
}

function berDecodeTree(piece) {
    piece.sub = piece.structured ? berListToJavaScript(piece.contents).map(berDecodeTree) : null;
    return piece;
}

const UNIVERSAL_TYPE_NAMES = {
    0: "EOC", 1: "BOOLEAN", 2: "INTEGER", 3: "BIT_STRING", 4: "OCTET_STRING", 5: "NULL", 6: "OBJECT_IDENTIFIER",
    7: "ObjectDescriptor", 8: "EXTERNAL", 9: "REAL", 10: "ENUMERATED", 11: "EMBEDDED_PDV", 12: "UTF8String",
    16: "SEQUENCE", 17: "SET", 18: "NumericString", 19: "PrintableString", 20: "TeletexString", 21: "VideotexString",
    22: "IA5String", 23: "UTCTime", 24: "GeneralizedTime", 25: "GraphicString", 26: "VisibleString",
    27: "GeneralString", 28: "UniversalString", 30: "BMPString"
};

/**
 * @param {{cls: number, tag: number}} piece a berToJavaScript / berDecode result
 * @returns {string} the universal type name ("SEQUENCE", "OCTET_STRING", ...), "[n]" for a context-specific tag,
 *   or "Universal_n", "Application_n" or "Private_n" for anything else
 */
function berTypeName(piece) {
    switch (piece.cls) {
    case 0: return UNIVERSAL_TYPE_NAMES[piece.tag] || ("Universal_" + piece.tag);
    case 1: return "Application_" + piece.tag;
    case 2: return "[" + piece.tag + "]";
    default: return "Private_" + piece.tag;
    }
}

function berBitStringValue(byteArray) {
    return {
        unusedBits: byteArray[0],
        bytes: bytesFromArray(byteArray, 1, -1)
    };
}

function berObjectIdentifierValue(byteArray) {
    var oid = Math.floor(byteArray[0] / 40) + "." + byteArray[0] % 40;
    var position = 1;
    while(position < byteArray.length) {
        var nextInteger = 0;
        while (byteArray[position] >= 0x80) {
            nextInteger = nextInteger * 0x80 + (byteArray[position] & 0x7f);
            position += 1;
        }
        nextInteger = nextInteger * 0x80 + byteArray[position];
        position += 1;
        oid += "." + nextInteger;
    }
    return oid;
}

function isSequence(piece) {
    return piece.cls === 0 && piece.tag === 16 && piece.structured;
}

/**
 * Normalises a certificate to DER bytes.
 * @param input DER bytes (Array, Uint8Array, ArrayBuffer), a PEM string, or a bare base64 body string
 * @returns {number[]} DER bytes as a plain Array
 */
function certToDERBytes(input) {
    let bytes;
    if (typeof input === "string") {
        bytes = (input.indexOf("-----BEGIN") >= 0) ? enc.pemToBytes(input) : enc.b64ToBytes(input);
    } else {
        bytes = enc.arrayBufferToBytes(input);
    }
    if (bytes.length === 0 || bytes[0] !== 0x30) {
        throw new Error("Not an X.509 certificate: expected DER bytes starting with a SEQUENCE");
    }
    return bytes;
}

/**
 * Extracts the SubjectPublicKeyInfo of an X.509 certificate without parsing anything else in it (so, unlike a full
 * certificate parse, an unusual extension can not make it fail). Handles v1 certificates (no [0] version element).
 * @param input the certificate: DER bytes (Array, Uint8Array, ArrayBuffer), a PEM string, or a bare base64 body string
 * @returns {{algorithm: string, spkiBytes: number[], keyBitsBytes: number[]}}
 *   algorithm: the OID of the SubjectPublicKeyInfo algorithm, e.g. "1.2.840.10045.2.1" for EC.
 *   spkiBytes: DER of the whole SubjectPublicKeyInfo.
 *   keyBitsBytes: the subjectPublicKey BIT STRING contents without the unused-bits byte.
 */
function getCertificateSPKI(input) {
    const top = berToJavaScript(certToDERBytes(input));
    if (!isSequence(top)) {
        throw new Error("Not an X.509 certificate: wrong data type");
    }
    const parts = berListToJavaScript(top.contents);
    if (parts.length !== 3 || !isSequence(parts[0]) || !isSequence(parts[1])
        || parts[2].cls !== 0 || parts[2].tag !== 3 || parts[2].structured) {
        throw new Error("Not an X.509 certificate: bad top level structure");
    }
    const tbsKids = berListToJavaScript(parts[0].contents);
    const hasVersion = tbsKids.length > 0 && tbsKids[0].cls === 2 && tbsKids[0].tag === 0;
    const offset = hasVersion ? 1 : 0; // index of the serialNumber element
    if (tbsKids.length < offset + 6) {
        throw new Error("Bad TBS Certificate. There are fewer than the required children.");
    }
    const spki = tbsKids[offset + 5];
    if (!isSequence(spki)) {
        throw new Error("Bad SPKI. Not a SEQUENCE.");
    }
    const pieces = berListToJavaScript(spki.contents);
    if (pieces.length !== 2 || !isSequence(pieces[0]) || pieces[1].cls !== 0 || pieces[1].tag !== 3 || pieces[1].structured) {
        throw new Error("Bad SubjectPublicKeyInfo. Wrong child objects.");
    }
    const algPieces = berListToJavaScript(pieces[0].contents);
    if (algPieces.length < 1 || algPieces[0].cls !== 0 || algPieces[0].tag !== 6 || algPieces[0].structured) {
        throw new Error("Bad algorithm identifier. Does not begin with an OBJECT IDENTIFIER.");
    }
    return {
        algorithm: berObjectIdentifierValue(algPieces[0].contents),
        spkiBytes: spki.raw,
        keyBitsBytes: berBitStringValue(pieces[1].contents).bytes
    };
}

// ---------------------------------------------------------------- DER encoding
// Generic DER encoders. Every function returns a plain Array of bytes; "bytes" arguments may be anything
// that myencodingutil accepts (Array, Uint8Array, ArrayBuffer).

/** DER length octets for a content length. */
function derLength(len) {
    if (typeof len !== 'number' || !isFinite(len) || len < 0 || Math.floor(len) !== len) {
        throw new Error("Bad DER length: " + len);
    }
    if (len < 0x80) {
        return [len];
    }
    var bytes = [];
    while (len > 0) {
        bytes.unshift(len % 256);
        len = Math.floor(len / 256);
    }
    return [0x80 | bytes.length].concat(bytes);
}

/** Tag, length and the concatenation of the contents. `tag` is the single identifier octet. */
function tlv(tag) {
    var contents = Array.prototype.slice.call(arguments, 1);
    var content = enc.concatBytes.apply(null, contents);
    return [tag].concat(derLength(content.length), content);
}

function derSequence() { return tlv.apply(null, [0x30].concat(Array.prototype.slice.call(arguments))); }
function derSet() { return tlv.apply(null, [0x31].concat(Array.prototype.slice.call(arguments))); }
function derBoolean(v) { return tlv(0x01, [v ? 0xff : 0x00]); }
function derOctetString(bytes) { return tlv(0x04, bytes); }
function derBitString(bytes, unusedBits) { return tlv(0x03, [unusedBits || 0], bytes); }

/** Non-negative INTEGER from big-endian magnitude bytes: leading zeros are removed, 0x00 is added if the top bit is set. */
function derInteger(bytes) {
    var b = enc.concatBytes(bytes);
    var i = 0;
    while (i < b.length - 1 && b[i] === 0) { i++; }
    b = b.slice(i);
    if (b.length === 0) {
        b = [0];
    }
    return tlv(0x02, (b[0] & 0x80) ? [0].concat(b) : b);
}

/** OBJECT IDENTIFIER from a dotted string such as "1.2.840.10045.4.3.2". */
function derOID(oid) {
    var parts = String(oid).split(".").map(function (p) {
        if (!/^[0-9]+$/.test(p)) {
            throw new Error("Bad OID: " + oid);
        }
        return parseInt(p, 10);
    });
    if (parts.length < 2) {
        throw new Error("Bad OID: " + oid);
    }
    var values = [parts[0] * 40 + parts[1]].concat(parts.slice(2));
    var bytes = [];
    values.forEach(function (v) {
        var arc = [v % 128];
        for (v = Math.floor(v / 128); v > 0; v = Math.floor(v / 128)) {
            arc.unshift((v % 128) | 0x80);
        }
        bytes = bytes.concat(arc);
    });
    return tlv(0x06, bytes);
}

return {
    bytesFromArray: bytesFromArray,
    berToJavaScript: berToJavaScript,
    berListToJavaScript: berListToJavaScript,
    berDecode: berDecode,
    berTypeName: berTypeName,
    berBitStringValue: berBitStringValue,
    berObjectIdentifierValue: berObjectIdentifierValue,
    isSequence: isSequence,
    certToDERBytes: certToDERBytes,
    getCertificateSPKI: getCertificateSPKI,
    derLength: derLength,
    tlv: tlv,
    derSequence: derSequence,
    derSet: derSet,
    derBoolean: derBoolean,
    derOctetString: derOctetString,
    derBitString: derBitString,
    derInteger: derInteger,
    derOID: derOID
};
});
