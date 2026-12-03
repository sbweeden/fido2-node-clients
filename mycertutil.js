// mycertutil.js

// inspiration from https://blog.engelke.com/2014/10/21/web-crypto-and-x-509-certificates/

/**
 * Environment-neutral (UMD) module; depends on myencodingutil.js, myasn1util.js, mykeyutil.js and the JavaScript
 * language itself. mykeyutil.js is used only by the certificate builder (buildCertificate), to sign.
 * This file is shared, byte-for-byte identical, between fido2-node-clients, fido2viewer and the CMS.
 * The BER/DER decoding primitives (berToJavaScript, berListToJavaScript, berDecode, berTypeName, ...) live in
 * myasn1util.js and are not re-exported from here.
 *
 * Node:    const mycertutil = require('./mycertutil.js');
 * Browser: <script src="myencodingutil.js"></script>, <script src="myasn1util.js"></script>,
 *          <script src="mykeyutil.js"></script>, then <script src="mycertutil.js"></script> => global `mycertutil`
 */
(function (root, factory) {
    if (typeof module === 'object' && module.exports) {
        module.exports = factory(require('./myencodingutil.js'), require('./myasn1util.js'), require('./mykeyutil.js'));
    } else {
        root.mycertutil = factory(root.myencodingutil, root.myasn1util, root.mykeyutil);
    }
})(typeof globalThis !== 'undefined' ? globalThis : this, function (enc, asn1, mykeyutil) {

const berToJavaScript = asn1.berToJavaScript;
const berListToJavaScript = asn1.berListToJavaScript;
const berBitStringValue = asn1.berBitStringValue;
const berObjectIdentifierValue = asn1.berObjectIdentifierValue;
const certToDERBytes = asn1.certToDERBytes;
const isSequence = asn1.isSequence;

const EXTENSION_ID_PROCESSORS = {
    "2.5.29.17": parseSubjectAltName
}

const SPK_ALG_PROCESSORS = {
    "1.3.101.112" : parsePublicKeyED25519,
    "1.2.840.10045.2.1": parseECPublicKey,
    "1.2.840.113549.1.1.1": parseRSAKey,
    "2.16.840.1.101.3.4.3.17": parseMLDSA44,
    "2.16.840.1.101.3.4.3.18": parseMLDSA65,
    "2.16.840.1.101.3.4.3.19": parseMLDSA87
}

const OID_TO_COSE_PARAMS = {
    "1.2.840.10045.3.1.7": {
        kty: 2,
        alg: -7,
        crv: 1
    },
    "1.3.132.0.34": {
        kty: 2,
        alg: -35,
        crv: 2
    },
    "1.3.132.0.35": {
        kty: 2,
        alg: -36,
        crv: 3
    }
}


function parseCertificate(byteArray) {
    var asn1 = berToJavaScript(byteArray);
    if (asn1.cls !== 0 || asn1.tag !== 16 || !asn1.structured) {
        throw new Error("This can't be an X.509 certificate. Wrong data type.");
    }

    var cert = {asn1: asn1};  // Include the raw parser result for debugging
    var pieces = berListToJavaScript(asn1.contents);
    if (pieces.length !== 3) {
        throw new Error("Certificate contains more than the three specified children.");
    }

    cert.tbsCertificate     = parseTBSCertificate(pieces[0]);
    cert.signatureAlgorithm = parseAlgorithmIdentifier(pieces[1]);
    cert.signatureValue     = parseSignatureValue(pieces[2]);

    return cert;
}

function parseSignatureValue(asn1) {
    if (asn1.cls !== 0 || asn1.tag !== 3 || asn1.structured) {
        throw new Error("Bad signature value. Not a BIT STRING.");
    }
    var sig = {asn1: asn1};   // Useful for debugging
    sig.bits = berBitStringValue(asn1.contents);
    return sig;
}

function parseAlgorithmIdentifier(asn1) {
    if (asn1.cls !== 0 || asn1.tag !== 16 || !asn1.structured) {
        throw new Error("Bad algorithm identifier. Not a SEQUENCE.");
    }
    var alg = {asn1: asn1};
    var pieces = berListToJavaScript(asn1.contents);
    if (pieces.length > 2) {
        throw new Error("Bad algorithm identifier. Contains too many child objects.");
    }
    var encodedAlgorithm = pieces[0];
    if (encodedAlgorithm.cls !== 0 || encodedAlgorithm.tag !== 6 || encodedAlgorithm.structured) {
        throw new Error("Bad algorithm identifier. Does not begin with an OBJECT IDENTIFIER.");
    }
    alg.algorithm = berObjectIdentifierValue(encodedAlgorithm.contents);
    if (pieces.length === 2) {
        alg.parameters = {asn1: pieces[1]}; // Don't need this now, so not parsing it
    } else {
        alg.parameters = null;  // It is optional
    }
    return alg;
}

function parseTBSCertificate(asn1) {
    if (asn1.cls !== 0 || asn1.tag !== 16 || !asn1.structured) {
        throw new Error("This can't be a TBSCertificate. Wrong data type.");
    }
    var tbs = {asn1: asn1};  // Include the raw parser result for debugging
    var pieces = berListToJavaScript(asn1.contents);
    if (pieces.length < 7) {
        throw new Error("Bad TBS Certificate. There are fewer than the seven required children.");
    }
    tbs.version = pieces[0];
    tbs.serialNumber = pieces[1];
    tbs.signature = parseAlgorithmIdentifier(pieces[2]);
    tbs.issuer = pieces[3];
    tbs.validity = pieces[4];
    tbs.subject = pieces[5];
    tbs.subjectPublicKeyInfo = parseSubjectPublicKeyInfo(pieces[6]);

    if (pieces.length > 7) {
        let extensions = parseExtensions(pieces[7]);
        if (extensions != null && extensions.length > 0) {
            tbs.extensions = extensions;
        }
    }

    return tbs;  // Ignore optional fields for now
}

function parseSubjectPublicKeyInfo(asn1) {
    if (asn1.cls !== 0 || asn1.tag !== 16 || !asn1.structured) {
        throw new Error("Bad SPKI. Not a SEQUENCE.");
    }
    var spki = {asn1: asn1};
    var pieces = berListToJavaScript(asn1.contents);
    if (pieces.length !== 2) {
        throw new Error("Bad SubjectPublicKeyInfo. Wrong number of child objects.");
    }
    spki.algorithm = parseAlgorithmIdentifier(pieces[0]);
    spki.bits = berBitStringValue(pieces[1].contents);
    return spki;
}

function parseExtensions(asn1) {
    let result = null;
    // only a subset of known extensions are implemented
    if (asn1.cls !== 2 || asn1.tag !== 3 || !asn1.structured) {
        throw new Error("Bad Extensions - not a BIT STRING.");
    }

    if (asn1.contents != null && asn1.contents.length > 0) {
        result = parseExtensionsSequence(asn1.contents);
    }

    return result;
}

function parseExtensionsSequence(asn1) {
    let result = [];
    let extSequence = berToJavaScript(asn1);
    if (extSequence.cls !== 0 || extSequence.tag !== 16 || !extSequence.structured) {
        throw new Error("Bad Extensions Sequence - not a SEQUENCE.");
    }

    let extArray = berListToJavaScript(extSequence.contents);
    if (extArray != null && extArray.length > 0) {
        extArray.forEach(ext => {
            let parsedExtension = parseExtension(ext);
            if (parsedExtension != null) {
                result.push(parsedExtension);
            }
        });
    }
    return result;
}

function parseExtension(asn1) {
    let result = null;
    let critical = null;
    if (asn1.cls !== 0 || asn1.tag !== 16 || !asn1.structured) {
        throw new Error("Bad Extension - not a SEQUENCE.");
    }

    let extSequenceElements = berListToJavaScript(asn1.contents);
    if (extSequenceElements == null || (extSequenceElements.length != 2 && extSequenceElements.length != 3)) {
        throw new Error("Bad Extension - not a SEQUENCE of two or three elements.");
    }


    let extnID = berObjectIdentifierValue(extSequenceElements[0].contents);
    let nextIndex = 1;
    if (extSequenceElements.length > 2) {
        critical = parseBoolean(extSequenceElements[nextIndex]);
        if (critical == null) {
            throw new Error("Bad Extension - critical value not a boolean.");
        }
        nextIndex++;
    }
    let extensionOctetString = parseOctetString(extSequenceElements[nextIndex]);

    // what we do next depends entirely on the extension ID
    // this can develop over time, but for now we are only interested in 
    // coding up a solution to a subset of extensions
    let extensionProcessor = EXTENSION_ID_PROCESSORS[extnID];
    if (extensionProcessor != null) {
        let parsedExtensionContent = extensionProcessor(berToJavaScript(extensionOctetString));

        if (parsedExtensionContent != null) {
            result = {
                id: extnID,
                value: parsedExtensionContent
            };
            if (critical != null) {
                result["critical"] = critical;
            }
        }
    } else {
        //console.log("No extension processor defined for extension ID: " + extnID)
    }

    return result;
}

function parseBoolean(asn1) {
    if (asn1.cls !== 0 || asn1.tag !== 1) {
        throw new Error("Bad Boolean - not a BOOLEAN.");
    }
    return asn1.contents[0] === 0xFF;
}

function parseOID(asn1) {
    let result = null;
    if (asn1.cls !== 0 || asn1.tag !== 6) {
        throw new Error("Bad Extensions ID - not an OBJECT IDENTIFIER.");
    }

    if (asn1.contents.length > 0) {
        let resultStr = "";
        let i = 0;
        if (asn1.contents.length >= 1) {
            let firstByteVal = asn1.contents[i];
            resultStr = resultStr + Math.floor(firstByteVal/40) + "." + (firstByteVal % 40);
            i = i + 1;
            while (i < asn1.contents.length) {
                let n = 0;
                let byteVal = 0;
                do {
                    byteVal = asn1.contents[i];
                    n = n * 128 + (0x7F & byteVal)
                    i = i + 1
                } while (byteVal > 127 && i < asn1.contents.length);
                resultStr = resultStr + "." + n
            }
        }
        if (resultStr.length > 0) {
            result = resultStr;
        }
    }

    return result;
}

function parseOctetString(asn1) {
    let result = null;
    if (asn1.cls !== 0 || asn1.tag !== 4) {
        throw new Error("Bad Extensions value - not an OCTECT STRING.");
    }

    result = asn1.contents;

    return result;
}

function parseSubjectAltName(asn1) {
    let result = null;

    /* 
    * there can be several types of subjectAltName extensions.
    * Only the URI type has been implemented at present.
    */
    if (asn1.cls !== 0 || asn1.tag !== 16 || !asn1.structured) {
        throw new Error("Bad subjectAltName - not a SEQUENCE.");
    }

    result = [];

    let subjectAltNames = berListToJavaScript(asn1.contents);
    
    if (subjectAltNames != null && subjectAltNames.length > 0) {
        subjectAltNames.forEach(san => {
            // san.tag is the type of the name, 6 is URI
            if (san.tag === 6) {
                result.push({
                    type: "uri",
                    uri: bytesToString(san.contents)
                });
            } else {
                console.log("Not processing subjectAltName type: " + san.tag);
            }
        });
    }

    return result;
}

function bytesToString(byteArray) {
    return String.fromCharCode.apply(String, byteArray);
}

function removeLeadingZeroBytes(byteArray) {
    let result = byteArray;
    let i = 0;
    while (i < byteArray.length && byteArray[i] === 0) {
        i++;
    }
    if (i > 0) {
        result = byteArray.slice(i);
    }
    return result;
}

function parsePublicKeyED25519(pkSeq) {
    result = null;
    if (pkSeq.length === 2 && pkSeq[1].cls == 0 && pkSeq[1].tag === 3 && !pkSeq[1].structured) {
        result = {
            coseKey: {
                "1": 1, // kty
                "3": -8, // alg
                "-1": 6, // crv
                "-2": removeLeadingZeroBytes(pkSeq[1].contents)
            }
        }
    } else {
        console.log("parsePublicKeyED25519: unexpected pkSeq: " + JSON.stringify(pkSeq));
    }
    return result;
}

function parseECPublicKey(pkSeq) {
    result = null;

    // get the parameters from the algorithm sequence to determine the curve name
    let algIdSeq = berListToJavaScript(pkSeq[0].contents);
    if (algIdSeq.length === 2 && algIdSeq[1].cls === 0 && algIdSeq[1].tag === 6 && !algIdSeq[1].structured) {
        let curveOID = berObjectIdentifierValue(algIdSeq[1].contents);
        let coseParams = OID_TO_COSE_PARAMS[curveOID];
        if (coseParams != null) {
            if (pkSeq.length === 2 && pkSeq[1].cls == 0 && pkSeq[1].tag === 3 && !pkSeq[1].structured) {

                let pkBytesToInspect = removeLeadingZeroBytes(pkSeq[1].contents);
                if (pkBytesToInspect.length >= 1 && pkBytesToInspect[0] === 0x04) {
                    let xBytes = pkBytesToInspect.slice(1, (pkBytesToInspect.length-1) / 2 + 1);
                    let yBytes = pkBytesToInspect.slice((pkBytesToInspect.length-1) / 2 + 1);

                    result = {
                        coseKey: {
                            "1": coseParams.kty,
                            "3": coseParams.alg,
                            "-1": coseParams.crv,
                            "-2": xBytes,
                            "-3": yBytes
                        }
                    };
                } else {
                    console.log("parseECPublicKey: unexpected public key format: " + JSON.stringify(pkBytesToInspect));
                }
            } else {
                console.log("parseECPublicKey: unexpected pkSeq: " + JSON.stringify(pkSeq));
            }
        } else {
            console.log("parseECPublicKey: urecognized curveOID: " + curveOID);
        }
    } else {
        console.log("parseECPublicKey: unexpected algIdSeq: " + JSON.stringify(algIdSeq));
    }

    return result;
}

function parseRSAKey(pkSeq) {
    result = null;

    // get the n and exponent from the subjectPublicKey
    if (pkSeq.length === 2 && pkSeq[1].cls == 0 && pkSeq[1].tag === 3 && !pkSeq[1].structured) {
        let rsaPK = berToJavaScript(removeLeadingZeroBytes(pkSeq[1].contents));
        if (rsaPK.cls === 0 && rsaPK.tag === 16 && rsaPK.structured) {
            let rsaPKSeq = berListToJavaScript(rsaPK.contents);
            if (rsaPKSeq.length === 2 && rsaPKSeq[0].cls == 0 && rsaPKSeq[0].tag === 2 && !rsaPKSeq[0].structured
                && rsaPKSeq[1].cls == 0 && rsaPKSeq[1].tag === 2 && !rsaPKSeq[1].structured) {
                result = {
                    coseKey: {
                        "1": 3, // kty
                        //"3": -257, // alg - there is actually no way to know this with information avaialable in this function
                        "-1": removeLeadingZeroBytes(rsaPKSeq[0].contents), // n
                        "-2": removeLeadingZeroBytes(rsaPKSeq[1].contents), // exponent 65537
                    }
                };
            } else {
                console.log("parseRSAKey: unexpected rsaPKSeq: " + JSON.stringify(rsaPKSeq));    
            }
        } else {
            console.log("parseRSAKey: unexpected rsaPK: " + JSON.stringify(rsaPK));
        }
    } else {
        console.log("parseRSAKey: unexpected pkSeq: " + JSON.stringify(pkSeq));
    }

    return result;
}

function parseMLDSA44(pkSeq) {
    result = null;
    if (pkSeq.length === 2 && pkSeq[1].cls == 0 && pkSeq[1].tag === 3 && !pkSeq[1].structured) {
        result = {
            coseKey: {
                "1": 7, // kty
                "3": -48, // alg
                "-1": removeLeadingZeroBytes(pkSeq[1].contents), // pub
            }
        };
    } else {
        console.log("parseMLDSA44: unexpected pkSeq: " + JSON.stringify(pkSeq));
    }
    return result;
}

function parseMLDSA65(pkSeq) {
    result = null;
    if (pkSeq.length === 2 && pkSeq[1].cls == 0 && pkSeq[1].tag === 3 && !pkSeq[1].structured) {
        result = {
            coseKey: {
                "1": 7, // kty
                "3": -49, // alg
                "-1": removeLeadingZeroBytes(pkSeq[1].contents), // pub
            }
        };
    } else {
        console.log("parseMLDSA65: unexpected pkSeq: " + JSON.stringify(pkSeq));
    }
    return result;
}

function parseMLDSA87(pkSeq) {
    result = null;
    if (pkSeq.length === 2 && pkSeq[1].cls == 0 && pkSeq[1].tag === 3 && !pkSeq[1].structured) {
        result = {
            coseKey: {
                "1": 7, // kty
                "3": -50, // alg
                "-1": removeLeadingZeroBytes(pkSeq[1].contents), // pub
            }
        };
    } else {
        console.log("parseMLDSA87: unexpected pkSeq: " + JSON.stringify(pkSeq));
    }
    return result;
}

function parsePublicKeyBytes(byteArray) {
    let result = {};
    let pk = berToJavaScript(byteArray);
    if (pk.cls == 0 && pk.tag === 16 && pk.structured) {
        let pkSeq = berListToJavaScript(pk.contents);
        if (pkSeq.length === 2 && pkSeq[0].cls == 0 && pkSeq[0].tag === 16 && pkSeq[0].structured) {
            // parse algorithm identifier sequence
            let algIdSeq = berListToJavaScript(pkSeq[0].contents);
            if (algIdSeq.length >= 1 && algIdSeq[0].cls === 0 && algIdSeq[0].tag === 6 && !algIdSeq[0].structured) {
                // parse algorithm identifier
                let algorithmIdOID = berObjectIdentifierValue(algIdSeq[0].contents);
                result.algorithm = algorithmIdOID;

                let algProcessor = SPK_ALG_PROCESSORS[algorithmIdOID];
                if (algProcessor != null) {
                    let spk = algProcessor(pkSeq);
                    if (spk != null) {
                        result.subjectPublicKey = algProcessor(pkSeq);
                    }
                } else {
                    console.log("parsePublicKeyBytes: No subject public key algorithm processor written for algorithm: " + algorithmIdOID);
                }
            } else {
                console.log("parsePublicKeyBytes: Invalid algIdSeq for public key bytes: " + JSON.stringify(byteArray));
            }
        } else {
            console.log("parsePublicKeyBytes: Invalid pkSeq for public key bytes: " + JSON.stringify(byteArray));
        }
    } else {
        console.log("parsePublicKeyBytes: Invalid public key bytes: " + JSON.stringify(byteArray));
    }
    return result;
}


/*
 * ===========================================================================
 * Certificate helpers (X.509 structure, names, validity, extensions, text dump).
 *
 * Every helper takes the certificate as DER bytes (Array / Uint8Array / ArrayBuffer) or a PEM
 * string (with or without the BEGIN/END lines; whitespace and CRLF tolerant). Byte results are
 * plain Arrays of integers and hex strings are lower-case. Each call parses the certificate once.
 * These helpers have their own light-weight structure parse (instead of parseCertificate) so
 * that they also work for v1 certificates and are not affected by extension parsing.
 * ===========================================================================
 */


// signature algorithm OID -> { name, hash, coseAlg (null = none registered) }
const SIGNATURE_ALGORITHMS = {
    "1.2.840.113549.1.1.5":  { name: "SHA1withRSA",     hash: "SHA-1",   coseAlg: -65535 },
    "1.2.840.113549.1.1.11": { name: "SHA256withRSA",   hash: "SHA-256", coseAlg: -257 },
    "1.2.840.113549.1.1.12": { name: "SHA384withRSA",   hash: "SHA-384", coseAlg: -258 },
    "1.2.840.113549.1.1.13": { name: "SHA512withRSA",   hash: "SHA-512", coseAlg: -259 },
    "1.2.840.10045.4.1":     { name: "SHA1withECDSA",   hash: "SHA-1",   coseAlg: null },
    "1.2.840.10045.4.3.2":   { name: "SHA256withECDSA", hash: "SHA-256", coseAlg: -7 },
    "1.2.840.10045.4.3.3":   { name: "SHA384withECDSA", hash: "SHA-384", coseAlg: -35 },
    "1.2.840.10045.4.3.4":   { name: "SHA512withECDSA", hash: "SHA-512", coseAlg: -36 }
};

// SubjectPublicKeyInfo algorithm OID -> key type
const PUBLIC_KEY_TYPES = {
    "1.2.840.10045.2.1": "EC",
    "1.2.840.113549.1.1.1": "RSA",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "1.2.840.113549.1.9.16.3.17": "HSS-LMS"
};

// namedCurve OID -> NIST name
const EC_CURVE_NAMES = {
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521"
};

/**
 * Normalises a certificate to lower-case DER hex.
 */
function certToHex(input) {
    return enc.bytesToHex(certToDERBytes(input));
}

/**
 * Splits a certificate into its main parts. Handles v1 certificates (no [0] version element).
 */
function parseCertStructure(input) {
    const der = certToDERBytes(input);
    const top = berToJavaScript(der);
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
    return { tbs: parts[0], sigAlg: parts[1], sigValue: parts[2], tbsKids: tbsKids, hasVersion: hasVersion, offset: offset };
}

/**
 * @returns {number} certificate version as an integer 1-3 (1 when the [0] version element is absent)
 */
function getVersion(input) {
    const c = parseCertStructure(input);
    if (!c.hasVersion) {
        return 1;
    }
    const intBytes = berToJavaScript(c.tbsKids[0].contents).contents;
    let v = 0;
    for (let i = 0; i < intBytes.length; i++) {
        v = v * 256 + intBytes[i];
    }
    return v + 1;
}

/**
 * @returns {string} the serial number INTEGER contents as lower-case hex, including any leading 00
 */
function getSerialNumberHex(input) {
    const c = parseCertStructure(input);
    const serial = c.tbsKids[c.offset];
    if (serial.cls !== 0 || serial.tag !== 2 || serial.structured) {
        throw new Error("Bad serial number. Not an INTEGER.");
    }
    return enc.bytesToHex(serial.contents);
}

/**
 * @returns {number[]} the DER encoding (tag, length and contents) of the tbsCertificate, i.e. the bytes that are signed
 *  
 */
function getTBSCertificateBytes(input) {
    return parseCertStructure(input).tbs.raw;
}

/**
 * @returns {string} the OID of the outer signatureAlgorithm, e.g. "1.2.840.113549.1.1.11"
 */
function getSignatureAlgorithmOID(input) {
    return parseAlgorithmIdentifier(parseCertStructure(input).sigAlg).algorithm;
}

/**
 * @param oid a signature algorithm OID string
 * @returns {{name: string, hash: string, coseAlg: (number|null)}|null} null when the OID is not one of the known
 *   RSA PKCS#1 v1.5 / ECDSA algorithms. name is e.g. "SHA256withRSA"; coseAlg is null for SHA1withECDSA.
 */
function getSignatureAlgorithmInfo(oid) {
    const info = SIGNATURE_ALGORITHMS[oid];
    return info ? { name: info.name, hash: info.hash, coseAlg: info.coseAlg } : null;
}

/**
 * @returns {number[]} the signature BIT STRING contents without the unused-bits byte
 */
function getSignatureValueBytes(input) {
    return berBitStringValue(parseCertStructure(input).sigValue.contents).bytes;
}

/**
 * @returns {{type: (string|null), curve: (string|null), algorithmOID: string, curveOID: (string|null),
 *   spkiBytes: number[], keyBitsBytes: number[]}}
 *   type: "EC", "RSA", "Ed25519", "Ed448", "ML-DSA-44/65/87", "HSS-LMS" or null for an unknown algorithm OID.
 *   curve: "P-256", "P-384" or "P-521" for EC keys with a known named curve, otherwise null.
 *   spkiBytes: DER of the whole SubjectPublicKeyInfo.
 *   keyBitsBytes: the subjectPublicKey BIT STRING contents without the unused-bits byte (EC: 04||X||Y; RSA: DER RSAPublicKey).
 */
function getPublicKeyInfo(input) {
    const c = parseCertStructure(input);
    const spki = c.tbsKids[c.offset + 5];
    if (!isSequence(spki)) {
        throw new Error("Bad SPKI. Not a SEQUENCE.");
    }
    const pieces = berListToJavaScript(spki.contents);
    if (pieces.length !== 2 || pieces[1].cls !== 0 || pieces[1].tag !== 3 || pieces[1].structured) {
        throw new Error("Bad SubjectPublicKeyInfo. Wrong child objects.");
    }
    const alg = parseAlgorithmIdentifier(pieces[0]);
    const type = PUBLIC_KEY_TYPES[alg.algorithm] || null;
    let curveOID = null;
    if (type === "EC" && alg.parameters != null && alg.parameters.asn1.cls === 0 && alg.parameters.asn1.tag === 6) {
        curveOID = berObjectIdentifierValue(alg.parameters.asn1.contents);
    }
    return {
        type: type,
        curve: (curveOID != null && EC_CURVE_NAMES[curveOID]) || null,
        algorithmOID: alg.algorithm,
        curveOID: curveOID,
        spkiBytes: spki.raw,
        keyBitsBytes: berBitStringValue(pieces[1].contents).bytes
    };
}

// X.500 attribute type OID -> short name.
// An OID that is not in this table is shown as the dotted OID.
const ATTRIBUTE_TYPE_NAMES = {
    "2.5.4.3": "CN", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.6": "C",
    "2.5.4.9": "STREET", "0.9.2342.19200300.100.1.25": "DC", "0.9.2342.19200300.100.1.1": "UID", "2.5.4.4": "SN",
    "2.5.4.12": "T", "2.5.4.49": "DN", "1.2.840.113549.1.9.1": "E", "2.5.4.13": "description",
    "2.5.4.15": "businessCategory", "2.5.4.17": "postalCode", "2.5.4.5": "serialNumber",
    "2.5.4.45": "uniqueIdentifier", "2.5.4.97": "organizationIdentifier",
    "1.3.6.1.4.1.311.60.2.1.1": "jurisdictionOfIncorporationL",
    "1.3.6.1.4.1.311.60.2.1.2": "jurisdictionOfIncorporationSP",
    "1.3.6.1.4.1.311.60.2.1.3": "jurisdictionOfIncorporationC"
};

/**
 * Decodes the value of an AttributeTypeAndValue. BMPString (tag 30) is UTF-16BE; every other string type is
 * decoded as UTF-8, with a Latin-1 fallback when the bytes are not valid UTF-8 (a malformed value is still displayed).
 */
function decodeNameValue(piece) {
    const bytes = piece.contents;
    if (piece.cls === 0 && piece.tag === 30) {
        let s = "";
        for (let i = 0; i + 1 < bytes.length; i += 2) {
            s += String.fromCharCode(bytes[i] * 256 + bytes[i + 1]);
        }
        return s;
    }
    try {
        return enc.bytesToUtf8(bytes);
    } catch (e) {
        return String.fromCharCode.apply(null, bytes);
    }
}

/**
 * Converts a DER Name (SEQUENCE OF RelativeDistinguishedName) into the string form
 * used by getSubjectString() / getIssuerString(): "/C=SE/O=Yubico AB/CN=name".
 * Multi-valued RDNs are joined with "+". Only the first "+" in each attribute and the first "/" in
 * each RDN are escaped with a backslash (so a value containing several of them is not fully escaped).
 */
function nameToString(name) {
    if (name.cls !== 0 || name.tag !== 16 || !name.structured) {
        throw new Error("Bad Name. Not a SEQUENCE.");
    }
    const rdns = berListToJavaScript(name.contents).map(function (rdn) {
        if (rdn.cls !== 0 || rdn.tag !== 17 || !rdn.structured) {
            throw new Error("Bad RelativeDistinguishedName. Not a SET.");
        }
        const avas = berListToJavaScript(rdn.contents).map(function (ava) {
            const kids = (ava.cls === 0 && ava.tag === 16 && ava.structured) ? berListToJavaScript(ava.contents) : [];
            if (kids.length !== 2 || kids[0].cls !== 0 || kids[0].tag !== 6 || kids[0].structured) {
                throw new Error("Bad AttributeTypeAndValue.");
            }
            const oid = berObjectIdentifierValue(kids[0].contents);
            return (ATTRIBUTE_TYPE_NAMES[oid] || oid) + "=" + decodeNameValue(kids[1]);
        });
        return avas.map(function (a) { return a.replace(/\+/, "\\+"); }).join("+");
    });
    return "/" + rdns.map(function (r) { return r.replace(/\//, "\\/"); }).join("/");
}

/**
 * @returns {string} the subject as "/C=XX/O=org/CN=name"; an empty subject gives "/"
 */
function getSubjectString(input) {
    const c = parseCertStructure(input);
    return nameToString(c.tbsKids[c.offset + 4]);
}

/**
 * @returns {string} the issuer as "/C=XX/O=org/CN=name"
 */
function getIssuerString(input) {
    const c = parseCertStructure(input);
    return nameToString(c.tbsKids[c.offset + 2]);
}

/**
 * @returns {string} lower-case hex of the DER Name of the subject, including tag and length;
 *   an empty subject is "3000"
 */
function getSubjectHex(input) {
    const c = parseCertStructure(input);
    return enc.bytesToHex(c.tbsKids[c.offset + 4].raw);
}

/**
 * @returns {string} lower-case hex of the DER Name of the issuer, including tag and length
 */
function getIssuerHex(input) {
    const c = parseCertStructure(input);
    return enc.bytesToHex(c.tbsKids[c.offset + 2].raw);
}

// validity: [0] = notBefore, [1] = notAfter; returns the Time string exactly as encoded
function getValidityTimeString(input, index) {
    const c = parseCertStructure(input);
    const validity = c.tbsKids[c.offset + 3];
    if (!isSequence(validity)) {
        throw new Error("Bad Validity. Not a SEQUENCE.");
    }
    const times = berListToJavaScript(validity.contents);
    if (times.length !== 2 || times[index].cls !== 0 || (times[index].tag !== 23 && times[index].tag !== 24)) {
        throw new Error("Bad Validity. Expected two UTCTime / GeneralizedTime values.");
    }
    return String.fromCharCode.apply(null, times[index].contents);
}

/**
 * @returns {string} notBefore exactly as encoded: "YYMMDDHHMMSSZ" (UTCTime) or "YYYYMMDDHHMMSSZ" (GeneralizedTime)
 */
function getNotBefore(input) {
    return getValidityTimeString(input, 0);
}

/**
 * @returns {string} notAfter exactly as encoded, see getNotBefore
 */
function getNotAfter(input) {
    return getValidityTimeString(input, 1);
}

/**
 * Converts a certificate Time string ("YYMMDDHHMMSSZ" UTCTime or "YYYYMMDDHHMMSSZ" GeneralizedTime) to a Date.
 * A two digit year of 50 or more is 19YY, otherwise 20YY (RFC 5280 section 4.1.2.5.1).
 * @throws Error if the string is not in one of those two formats
 */
function certTimeToDate(timeString) {
    const m = (typeof timeString === "string") ? /^(\d{2}|\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/.exec(timeString) : null;
    if (m == null || (m[1].length === 2 && timeString.length !== 13) || (m[1].length === 4 && timeString.length !== 15)) {
        throw new Error("Bad certificate time: " + timeString);
    }
    let year = parseInt(m[1], 10);
    if (m[1].length === 2) {
        year += (year >= 50) ? 1900 : 2000;
    }
    const d = new Date(0);
    d.setUTCFullYear(year, parseInt(m[2], 10) - 1, parseInt(m[3], 10));
    d.setUTCHours(parseInt(m[4], 10), parseInt(m[5], 10), parseInt(m[6], 10), 0);
    return d;
}

/**
 * Walks the certificate extensions (the optional [3] element of the tbsCertificate) and returns every
 * extension in certificate order, whatever its OID (parseCertificate only keeps the few it knows about).
 * @returns {{oid: string, critical: boolean, valueBytes: number[], valueTLVBytes: number[]}[]} an empty Array when the
 *   certificate has no extensions. For each entry:
 *   - valueTLVBytes: the contents of the extnValue OCTET STRING, i.e. the complete DER encoding (tag, length, contents)
 *     of the extension value. Pass it straight to myasn1util.berDecode(valueTLVBytes), which takes a plain Array of bytes.
 *   - valueBytes: the contents (V) of that value without its own tag and length
 *     (e.g. the 16 AAGUID bytes of an extension whose value is an OCTET STRING).
 *   - critical: true when the extension has a BOOLEAN that is not 0.
 */
function getExtensions(input) {
    const c = parseCertStructure(input);
    let wrapper = null;
    for (let i = c.offset + 6; i < c.tbsKids.length; i++) {
        if (c.tbsKids[i].cls === 2 && c.tbsKids[i].tag === 3) {
            wrapper = c.tbsKids[i];
        }
    }
    if (wrapper == null) {
        return [];
    }
    const seq = berToJavaScript(wrapper.contents);
    if (!isSequence(seq)) {
        throw new Error("Bad Extensions. Not a SEQUENCE.");
    }
    return berListToJavaScript(seq.contents).map(function (ext) {
        const kids = isSequence(ext) ? berListToJavaScript(ext.contents) : [];
        if (kids.length !== 2 && kids.length !== 3) {
            throw new Error("Bad Extension. Not a SEQUENCE of two or three elements.");
        }
        if (kids[0].cls !== 0 || kids[0].tag !== 6 || kids[0].structured) {
            throw new Error("Bad Extension. The extnID is not an OBJECT IDENTIFIER.");
        }
        let critical = false;
        if (kids.length === 3) {
            if (kids[1].cls !== 0 || kids[1].tag !== 1 || kids[1].structured) {
                throw new Error("Bad Extension. The critical value is not a BOOLEAN.");
            }
            critical = kids[1].contents.length > 0 && kids[1].contents[0] !== 0;
        }
        const octets = kids[kids.length - 1];
        if (octets.cls !== 0 || octets.tag !== 4 || octets.structured) {
            throw new Error("Bad Extension. The extnValue is not an OCTET STRING.");
        }
        const valueTLVBytes = octets.contents;
        return {
            oid: berObjectIdentifierValue(kids[0].contents),
            critical: critical,
            valueBytes: valueTLVBytes.length > 0 ? berToJavaScript(valueTLVBytes).contents : [],
            valueTLVBytes: valueTLVBytes
        };
    });
}

/**
 * Looks up an extension by OID.
 * @param input the certificate (see the input rule above)
 * @param {string} oid dotted OID, e.g. "1.3.6.1.4.1.45724.1.1.4"
 * @returns {{oid: string, critical: boolean, valueBytes: number[], valueTLVBytes: number[]}|null} the first extension with
 *   that OID (see getExtensions for the fields), or null when the certificate has no such extension or no extensions at all
 */
function getExtension(input, oid) {
    const all = getExtensions(input);
    for (let i = 0; i < all.length; i++) {
        if (all[i].oid === oid) {
            return all[i];
        }
    }
    return null;
}

/**
 * @returns {{critical: boolean, kid?: {hex: string}, sn?: {hex: string}}|null} the authorityKeyIdentifier extension
 *   (2.5.29.35): kid.hex is the lower-case keyIdentifier ([0]), present only when the extension has one; sn.hex the authorityCertSerialNumber ([2]). authorityCertIssuer ([1]) is not decoded.
 *   null when the extension is absent. Callers upper-case kid.hex to look it up in akiToMetadata.
 */
function getAuthorityKeyIdentifier(input) {
    const ext = getExtension(input, "2.5.29.35");
    if (ext == null) {
        return null;
    }
    const seq = berToJavaScript(ext.valueTLVBytes);
    if (!isSequence(seq)) {
        throw new Error("Bad authorityKeyIdentifier. Not a SEQUENCE.");
    }
    const result = { critical: ext.critical };
    berListToJavaScript(seq.contents).forEach(function (piece) {
        if (piece.cls === 2 && !piece.structured && piece.tag === 0) {
            result.kid = { hex: enc.bytesToHex(piece.contents) };
        } else if (piece.cls === 2 && !piece.structured && piece.tag === 2) {
            result.sn = { hex: enc.bytesToHex(piece.contents) };
        }
    });
    return result;
}

/**
 * @returns {{critical: boolean, kid: {hex: string}}|null} the subjectKeyIdentifier extension (2.5.29.14)
 *   (kid.hex lower-case), or null when the extension is absent
 */
function getSubjectKeyIdentifier(input) {
    const ext = getExtension(input, "2.5.29.14");
    if (ext == null) {
        return null;
    }
    return { critical: ext.critical, kid: { hex: enc.bytesToHex(ext.valueBytes) } };
}

/**
 * @returns {{critical: boolean, cA: boolean, pathLen?: number}|null} the basicConstraints extension (2.5.29.19), or null
 *   when it is absent. cA is always a boolean (false when the BOOLEAN is absent).
 *   A BOOLEAN that is not 0 is true, as in BER. pathLen is present only when encoded.
 */
function getBasicConstraints(input) {
    const ext = getExtension(input, "2.5.29.19");
    if (ext == null) {
        return null;
    }
    const seq = berToJavaScript(ext.valueTLVBytes);
    if (!isSequence(seq)) {
        throw new Error("Bad basicConstraints. Not a SEQUENCE.");
    }
    const result = { critical: ext.critical, cA: false };
    berListToJavaScript(seq.contents).forEach(function (piece) {
        if (piece.cls === 0 && piece.tag === 1 && !piece.structured) {
            result.cA = piece.contents.length > 0 && piece.contents[0] !== 0;
        } else if (piece.cls === 0 && piece.tag === 2 && !piece.structured) {
            let n = 0;
            piece.contents.forEach(function (b) { n = n * 256 + b; });
            result.pathLen = n;
        } else {
            throw new Error("Bad basicConstraints. Unexpected element.");
        }
    });
    return result;
}

// ---- readable certificate text ----

const KEY_USAGE_NAMES = ["digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment", "keyAgreement",
    "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"];

const EXTENDED_KEY_USAGE_NAMES = {
    "1.3.6.1.5.5.7.3.1": "serverAuth", "1.3.6.1.5.5.7.3.2": "clientAuth", "1.3.6.1.5.5.7.3.3": "codeSigning",
    "1.3.6.1.5.5.7.3.4": "emailProtection", "1.3.6.1.5.5.7.3.8": "timeStamping", "1.3.6.1.5.5.7.3.9": "OCSPSigning",
    "2.5.29.37.0": "anyExtendedKeyUsage", "2.23.133.8.3": "tcg-kp-AIKCertificate"
};

// extension OID -> display name for the extensions that are decoded by formatExtensionLines (or well known to this app)
const EXTENSION_NAMES = {
    "2.5.29.14": "subjectKeyIdentifier", "2.5.29.15": "keyUsage", "2.5.29.17": "subjectAltName",
    "2.5.29.19": "basicConstraints", "2.5.29.31": "cRLDistributionPoints", "2.5.29.32": "certificatePolicies",
    "2.5.29.35": "authorityKeyIdentifier", "2.5.29.37": "extKeyUsage", "1.3.6.1.5.5.7.1.1": "authorityInfoAccess",
    "1.3.6.1.4.1.45724.1.1.4": "id-fido-gen-ce-aaguid"
};

const MAX_UNKNOWN_EXTENSION_BYTES = 64;

function bytesToAscii(bytes) {
    return String.fromCharCode.apply(null, bytes);
}

function bytesToNumberOrHex(bytes) {
    return bytes.length <= 6 ? String(bytes.reduce(function (n, b) { return n * 256 + b; }, 0)) : "0x" + enc.bytesToHex(bytes);
}

/**
 * Decodes the GeneralName elements of a GeneralNames SEQUENCE (or of the contents of a [0] fullName) into
 * "dns:host", "email:a@b", "uri:http://...", "ip:1.2.3.4", "dn:/C=SE/CN=x", "oid:1.2.3" or "[tag]:hex".
 */
function generalNamesToLines(pieces) {
    return pieces.map(function (p) {
        if (p.cls !== 2) {
            return "other:" + enc.bytesToHex(p.raw);
        }
        switch (p.tag) {
            case 1: return "email:" + bytesToAscii(p.contents);
            case 2: return "dns:" + bytesToAscii(p.contents);
            case 4: return "dn:" + nameToString(berToJavaScript(p.contents));
            case 6: return "uri:" + bytesToAscii(p.contents);
            case 7:
                if (p.contents.length === 4) {
                    return "ip:" + p.contents.join(".");
                }
                if (p.contents.length === 16) {
                    return "ip:" + enc.bytesToHex(p.contents).match(/.{4}/g).join(":");
                }
                return "ip:" + enc.bytesToHex(p.contents);
            case 8: return "oid:" + berObjectIdentifierValue(p.contents);
            default: return "[" + p.tag + "]:" + enc.bytesToHex(p.contents);
        }
    });
}

function expectSequence(piece, what) {
    if (!isSequence(piece)) {
        throw new Error("Bad " + what + ". Not a SEQUENCE.");
    }
    return berListToJavaScript(piece.contents);
}

/**
 * @returns {string[]} the decoded lines (without indentation) for one extension; throws when it cannot be decoded,
 *   in which case formatCertificateText falls back to the generic hex listing.
 */
function formatExtensionLines(input, ext) {
    switch (ext.oid) {
        case "2.5.29.14": // subjectKeyIdentifier
            return [enc.bytesToHex(ext.valueBytes)];
        case "2.5.29.35": { // authorityKeyIdentifier
            const aki = getAuthorityKeyIdentifier(input);
            const lines = [];
            if (aki.kid) { lines.push("kid=" + aki.kid.hex); }
            if (aki.sn) { lines.push("serial=" + aki.sn.hex); }
            return lines.length > 0 ? lines : ["(no keyIdentifier)"];
        }
        case "2.5.29.19": { // basicConstraints
            const bc = getBasicConstraints(input);
            return ["cA=" + bc.cA + (bc.pathLen !== undefined ? ", pathLen=" + bc.pathLen : "")];
        }
        case "2.5.29.15": { // keyUsage
            const bits = berToJavaScript(ext.valueTLVBytes);
            if (bits.cls !== 0 || bits.tag !== 3 || bits.structured || bits.contents.length < 1) {
                throw new Error("Bad keyUsage. Not a BIT STRING.");
            }
            const names = [];
            for (let i = 0; i < KEY_USAGE_NAMES.length; i++) {
                const byte = bits.contents[1 + (i >> 3)];
                if (byte !== undefined && (byte & (0x80 >> (i & 7))) !== 0) {
                    names.push(KEY_USAGE_NAMES[i]);
                }
            }
            return [names.length > 0 ? names.join(", ") : "(none)"];
        }
        case "2.5.29.37": // extKeyUsage
            return [expectSequence(berToJavaScript(ext.valueTLVBytes), "extKeyUsage").map(function (p) {
                const oid = berObjectIdentifierValue(p.contents);
                return EXTENDED_KEY_USAGE_NAMES[oid] || oid;
            }).join(", ")];
        case "2.5.29.17": // subjectAltName
            return generalNamesToLines(expectSequence(berToJavaScript(ext.valueTLVBytes), "subjectAltName"));
        case "2.5.29.32": // certificatePolicies
            return expectSequence(berToJavaScript(ext.valueTLVBytes), "certificatePolicies").map(function (info) {
                return "policy oid: " + berObjectIdentifierValue(expectSequence(info, "PolicyInformation")[0].contents);
            });
        case "2.5.29.31": { // cRLDistributionPoints: only the fullName URIs etc. of each distributionPoint
            let lines = [];
            expectSequence(berToJavaScript(ext.valueTLVBytes), "cRLDistributionPoints").forEach(function (dp) {
                berListToJavaScript(dp.contents).forEach(function (field) {
                    if (field.cls === 2 && field.tag === 0) { // distributionPoint
                        berListToJavaScript(field.contents).forEach(function (name) {
                            if (name.cls === 2 && name.tag === 0) { // fullName
                                lines = lines.concat(generalNamesToLines(berListToJavaScript(name.contents)));
                            }
                        });
                    }
                });
            });
            return lines;
        }
        case "1.3.6.1.5.5.7.1.1": // authorityInfoAccess
            return expectSequence(berToJavaScript(ext.valueTLVBytes), "authorityInfoAccess").map(function (ad) {
                const kids = expectSequence(ad, "AccessDescription");
                const method = berObjectIdentifierValue(kids[0].contents);
                const label = method === "1.3.6.1.5.5.7.48.1" ? "ocsp" : (method === "1.3.6.1.5.5.7.48.2" ? "caissuer" : method);
                return label + ": " + generalNamesToLines([kids[1]])[0].replace(/^uri:/, "");
            });
        case "1.3.6.1.4.1.45724.1.1.4": // FIDO AAGUID: OCTET STRING of 16 bytes
            return [enc.bytesToHex(ext.valueBytes)];
        default:
            throw new Error("No decoder for " + ext.oid);
    }
}

/**
 * Describes the RSA / EC / other public key of a certificate as text lines (without indentation).
 */
function formatPublicKeyLines(pk) {
    const lines = ["key algorithm: " + (pk.type || pk.algorithmOID)];
    if (pk.type === "EC") {
        lines.push("curve: " + (pk.curve || pk.curveOID || "(unknown)"));
    } else if (pk.type === "RSA") {
        try {
            const kids = expectSequence(berToJavaScript(pk.keyBitsBytes), "RSAPublicKey");
            let modulus = kids[0].contents;
            while (modulus.length > 1 && modulus[0] === 0) {
                modulus = modulus.slice(1);
            }
            let topBits = 0;
            for (let b = modulus[0]; b > 0; b >>= 1) { topBits++; }
            lines.push("key size: " + ((modulus.length - 1) * 8 + topBits) + " bits");
            lines.push("public exponent: " + bytesToNumberOrHex(kids[1].contents));
        } catch (e) {
            // an unreadable RSAPublicKey: only the algorithm line is shown
        }
    }
    return lines;
}

function formatCertTime(timeString) {
    try {
        return certTimeToDate(timeString).toISOString().replace(/\.\d+Z$/, "Z");
    } catch (e) {
        return timeString;
    }
}

/**
 * Multi-line, human readable description of a certificate. Lines are separated by "\n" and the text is plain text: escape it before putting it in HTML.
 * Sections: Basic Fields (version, serial number, signature algorithm, issuer, notBefore, notAfter, subject, public key),
 * X509v3 Extensions (certificate order; keyUsage, extKeyUsage, subjectAltName, basicConstraints, SKI, AKI,
 * certificatePolicies, cRLDistributionPoints and authorityInfoAccess are decoded, anything else is listed as OID, critical
 * flag and hex of the DER value, cut after 64 bytes) and the signature. Dates are shown as YYYY-MM-DDTHH:MM:SSZ.
 * @param input the certificate (see the input rule above)
 */
function formatCertificateText(input) {
    const der = certToDERBytes(input);
    const sigOID = getSignatureAlgorithmOID(der);
    const sigInfo = getSignatureAlgorithmInfo(sigOID);
    const sigName = sigInfo ? sigInfo.name : sigOID;
    const sig = getSignatureValueBytes(der);
    const out = [];
    out.push("Basic Fields");
    out.push("  version: " + getVersion(der));
    out.push("  serial number: " + getSerialNumberHex(der));
    out.push("  signature algorithm: " + sigName);
    out.push("  issuer: " + getIssuerString(der));
    out.push("  notBefore: " + formatCertTime(getNotBefore(der)));
    out.push("  notAfter: " + formatCertTime(getNotAfter(der)));
    out.push("  subject: " + getSubjectString(der));
    out.push("  subject public key info:");
    formatPublicKeyLines(getPublicKeyInfo(der)).forEach(function (l) { out.push("    " + l); });

    const exts = getExtensions(der);
    if (exts.length > 0) {
        out.push("X509v3 Extensions:");
    }
    exts.forEach(function (ext) {
        let lines;
        try {
            lines = formatExtensionLines(der, ext);
        } catch (e) {
            const shown = ext.valueTLVBytes.slice(0, MAX_UNKNOWN_EXTENSION_BYTES);
            lines = [enc.bytesToHex(shown) + (ext.valueTLVBytes.length > shown.length ? "... (" + ext.valueTLVBytes.length + " bytes)" : "")];
        }
        out.push("  " + (EXTENSION_NAMES[ext.oid] ? EXTENSION_NAMES[ext.oid] + " (" + ext.oid + ")" : ext.oid) + (ext.critical ? " CRITICAL" : "") + ":");
        lines.forEach(function (l) { out.push("    " + l); });
    });

    out.push("signature algorithm: " + sigName);
    const shownSig = sig.slice(0, 16);
    out.push("signature: " + enc.bytesToHex(shownSig) + (sig.length > shownSig.length ? "... (" + sig.length + " bytes)" : ""));
    return out.join("\n");
}

// ---------------------------------------------------------------- X.509 certificate builder
// All functions return plain Arrays of bytes (DER) unless stated otherwise.

const derSequence = asn1.derSequence;
const derSet = asn1.derSet;
const derBoolean = asn1.derBoolean;
const derOctetString = asn1.derOctetString;
const derBitString = asn1.derBitString;
const derInteger = asn1.derInteger;
const derOID = asn1.derOID;
const tlv = asn1.tlv;

const CERT_DAYS = 9999; // default validity, same as -days 9999 for openssl

const DN_ATTRIBUTE_OIDS = { C: "2.5.4.6", O: "2.5.4.10", OU: "2.5.4.11", CN: "2.5.4.3" };

/**
 * Date -> DER Time. RFC 5280: UTCTime up to and including 2049, GeneralizedTime from 2050.
 */
function derTime(d) {
    const p = function (n) { return String(n).padStart(2, "0"); };
    const rest = p(d.getUTCMonth() + 1) + p(d.getUTCDate()) + p(d.getUTCHours()) + p(d.getUTCMinutes()) + p(d.getUTCSeconds()) + "Z";
    const year = d.getUTCFullYear();
    return (year < 2050)
        ? tlv(0x17, enc.utf8ToBytes(p(year % 100) + rest))
        : tlv(0x18, enc.utf8ToBytes(String(year) + rest));
}

/**
 * Converts an openssl style subject string like "/C=US/O=IBM/CN=Example" to a DER encoded Name. The string ""
 * gives an empty Name. Supported attribute types are C (PrintableString), O, OU and CN (UTF8String).
 */
function derName(dn) {
    const rdns = String(dn).split("/").filter(function (s) { return s.length > 0; }).map(function (pair) {
        const idx = pair.indexOf("=");
        const type = pair.substring(0, idx);
        if (idx < 0 || !Object.prototype.hasOwnProperty.call(DN_ATTRIBUTE_OIDS, type)) {
            throw new Error("Unsupported distinguished name attribute: " + pair);
        }
        const value = enc.utf8ToBytes(pair.substring(idx + 1));
        return derSet(derSequence(derOID(DN_ATTRIBUTE_OIDS[type]), tlv(type === "C" ? 0x13 : 0x0c, value)));
    });
    return derSequence.apply(null, rdns);
}

/**
 * X.509v3 extension: extnID, critical flag (omitted when false) and the DER encoded extension value.
 */
function derExtension(oid, critical, valueDER) {
    return derSequence(derOID(oid), critical ? derBoolean(true) : [], derOctetString(valueDER));
}

/**
 * The key identifier (RFC 5280 4.2.1.2 method 1) of a SubjectPublicKeyInfo: the SHA-1 of the value of the
 * subjectPublicKey BIT STRING. Returns a Promise of the 20 bytes.
 */
function computeKeyIdentifier(spkiDER) {
    return Promise.resolve().then(function () {
        const spki = berToJavaScript(enc.concatBytes(spkiDER));
        if (!isSequence(spki)) {
            throw new Error("Bad SubjectPublicKeyInfo. Not a SEQUENCE.");
        }
        const pieces = berListToJavaScript(spki.contents);
        if (pieces.length !== 2 || pieces[1].cls !== 0 || pieces[1].tag !== 3 || pieces[1].structured) {
            throw new Error("Bad SubjectPublicKeyInfo. Wrong child objects.");
        }
        return enc.sha1(berBitStringValue(pieces[1].contents).bytes);
    });
}

/** SubjectKeyIdentifier extension for the key identifier bytes (see computeKeyIdentifier). */
function extSubjectKeyIdentifier(keyIdentifier) {
    return derExtension("2.5.29.14", false, derOctetString(keyIdentifier));
}

/** AuthorityKeyIdentifier extension (keyIdentifier form) for the issuer's key identifier bytes. */
function extAuthorityKeyIdentifier(issuerKeyIdentifier) {
    return derExtension("2.5.29.35", false, derSequence(tlv(0x80, issuerKeyIdentifier)));
}

/** Critical basicConstraints, with an optional pathLenConstraint. */
function extBasicConstraints(isCA, pathLen) {
    return derExtension("2.5.29.19", true, derSequence(
        isCA ? derBoolean(true) : [],
        (pathLen !== undefined && pathLen !== null) ? derInteger([pathLen]) : []));
}

/**
 * Critical keyUsage. keyUsageByte holds the first 8 named bits (digitalSignature = 0x80 ... keyCertSign = 0x04,
 * cRLSign = 0x02); unusedBits is the number of unused trailing bits in that byte.
 */
function extKeyUsageBits(keyUsageByte, unusedBits) {
    return derExtension("2.5.29.15", true, derBitString([keyUsageByte], unusedBits));
}

/** The FIDO AAGUID extension: an OCTET STRING containing the 16 byte AAGUID (a UUID string, dashes optional). */
function extFidoAAGUID(aaguid) {
    return derExtension("1.3.6.1.4.1.45724.1.1.4", false, derOctetString(enc.hexToBytes(String(aaguid).replace(/-/g, ""))));
}

/**
 * Critical subjectAltName with a directoryName that holds the TPM model, manufacturer and version attributes
 * (a single multi-valued RDN):
 *   DirName:/2.23.133.2.3=id:1+2.23.133.2.2=<tpmModel>+2.23.133.2.1=id:<tpmManufacturerId>
 */
function extTPMSubjectAltName(tpmModel, tpmManufacturerId) {
    const attr = function (oid, value) { return derSequence(derOID(oid), tlv(0x0c, enc.utf8ToBytes(value))); };
    const rdn = derSet(
        attr("2.23.133.2.3", "id:1"),
        attr("2.23.133.2.2", tpmModel),
        attr("2.23.133.2.1", "id:" + tpmManufacturerId));
    return derExtension("2.5.29.17", true, derSequence(tlv(0xa4, derSequence(rdn))));
}

const SIGNATURE_ALGORITHM_IDENTIFIERS = {
    "-7": function () { return derSequence(derOID("1.2.840.10045.4.3.2")); },                        // ecdsa-with-SHA256, parameters absent
    "-257": function () { return derSequence(derOID("1.2.840.113549.1.1.11"), tlv(0x05)); }          // sha256WithRSAEncryption, NULL parameters
};

/**
 * Creates an X.509v3 certificate and returns a Promise of the DER bytes (use enc.bytesToPem(der, "CERTIFICATE") for PEM).
 *
 * @param options.subjectDN / options.issuerDN openssl style DN strings ("" is an empty DN)
 * @param options.spki subject public key as SubjectPublicKeyInfo DER bytes
 * @param options.extensions array of DER encoded extensions (see derExtension and the ext* helpers); may be empty
 * @param options.algId COSE algorithm of the issuer key: -7 (ecdsa-with-SHA256) or -257 (sha256WithRSAEncryption)
 * @param options.signer the issuer private key as a CryptoKey (signed with mykeyutil.signBytesWithPrivateKey), or a
 *        function (tbsBytes) => bytes | Promise of bytes that returns the signature (DER for ECDSA, raw for RSA)
 * @param options.serial optional serial number bytes (default: 16 random bytes with the top bit cleared)
 * @param options.notBefore / options.notAfter optional Dates (default: now, and now + 9999 days)
 */
function buildCertificate(options) {
    return Promise.resolve().then(function () {
        const sigAlgBuilder = SIGNATURE_ALGORITHM_IDENTIFIERS[String(options.algId)];
        if (!sigAlgBuilder) {
            throw new Error("Unsupported certificate signing algorithm: " + options.algId + ". Supported: -7 (ES256), -257 (RS256).");
        }
        if (options.signer == null) {
            throw new Error("A signer (CryptoKey or function) is required.");
        }
        const sigAlg = sigAlgBuilder();

        let serial = options.serial ? enc.concatBytes(options.serial) : enc.randomBytes(16);
        if (!options.serial) {
            serial[0] &= 0x7f; // positive
        }

        const notBefore = options.notBefore || new Date();
        let notAfter = options.notAfter;
        if (!notAfter) {
            notAfter = new Date(notBefore.getTime());
            notAfter.setUTCDate(notAfter.getUTCDate() + CERT_DAYS);
        }

        const extensions = options.extensions || [];
        const tbsCertificate = derSequence(
            tlv(0xa0, derInteger([2])), // version v3
            derInteger(serial),
            sigAlg,
            derName(options.issuerDN),
            derSequence(derTime(notBefore), derTime(notAfter)),
            derName(options.subjectDN),
            enc.concatBytes(options.spki),
            extensions.length > 0 ? tlv(0xa3, derSequence.apply(null, extensions)) : []
        );

        const signaturePromise = (typeof options.signer === "function")
            ? Promise.resolve(options.signer(tbsCertificate))
            : mykeyutil.signBytesWithPrivateKey(options.algId, options.signer, tbsCertificate);
        return signaturePromise.then(function (signature) {
            return derSequence(tbsCertificate, sigAlg, derBitString(enc.concatBytes(signature)));
        });
    });
}

return {
    derTime: derTime,
    derName: derName,
    derExtension: derExtension,
    extSubjectKeyIdentifier: extSubjectKeyIdentifier,
    extAuthorityKeyIdentifier: extAuthorityKeyIdentifier,
    extBasicConstraints: extBasicConstraints,
    extKeyUsageBits: extKeyUsageBits,
    extFidoAAGUID: extFidoAAGUID,
    extTPMSubjectAltName: extTPMSubjectAltName,
    computeKeyIdentifier: computeKeyIdentifier,
    buildCertificate: buildCertificate,
    parseCertificate: parseCertificate,
    parsePublicKeyBytes: parsePublicKeyBytes,
    certToDERBytes: certToDERBytes,
    certToHex: certToHex,
    getVersion: getVersion,
    getSerialNumberHex: getSerialNumberHex,
    getTBSCertificateBytes: getTBSCertificateBytes,
    getSignatureAlgorithmOID: getSignatureAlgorithmOID,
    getSignatureAlgorithmInfo: getSignatureAlgorithmInfo,
    getSignatureValueBytes: getSignatureValueBytes,
    getPublicKeyInfo: getPublicKeyInfo,
    getSubjectString: getSubjectString,
    getIssuerString: getIssuerString,
    getSubjectHex: getSubjectHex,
    getIssuerHex: getIssuerHex,
    getNotBefore: getNotBefore,
    getNotAfter: getNotAfter,
    certTimeToDate: certTimeToDate,
    getExtensions: getExtensions,
    getExtension: getExtension,
    getAuthorityKeyIdentifier: getAuthorityKeyIdentifier,
    getSubjectKeyIdentifier: getSubjectKeyIdentifier,
    getBasicConstraints: getBasicConstraints,
    formatCertificateText: formatCertificateText
};
});
