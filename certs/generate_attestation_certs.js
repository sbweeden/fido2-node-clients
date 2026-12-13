//
// generate_attestation_certs.js 
// 

//
// This script generates a self-signed CA, then signs other certs for U2F, PACKED and TPM attestation
// It also generates MDS3 metadata files for use with your FIDO server and a JSON FIDO2_CLIENT_CONFIG
// parameter that you can use in the .env file for the clients in the parent directory.
//

// It additionally generates the Merkle Tree Certificate (MTC) test artifacts (fmt "mtc", WebAuthn Level 4):
// an ML-DSA-87 root CA, an authenticator batch key, a signed subtree checkpoint over a Merkle tree of log entries,
// an MDS3 metadata statement containing mtcTrustAnchors, and an "mtc" block for FIDO2_CLIENT_CONFIG.
// See MTC_IMPLEMENTATION_PLAN.md. Pass --mtc-only to generate only the MTC
// artifacts and write just the "mtc" JSON config block to stdout (this is what generate_attestation_certs.sh does).
//
// Keys come from node:crypto and X.509 certificates are built with the DER helpers below (node:crypto cannot create
// certificates), so there are no third party crypto dependencies.
//

const fs = require('fs');
const crypto = require('node:crypto');
const cbor = require('cbor'); // https://www.npmjs.com/package/cbor
const mymtcutil = require('../mymtcutil.js');
const mycertutil = require('../mycertutil.js');
const enc = require('../myencodingutil.js');

let ROOTCACERT="rootCA.pem"
let ROOTCAKEY="rootCA.key"
let ROOTCADN="/C=US/O=IBM/CN=FIDOTEST"

let U2F_ATTESTATION_DN="/C=US/O=IBM/CN=U2F-SIGNER"
let U2F_ATTESTATION_KEY="u2f.key"
let U2F_ATTESTATION_CERT="u2f.pem"
let U2F_METADATA="fidotest-u2f.json"

let PACKED_ATTESTATION_DN="/C=US/O=IBM/OU=Authenticator Attestation/CN=PACKED-SIGNER"
let PACKED_ATTESTATION_KEY="packed.key"
let PACKED_ATTESTATION_CERT="packed.pem"
let PACKED_ATTESTATION_AAGUID="packed.aaguid"
let PACKED_METADATA="fidotest-packed.json"

let TPM_INTER_DN="/CN=FIDOTEST-TPM-INTERMEDIATE"
let TPM_INTER_KEY="tpminter.key"
let TPM_INTER_PUB="tpminter.pub"
let TPM_INTER_CERT="tpminter.pem"

let TPM_ATTESTATION_DN=""
let TPM_ATTESTATION_KEY="tpm.key"
let TPM_ATTESTATION_PUB="tpm.pub"
let TPM_ATTESTATION_CERT="tpm.pem"
let TPM_ATTESTATION_AAGUID="tpm.aaguid"
let TPM_METADATA="fidotest-tpm.json"

let SELF_ATTESTATION_AAGUID="self.aaguid"
let SELF_METADATA="fidotest-self.json"

let ENCRYPTION_PASSPHRASE_FILE="encpass.txt"

let ICONFILE="icon.txt"

// Merkle Tree Certificate (MTC) artifacts - see MTC_IMPLEMENTATION_PLAN.md
let MTC_ROOTCACERT="rootCA-mldsa87.pem"
let MTC_ROOTCAKEY="rootCA-mldsa87.key"
let MTC_ROOTCADN="/C=US/O=IBM/CN=FIDOTEST-MTC-ROOT"
let MTC_ROOTCA_ALG=-50                 // ML-DSA-87
let MTC_ROOTCA_OID="2.16.840.1.101.3.4.3.19"
let MTC_BATCH_KEY="mtc-batch.key"
let MTC_BATCH_ALG=-48                  // ML-DSA-44
let MTC_AAGUID="mtc.aaguid"
let MTC_METADATA="fidotest-mtc.json"
let MTC_CA_ID=Buffer.from("83993f0101", "hex")  // compact 5 byte CA identifier (same as the example in WebAuthn L4 8.10)
let MTC_LOG_NUMBER=1
let MTC_SUBTREE_START=0
let MTC_SUBTREE_END=1024
let MTC_LEAF_INDEX=0                   // index of the batch key we generate within the subtree
let MTC_NOT_AFTER=253402300799         // 9999-12-31T23:59:59Z, "never expires"
let MTC_FIRMWARE_VERSION=256           // committed in the log entry, the metadata batch key and the mtc-debug extension

const MTC_ONLY = process.argv.includes("--mtc-only");


//
// Minimal ASN.1 DER encoding helpers, sufficient to build X.509v3 certificates.
// node:crypto cannot create certificates. Uses only node:crypto, Buffer and the helpers in mymtcutil.js and
// myencodingutil.js. All progress is logged to stderr so that stdout is only ever the JSON config.
//
function derLength(len) {
    if (len < 0x80) {
        return Buffer.from([len]);
    }
    const bytes = [];
    while (len > 0) {
        bytes.unshift(len & 0xff);
        len = Math.floor(len / 256);
    }
    return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function tlv(tag, ...contents) {
    const content = Buffer.concat(contents);
    return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}

function derSequence(...contents) { return tlv(0x30, ...contents); }
function derSet(...contents) { return tlv(0x31, ...contents); }
function derBoolean(v) { return tlv(0x01, Buffer.from([v ? 0xff : 0x00])); }
function derOctetString(buf) { return tlv(0x04, buf); }
function derBitString(buf, unusedBits = 0) { return tlv(0x03, Buffer.from([unusedBits]), buf); }

function derInteger(buf) {
    // positive integer: strip leading zeros, then prepend 0x00 if the top bit is set
    let i = 0;
    while (i < buf.length - 1 && buf[i] === 0) { i++; }
    buf = buf.subarray(i);
    return tlv(0x02, (buf[0] & 0x80) ? Buffer.concat([Buffer.from([0]), buf]) : buf);
}

function derOID(oid) {
    const parts = oid.split(".").map((p) => parseInt(p, 10));
    const bytes = [parts[0] * 40 + parts[1]];
    for (const p of parts.slice(2)) {
        const enc = [p & 0x7f];
        for (let v = Math.floor(p / 128); v > 0; v = Math.floor(v / 128)) {
            enc.unshift((v & 0x7f) | 0x80);
        }
        bytes.push(...enc);
    }
    return tlv(0x06, Buffer.from(bytes));
}

function derTime(d) {
    // RFC 5280: UTCTime up to and including 2049, GeneralizedTime from 2050
    const p = (n) => String(n).padStart(2, "0");
    const rest = p(d.getUTCMonth() + 1) + p(d.getUTCDate()) + p(d.getUTCHours()) + p(d.getUTCMinutes()) + p(d.getUTCSeconds()) + "Z";
    const year = d.getUTCFullYear();
    return (year < 2050)
        ? tlv(0x17, Buffer.from(p(year % 100) + rest, "ascii"))
        : tlv(0x18, Buffer.from(String(year) + rest, "ascii"));
}

const DN_ATTRIBUTE_OIDS = { C: "2.5.4.6", O: "2.5.4.10", OU: "2.5.4.11", CN: "2.5.4.3" };

// converts an openssl style subject string like "/C=US/O=IBM/CN=Example" to a DER encoded Name
function derName(dn) {
    const rdns = dn.split("/").filter((s) => s.length > 0).map((pair) => {
        const idx = pair.indexOf("=");
        const type = pair.substring(0, idx);
        const value = Buffer.from(pair.substring(idx + 1), "utf8");
        // countryName must be a PrintableString, everything else is a UTF8String
        return derSet(derSequence(derOID(DN_ATTRIBUTE_OIDS[type]), tlv(type === "C" ? 0x13 : 0x0c, value)));
    });
    return derSequence(...rdns);
}

function pemEncode(label, der) {
    return "-----BEGIN " + label + "-----\n" + der.toString("base64").match(/.{1,64}/g).join("\n") + "\n-----END " + label + "-----\n";
}

// PEM (or bare base64) certificate -> base64 encoded DER, as used in the metadata and in FIDO2_CLIENT_CONFIG
function pemToBase64DER(pem) {
    return enc.bytesToB64(mycertutil.certToDERBytes(pem));
}

const EC_KEY_OPTIONS = { namedCurve: "prime256v1" };
const RSA_KEY_OPTIONS = { modulusLength: 2048 };
const CERT_DAYS = 9999; // same as -days 9999 for openssl

// X.509v3 extension: extnID, critical flag (omitted when false) and the DER encoded extension value
function derExtension(oid, critical, valueDER) {
    return derSequence(derOID(oid), ...(critical ? [derBoolean(true)] : []), derOctetString(valueDER));
}

// the DER bytes of the subjectPublicKey BIT STRING of a SubjectPublicKeyInfo (RFC 5280 4.2.1.2 hashes these)
function spkiPublicKeyBits(publicKey) {
    const spki = publicKey.export({ type: "spki", format: "der" });
    const readTLV = (buf, pos) => {
        let len = buf[pos + 1];
        let hdr = 2;
        if (len & 0x80) {
            const n = len & 0x7f;
            len = 0;
            for (let i = 0; i < n; i++) { len = len * 256 + buf[pos + 2 + i]; }
            hdr = 2 + n;
        }
        return { tag: buf[pos], start: pos + hdr, end: pos + hdr + len };
    };
    const outer = readTLV(spki, 0);
    const algId = readTLV(spki, outer.start);
    const bits = readTLV(spki, algId.end);
    if (bits.tag !== 0x03) { throw new Error("Bad SubjectPublicKeyInfo"); }
    return spki.subarray(bits.start + 1, bits.end); // skip the unused bits byte
}

function keyIdentifier(publicKey) {
    // RFC 5280 4.2.1.2 method 1: SHA-1 of the subjectPublicKey bit string value
    return crypto.createHash("sha1").update(spkiPublicKeyBits(publicKey)).digest();
}

function extSubjectKeyIdentifier(publicKey) {
    return derExtension("2.5.29.14", false, derOctetString(keyIdentifier(publicKey)));
}

function extAuthorityKeyIdentifier(issuerPublicKey) {
    return derExtension("2.5.29.35", false, derSequence(tlv(0x80, keyIdentifier(issuerPublicKey))));
}

// critical basicConstraints, with an optional pathLenConstraint
function extBasicConstraints(isCA, pathLen) {
    return derExtension("2.5.29.19", true, derSequence(
        ...(isCA ? [derBoolean(true)] : []),
        ...(pathLen !== undefined ? [derInteger(Buffer.from([pathLen]))] : [])));
}

// critical keyUsage; keyUsageByte holds the first 8 named bits (digitalSignature = 0x80 ... keyCertSign = 0x04, cRLSign = 0x02)
function extKeyUsageBits(keyUsageByte, unusedBits) {
    return derExtension("2.5.29.15", true, derBitString(Buffer.from([keyUsageByte]), unusedBits));
}

// the FIDO AAGUID extension: an OCTET STRING containing the 16 byte AAGUID
function extFidoAAGUID(aaguid) {
    return derExtension("1.3.6.1.4.1.45724.1.1.4", false, derOctetString(Buffer.from(aaguid.replaceAll("-", ""), "hex")));
}

// critical subjectAltName with a directoryName that holds the TPM model, manufacturer and version attributes
// (a single multi-valued RDN, same encoding as the DER used in generate_attestation_certs.sh):
//   DirName:/2.23.133.2.3=id:1+2.23.133.2.2=IBMTPM+2.23.133.2.1=id:<manufacturer>
function extTPMSubjectAltName(tpmModel, tpmManufacturerId) {
    const attr = (oid, value) => derSequence(derOID(oid), tlv(0x0c, Buffer.from(value, "utf8")));
    const rdn = derSet(
        attr("2.23.133.2.3", "id:1"),
        attr("2.23.133.2.2", tpmModel),
        attr("2.23.133.2.1", "id:" + tpmManufacturerId));
    return derExtension("2.5.29.17", true, derSequence(tlv(0xa4, derSequence(rdn))));
}

/**
 * Creates an X.509v3 certificate and returns the PEM. The signature algorithm follows the signing key type:
 * ecdsa-with-SHA256 for EC keys and sha256WithRSAEncryption for RSA keys.
 * @param options.subjectDN / issuerDN openssl style DN strings ("" is an empty DN)
 * @param options.publicKey subject public key (KeyObject)
 * @param options.signingKey issuer private key (KeyObject)
 * @param options.extensions array of DER encoded extensions
 */
function createCertificate(options) {
    const keyType = options.signingKey.asymmetricKeyType;
    let sigAlg;
    if (keyType === "ec") {
        sigAlg = derSequence(derOID("1.2.840.10045.4.3.2")); // ecdsa-with-SHA256, parameters absent
    } else if (keyType === "rsa") {
        sigAlg = derSequence(derOID("1.2.840.113549.1.1.11"), tlv(0x05)); // sha256WithRSAEncryption, NULL parameters
    } else {
        throw new Error("Unsupported signing key type: " + keyType);
    }

    // random positive serial number
    const serial = crypto.randomBytes(16);
    serial[0] &= 0x7f;

    const notBefore = new Date();
    const notAfter = new Date();
    notAfter.setUTCDate(notAfter.getUTCDate() + CERT_DAYS);

    const tbsCertificate = derSequence(
        tlv(0xa0, derInteger(Buffer.from([2]))), // version v3
        derInteger(serial),
        sigAlg,
        derName(options.issuerDN),
        derSequence(derTime(notBefore), derTime(notAfter)),
        derName(options.subjectDN),
        options.publicKey.export({ type: "spki", format: "der" }),
        tlv(0xa3, derSequence(...options.extensions))
    );
    const signature = crypto.sign("sha256", tbsCertificate, options.signingKey); // ECDSA signatures are DER encoded
    return pemEncode("CERTIFICATE", derSequence(tbsCertificate, sigAlg, derBitString(signature)));
}

// returns the PEM of the certificate in the file, creating (and saving) it with buildPEM() if the file does not exist
function readOrCreateCertificate(file, buildPEM) {
    if (!fs.existsSync(file)) {
        console.error("Creating certificate: " + file);
        fs.writeFileSync(file, buildPEM());
    }
    return fs.readFileSync(file).toString();
}

// returns the SPKI PEM of the public key in the file, creating (and saving) it from publicKey if the file does not exist
function readOrCreatePublicKeyPEM(file, publicKey) {
    if (!fs.existsSync(file)) {
        fs.writeFileSync(file, publicKey.export({ type: "spki", format: "pem" }));
    }
    return fs.readFileSync(file).toString();
}

// lower-case hex of the raw private scalar and the uncompressed public point (04||x||y) of a P-256 private key,
// which is the format of privateKeyHex / publicKeyHex in FIDO2_CLIENT_CONFIG
function ecKeyToHex(privateKey) {
    const jwk = privateKey.export({ format: "jwk" });
    return {
        privateKeyHex: enc.bytesToHex(enc.b64uToBytes(jwk.d)),
        publicKeyHex: "04" + enc.bytesToHex(enc.b64uToBytes(jwk.x)) + enc.bytesToHex(enc.b64uToBytes(jwk.y))
    };
}

// Creates a self-signed ML-DSA X.509v3 root CA certificate (BasicConstraints CA:TRUE) and returns its DER bytes
function createSelfSignedMLDSARootCert(privateKey, publicKey, dn, oid, days) {
    const spki = publicKey.export({ type: "spki", format: "der" });
    const rawPublicKey = Buffer.from(publicKey.export({ format: "jwk" }).pub, "base64url");
    // RFC 5280 4.2.1.2 method 1: SHA-1 of the subjectPublicKey bit string value
    const keyId = crypto.createHash("sha1").update(rawPublicKey).digest();

    const serial = crypto.randomBytes(20);
    serial[0] &= 0x7f;

    const notBefore = new Date();
    const notAfter = new Date();
    notAfter.setUTCDate(notAfter.getUTCDate() + days);

    const sigAlg = derSequence(derOID(oid)); // RFC 9881: parameters MUST be absent
    const extension = (extOid, critical, value) =>
        derSequence(derOID(extOid), ...(critical ? [derBoolean(true)] : []), derOctetString(value));

    const extensions = tlv(0xa3, derSequence(
        extension("2.5.29.14", false, derOctetString(keyId)),         // subjectKeyIdentifier
        extension("2.5.29.35", false, derSequence(tlv(0x80, keyId))), // authorityKeyIdentifier
        extension("2.5.29.19", true, derSequence(derBoolean(true))),  // basicConstraints CA:TRUE
        extension("2.5.29.15", true, derBitString(Buffer.from([0x06]), 1)) // keyUsage keyCertSign, cRLSign
    ));

    const tbsCertificate = derSequence(
        tlv(0xa0, derInteger(Buffer.from([2]))), // version v3
        derInteger(serial),
        sigAlg,
        derName(dn), // issuer
        derSequence(derTime(notBefore), derTime(notAfter)),
        derName(dn), // subject
        spki,
        extensions
    );
    const signature = crypto.sign(null, tbsCertificate, privateKey);
    return derSequence(tbsCertificate, sigAlg, derBitString(signature));
}

// returns a KeyObject private key from a PKCS8 PEM file, generating (and saving) it if the file does not exist
function readOrCreateKey(file, keyType, keyOptions) {
    if (!fs.existsSync(file)) {
        console.error("Creating key: " + file);
        const kp = crypto.generateKeyPairSync(keyType, keyOptions);
        fs.writeFileSync(file, kp.privateKey.export({ type: "pkcs8", format: "pem" }));
    }
    return crypto.createPrivateKey(fs.readFileSync(file));
}

function readOrCreateAAGUID(file) {
    if (!fs.existsSync(file)) {
        console.error("Creating aaguid: " + file);
        fs.writeFileSync(file, crypto.randomUUID().toLowerCase());
    }
    return fs.readFileSync(file).toString().replaceAll("\n", "").toLowerCase();
}

// Canonical (deterministic) CBOR encoding of the COSE_Key { 1: 7 (AKP), 3: alg, -1: pub }
function encodeCoseKeyBytes(alg, publicKey) {
    const pub = Buffer.from(publicKey.export({ format: "jwk" }).pub, "base64url");
    return cbor.encodeCanonical(new Map([[1, 7], [3, alg], [-1, pub]]));
}

/**
 * Generates (or reuses existing) MTC artifacts:
 *  - rootCA-mldsa87.key/.pem : ML-DSA-87 vendor root CA (alg -50)
 *  - mtc-batch.key           : authenticator batch attestation key (ML-DSA-44, alg -48)
 *  - mtc.aaguid              : AAGUID of the test authenticator
 *  - fidotest-mtc.json       : MDS3 metadata statement with mtcTrustAnchors (subtree checkpoint + batchKeys)
 * The metadata follows the format of the third party fidont_mds3_metadata.json (see bobplans/mtcfindings.md):
 * binary values in mtcTrustAnchors are base64url without padding, each batch key carries its Merkle proof as an
 * "inclusionPath" array of 32 byte hashes, and the trust anchor has "hashAlg" and "revokedSerials".
 * attestationRootCertificates stay standard base64 DER like in every other MDS3 metadata statement.
 * The in-band mtc-debug "mtcProof" value of the returned client configuration is a draft-ietf-plants MTCProof structure.
 *
 * @returns the "mtc" block for FIDO2_CLIENT_CONFIG (binary values are hex encoded)
 */
function generateMTC() {
    const aaguid = readOrCreateAAGUID(MTC_AAGUID);
    const rootPrivateKey = readOrCreateKey(MTC_ROOTCAKEY, "ml-dsa-87");
    const rootPublicKey = crypto.createPublicKey(rootPrivateKey);
    const batchPrivateKey = readOrCreateKey(MTC_BATCH_KEY, "ml-dsa-44");
    const batchPublicKey = crypto.createPublicKey(batchPrivateKey);

    let rootCertDER = null;
    if (!fs.existsSync(MTC_ROOTCACERT)) {
        console.error("Creating MTC Root CA certificate: " + MTC_ROOTCACERT);
        // same as -days 9999 for openssl
        rootCertDER = createSelfSignedMLDSARootCert(rootPrivateKey, rootPublicKey, MTC_ROOTCADN, MTC_ROOTCA_OID, 9999);
        fs.writeFileSync(MTC_ROOTCACERT, pemEncode("CERTIFICATE", rootCertDER));
    } else {
        rootCertDER = new crypto.X509Certificate(fs.readFileSync(MTC_ROOTCACERT)).raw;
    }

    let metadata = null;
    if (!fs.existsSync(MTC_METADATA)) {
        console.error("Generating MTC metadata file: " + MTC_METADATA);
        const serial = (BigInt(MTC_LOG_NUMBER) << 48n) | BigInt(MTC_LEAF_INDEX);
        const notBefore = Math.floor(Date.now() / 1000);
        const coseKeyBytes = encodeCoseKeyBytes(MTC_BATCH_ALG, batchPublicKey);

        // Build the leaf hashes of the whole subtree. The batch key is at MTC_LEAF_INDEX and every other leaf is a
        // deterministic placeholder standing in for the batch keys of other authenticators in the log.
        const leafHashes = [];
        for (let i = MTC_SUBTREE_START; i < MTC_SUBTREE_END; i++) {
            if (i === MTC_LEAF_INDEX) {
                const logEntry = mymtcutil.buildFidoMtcLogEntry({
                    caId: MTC_CA_ID,
                    serial: serial,
                    notBefore: notBefore,
                    notAfter: MTC_NOT_AFTER,
                    aaguid: Buffer.from(enc.hexToBytes(aaguid.replaceAll("-", ""))),
                    firmwareVersion: MTC_FIRMWARE_VERSION,
                    coseKeyBytes: coseKeyBytes,
                    extensions: null
                });
                leafHashes.push(mymtcutil.computeFidoMtcLeafHash(logEntry));
            } else {
                leafHashes.push(mymtcutil.computeFidoMtcLeafHash(Buffer.from("FIDOTEST-MTC-PLACEHOLDER-LEAF-" + i, "ascii")));
            }
        }
        const tree = mymtcutil.buildRFC9162MerkleTree(leafHashes);
        const relIndex = MTC_LEAF_INDEX - MTC_SUBTREE_START;
        const proof = tree.getProof(relIndex);
        if (!mymtcutil.verifyRFC9162MerkleProof({
            leafHash: leafHashes[relIndex], proof: proof, leafIndex: MTC_LEAF_INDEX,
            start: MTC_SUBTREE_START, end: MTC_SUBTREE_END, rootHash: tree.rootHash })) {
            throw new Error("Generated Merkle inclusion proof failed verification");
        }

        // sign the subtree checkpoint with the root CA key
        const checkpoint = mymtcutil.buildFidoMtcSubtreeCheckpoint({
            caId: MTC_CA_ID,
            logNumber: MTC_LOG_NUMBER,
            start: MTC_SUBTREE_START,
            end: MTC_SUBTREE_END,
            rootHash: tree.rootHash
        });
        const checkpointSignature = crypto.sign(null, checkpoint, rootPrivateKey);
        if (!crypto.verify(null, checkpoint, rootPublicKey, checkpointSignature)) {
            throw new Error("Generated subtree checkpoint signature failed verification");
        }

        metadata = {
            description: "FIDOTEST-MTC",
            aaguid: aaguid,
            protocolFamily: "fido2",
            schema: 3,
            authenticatorVersion: MTC_FIRMWARE_VERSION,
            attestationTypes: [ "basic_full" ],
            attestationFormats: [ "mtc" ],
            attestationRootCertificates: [ enc.bytesToB64(rootCertDER) ],
            icon: fs.readFileSync(ICONFILE).toString(),
            mtcTrustAnchors: [
                {
                    caId: enc.bytesToB64u(MTC_CA_ID),
                    hashAlg: "sha-256",
                    subtrees: [
                        {
                            logNumber: MTC_LOG_NUMBER,
                            start: MTC_SUBTREE_START,
                            end: MTC_SUBTREE_END,
                            rootHash: enc.bytesToB64u(tree.rootHash),
                            alg: MTC_ROOTCA_ALG,
                            signature: enc.bytesToB64u(checkpointSignature)
                        }
                    ],
                    revokedSerials: [],
                    batchKeys: [
                        {
                            serial: Number(serial), // (logNumber << 48) | index, still an exact JSON number (< 2^53)
                            notBefore: notBefore,
                            notAfter: MTC_NOT_AFTER,
                            coseKey: enc.bytesToB64u(coseKeyBytes),
                            firmwareVersion: MTC_FIRMWARE_VERSION,
                            // the 32 byte RFC 9162 sibling hashes, ordered from the leaf upwards
                            inclusionPath: proof.map((h) => enc.bytesToB64u(h))
                        }
                    ]
                }
            ]
        };
        fs.writeFileSync(MTC_METADATA, JSON.stringify(metadata));
    } else {
        metadata = JSON.parse(fs.readFileSync(MTC_METADATA).toString());
    }

    // b64uToBytes accepts base64url and standard base64, with or without padding
    const anchor = metadata.mtcTrustAnchors[0];
    const batchKey = anchor.batchKeys[0];
    const subtree = anchor.subtrees[0];
    const proofHashes = batchKey.inclusionPath != null
        ? batchKey.inclusionPath.map((h) => Buffer.from(enc.b64uToBytes(h)))
        : (() => { // metadata written by an earlier version: one blob of concatenated hashes
            const blob = Buffer.from(enc.b64uToBytes(batchKey.mtcProof));
            const hashes = [];
            for (let i = 0; i < blob.length; i += 32) hashes.push(blob.subarray(i, i + 32));
            return hashes;
        })();
    const config = {
        aaguid: metadata.aaguid,
        caId: enc.bytesToHex(enc.b64uToBytes(anchor.caId)),
        serial: batchKey.serial,
        alg: MTC_BATCH_ALG,
        privateKeyHex: enc.bytesToHex(batchPrivateKey.export({ type: "pkcs8", format: "der" })),
        coseKey: enc.bytesToHex(enc.b64uToBytes(batchKey.coseKey)),
        notBefore: batchKey.notBefore,
        notAfter: batchKey.notAfter,
        // in-band mtc-debug proof: draft-ietf-plants MTCProof (carries the subtree start and end)
        mtcProof: mymtcutil.encodeMtcProof({
            start: subtree.start, end: subtree.end, proofHashes: proofHashes
        }).toString("hex"),
        rootHash: enc.bytesToHex(enc.b64uToBytes(subtree.rootHash)),
        requestMTCDebugExtension: false
    };
    if (batchKey.firmwareVersion != null) {
        config.firmwareVersion = batchKey.firmwareVersion;
    }
    return config;
}

if (MTC_ONLY) {
    console.log(JSON.stringify(generateMTC()));
    process.exit(0);
}


//
// The main code entry point is here
//

//
// Generate AAGUIDs for packed, tpm and self attestation
//
let packedAttestationAAGUID = null;
if (!fs.existsSync(PACKED_ATTESTATION_AAGUID)) {
    packedAttestationAAGUID = crypto.randomUUID().toLowerCase();
    fs.writeFileSync(PACKED_ATTESTATION_AAGUID, packedAttestationAAGUID);
} else {
    packedAttestationAAGUID = fs.readFileSync(PACKED_ATTESTATION_AAGUID).toString().replaceAll('\n','').toLowerCase();
}
//console.log("packedAttestationAAGUID: " + packedAttestationAAGUID);

let tpmAttestationAAGUID = null;
if (!fs.existsSync(TPM_ATTESTATION_AAGUID)) {
    tpmAttestationAAGUID = crypto.randomUUID().toLowerCase();
    fs.writeFileSync(TPM_ATTESTATION_AAGUID, tpmAttestationAAGUID);
} else {
    tpmAttestationAAGUID = fs.readFileSync(TPM_ATTESTATION_AAGUID).toString().replaceAll('\n','').toLowerCase();
}
//console.log("tpmAttestationAAGUID: " + tpmAttestationAAGUID);

let selfAttestationAAGUID = null;
if (!fs.existsSync(SELF_ATTESTATION_AAGUID)) {
    selfAttestationAAGUID = crypto.randomUUID().toLowerCase();
    fs.writeFileSync(SELF_ATTESTATION_AAGUID, selfAttestationAAGUID);
} else {
    selfAttestationAAGUID = fs.readFileSync(SELF_ATTESTATION_AAGUID).toString().replaceAll('\n','').toLowerCase();
}
//console.log("selfAttestationAAGUID: " + selfAttestationAAGUID);

//
// Generate (or read from existing files) a Root CA keypair and certificate
//
let rootCAPrivateKey = readOrCreateKey(ROOTCAKEY, "ec", EC_KEY_OPTIONS);
let rootCAPublicKey = crypto.createPublicKey(rootCAPrivateKey);

let rootCAPEM = readOrCreateCertificate(ROOTCACERT, () => createCertificate({
    subjectDN: ROOTCADN,
    issuerDN: ROOTCADN,
    publicKey: rootCAPublicKey,
    signingKey: rootCAPrivateKey,
    extensions: [
        extBasicConstraints(true),
        extSubjectKeyIdentifier(rootCAPublicKey),
        extAuthorityKeyIdentifier(rootCAPublicKey)
    ]
}));
//console.log('rootCAPEM: ' + rootCAPEM);


//
// Generate (or read from existing files) a U2F attestation key and certificate, signed by the rootCA
//
let u2fPrivateKey = readOrCreateKey(U2F_ATTESTATION_KEY, "ec", EC_KEY_OPTIONS);
let u2fPublicKey = crypto.createPublicKey(u2fPrivateKey);

let u2fAttestationCertificatePEM = readOrCreateCertificate(U2F_ATTESTATION_CERT, () => createCertificate({
    subjectDN: U2F_ATTESTATION_DN,
    issuerDN: ROOTCADN,
    publicKey: u2fPublicKey,
    signingKey: rootCAPrivateKey,
    extensions: [
        extSubjectKeyIdentifier(u2fPublicKey),
        extAuthorityKeyIdentifier(rootCAPublicKey)
    ]
}));
//console.log('u2fAttestationCertificatePEM: ' + u2fAttestationCertificatePEM);


//
// Generate (or read from existing files) a packed attestation key and certificate, signed by the rootCA
//
let packedPrivateKey = readOrCreateKey(PACKED_ATTESTATION_KEY, "ec", EC_KEY_OPTIONS);
let packedPublicKey = crypto.createPublicKey(packedPrivateKey);

let packedAttestationCertificatePEM = readOrCreateCertificate(PACKED_ATTESTATION_CERT, () => createCertificate({
    subjectDN: PACKED_ATTESTATION_DN,
    issuerDN: ROOTCADN,
    publicKey: packedPublicKey,
    signingKey: rootCAPrivateKey,
    extensions: [
        extSubjectKeyIdentifier(packedPublicKey),
        extAuthorityKeyIdentifier(rootCAPublicKey),
        extBasicConstraints(false),
        extFidoAAGUID(packedAttestationAAGUID)
    ]
}));
//console.log('packedAttestationCertificatePEM: ' + packedAttestationCertificatePEM);


//
// Generate (or read from existing files) a TPM intermediate key and certificate, signed by the rootCA
//
let tpmInterPrivateKey = readOrCreateKey(TPM_INTER_KEY, "rsa", RSA_KEY_OPTIONS);
let tpmInterPublicKey = crypto.createPublicKey(tpmInterPrivateKey);
readOrCreatePublicKeyPEM(TPM_INTER_PUB, tpmInterPublicKey);

let tpmInterCertificatePEM = readOrCreateCertificate(TPM_INTER_CERT, () => createCertificate({
    subjectDN: TPM_INTER_DN,
    issuerDN: ROOTCADN,
    publicKey: tpmInterPublicKey,
    signingKey: rootCAPrivateKey,
    extensions: [
        extKeyUsageBits(0x86, 1), // digitalSignature, keyCertSign, cRLSign
        // this is extendedKeyUsage 1.3.6.1.4.1.311.21.36, 2.23.133.8.3
        derExtension("2.5.29.37", false, Buffer.from("301206092B060104018237152406056781050803", "hex")),
        extSubjectKeyIdentifier(tpmInterPublicKey),
        extAuthorityKeyIdentifier(rootCAPublicKey),
        extBasicConstraints(true, 0)
    ]
}));
//console.log('tpmInterCertificatePEM: ' + tpmInterCertificatePEM);

//
// Generate (or read from existing files) a TPM attestation key and certificate, signed by the TPM Intermediate key
//
let tpmPrivateKey = readOrCreateKey(TPM_ATTESTATION_KEY, "rsa", RSA_KEY_OPTIONS);
let tpmPublicKey = crypto.createPublicKey(tpmPrivateKey);
let tpmPrivateKeyPEM = fs.readFileSync(TPM_ATTESTATION_KEY).toString();
let tpmPublicKeyPEM = readOrCreatePublicKeyPEM(TPM_ATTESTATION_PUB, tpmPublicKey);

//
// See table 2 in section 4.1 of the document at https://trustedcomputinggroup.org/resource/vendor-id-registry/
// uppercase is required when encoding in a SAN dirName
//
// FIDO's test value (not in the table yet)
let TPM_MANUFACTURER_ID = "FFFFF1D0".toUpperCase();

let tpmAttestationCertificatePEM = readOrCreateCertificate(TPM_ATTESTATION_CERT, () => createCertificate({
    // subject DN can be absent (empty) for the TPM attestation certificate
    subjectDN: TPM_ATTESTATION_DN,
    issuerDN: TPM_INTER_DN,
    publicKey: tpmPublicKey,
    signingKey: tpmInterPrivateKey,
    extensions: [
        extKeyUsageBits(0x80, 7), // digitalSignature
        derExtension("2.5.29.37", false, Buffer.from("300706056781050803", "hex")), // extendedKeyUsage 2.23.133.8.3
        extTPMSubjectAltName("IBMTPM", TPM_MANUFACTURER_ID),
        extSubjectKeyIdentifier(tpmPublicKey),
        extAuthorityKeyIdentifier(tpmInterPublicKey),
        extBasicConstraints(false),
        extFidoAAGUID(tpmAttestationAAGUID)
    ]
}));
//console.log('tpmAttestationCertificatePEM: ' + tpmAttestationCertificatePEM);


//
// Generate the FIDO MDS3 metadata documents
//
let iconText = fs.readFileSync(ICONFILE).toString();
// the attestation root certificates and the certificates in FIDO2_CLIENT_CONFIG are base64 encoded DER
let rootCAText = pemToBase64DER(rootCAPEM);

let u2fMetadataJSON = null;
if (!fs.existsSync(U2F_METADATA)) {
    u2fMetadataJSON = {
        description: "FIDOTEST-U2F",
        attestationCertificateKeyIdentifiers: [ mycertutil.getSubjectKeyIdentifier(u2fAttestationCertificatePEM).kid.hex ],
        protocolFamily: "u2f",
        schema: 3,
        attestationTypes: [ "basic_full" ],
        attestationRootCertificates: [ rootCAText ],
        icon: iconText
    };
    fs.writeFileSync(U2F_METADATA, JSON.stringify(u2fMetadataJSON));
} else {
    u2fMetadataJSON = JSON.parse(fs.readFileSync(U2F_METADATA).toString());
}
//console.log("u2fMetadataJSON");
//console.log(JSON.stringify(u2fMetadataJSON));

let packedMetadataJSON = null;
if (!fs.existsSync(PACKED_METADATA)) {
    packedMetadataJSON = {
        description: "FIDOTEST-PACKED",
        aaguid: packedAttestationAAGUID,
        protocolFamily: "fido2",
        schema: 3,
        attestationTypes: [ "basic_full" ],
        attestationRootCertificates: [ rootCAText ],
        icon: iconText
    };
    fs.writeFileSync(PACKED_METADATA, JSON.stringify(packedMetadataJSON));
} else {
    packedMetadataJSON = JSON.parse(fs.readFileSync(PACKED_METADATA).toString());
}
//console.log("packedMetadataJSON");
//console.log(JSON.stringify(packedMetadataJSON));

let tpmMetadataJSON = null;
if (!fs.existsSync(TPM_METADATA)) {
    tpmMetadataJSON = {
        description: "FIDOTEST-TPM",
        aaguid: tpmAttestationAAGUID,
        protocolFamily: "fido2",
        schema: 3,
        attestationTypes: [ "attca" ],
        attestationRootCertificates: [ rootCAText ],
        icon: iconText
    };
    fs.writeFileSync(TPM_METADATA, JSON.stringify(tpmMetadataJSON));
} else {
    tpmMetadataJSON = JSON.parse(fs.readFileSync(TPM_METADATA).toString());
}
//console.log("tpmMetadataJSON");
//console.log(JSON.stringify(tpmMetadataJSON));

let selfMetadataJSON = null;
if (!fs.existsSync(SELF_METADATA)) {
    selfMetadataJSON = {
        description: "FIDOTEST-SELF",
        aaguid: selfAttestationAAGUID,
        protocolFamily: "fido2",
        schema: 3,
        attestationTypes: [ "basic_surrogate" ],
        icon: iconText
    };
    fs.writeFileSync(SELF_METADATA, JSON.stringify(selfMetadataJSON));
} else {
    selfMetadataJSON = JSON.parse(fs.readFileSync(SELF_METADATA).toString());
}
//console.log("selfMetadataJSON");
//console.log(JSON.stringify(selfMetadataJSON));



//
// Generate an encryption passphrase
//
let encryptionPassphrase = null;
if (!fs.existsSync(ENCRYPTION_PASSPHRASE_FILE)) {
    console.log("Generating encryption passphrase file: " + ENCRYPTION_PASSPHRASE_FILE);
    encryptionPassphrase = crypto.randomBytes(20).toString("hex");
    fs.writeFileSync(ENCRYPTION_PASSPHRASE_FILE, encryptionPassphrase);
} else {
    encryptionPassphrase = fs.readFileSync(ENCRYPTION_PASSPHRASE_FILE).toString().replaceAll('\n','').toLowerCase();
}
//console.log("encryptionPassphrase: " + encryptionPassphrase);

//
// Generate the FIDO2_CLIENT_CONFIG variable that should be used in the .env
//
let u2fKeyHex = ecKeyToHex(u2fPrivateKey);
let packedKeyHex = ecKeyToHex(packedPrivateKey);
let fido2ClientConfigJSON = {
    "encryptionPassphrase": encryptionPassphrase,
    "fido-u2f": {
        "privateKeyHex": u2fKeyHex.privateKeyHex,
        "publicKeyHex": u2fKeyHex.publicKeyHex,
        "cert": pemToBase64DER(u2fAttestationCertificatePEM)
    },
    "packed": {
        "aaguid": packedAttestationAAGUID,
        "privateKeyHex": packedKeyHex.privateKeyHex,
        "publicKeyHex": packedKeyHex.publicKeyHex,
        "cert": pemToBase64DER(packedAttestationCertificatePEM)
    },
    "tpm": {
        "aaguid": tpmAttestationAAGUID,
        "privateKeyPEM": tpmPrivateKeyPEM,
        "publicKeyPEM": tpmPublicKeyPEM,
        "cert": pemToBase64DER(tpmAttestationCertificatePEM),
        "tpmIntercert": pemToBase64DER(tpmInterCertificatePEM)
    },
    "packed-self": {
        "aaguid": selfAttestationAAGUID
    },
    "mtc": generateMTC()
};
console.log("FIDO2_CLIENT_CONFIG="+JSON.stringify(fido2ClientConfigJSON));
