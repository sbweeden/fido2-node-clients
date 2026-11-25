// example1.js

// strings together an attestation and assertion flow

const logger = require('./logging.js');
const commonServices = require('./commonservices.js');
const fido2client = require('./standaloneisfs2client.js');

const printStats = false;

//
// MAIN entry point starts here
//
let attestationFormats = [ "mtc" ]; // To have this example create one of each, use [ "packed", "packed-self", "tpm", "fido-u2f", "mtc", "none" ]
let authenticatorRecords = {};

// disable TLS server verification
process.env.NODE_TLS_REJECT_UNAUTHORIZED="0"

fido2client.init()
.then(() => {
    attestationFormats.forEach((attestationFormat) => {
        
        console.log("Performing attestation and assertion for format: " + attestationFormat);

        fido2client.performAttestation(process.env.ISFS2_USERNAME, attestationFormat)
        .then((attestationResult) => {

            // store this credential in our authenticatorRecords
            authenticatorRecords[attestationResult.credentialCreationResult.authenticatorRecord.credentialID] = attestationResult.credentialCreationResult.authenticatorRecord;

            // now use it in a login flow - you can set userId to null here to perform a "usernameless" flow.
            let userId = attestationResult.attestationResultResponse.userId;

            let iterations = 1;
            let allPromises = [];
            for (let i = 0; i < iterations; i++) {
                allPromises.push(fido2client.performAssertion(userId, authenticatorRecords));
            }
        
            return Promise.all(allPromises);
        }).then((assertionResultResponses) => {
            logger.logWithTS("assertionResultResponses: " + JSON.stringify(assertionResultResponses));
            logger.logWithTS("==============================================================");
            logger.logWithTS("authenticatorRecords: " + JSON.stringify(authenticatorRecords));
            if (printStats) {
                logger.logWithTS("======================= STATS =======================");
                logger.logWithTS(JSON.stringify(commonServices.getStatsSummary()));
            }
        }).catch((e) => {
            let fido2Error = commonServices.normaliseError("main_flow", e, "Unable to complete operations");
            logger.logWithTS("main_flow got exception: " + JSON.stringify(fido2Error));
        });
    });
});
