
// get configuration in place
require('dotenv').config();

const fidoutils = require('./fidoutils.js');
const tm = require('./oauthtokenmanager.js');
const logger = require('./logging.js');
const commonServices = require('./commonservices.js');
const jsrsasign = require('jsrsasign'); // https://www.npmjs.com/package/jsrsasign

function performAttestation(username, attestationFormat) {
    let authenticatorSelection = {
        "userVerification": "required",
        "requireResidentKey": true

    };
    if (attestationFormat == "fido-u2f") {
        authenticatorSelection = {
            "userVerification": "discouraged",
            "requireResidentKey": false
    
        };
    }
	let bodyToSend = {
        "username": null,
        "authenticatorSelection": authenticatorSelection
    };
    bodyToSend["username"] = username;

    let fidoConfig = fidoutils.getFidoUtilsConfig();
    if (fidoConfig && fidoConfig.mtc && fidoConfig.mtc.requestMTCDebugExtension === true) {
        bodyToSend["extensions"] = { mtcDebug: true };
    }


    let result = {
        credentialCreationResult: null,
        attestationResultResponse: null
    }

    let challenge = null;

    let aoURL = process.env.ISFS2_ENDPOINT + "/attestation/options";
    logger.logWithTS("performAttestation sending attestation options to ISFS2 STANDALONE ("+aoURL+"): " + JSON.stringify(bodyToSend));
    return commonServices.timedFetch(
        aoURL,
        {
            method: "POST",
            headers: {
                "Content-type": "application/json",
                "Accept": "application/json",
                "Origin": (new URL(process.env.ISFS2_ENDPOINT)).origin
            },
            body: JSON.stringify(bodyToSend),
            returnAsJSON: true
        }
    ).then((attestationOptionsResponse) => {
        challenge = attestationOptionsResponse.challenge;
        logger.logWithTS("performAttestation: attestationOptionsResponse: " + JSON.stringify(attestationOptionsResponse));        
        let cco = fidoutils.attestationOptionsResponeToCredentialCreationOptions(attestationOptionsResponse);
        //logger.logWithTS("performAttestation: CredentialCreationOptions: " + JSON.stringify(cco));
        return fidoutils.processCredentialCreationOptions(cco, attestationFormat);
	}).then((credentialCreationResult) => {
        //logger.logWithTS("performAttestation: starting credentialCreationResult: " + JSON.stringify(credentialCreationResult));

        // add stuff required (and optional) for ISFS2 STANDALONE
        credentialCreationResult.spkc["nickname"] = "NodeClient - " + challenge;
        credentialCreationResult.spkc["getTransports"] = ["node"];

        // standalone expects getClientExtensionResults to be b64url encoded
        if (credentialCreationResult.spkc["getClientExtensionResults"] != null) {
            credentialCreationResult.spkc["getClientExtensionResults"] = jsrsasign.utf8tob64u(JSON.stringify(credentialCreationResult.spkc["getClientExtensionResults"]));
        }

		logger.logWithTS("performAttestation sending attestation result to ISFS2 STANDALONE: " + JSON.stringify(credentialCreationResult.spkc));

        result.credentialCreationResult = credentialCreationResult;

		return commonServices.timedFetch(
            process.env.ISFS2_ENDPOINT + "/attestation/result",
			{
				method: "POST",
				headers: {
					"Content-type": "application/json",
					"Accept": "application/json",
                    "Origin": (new URL(process.env.ISFS2_ENDPOINT)).origin
				},
				body: JSON.stringify(credentialCreationResult.spkc),
				returnAsJSON: true
			}
		);
	}).then((attestationResultResponse) => {
		logger.logWithTS("performAttestation got attestationResultResponse: " + JSON.stringify(attestationResultResponse));
        result.attestationResultResponse = attestationResultResponse;
        return result;
	}).catch((e) => {
        let fido2Error = commonServices.normaliseError("performAttestation", e, "Unable to complete attestation");
		//logger.logWithTS("performAttestation got exception: " + JSON.stringify(fido2Error));
        throw fido2Error;
	});
}

/**
 * 
 * Perform an assertion flow.
 * The username parameter is optional, but if supplied will be used in the /attestation/options call, which will
 * retrieve a set of allowCredentials for the user. If performing a completely usernameless flow, pass it as empty string.
 * 
 * The authenticatorRecords is required, as this contains a list of private keys that might be used for
 * login. The authenticatorRecords is a map of credentialID to record, with the objects as they come from the results of a 
 * performAttestation call.
 * 
 * Take a look at isva_example1.js for a demonstration of how to use this in combination with performAttestation.
 */
function performAssertion(username, authenticatorRecords) {
    let rpUuid = null;
    let bodyToSend = {
        "userVerification": "required"
    };

    if (username != null) {
        bodyToSend["username"] = username;
    }


    logger.logWithTS("performAssertion sending assertion options to ISF2 STANDALONE: " + JSON.stringify(bodyToSend));
    return commonServices.timedFetch(
        process.env.ISFS2_ENDPOINT + "/assertion/options",
        {
            method: "POST",
            headers: {
                "Content-type": "application/json",
                "Accept": "application/json",
                "Origin": (new URL(process.env.ISFS2_ENDPOINT)).origin
            },
            body: JSON.stringify(bodyToSend),
            returnAsJSON: true
        }
    ).then((assertionOptionsResponse) => {
        // if performing the usernameless flow, make sure there are no allowCredentials in the list
        if (username == null) {
            delete assertionOptionsResponse.allowCredentials;
        }
        logger.logWithTS("performAssertion: assertionOptionsResponse: " + JSON.stringify(assertionOptionsResponse));        
        let cro = fidoutils.assertionOptionsResponeToCredentialRequestOptions(assertionOptionsResponse);
        return fidoutils.processCredentialRequestOptions(cro, authenticatorRecords);
    }).then((spkc) => {
        logger.logWithTS("performAssertion sending assertion result to ISFS2 STANDALONE: " + JSON.stringify(spkc));        

        return commonServices.timedFetch(
            process.env.ISFS2_ENDPOINT + "/assertion/result",
            {
                method: "POST",
                headers: {
                    "Content-type": "application/json",
                    "Accept": "application/json",
                    "Origin": (new URL(process.env.ISFS2_ENDPOINT)).origin
                },
                body: JSON.stringify(spkc),
                returnAsJSON: true
            }
        );
    }).then((assertionResultResponse) => {
        logger.logWithTS("performAssertion got assertionResultResponse: " + JSON.stringify(assertionResultResponse));
        return assertionResultResponse;
    }).catch((e) => {
        let fido2Error = commonServices.normaliseError("performAssertion", e, "Unable to complete assertion");
        throw fido2Error;
    });
}

function init() {
    return fidoutils.init();
}


module.exports = { 
    init: init,
	performAttestation: performAttestation,
	performAssertion: performAssertion
};

