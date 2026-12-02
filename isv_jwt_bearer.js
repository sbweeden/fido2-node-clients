// isv_jwt_bearer.js

const crypto = require('node:crypto');

// Members required to compute an RFC 7638 JWK thumbprint, in lexicographic order.
const THUMBPRINT_MEMBERS = {
    EC: ['crv', 'kty', 'x', 'y'],
    RSA: ['e', 'kty', 'n']
};

/**
 * Compute the RFC 7638 JWK thumbprint (base64url(SHA-256(canonical JSON))).
 * @param {object} jwk an EC or RSA public JWK
 * @returns {string} base64url thumbprint
 */
function getJWKThumbprint(jwk) {
    const members = THUMBPRINT_MEMBERS[jwk.kty];
    if (!members) {
        throw new Error('Unsupported JWK key type: ' + jwk.kty);
    }
    const canonical = {};
    members.forEach((m) => { canonical[m] = jwk[m]; });
    return crypto.createHash('sha256').update(JSON.stringify(canonical), 'utf8').digest('base64url');
}

/**
 * Convert a public key PEM to a JWK with "kid" (RFC 7638 thumbprint) and "use": "sig".
 * @param {string} pubKeyPEM
 * @returns {object} JWK
 */
function pemToJWK(pubKeyPEM) {
    const jwk = crypto.createPublicKey(pubKeyPEM).export({ format: 'jwk' });
    jwk.kid = getJWKThumbprint(jwk);
    jwk.use = "sig";
    return jwk;
}

/**
 * Sign an ES256 JWT. The signature is the raw r||s form (IEEE P1363) required by JWS, not DER.
 * @param {object} header JWT header (alg must be ES256)
 * @param {object} claims JWT claims
 * @param {string} prvKeyPEM EC P-256 private key PEM
 * @returns {string} compact JWS
 */
function signES256JWT(header, claims, prvKeyPEM) {
    if (header.alg !== "ES256") {
        throw new Error('Unsupported JWT alg: ' + header.alg);
    }
    const signingInput = Buffer.from(JSON.stringify(header), 'utf8').toString('base64url') + "." +
        Buffer.from(JSON.stringify(claims), 'utf8').toString('base64url');
    const signature = crypto.sign('sha256', Buffer.from(signingInput, 'utf8'),
        { key: crypto.createPrivateKey(prvKeyPEM), dsaEncoding: 'ieee-p1363' });
    return signingInput + "." + signature.toString('base64url');
}

module.exports = { getJWKThumbprint, pemToJWK, signES256JWT };

if (require.main === module) {
    const { v4: uuidv4 } = require('uuid'); // only needed when run as a script

    let prvKeyPEM = "-----BEGIN PRIVATE KEY-----" + "\n" +
    "BLAH-TEST-PRIVATE-KEY" + "\n" +
    "-----END PRIVATE KEY-----";

    let pubKeyPEM = "-----BEGIN PUBLIC KEY-----" + "\n" +
    "BLAH-TEST-PUBLIC-KEY" + "\n" +
    "-----END PUBLIC KEY-----";

    let jwkObj = pemToJWK(pubKeyPEM);

    /*
    // jwks string is shown below
    console.log("JWK: " + JSON.stringify(jwkObj));

    {
      "keys": [
        {
          "kty": "EC",
          "crv": "P-256",
          "x": "iFIUT5vWnoGsc2-DBuWJXCgxwUtVyBEl8diIPnvkfxM",
          "y": "WK3W2KNz9QAF2RY-fJF5UGco15EwEfMuiPAsS-XWZuQ",
          "kid": "iFzjsSbR4GtNSnhLIxgOMebmzoL12HD3nNlwLjSuIbM",
          "use": "sig"
        }
      ]
    }
    */

    const CLIENT_ID="XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX";
    const CLIENT_SECRET="XXXXXXXXXX";
    const TENANT="XXXX.verify.ibm.com";
    let userId = "XXXXXX"; // the uid for a user in the tenant
    let lifetimeSec=120;
    let skewSec=10;

    let nowSec = Math.floor(new Date().getTime()/1000);
    let tokenEndpoint =  "https://"+TENANT+"/oauth2/token";

    let jwtHeader = { alg: "ES256", typ: "JWT", kid: jwkObj.kid};
    let jwtClaims = {
        iss: "https://" + TENANT,
        aud: tokenEndpoint,
        sub: userId,
        scope: "openid",
        nbf: (nowSec-skewSec),
        iat: nowSec,
        exp: (nowSec+skewSec+lifetimeSec),
        jti: uuidv4()
    };

    let assertion = signES256JWT(jwtHeader, jwtClaims, prvKeyPEM);

    //console.log(assertion);

    // perform grant type: urn:ietf:params:oauth:grant-type:jwt-bearer
    let formData = {
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        client_id: CLIENT_ID,
        client_secret: CLIENT_SECRET,
        assertion: assertion
    }
    let myBody = new URLSearchParams(formData);

    fetch(
       tokenEndpoint,
        {
            method: "POST",
            headers: {
                "Accept": "application/json",
            },
            body: myBody
        }
    ).then((rsp) => {
        return rsp.json();
    }).then((tr) => {
        console.log("Received JSON response: " + JSON.stringify(tr));

        // do more here
        if (tr.access_token) {
            let sessionEndpoint = "https://" + TENANT + "/v1.0/auth/session";
            console.log('Redirect the browser to: ' + sessionEndpoint + '?access_token=' + tr.access_token + '&redirect_url=%2Fusc');

        }
    });
}
