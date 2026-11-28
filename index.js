const x509 = require('@fidm/x509');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const forge = require('node-forge');

const MERCHANT_ID_FIELD_OID = '1.2.840.113635.100.6.32';
const LEAF_CERTIFICATE_OID = '1.2.840.113635.100.6.29';
const INTERMEDIATE_CERTIFICATE_OID = '1.2.840.113635.100.6.2.14';
const MESSAGE_DIGEST_OID = '1.2.840.113549.1.9.4';
const SIGNING_TIME_OID = '1.2.840.113549.1.9.5';
const APPLE_ROOT_CA_G3 = new crypto.X509Certificate(fs.readFileSync(path.join(__dirname, 'AppleRootCA-G3.pem')));

// Apple asks to reject tokens signed more than a few minutes away from now, as possible replays.
const SIGNING_TIME_TOLERANCE_MS = 5 * 60 * 1000;

/**
 * Initializing an instance of `PaymentToken` with JSON values present in the Apple Pay token string
 * JSON representation - https://developer.apple.com/library/ios/documentation/PassKit/Reference/PaymentTokenJSON/PaymentTokenJSON.html
 */
class PaymentToken {
  constructor (tokenAttrs) {
    this.ephemeralPublicKey = tokenAttrs.header.ephemeralPublicKey;
    this.transactionId = tokenAttrs.header.transactionId;
    this.applicationData = tokenAttrs.header.applicationData;
    this.cipherText = tokenAttrs.data;
    this.signature = tokenAttrs.signature;
  }

  /**
   * Decrypting the token using the PEM formatted merchant certificate and private key (the latter of which, at least, is managed by a third-party)
   */
  decrypt (certPem, privatePem) {
    this.verifySignature();
    const sharedSecret = this.sharedSecret(privatePem);
    const merchantId = this.merchantId(certPem);
    const symmetricKey = this.symmetricKey(merchantId, sharedSecret);
    const decrypted = this.decryptCiphertext(symmetricKey, this.cipherText);
    return JSON.parse(decrypted);

    // matches the second close brace and returns everything before and including
    // the second close brace. we need this because the result often returns with
    // some random cruft at the end, such as `�d*�<?}ތ0j{��[`
    // const regex = /^.+}.*?(})/g

    // return JSON.parse(decrypted.match(regex)[0])
  }

  /**
   * Verifying the token's PKCS #7 signature the way Apple describes it: leaf and intermediate certificates carrying Apple's OIDs,
   * a chain from them to Apple Root CA - G3, a valid ECDSA signature over the token, and a recent signing time.
   * https://developer.apple.com/documentation/passkit/payment-token-format-reference#Verify-the-signature
   */
  verifySignature () {
    const { certificates, signedAttributes, messageDigest, signingTime, signature } = parseSignedData(this.signature);
    const leaf = certificates.find(certificate => hasExtension(certificate, LEAF_CERTIFICATE_OID));
    const intermediate = certificates.find(certificate => hasExtension(certificate, INTERMEDIATE_CERTIFICATE_OID));
    if (!leaf || !intermediate) {
      throw new Error('Signature does not contain the Apple Pay leaf and intermediate certificates');
    }

    const now = Date.now();
    const chain = [[leaf, intermediate], [intermediate, APPLE_ROOT_CA_G3]];
    const isChainValid = chain.every(([certificate, issuer]) => (
      certificate.checkIssued(issuer) &&
      certificate.verify(issuer.publicKey) &&
      Date.parse(certificate.validFrom) <= now &&
      now <= Date.parse(certificate.validTo)
    ));
    if (!isChainValid) {
      throw new Error('Signature certificates do not chain to Apple Root CA - G3');
    }

    const signedData = Buffer.concat([
      Buffer.from(this.ephemeralPublicKey, 'base64'),
      Buffer.from(this.cipherText, 'base64'),
      Buffer.from(this.transactionId, 'hex'),
      Buffer.from(this.applicationData || '', 'hex')
    ]);
    const digest = crypto.createHash('sha256').update(signedData).digest();
    if (!messageDigest || !digest.equals(messageDigest)) {
      throw new Error('Signature does not match the token data');
    }

    if (!crypto.verify('sha256', signedAttributes, leaf.publicKey, signature)) {
      throw new Error('Signature is not valid');
    }

    if (!signingTime || Math.abs(now - signingTime.getTime()) > SIGNING_TIME_TOLERANCE_MS) {
      throw new Error('Signature signing time is too far from the current time');
    }
  }

  /**
   * Generating the shared secret with the merchant private key and the ephemeral public key(part of the payment token data)
   * using Elliptic Curve Diffie-Hellman (id-ecDH 1.3.132.1.12).
   */
  sharedSecret (privatePem) {
    return crypto.diffieHellman({
      privateKey: crypto.createPrivateKey(privatePem),
      publicKey: crypto.createPublicKey({ key: Buffer.from(this.ephemeralPublicKey, 'base64'), format: 'der', type: 'spki' })
    }).toString('hex');
  }

  /**
   * Extracting merchant id from merchant certificate
   * Merchant ID is the data of the extension 1.2.840.113635.100.6.32, which is the merchant identifier field (OID 1.2.840.113635.100.6.32).
   * This an id extension of the certificate it’s not your merchant identifier.
   * Parsing the certificate with the x509 NPM package - https://www.npmjs.com/package/x509#x509parsecert-cert-
   */
  merchantId (cert) {
    try {
      const info = x509.Certificate.fromPEM(cert);
      const oid = info.extensions.find(extension => extension.oid === MERCHANT_ID_FIELD_OID);
      return oid.value.toString().substring(2);
    } catch (e) {
      console.error('Unable to extract merchant ID from certificate', e);
    }
  }

  /**
   * Derive the symmetric key using the key derivation function described in NIST SP 800-56A, section 5.8.1
   * https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-56ar.pdf
   * The symmetric key is a sha256 hash that contains shared secret token plus encoding information
   */
  symmetricKey (merchantId, sharedSecret) {
    const KDF_ALGORITHM = '\x0did-aes256-GCM'; // The byte (0x0D) followed by the ASCII string "id-aes256-GCM". The first byte of this value is an unsigned integer that indicates the string’s length in bytes; the remaining bytes are a constiable-length string.
    const KDF_PARTY_V = Buffer.from(merchantId, 'hex').toString('binary'); // The SHA-256 hash of your merchant ID string literal; 32 bytes in size.
    const KDF_PARTY_U = 'Apple'; // The ASCII string "Apple". This value is a fixed-length string.
    const KDF_INFO = KDF_ALGORITHM + KDF_PARTY_U + KDF_PARTY_V;

    const hash = crypto.createHash('sha256');
    hash.update(Buffer.from('000000', 'hex'));
    hash.update(Buffer.from('01', 'hex'));
    hash.update(Buffer.from(sharedSecret, 'hex'));
    hash.update(KDF_INFO, 'binary');

    return hash.digest('hex');
  }

  /**
   * Decrypting the cipher text from the token (data in the original payment token) key using AES–256 (id-aes256-GCM 2.16.840.1.101.3.4.1.46), with an initialization vector of 16 null bytes and no associated authentication data.
   *
   */
  decryptCiphertext (symmetricKey, cipherText) {
    const data = forge.util.decode64(cipherText);
    const SYMMETRIC_KEY = forge.util.createBuffer((Buffer.from(symmetricKey, 'hex')).toString('binary'));
    const IV = forge.util.createBuffer((Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])).toString('binary')); // Initialization vector of 16 null bytes
    const CIPHERTEXT = forge.util.createBuffer(data.slice(0, -16));

    const decipher = forge.cipher.createDecipher('AES-GCM', SYMMETRIC_KEY); // Creates and returns a Decipher object that uses the given algorithm and password (key)
    const tag = data.slice(-16, data.length);

    decipher.start({
      iv: IV,
      tagLength: 128,
      tag
    });

    decipher.update(CIPHERTEXT);
    if (!decipher.finish()) {
      throw new Error('Token data failed its authentication tag check');
    }
    return Buffer.from(decipher.output.toHex(), 'hex').toString('utf-8');
  }
}

/**
 * Reading the parts of a detached CMS SignedData (RFC 5652) that the signature check needs.
 * Certificates are re-encoded into DER for Node's X509Certificate, and the signed attributes
 * into the explicit SET OF that the signature covers.
 */
function parseSignedData (signatureBase64) {
  const { asn1 } = forge;
  const isContextTag = (node, tag) => node.tagClass === asn1.Class.CONTEXT_SPECIFIC && node.type === tag;
  const toBuffer = node => Buffer.from(asn1.toDer(node).getBytes(), 'binary');

  try {
    const contentInfo = asn1.fromDer(forge.util.decode64(signatureBase64), { decodeBitStrings: false });
    const signedData = contentInfo.value[1].value[0].value;
    const certificates = signedData.find(node => isContextTag(node, 0)).value
      .map(node => new crypto.X509Certificate(toBuffer(node)));

    const signerInfos = signedData[signedData.length - 1].value;
    if (signerInfos.length !== 1) {
      throw new Error('expected exactly one signer');
    }

    const signerInfo = signerInfos[0].value;
    const attributes = signerInfo.find(node => isContextTag(node, 0)).value;
    const attributeValue = oid => {
      const attribute = attributes.find(node => asn1.derToOid(node.value[0].value) === oid);
      return attribute && attribute.value[1].value[0];
    };
    const messageDigest = attributeValue(MESSAGE_DIGEST_OID);
    const signingTime = attributeValue(SIGNING_TIME_OID);
    const signature = signerInfo.find(node => node.tagClass === asn1.Class.UNIVERSAL && node.type === asn1.Type.OCTETSTRING);

    return {
      certificates,
      signedAttributes: toBuffer(asn1.create(asn1.Class.UNIVERSAL, asn1.Type.SET, true, attributes)),
      messageDigest: messageDigest && Buffer.from(messageDigest.value, 'binary'),
      signingTime: signingTime && (signingTime.type === asn1.Type.UTCTIME
        ? asn1.utcTimeToDate(signingTime.value)
        : asn1.generalizedTimeToDate(signingTime.value)),
      signature: Buffer.from(signature.value, 'binary')
    };
  } catch (e) {
    throw new Error(`Signature is not a valid PKCS #7 message: ${e.message}`);
  }
}

function hasExtension (certificate, oid) {
  return x509.Certificate.fromPEM(Buffer.from(certificate.toString()))
    .extensions.some(extension => extension.oid === oid);
}

module.exports = PaymentToken;
