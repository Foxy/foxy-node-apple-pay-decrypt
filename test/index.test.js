const { test } = require('node:test')
const assert = require('node:assert')
const fs = require('fs')
const path = require('path')
const PaymentToken = require('..')

// A real Apple Pay token, signed by Apple, with the merchant certificate and key it was encrypted for,
// from the Gala Ruby gem (see fixtures/gala/MIT-LICENSE).
const fixture = (...parts) => fs.readFileSync(path.join(__dirname, 'fixtures', ...parts), 'utf8')
const token = JSON.parse(fixture('gala', 'token.json'))
const certPem = fixture('gala', 'certificate.pem')
const privatePem = fixture('gala', 'private_key.pem')
const SIGNED_AT = Date.parse('2024-05-17T16:53:49Z')

// The same token data signed by a self-made chain that copies Apple's names and OIDs,
// but whose root is not Apple Root CA - G3.
const forgedSignature = fixture('forged-signature.b64')
const FORGED_SIGNED_AT = Date.parse('2026-11-28T09:23:26Z')

const withData = (data) => ({ ...token, data })
const flipFirstByte = (base64) => {
  const bytes = Buffer.from(base64, 'base64')
  bytes[0] ^= 1
  return bytes.toString('base64')
}

test('decrypts a token signed by Apple', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: SIGNED_AT + 60 * 1000 })

  const decrypted = new PaymentToken(token).decrypt(certPem, privatePem)

  assert.strictEqual(decrypted.applicationPrimaryAccountNumber, '4830269090105619')
  assert.strictEqual(decrypted.applicationExpirationDate, '281231')
})

test('rejects a token signed by a chain that does not lead to Apple Root CA - G3', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: FORGED_SIGNED_AT })

  const forged = new PaymentToken({ ...token, signature: forgedSignature })

  assert.throws(() => forged.decrypt(certPem, privatePem), /Apple Root CA - G3/)
})

test('rejects a token whose data changed after it was signed', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: SIGNED_AT })

  const tampered = new PaymentToken(withData(flipFirstByte(token.data)))

  assert.throws(() => tampered.decrypt(certPem, privatePem), /does not match the token data/)
})

test('rejects a token signed more than five minutes ago', (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: SIGNED_AT + 6 * 60 * 1000 })

  assert.throws(() => new PaymentToken(token).decrypt(certPem, privatePem), /signing time/)
})

test('rejects ciphertext whose authentication tag does not match', () => {
  const paymentToken = new PaymentToken(token)
  const symmetricKey = paymentToken.symmetricKey(paymentToken.merchantId(certPem), paymentToken.sharedSecret(privatePem))

  assert.throws(() => paymentToken.decryptCiphertext(symmetricKey, flipFirstByte(token.data)), /authentication tag/)
})
