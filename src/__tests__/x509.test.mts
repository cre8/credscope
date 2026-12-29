import { base64 } from '@owf/identity-common'
import { describe, expect, it } from 'vitest'
import { CA_CERTIFICATE_PEM, OPENSSL_QCP_L_ACCESS_CERTIFICATE_PEM } from '../../test/fixtures/access-certificate.mjs'
import { SIGNER_CERT_BASE64 } from '../../test/fixtures/trusted-list.mjs'
import { detect } from '../detect'
import { InspectionError } from '../inspection'
import { anchorOf } from '../paths'
import { report } from '../report'
import { inspectX509, X509_CODES } from '../x509'
import { issueCertificate } from './keys.mjs'

const pemBody = (pem: string) => pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '')

const statuses = async (inspection: ReturnType<typeof inspectX509>) =>
  (await report(inspection, crypto)).signatures.map(({ status }) => status)

describe('X.509 certificates', () => {
  it('recognises a certificate without a policy of an access certificate as X.509', () => {
    const der = base64.decode(pemBody(CA_CERTIFICATE_PEM))
    for (const input of [CA_CERTIFICATE_PEM, pemBody(CA_CERTIFICATE_PEM), der, SIGNER_CERT_BASE64]) {
      expect(detect(input)).toBe('x509')
    }
    expect(detect(OPENSSL_QCP_L_ACCESS_CERTIFICATE_PEM)).toBe('access-certificate')
  })

  it('recognises several certificates and an x5c as X.509', () => {
    expect(detect(`${OPENSSL_QCP_L_ACCESS_CERTIFICATE_PEM}${CA_CERTIFICATE_PEM}`)).toBe('x509')
    expect(detect(JSON.stringify([pemBody(CA_CERTIFICATE_PEM)]))).toBe('x509')
    expect(detect(JSON.stringify([pemBody(OPENSSL_QCP_L_ACCESS_CERTIFICATE_PEM)]))).toBe('access-certificate')
  })

  it('shows what a certificate holds', () => {
    const inspection = inspectX509(OPENSSL_QCP_L_ACCESS_CERTIFICATE_PEM)
    expect(inspection).toMatchObject({ kind: 'x509', title: 'X.509 certificate', issues: [] })
    const facts = Object.fromEntries(inspection.facts ?? [])
    expect(facts).toMatchObject({
      Subject: expect.stringContaining('CN=Example Shop'),
      Issuer: expect.stringContaining('CN=Example WRP Access CA'),
      Valid: expect.stringMatching(/^2026-09-28 until 2036-09-25, \d+ days left$/),
      Usage: 'digitalSignature',
      'Public key': 'EC P-256',
      'Signature algorithm': 'ECDSA with SHA-256',
      'SHA-256 fingerprint': expect.stringMatching(/^[0-9a-f]{64}$/),
    })
    expect(Object.fromEntries(inspectX509(CA_CERTIFICATE_PEM).facts ?? [])).toMatchObject({
      Issuer: 'The subject itself',
      Usage: 'CA, crlSign, keyCertSign',
    })
  })

  it('verifies a certificate with the certificate of its CA', async () => {
    expect(await statuses(inspectX509(OPENSSL_QCP_L_ACCESS_CERTIFICATE_PEM))).toEqual(['unverified'])
    expect(await statuses(inspectX509(OPENSSL_QCP_L_ACCESS_CERTIFICATE_PEM, { issuer: CA_CERTIFICATE_PEM }))).toEqual([
      'valid',
    ])
    expect(
      await statuses(
        inspectX509(OPENSSL_QCP_L_ACCESS_CERTIFICATE_PEM, { issuer: OPENSSL_QCP_L_ACCESS_CERTIFICATE_PEM })
      )
    ).toEqual(['invalid'])
    expect(await statuses(inspectX509(OPENSSL_QCP_L_ACCESS_CERTIFICATE_PEM, { issuer: 'not a certificate' }))).toEqual([
      'unverified',
    ])
  })

  it('verifies a self-signed certificate with its own key', async () => {
    const result = await report(inspectX509(CA_CERTIFICATE_PEM), crypto)
    expect(result.signatures).toEqual([
      { label: 'Signature', status: 'valid', message: 'Valid, self-signed. This proves integrity only.' },
    ])
  })

  it('verifies the certificates of a chain with each other, as PEM and as x5c', async () => {
    const pem = `${OPENSSL_QCP_L_ACCESS_CERTIFICATE_PEM}${CA_CERTIFICATE_PEM}`
    const x5c = JSON.stringify([pemBody(OPENSSL_QCP_L_ACCESS_CERTIFICATE_PEM), pemBody(CA_CERTIFICATE_PEM)])
    for (const input of [pem, x5c]) {
      const inspection = inspectX509(input)
      expect(inspection.title).toBe('X.509 certificates (2)')
      expect(inspection.value).toHaveLength(2)
      const result = await report(inspection, crypto)
      expect(result.signatures).toMatchObject([
        { label: 'Signature of [0] Example Shop', status: 'valid', message: expect.stringContaining('Example WRP') },
        { label: 'Signature of [1] Example WRP Access CA', status: 'valid' },
      ])
    }
  })

  it('reports a certificate outside its validity period at its dates', async () => {
    const { publicKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
      'sign',
      'verify',
    ])
    const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', publicKey)
    const certificate = async (validity: { notBefore: Date; notAfter: Date }) =>
      (await issueCertificate({ kty, crv, x, y }, 'Example Signer', validity)).pem
    const expired = await certificate({ notBefore: new Date('2020-01-01'), notAfter: new Date('2021-01-01') })
    const future = await certificate({ notBefore: new Date('2090-01-01'), notAfter: new Date('2091-01-01') })

    const inspection = inspectX509(`${expired}${future}`, { issuer: CA_CERTIFICATE_PEM })
    expect(inspection.issues).toMatchObject([
      { code: X509_CODES.EXPIRED, severity: 'error', path: [0, 'notAfter'] },
      { code: X509_CODES.NOT_YET_VALID, severity: 'error', path: [1, 'notBefore'] },
    ])
    for (const issue of inspection.issues) expect(anchorOf(inspection.value, issue.path).missing).toEqual([])
    expect(inspectX509(expired).issues).toMatchObject([{ path: ['notAfter'] }])
    expect(Object.fromEntries(inspectX509(expired).facts ?? []).Valid).toBe('2020-01-01 until 2021-01-01, expired')
    // The signature is that of the CA all the same
    expect(await statuses(inspection)).toEqual(['valid', 'valid'])
  })

  it('rejects what is not a certificate', () => {
    expect(() => inspectX509('')).toThrow(InspectionError)
    expect(() => inspectX509('hello, world!')).toThrow('A certificate is PEM')
    expect(() => inspectX509('3000')).toThrow('not a parsable X.509 certificate')
    expect(() => inspectX509('["a b"]')).toThrow(InspectionError)
    expect(() => inspectX509('[1]')).toThrow('An x5c is an array')
    expect(() => inspectX509('-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----')).toThrow(
      'The PEM has no complete certificate'
    )
  })
})
