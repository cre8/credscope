import { hasher } from '@owf/crypto'
import { prefixIssuePaths, type ValidationIssue } from '@owf/identity-common'
import { type Certificate, KEY_ALGORITHMS, namesEqual, parseCertificate, verifyCertificateSignature } from '@owf/x509'
import { certificatesDer } from './certificate-input'
import { type DocumentInput, errorMessage } from './input'
import { type Inspection, InspectionError, type SignatureCheck, type SignatureResult } from './inspection'
import { certificateName, certificateVerifier, parseKeys } from './signature'

export interface X509Options {
  /** The certificate of the issuing CA, as PEM, base64 or hex */
  issuer?: string
}

export const X509_CODES = {
  EXPIRED: 'certificate_expired',
  NOT_YET_VALID: 'certificate_not_yet_valid',
  WEAK_SIGNATURE_ALGORITHM: 'weak_signature_algorithm',
} as const

/** Signature algorithms @owf/x509 has no name for, as it does not verify them */
const OTHER_SIGNATURE_ALGORITHMS: Record<string, string> = {
  '1.2.840.113549.1.1.4': 'RSA with MD5',
  '1.2.840.113549.1.1.5': 'RSA with SHA-1',
  '1.2.840.113549.1.1.10': 'RSA-PSS',
  '1.2.840.10045.4.1': 'ECDSA with SHA-1',
  '1.3.101.112': 'Ed25519',
  '1.3.101.113': 'Ed448',
}

const WEAK_SIGNATURE_ALGORITHMS = new Set(['1.2.840.113549.1.1.4', '1.2.840.113549.1.1.5', '1.2.840.10045.4.1'])

const SIGNATURE_ALGORITHM_NAMES: Record<string, string> = {
  ES256: 'ECDSA with SHA-256',
  ES384: 'ECDSA with SHA-384',
  ES512: 'ECDSA with SHA-512',
  RS256: 'RSA with SHA-256',
  RS384: 'RSA with SHA-384',
  RS512: 'RSA with SHA-512',
}

const CURVES = new Map<string, string>([
  [KEY_ALGORITHMS['P-256'], 'P-256'],
  [KEY_ALGORITHMS['P-384'], 'P-384'],
  [KEY_ALGORITHMS['P-521'], 'P-521'],
])

const EXTENDED_KEY_USAGES: Record<string, string> = {
  '1.3.6.1.5.5.7.3.1': 'serverAuth',
  '1.3.6.1.5.5.7.3.2': 'clientAuth',
  '1.3.6.1.5.5.7.3.3': 'codeSigning',
  '1.3.6.1.5.5.7.3.4': 'emailProtection',
  '1.3.6.1.5.5.7.3.8': 'timeStamping',
  '1.3.6.1.5.5.7.3.9': 'OCSPSigning',
  '1.3.6.1.5.5.7.3.36': 'documentSigning',
  '0.4.0.2231.3.0': 'tslSigning',
  '1.0.18013.5.1.2': 'mdlDS',
}

const toHex = (bytes: Uint8Array) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('')

const day = (value: Date) => value.toISOString().slice(0, 10)

function publicKeyName({ publicKey }: Certificate): string {
  if (publicKey.algorithm === KEY_ALGORITHMS.ecPublicKey) {
    return `EC ${CURVES.get(publicKey.namedCurve ?? '') ?? publicKey.namedCurve ?? 'of an unnamed curve'}`
  }
  if (publicKey.algorithm === KEY_ALGORITHMS.rsaEncryption) {
    const modulus = publicKey.jwk?.n
    // 4 base64url characters hold 3 bytes, and the modulus has no leading zero
    return typeof modulus === 'string' ? `RSA ${Math.round((modulus.length * 6) / 8 / 64) * 512} bits` : 'RSA'
  }
  return OTHER_SIGNATURE_ALGORITHMS[publicKey.algorithm] ?? publicKey.algorithm
}

const signatureAlgorithmName = (certificate: Certificate) =>
  (certificate.signatureAlgorithmName && SIGNATURE_ALGORITHM_NAMES[certificate.signatureAlgorithmName]) ??
  OTHER_SIGNATURE_ALGORITHMS[certificate.signatureAlgorithm] ??
  certificate.signatureAlgorithm

/** What the certificate may be used for: whether it is a CA, its key usage and its extended key usage */
function usage(certificate: Certificate): string {
  const parts = [
    ...(certificate.basicConstraints?.cA ? ['CA'] : []),
    ...(certificate.keyUsage ?? []),
    ...(certificate.extendedKeyUsage ?? []).map((oid) => EXTENDED_KEY_USAGES[oid] ?? oid),
  ]
  return parts.length > 0 ? parts.join(', ') : 'Not restricted'
}

function validity(certificate: Certificate, now: Date): string {
  const period = `${day(certificate.notBefore)} until ${day(certificate.notAfter)}`
  if (now < certificate.notBefore) return `${period}, not yet valid`
  if (now > certificate.notAfter) return `${period}, expired`
  const days = Math.floor((certificate.notAfter.getTime() - now.getTime()) / 86_400_000)
  return `${period}, ${days} ${days === 1 ? 'day' : 'days'} left`
}

function checkCertificate(certificate: Certificate, now: Date): ValidationIssue[] {
  const issues: ValidationIssue[] = []
  if (now < certificate.notBefore) {
    issues.push({
      code: X509_CODES.NOT_YET_VALID,
      severity: 'error',
      path: ['notBefore'],
      message: `The certificate is valid from ${certificate.notBefore.toISOString()}`,
    })
  }
  if (now > certificate.notAfter) {
    issues.push({
      code: X509_CODES.EXPIRED,
      severity: 'error',
      path: ['notAfter'],
      message: `The certificate expired on ${certificate.notAfter.toISOString()}`,
    })
  }
  if (WEAK_SIGNATURE_ALGORITHMS.has(certificate.signatureAlgorithm)) {
    issues.push({
      code: X509_CODES.WEAK_SIGNATURE_ALGORITHM,
      severity: 'warning',
      path: ['signatureAlgorithm'],
      message: `The certificate is signed with ${signatureAlgorithmName(certificate)}, whose hash is not collision resistant`,
    })
  }
  return issues
}

/** Verify the signature of a certificate with the CA certificate given, or else with the other certificates of the input */
function signatureCheck(
  certificate: Certificate,
  others: Certificate[],
  issuerText: string | undefined
): SignatureCheck['verify'] {
  return async (crypto): Promise<SignatureResult> => {
    if (!certificate.signatureAlgorithmName) {
      return {
        status: 'unverified',
        message: `Not verified: the signature algorithm ${signatureAlgorithmName(certificate)} is not supported.`,
      }
    }
    let given: Certificate[] = []
    if (issuerText?.trim()) {
      try {
        given = parseKeys(issuerText).flatMap((key) => (key.certificate ? [key.certificate] : []))
      } catch (error) {
        return { status: 'unverified', message: `Not verified: ${errorMessage(error)}` }
      }
    }
    const verifier = certificateVerifier(crypto)
    for (const issuer of given) {
      if (await verifyCertificateSignature(certificate, issuer, verifier)) {
        return { status: 'valid', message: `Valid, signed by the CA certificate you gave, ${certificateName(issuer)}.` }
      }
    }
    for (const issuer of others) {
      if (await verifyCertificateSignature(certificate, issuer, verifier)) {
        return {
          status: 'valid',
          message: `Valid, signed by ${certificateName(issuer)}, which is given with it. This proves integrity only.`,
        }
      }
    }
    if (namesEqual(certificate.issuer, certificate.subject)) {
      return (await verifyCertificateSignature(certificate, certificate, verifier))
        ? { status: 'valid', message: 'Valid, self-signed. This proves integrity only.' }
        : { status: 'invalid', message: 'Invalid: the issuer is the subject, but it is not signed with its own key.' }
    }
    if (given.length > 0) return { status: 'invalid', message: 'Invalid: not signed by the CA certificate you gave.' }
    return {
      status: 'unverified',
      message: `Not verified: give the certificate of the issuing CA, ${certificate.issuer.commonName ?? certificate.issuer.rfc4514}, to verify it.`,
    }
  }
}

/**
 * Parse an X.509 certificate, or several, e.g. a chain, and show what each holds: its
 * subject and issuer, validity, key, usage and extensions. The validity period is checked,
 * and the signature is verified with the certificate of the CA.
 */
export function inspectX509(input: DocumentInput, options: X509Options = {}): Inspection {
  const certificates = certificatesDer(input).map((der, index, all) => {
    try {
      return parseCertificate(der)
    } catch (error) {
      const which = all.length > 1 ? `Certificate ${index + 1} is` : 'This is'
      throw new InspectionError(`${which} not a parsable X.509 certificate: ${errorMessage(error)}`)
    }
  })
  const now = new Date()
  const [first] = certificates
  const single = certificates.length === 1

  const facts: [string, string][] = [
    ['Subject', first.subject.rfc4514],
    ['Issuer', namesEqual(first.issuer, first.subject) ? 'The subject itself' : first.issuer.rfc4514],
    ['Serial number', first.serialNumber],
    ['Valid', validity(first, now)],
    ['Usage', usage(first)],
    ['Public key', publicKeyName(first)],
    ['Signature algorithm', signatureAlgorithmName(first)],
    ['SHA-256 fingerprint', toHex(hasher(first.der, 'sha256'))],
  ]
  if (!single) facts.unshift(['Certificates', `${certificates.length}, the facts below are those of the first`])

  return {
    kind: 'x509',
    title: single ? 'X.509 certificate' : `X.509 certificates (${certificates.length})`,
    checks: ['Validity period', 'Signature algorithm'],
    notes: ['The revocation status is not checked', 'The path to a trust anchor is not checked'],
    value: single ? first : certificates,
    issues: certificates.flatMap((certificate, index) => {
      const issues = checkCertificate(certificate, now)
      return single ? issues : prefixIssuePaths(index, issues)
    }),
    facts,
    signatures: certificates.map((certificate, index) => ({
      label: single ? 'Signature' : `Signature of [${index}] ${certificateName(certificate)}`,
      verify: signatureCheck(
        certificate,
        certificates.filter((other) => other !== certificate),
        options.issuer
      ),
    })),
  }
}
