import { decodeJwt } from '@owf/identity-common'
import { ATTESTATION_SCHEMA_TYP } from './attestation-schema'
import { certificatesDer, hasAccessCertificatePolicy } from './certificate-input'
import { type DocumentInput, decodeBinaryText, errorMessage, isCborMap, isSdJwt, JWS, toText, typOf } from './input'
import { type DocumentKind, InspectionError } from './inspection'

/** A kind of document, as opposed to the over-asking check of a request */
export type DocumentFormat = Exclude<DocumentKind, 'over-asking'>

/** A certificate with a policy of ETSI TS 119 411-8 is an access certificate */
const detectCertificate = (der: Uint8Array): DocumentFormat =>
  hasAccessCertificatePolicy(der) ? 'access-certificate' : 'x509'

function detectBytes(bytes: Uint8Array): DocumentFormat | undefined {
  // DER starts with a SEQUENCE and an mdoc with a CBOR map, which no supported text format does
  if (bytes[0] === 0x30) return detectCertificate(bytes)
  if (isCborMap(bytes)) return 'mdoc'
  return undefined
}

function detectJws(jws: string): DocumentFormat {
  let decoded: { header: Record<string, unknown>; payload: Record<string, unknown> }
  try {
    decoded = decodeJwt<Record<string, unknown>, Record<string, unknown>>(jws)
  } catch (error) {
    throw new InspectionError(`This looks like a JWS, but it cannot be decoded: ${errorMessage(error)}`)
  }
  const { header, payload } = decoded
  const typ = typOf(header)
  if (typ === 'rc-wrp+jwt') return 'registration-certificate'
  if (typ === 'dc+sd-jwt' || typ === 'vc+sd-jwt') return 'sd-jwt'
  if (typ === 'statuslist+jwt' || 'status_list' in payload) return 'status-list'
  if (typ === ATTESTATION_SCHEMA_TYP || 'schemaURIs' in payload) return 'attestation-schema'
  if ('LoTE' in payload) return 'lote'
  throw new InspectionError(
    `This JWS has the typ ${String(header.typ ?? '(none)')} and is neither a registration certificate (rc-wrp+jwt), a status list (statuslist+jwt), an attestation schema (${ATTESTATION_SCHEMA_TYP}) nor a LoTE`
  )
}

/**
 * Recognise the format of a document from its first characters, or for a JWS from its
 * header, without parsing it.
 *
 * @throws InspectionError when the input is none of the supported formats
 */
export function detect(input: DocumentInput): DocumentFormat {
  const binary = typeof input === 'string' ? undefined : detectBytes(input)
  if (binary) return binary

  const text = toText(input)
  if (!text) throw new InspectionError('There is nothing to inspect')
  if (text.startsWith('<')) return 'trusted-list'
  // Several certificates are a chain, which the access certificate profile is not checked for
  if (text.includes('-----BEGIN CERTIFICATE-----') || text.startsWith('[')) {
    const certificates = certificatesDer(text)
    return certificates.length === 1 ? detectCertificate(certificates[0]) : 'x509'
  }
  // Only the SchemaMeta of an attestation has schemaURIs
  if (text.startsWith('{')) return /"schemaURIs"\s*:/.test(text) ? 'attestation-schema' : 'lote'
  if (isSdJwt(text)) return 'sd-jwt'
  if (JWS.test(text)) return detectJws(text)

  // A certificate or an mdoc as text
  const bytes = decodeBinaryText(text)
  if (bytes) {
    const format = detectBytes(bytes)
    if (format) return format
    throw new InspectionError('The decoded bytes are neither a DER certificate nor the CBOR of an mdoc')
  }
  throw new InspectionError(
    'Unrecognised input. Expected a trusted list (XML), a LoTE or attestation schema (JSON or JWS), a registration certificate or status list (JWT), an SD-JWT, an mdoc (CBOR as hex or base64url) or a certificate (PEM, x5c, base64 or DER).'
  )
}
