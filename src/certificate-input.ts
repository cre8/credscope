import { base64 } from '@owf/identity-common'
import { type DocumentInput, decodeBinaryText, errorMessage, toText } from './input'
import { InspectionError } from './inspection'

// Reading certificates out of the input without parsing them, so recognising a format does not need the parsers

/** The arc of the policies of ETSI TS 119 411-8, 0.4.0.194118.1, as the content of a DER OBJECT IDENTIFIER */
const ACCESS_CERTIFICATE_POLICY_ARC = [0x04, 0x00, 0x8b, 0xec, 0x46, 0x01]

/**
 * The PEM blocks of the text. Each part after a BEGIN line is searched for its END line, as a
 * regular expression over the whole text could take long on many BEGIN lines without an END.
 */
export function pemBlocks(text: string): { label: string; body: string }[] {
  const blocks: { label: string; body: string }[] = []
  for (const part of text.split('-----BEGIN ').slice(1)) {
    const labelEnd = part.indexOf('-----')
    const label = part.slice(0, labelEnd)
    if (labelEnd < 0 || !/^[A-Z ]+$/.test(label)) continue
    const end = part.indexOf(`-----END ${label}-----`, labelEnd + 5)
    if (end >= 0) blocks.push({ label, body: part.slice(labelEnd + 5, end) })
  }
  return blocks
}

/** Whether the DER of a certificate has a policy of an access certificate, without parsing it */
export function hasAccessCertificatePolicy(der: Uint8Array): boolean {
  const [first, ...rest] = ACCESS_CERTIFICATE_POLICY_ARC
  for (let index = der.indexOf(first); index >= 0; index = der.indexOf(first, index + 1)) {
    if (rest.every((byte, offset) => der[index + 1 + offset] === byte)) return true
  }
  return false
}

/** The certificates of an `x5c` as JSON: an array of base64 strings */
function x5cDer(text: string): Uint8Array[] {
  let value: unknown
  try {
    value = JSON.parse(text)
  } catch (error) {
    throw new InspectionError(`This looks like the x5c of a header, but it is not valid JSON: ${errorMessage(error)}`)
  }
  if (!Array.isArray(value) || value.length === 0 || !value.every((entry) => typeof entry === 'string')) {
    throw new InspectionError('An x5c is an array of base64 encoded certificates')
  }
  return value.map((entry: string, index) => {
    try {
      return base64.decode(entry.replace(/\s+/g, ''))
    } catch (error) {
      throw new InspectionError(`x5c[${index}] is not base64: ${errorMessage(error)}`)
    }
  })
}

/**
 * The DER of each certificate of the input. Text is PEM with one or more certificates, the
 * `x5c` array of a JOSE header, base64 or hex; bytes are DER, or one of those as text.
 */
export function certificatesDer(input: DocumentInput): Uint8Array[] {
  if (typeof input !== 'string' && input[0] === 0x30) return [input]
  const text = toText(input)
  if (!text) throw new InspectionError('There is nothing to inspect')
  if (text.includes('-----BEGIN')) {
    const blocks = pemBlocks(text).filter(({ label }) => label === 'CERTIFICATE')
    if (blocks.length === 0) throw new InspectionError('The PEM has no complete certificate')
    return blocks.map(({ body }, index) => {
      try {
        return base64.decode(body.replace(/\s+/g, ''))
      } catch (error) {
        throw new InspectionError(`The PEM certificate ${index + 1} is not base64: ${errorMessage(error)}`)
      }
    })
  }
  if (text.startsWith('[')) return x5cDer(text)
  const der = decodeBinaryText(text)
  if (!der) {
    throw new InspectionError('A certificate is PEM, the x5c of a header, or DER as base64 or hex, and this is none')
  }
  return [der]
}
