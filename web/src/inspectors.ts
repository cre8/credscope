import {
  checkRequest,
  type DocumentInput,
  type DocumentKind,
  EU_LOTL_URL,
  type Inspection,
  inspectAccessCertificate,
  inspectAttestationSchema,
  inspectLoTE,
  inspectMdoc,
  inspectRegistrationCertificate,
  inspectSdJwt,
  inspectStatusList,
  inspectTrustedList,
  inspectX509,
} from '#inspector'
import { fetchBytes } from './fetch'

// How each page inspects what its form holds, apart from the page, so the examples can be tested

export interface PageInput {
  /** The document, empty on a page without a document field */
  document: DocumentInput
  /** The values of the other fields of the form by name, "1" for a checked checkbox */
  fields: Record<string, string>
}

let lotl: Promise<string> | undefined

/** The EU LOTL, fetched once */
function fetchLotl(): Promise<string> {
  lotl ??= fetchBytes(new URL(EU_LOTL_URL)).then(({ bytes }) => new TextDecoder().decode(bytes))
  // Try again next time
  lotl.catch(() => {
    lotl = undefined
  })
  return lotl
}

export const inspectTrustedListPage = ({ document, fields }: PageInput) =>
  inspectTrustedList(document, { signers: fields.signers, loadLotl: fields.lotl ? fetchLotl : undefined })

export const inspectLoTEPage = ({ document, fields }: PageInput) => inspectLoTE(document, { key: fields.key })

export const inspectRegistrationCertificatePage = ({ document, fields }: PageInput) =>
  inspectRegistrationCertificate(document, { accessCertificate: fields.access, key: fields.key })

export const inspectAccessCertificatePage = ({ document, fields }: PageInput) =>
  inspectAccessCertificate(document, { issuer: fields.issuer })

export const inspectX509Page = ({ document, fields }: PageInput) => inspectX509(document, { issuer: fields.issuer })

export const inspectStatusListPage = ({ document, fields }: PageInput) =>
  inspectStatusList(document, { uri: fields.uri, key: fields.key })

export const inspectSdJwtPage = ({ document, fields }: PageInput) =>
  inspectSdJwt(document, { key: fields.key, nonce: fields.nonce, aud: fields.aud })

export const inspectMdocPage = ({ document }: PageInput) => inspectMdoc(document)

export const inspectAttestationSchemaPage = ({ document, fields }: PageInput) =>
  inspectAttestationSchema(document, {
    key: fields.key,
    loadReference: fields.references ? (url) => fetchBytes(new URL(url)).then(({ bytes }) => bytes) : undefined,
  })

export const checkRequestPage = ({ fields }: PageInput) => checkRequest(fields.request ?? '', fields.registration ?? '')

/** The inspection of each page */
export const PAGE_INSPECTORS: Record<DocumentKind, (input: PageInput) => Inspection> = {
  'trusted-list': inspectTrustedListPage,
  lote: inspectLoTEPage,
  'registration-certificate': inspectRegistrationCertificatePage,
  'access-certificate': inspectAccessCertificatePage,
  x509: inspectX509Page,
  'status-list': inspectStatusListPage,
  'sd-jwt': inspectSdJwtPage,
  mdoc: inspectMdocPage,
  'attestation-schema': inspectAttestationSchemaPage,
  'over-asking': checkRequestPage,
}
