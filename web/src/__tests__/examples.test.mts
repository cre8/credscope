import { describe, expect, it } from 'vitest'
import { report } from '#inspector'
import type { Example } from '../example'
import { examples as accessCertificate } from '../examples/access-certificate'
import { examples as attestationSchema } from '../examples/attestation-schema'
import { featured } from '../examples/featured'
import { examples as lote } from '../examples/lote'
import { examples as mdoc } from '../examples/mdoc'
import { examples as overAsking } from '../examples/over-asking'
import { examples as registrationCertificate } from '../examples/registration-certificate'
import { examples as sdJwt } from '../examples/sd-jwt'
import { examples as statusList } from '../examples/status-list'
import { examples as trustedList } from '../examples/trusted-list'
import { examples as x509 } from '../examples/x509'
import { PAGE_INSPECTORS } from '../inspectors'

const PAGES = {
  'trusted-list': trustedList,
  lote,
  'registration-certificate': registrationCertificate,
  'access-certificate': accessCertificate,
  x509,
  'status-list': statusList,
  'sd-jwt': sdJwt,
  mdoc,
  'attestation-schema': attestationSchema,
  'over-asking': overAsking,
} satisfies Record<keyof typeof PAGE_INSPECTORS, Example[]>

// The examples of each page show what their descriptions say, so they are run as the page runs them
describe('examples', () => {
  for (const [page, examples] of Object.entries(PAGES)) {
    for (const example of examples) {
      // An example of a URL fetches it, so it is not run here
      it.skipIf(example.values.url !== undefined)(`${page}: ${example.title}`, async () => {
        const { doc = '', ...fields } = example.values
        const result = await report(PAGE_INSPECTORS[page as keyof typeof PAGES]({ document: doc, fields }), crypto)
        expect({
          issues: result.issues.map((issue) => issue.code).sort(),
          signatures: result.signatures.map((signature) => signature.status),
        }).toEqual({
          issues: [...(example.expect?.issues ?? [])].sort(),
          signatures: example.expect?.signatures ?? [],
        })
      })
    }
  }

  it('features examples that exist', () => {
    for (const { page, id } of featured) {
      expect(PAGES[page].map((example) => example.id)).toContain(id)
    }
  })
})
