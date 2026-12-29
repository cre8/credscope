import { ACCESS_CERTIFICATE_VALIDATION_CODES } from '@owf/eudi-access-certificate'
import {
  REGISTRATION_CERTIFICATE_VALIDATION_CODES,
  registrationCertificate,
  WRP_ENTITLEMENTS,
} from '@owf/eudi-registration-certificate'
import { base64, base64urlEncode, decodeJwt } from '@owf/identity-common'
import { StatusList } from '@owf/token-status-list'
import { describe, expect, it } from 'vitest'
import { CA_CERTIFICATE_PEM, OPENSSL_QCP_L_ACCESS_CERTIFICATE_PEM } from '../../test/fixtures/access-certificate.mjs'
import { WRPACProvidersJWT } from '../../test/fixtures/lote.mjs'
import { statusListHeaderAndPayload } from '../../test/fixtures/status-list.mjs'
import { SIGNED_TSL_XML, UNSIGNED_TSL_XML } from '../../test/fixtures/trusted-list.mjs'
import { InspectionError, inspect } from '../index'
import { anchorOf, formatPath } from '../paths'
import { STATUS_LIST_VALIDATION_CODES } from '../status-list-jwt'

const pemToDer = (pem: string) => base64.decode(pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''))

const fakeJws = (header: Record<string, unknown>, payload: unknown) =>
  `${base64urlEncode(JSON.stringify(header))}.${base64urlEncode(JSON.stringify(payload))}.c2ln`

describe('inspect', () => {
  it('recognises a trusted list and verifies its signature', async () => {
    const inspection = inspect(SIGNED_TSL_XML)
    expect(inspection.kind).toBe('trusted-list')
    expect(inspection.checks[0]).toBe('ETSI TS 119 612 structure')
    await expect(inspection.signatures?.[0].verify(crypto)).resolves.toMatchObject({
      status: 'valid',
      message: expect.stringContaining('This proves integrity only'),
    })
  })

  it('rejects the signature of an unsigned trusted list', async () => {
    const inspection = inspect(UNSIGNED_TSL_XML)
    expect(inspection.kind).toBe('trusted-list')
    await expect(inspection.signatures?.[0].verify(crypto)).resolves.toMatchObject({ status: 'invalid' })
  })

  it('recognises an access certificate as PEM, base64 and DER', () => {
    const der = pemToDer(OPENSSL_QCP_L_ACCESS_CERTIFICATE_PEM)
    for (const input of [OPENSSL_QCP_L_ACCESS_CERTIFICATE_PEM, base64.encode(der), der]) {
      const inspection = inspect(input)
      expect(inspection.kind).toBe('access-certificate')
      expect(inspection.title).toBe('Access certificate (ETSI TS 119 411-8)')
    }
  })

  it('reports the issues of an access certificate with paths into the parsed certificate', () => {
    const inspection = inspect(CA_CERTIFICATE_PEM, {}, 'access-certificate')
    expect(inspection.title).toBe('X.509 certificate, checked as an access certificate')
    expect(inspection.issues).toContainEqual(
      expect.objectContaining({
        code: ACCESS_CERTIFICATE_VALIDATION_CODES.MISSING_POLICY,
        path: ['certificate', 'policies'],
      })
    )
    for (const issue of inspection.issues) {
      expect(anchorOf(inspection.value, issue.path).missing).toEqual([])
    }
  })

  it('recognises a LoTE as JWS and checks its profile', () => {
    const inspection = inspect(WRPACProvidersJWT)
    expect(inspection.kind).toBe('lote')
    expect(inspection.checks).toEqual([
      'ETSI TS 119 602 structure',
      'EUWRPACProvidersList profile',
      'ETSI TS 119 182-1 JAdES baseline B-B',
    ])
    expect(inspection.facts).toContainEqual(['JAdES', 'Baseline B-B (ETSI TS 119 182-1)'])
    expect(inspection.value).toMatchObject({ header: expect.any(Object), payload: { LoTE: expect.any(Object) } })
  })

  it('requires a JAdES baseline B signature of a list of an EU profile', () => {
    const { payload } = decodeJwt<
      Record<string, unknown>,
      { LoTE: { ListAndSchemeInformation: Record<string, unknown> } }
    >(WRPACProvidersJWT)
    const header = { alg: 'ES256', typ: 'JWT' }
    const inspection = inspect(fakeJws(header, payload))
    expect(inspection.facts).toContainEqual(['JAdES', 'Not a JAdES baseline B-B signature'])
    expect(inspection.issues).toEqual([
      expect.objectContaining({ severity: 'error', path: ['header'], requirement: 'Clause F.4' }),
      expect.objectContaining({ severity: 'error', path: ['header', 'iat'], requirement: 'Clause F.4' }),
    ])

    // A list of another type is not required to have one
    payload.LoTE.ListAndSchemeInformation.LoTEType = 'http://example.com/LoTEType/Other'
    const other = inspect(fakeJws(header, payload))
    expect(other.issues.filter((issue) => issue.path[0] === 'header').map((issue) => issue.severity)).toEqual([
      'warning',
      'warning',
    ])
  })

  it('counts the notified trusted entities of a Pub-EAA Providers List', () => {
    // The WRPAC list, turned into a Pub-EAA list by its URIs, with the services of one entity withdrawn
    const { payload } = decodeJwt<Record<string, unknown>, Record<string, unknown>>(WRPACProvidersJWT)
    const lote = JSON.parse(
      JSON.stringify(payload)
        .replace(/LoTEType\/EUWRPACProvidersList/g, 'LoTEType/EUPubEAAProvidersList')
        .replace(/WRPACProvidersList\//g, 'PubEAAProvidersList/')
        .replace(/ListOfTrustedEntities\/WRPACProvider\//g, 'ListOfTrustedEntities/PubEAAProvider/')
        .replace(/SvcType\/WRPAC\//g, 'SvcType/PubEAA/')
    )
    lote.LoTE.ListAndSchemeInformation.HistoricalInformationPeriod = 65535
    const statuses = 'http://uri.etsi.org/19602/PubEAAProvidersList/SvcStatus'
    type Uri = { lang: string; uriValue: string }
    const entities: {
      TrustedEntityInformation: { TEAddress: { TEElectronicAddress: Uri[] }; TEInformationURI?: Uri[] }
      TrustedEntityServices: { ServiceInformation: Record<string, unknown> }[]
    }[] = lote.LoTE.TrustedEntitiesList
    entities.forEach((entity, index) => {
      // A Pub-EAA list has the URI of the provider in TEElectronicAddress, where the WRPAC list has it in TEInformationURI
      const information = entity.TrustedEntityInformation
      const isProviderUri = ({ uriValue }: Uri) =>
        uriValue.startsWith('http://uri.etsi.org/19602/ListOfTrustedEntities/PubEAAProvider/')
      information.TEAddress.TEElectronicAddress.push(...(information.TEInformationURI ?? []).filter(isProviderUri))
      information.TEInformationURI = information.TEInformationURI?.filter((uri) => !isProviderUri(uri))
      for (const { ServiceInformation } of entity.TrustedEntityServices) {
        ServiceInformation.ServiceStatus = `${statuses}/${index === 0 ? 'withdrawn' : 'notified'}`
        if (index === 0) ServiceInformation.StatusStartingTime = '2026-05-01T00:00:00Z'
      }
    })

    const inspection = inspect(JSON.stringify(lote))
    expect(inspection.checks).toEqual(['ETSI TS 119 602 structure', 'EUPubEAAProvidersList profile'])
    expect(inspection.issues).toEqual([])
    expect(inspection.facts).toEqual([['Notified trusted entities', `${entities.length - 1} of ${entities.length}`]])
  })

  it('recognises a LoTE as JSON and prefixes nothing to its issue paths', () => {
    const { payload } = decodeJwt<Record<string, unknown>, Record<string, any>>(WRPACProvidersJWT)
    payload.LoTE.ListAndSchemeInformation.StatusDeterminationApproach = 'invalid'

    const inspection = inspect(JSON.stringify(payload))
    expect(inspection.kind).toBe('lote')
    expect(inspection.issues.length).toBeGreaterThan(0)
    // the profile repeats the issue of the structure schema, which is reported once
    expect(new Set(inspection.issues.map((f) => `${f.code}|${f.path.join('.')}`)).size).toBe(inspection.issues.length)
    for (const issue of inspection.issues) {
      expect(issue.path.slice(0, 3)).toEqual(['LoTE', 'ListAndSchemeInformation', 'StatusDeterminationApproach'])
    }
  })

  it('recognises a registration certificate', () => {
    const payload = registrationCertificate()
      .name('Example')
      .legalName('Example N.V.')
      .identifier('LEINL-529900T8BM49AURSDO55')
      .country('NL')
      .registryUri('https://registry.test/wrp')
      .addEntitlement(WRP_ENTITLEMENTS.SERVICE_PROVIDER)
      .issuedAt(1_700_000_000)
      .expiresAt(1_700_000_000 + 400 * 24 * 3600)
      .build()

    const inspection = inspect(fakeJws({ typ: 'rc-wrp+jwt', alg: 'ES256' }, payload))
    expect(inspection.kind).toBe('registration-certificate')
    expect(inspection.issues).toContainEqual(
      expect.objectContaining({
        code: REGISTRATION_CERTIFICATE_VALIDATION_CODES.EXP_TOO_LATE,
        path: ['payload', 'exp'],
      })
    )
    // without an access certificate, its subject is not compared
    expect(inspection.issues.map((f) => f.code)).not.toContain(
      REGISTRATION_CERTIFICATE_VALIDATION_CODES.ACCESS_CERTIFICATE_IDENTITY_MISMATCH
    )
    // GEN-5.2.1-04 requires a JAdES baseline B signature, which has a certificate reference and a signing time
    expect(inspection.facts).toContainEqual(['JAdES', 'Not a JAdES baseline B-B signature'])
    expect(inspection.issues).toContainEqual(expect.objectContaining({ path: ['header'], requirement: 'GEN-5.2.1-04' }))
    const jades = inspect(fakeJws({ typ: 'rc-wrp+jwt', alg: 'ES256', x5c: ['MIIB'], iat: 1_700_000_000 }, payload))
    expect(jades.facts).toContainEqual(['JAdES', 'Baseline B-B (ETSI TS 119 182-1)'])
    expect(jades.issues.filter((issue) => issue.requirement === 'GEN-5.2.1-04')).toEqual([])
  })

  it('recognises a status list, counts its statuses and looks up an index', () => {
    const list = new StatusList([0, 1, 2, 0, 0, 0, 0, 0], 2)
    const { header, payload } = statusListHeaderAndPayload(
      list,
      { sub: 'https://example.com/statuslists/1', iat: Math.floor(Date.now() / 1000), ttl: 300 },
      { alg: 'ES256', typ: 'statuslist+jwt' }
    )

    const inspection = inspect(fakeJws(header, payload))
    expect(inspection.kind).toBe('status-list')
    // exp is missing, which is RECOMMENDED
    expect(inspection.issues.map((f) => [f.severity, f.code, f.path])).toEqual([
      ['warning', STATUS_LIST_VALIDATION_CODES.MISSING_EXPIRATION_TIME, ['payload', 'exp']],
    ])
    expect(inspection.facts).toEqual([
      ['Entries', '8 of 2 bits, padded to whole bytes'],
      ['Statuses', 'Valid (0x00): 6, Invalid (0x01): 1, Suspended (0x02): 1'],
    ])
    expect(inspection.lookup?.find('1')).toBe('Invalid (0x01)')
    expect(inspection.lookup?.find('8')).toBe('The index must be a whole number from 0 to 7')
  })

  it('rejects input it does not recognise', () => {
    expect(() => inspect('')).toThrow(InspectionError)
    expect(() => inspect('hello world!')).toThrow(InspectionError)
    expect(() => inspect('{"foo": 1}')).toThrow('not a LoTE document')
    expect(() => inspect('<html></html>')).toThrow('not a parsable ETSI TS 119 612 trusted list')
    expect(() => inspect(fakeJws({ typ: 'JWT' }, { sub: 'x' }))).toThrow('neither a registration certificate')
  })
})

describe('paths', () => {
  it('anchors a path at the deepest element that is present', () => {
    const value = { certificate: { subject: { countryName: 'NL' } }, list: [{ a: 1 }] }
    expect(anchorOf(value, ['certificate', 'subject', 'commonName'])).toEqual({
      anchor: ['certificate', 'subject'],
      missing: ['commonName'],
    })
    expect(anchorOf(value, ['list', 0, 'a'])).toEqual({ anchor: ['list', 0, 'a'], missing: [] })
    expect(anchorOf(value, ['list', 1])).toEqual({ anchor: ['list'], missing: [1] })
  })

  it('formats a path for display', () => {
    expect(formatPath([])).toBe('(document)')
    expect(formatPath(['providers', 0, 'services', 1, 'serviceStatus'])).toBe('providers[0].services[1].serviceStatus')
  })
})
