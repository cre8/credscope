import { examples } from '../examples/x509'
import { inspectX509Page } from '../inspectors'
import { startPage } from '../page'

startPage({
  format: 'x509',
  inspect: inspectX509Page,
  examples,
  // The profile of an access certificate is checked for one certificate
  actions: (inspection, { linkTo }) =>
    Array.isArray(inspection.value) ? [] : [linkTo('access-certificate', 'Check it as an access certificate')],
})
