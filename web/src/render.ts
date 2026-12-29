import { formatPath, type Inspection, type SignatureResult, verdict as verdictText } from '#inspector'
import { DocumentTree, el, issueElement, placeIssues } from './tree'

const byId = <T extends HTMLElement>(id: string) => document.getElementById(id) as T

export interface RenderOptions {
  /** Where the document came from */
  origin: string
  /** What the example shows, when it is one */
  description?: string
  /** Elements to add at the end of the summary, e.g. a button to copy a link */
  actions?: HTMLElement[]
  /** Content between the summary and the issues */
  extra?: HTMLElement
  /** The value to look up right away */
  lookup?: string
}

// Counts the renderings, so a late signature result does not land on a newer one
let rendered = 0

export function hideResult(): void {
  rendered++
  byId('result').hidden = true
  byId('error').hidden = true
}

/** Bring a result or an error into view, as it can be below the input */
function scrollTo(element: HTMLElement): void {
  // While the page loads, the browser still sets the scroll position itself, which would undo this
  if (document.readyState !== 'complete') {
    window.addEventListener('load', () => requestAnimationFrame(() => element.scrollIntoView({ block: 'start' })), {
      once: true,
    })
    return
  }
  const smooth = !window.matchMedia('(prefers-reduced-motion: reduce)').matches
  element.scrollIntoView({ block: 'start', behavior: smooth ? 'smooth' : 'auto' })
}

export function showError(...content: (string | Node)[]): void {
  hideResult()
  const error = byId('error')
  error.replaceChildren(...content)
  error.hidden = false
  scrollTo(error)
}

const SIGNATURE_CLASSES: Record<SignatureResult['status'], string> = {
  valid: 'signature ok',
  invalid: 'signature bad',
  unverified: 'signature unverified',
}

export function renderInspection(inspection: Inspection, options: RenderOptions): void {
  hideResult()
  const current = rendered
  const issues = placeIssues(inspection.value, inspection.issues).sort(
    (a, b) => Number(b.severity === 'error') - Number(a.severity === 'error')
  )
  const errors = issues.filter((issue) => issue.severity === 'error').length
  const warnings = issues.length - errors
  const tree = new DocumentTree(inspection.value, issues)

  // The verdict covers the signatures as well, so it waits for them
  const verdict = el('p', 'verdict pending', 'Verifying…')
  const showVerdict = (statuses: SignatureResult['status'][]) => {
    const invalid = statuses.includes('invalid')
    verdict.className = `verdict ${errors || invalid ? 'bad' : warnings ? 'warn' : 'ok'}`
    verdict.textContent = verdictText({ issues, signatures: statuses.map((status) => ({ status })) })
  }
  const verified: Promise<SignatureResult['status']>[] = []

  const facts = el('dl', 'facts')
  const fact = (term: string, ...details: (string | Node)[]) => {
    const dd = el('dd')
    dd.append(...details)
    facts.append(el('dt', undefined, term), dd)
    return dd
  }
  fact('Source', options.origin)
  fact('Checked', inspection.checks.join(', '))
  for (const [term, detail] of inspection.facts ?? []) fact(term, detail)
  for (const signature of inspection.signatures ?? []) {
    const detail = fact(signature.label, el('span', 'pending', 'Verifying…'))
    verified.push(
      signature.verify(globalThis.crypto).then(
        ({ status, message }) => {
          if (current === rendered) detail.replaceChildren(el('span', SIGNATURE_CLASSES[status], message))
          return status
        },
        (error: unknown) => {
          const message = error instanceof Error ? error.message : String(error)
          if (current === rendered) detail.replaceChildren(el('span', SIGNATURE_CLASSES.invalid, `Invalid: ${message}`))
          return 'invalid' as const
        }
      )
    )
  }
  if (verified.length === 0) showVerdict([])
  else {
    void Promise.all(verified).then((statuses) => {
      if (current === rendered) showVerdict(statuses)
    })
  }
  if (inspection.notes.length > 0) {
    const notes = el('ul', 'notes')
    notes.append(...inspection.notes.map((note) => el('li', undefined, note)))
    fact('Not checked', notes)
  }

  const summary = byId('summary')
  summary.replaceChildren(
    el('h2', undefined, inspection.title),
    ...(options.description ? [el('p', 'example-note', options.description)] : []),
    verdict,
    facts
  )
  if (inspection.lookup) summary.append(lookupForm(inspection.lookup, options.lookup))
  if (options.actions?.length) {
    const actions = el('div', 'summary-actions')
    actions.append(...options.actions)
    summary.append(actions)
  }
  byId('extra').replaceChildren(...(options.extra ? [options.extra] : []))

  byId('issues-title').textContent = `Issues (${issues.length})`
  byId('issues').replaceChildren(
    ...(issues.length === 0
      ? [el('p', 'empty-note', 'Every checked element conforms.')]
      : issues.map((issue) => {
          const item = el('button', 'issue-link')
          item.type = 'button'
          item.append(el('span', 'path', formatPath(issue.path)), issueElement(issue))
          item.addEventListener('click', () => tree.reveal(issue.anchor))
          return item
        }))
  )
  byId('tree').replaceChildren(tree.element)
  byId('result').hidden = false
  scrollTo(byId('result'))
}

function lookupForm({ label, placeholder, find }: NonNullable<Inspection['lookup']>, initial = ''): HTMLElement {
  const form = el('form', 'lookup')
  const input = el('input')
  input.id = 'lookup'
  input.inputMode = 'numeric'
  input.placeholder = placeholder
  input.autocomplete = 'off'
  input.value = initial
  const answer = el('output', 'lookup-answer')
  answer.htmlFor.add('lookup')
  const caption = el('label', undefined, label)
  caption.htmlFor = 'lookup'
  form.append(caption, input, answer)
  const update = () => {
    answer.textContent = input.value.trim() ? find(input.value) : ''
  }
  input.addEventListener('input', update)
  form.addEventListener('submit', (event) => {
    event.preventDefault()
    update()
  })
  update()
  return form
}
