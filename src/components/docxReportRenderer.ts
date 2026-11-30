const PAGE_CLASS = 'uptip-docx'
const WRAPPER_CLASS = `${PAGE_CLASS}-wrapper`

const PREVIEW_CSP = [
  "default-src 'none'",
  "script-src 'none'",
  "style-src 'unsafe-inline'",
  "img-src data:",
  "font-src 'none'",
  "connect-src 'none'",
  "object-src 'none'",
  "frame-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
].join('; ')

export type DocxRenderedPage = {
  id: string
  html: string
}

function prepareContent(container: HTMLElement) {
  container.querySelectorAll(
    'script, style, iframe, object, embed, link, meta, base, form, ' +
    'input, button, textarea, select, audio, video, source, ' +
    'foreignObject, animate, animateMotion, animateTransform, set, ' +
    'template, noscript, portal',
  ).forEach(element => element.remove())

  for (const element of Array.from(container.querySelectorAll('*'))) {
    for (const attribute of Array.from(element.attributes)) {
      const name = attribute.name.toLowerCase()

      if (
        name.startsWith('on') ||
        name === 'href' ||
        name === 'xlink:href' ||
        name === 'srcset' ||
        name === 'background' ||
        name === 'poster' ||
        name === 'data' ||
        name === 'attributionsrc' ||
        name === 'action' ||
        name === 'formaction' ||
        name === 'ping' ||
        name === 'target' ||
        name === 'srcdoc' ||
        name === 'autofocus'
      ) {
        element.removeAttribute(attribute.name)
      }

      if (
        name === 'src' &&
        !(
          element.tagName.toLowerCase() === 'img' &&
          /^data:image\/(?:png|jpeg|gif|webp|bmp);base64,/i.test(
            attribute.value,
          )
        )
      ) {
        element.removeAttribute(attribute.name)
      }
    }
  }
}

function createPageDocument(
  page: Element,
  styles: HTMLElement,
): string {
  const output = document.implementation.createHTMLDocument(
    'UPTIP DOCX report preview',
  )

  const policy = output.createElement('meta')
  policy.httpEquiv = 'Content-Security-Policy'
  policy.content = PREVIEW_CSP
  output.head.prepend(policy)

  const referrer = output.createElement('meta')
  referrer.name = 'referrer'
  referrer.content = 'no-referrer'
  output.head.appendChild(referrer)

  for (const style of Array.from(styles.querySelectorAll('style'))) {
    const css = style.textContent ?? ''

    if (css.includes('<')) {
      throw new Error('Unsafe DOCX preview stylesheet.')
    }

    const copy = output.createElement('style')
    copy.textContent = css
    output.head.appendChild(copy)
  }

  const layout = output.createElement('style')

  layout.textContent = `
    html, body {
      margin: 0;
      padding: 0;
      background: #ffffff;
    }

    .${WRAPPER_CLASS} {
      display: block !important;
      background: #ffffff !important;
      padding: 0 !important;
    }

    .${WRAPPER_CLASS} > section.${PAGE_CLASS} {
      margin: 0 auto !important;
      box-shadow: none !important;
      box-sizing: border-box !important;
    }

    a {
      color: inherit;
      text-decoration: none;
      pointer-events: none;
    }
  `

  output.head.appendChild(layout)

  const wrapper = output.createElement('div')
  wrapper.className = WRAPPER_CLASS
  wrapper.appendChild(output.importNode(page, true))
  output.body.appendChild(wrapper)

  return '<!DOCTYPE html>\n' + output.documentElement.outerHTML
}

export async function renderDocxReport(
  artifact: Blob,
): Promise<DocxRenderedPage[]> {
  const { renderAsync } = await import('docx-preview')

  const body = document.createElement('div')
  const styles = document.createElement('div')

  await renderAsync(artifact, body, styles, {
    className: PAGE_CLASS,
    inWrapper: true,
    breakPages: true,
    ignoreWidth: false,
    ignoreHeight: false,
    ignoreFonts: true,
    ignoreLastRenderedPageBreak: false,
    renderHeaders: true,
    renderFooters: true,
    renderFootnotes: true,
    renderEndnotes: true,
    renderAltChunks: false,
    renderComments: false,
    renderChanges: false,
    useBase64URL: true,
    experimental: false,
    debug: false,
  })

  prepareContent(body)

  const wrapper = body.querySelector(`.${WRAPPER_CLASS}`)

  const pages = wrapper
    ? Array.from(wrapper.children).filter(
        element => element.matches(`section.${PAGE_CLASS}`),
      )
    : []

  if (pages.length === 0) {
    throw new Error('No DOCX report pages could be rendered.')
  }

  return pages.map((page, index) => ({
    id: `docx-page-${index + 1}`,
    html: createPageDocument(page, styles),
  }))
}
