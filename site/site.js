// Copy buttons: [data-copy] on the home page, and every code block in the documentation.
function copyButton(button, text) {
  button.addEventListener('click', async () => {
    await navigator.clipboard.writeText(text());
    button.textContent = 'Copied';
    setTimeout(() => button.textContent = 'Copy', 1500);
  });
}
for (const button of document.querySelectorAll('[data-copy]'))
  copyButton(button, () => document.querySelector(button.dataset.copy).textContent);

// Diagrams. Without this the source of the diagram stays readable as a code block.
const diagrams = [...document.querySelectorAll('code.language-mermaid')].map(code => {
  const el = document.createElement('div');
  el.className = 'diagram';
  el.textContent = code.textContent;
  code.closest('pre').replaceWith(el);
  return el;
});

for (const pre of document.querySelectorAll('.prose pre')) {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'copy';
  button.textContent = 'Copy';
  copyButton(button, () => pre.textContent);
  pre.after(button);
  pre.parentElement.classList.add('copyable');
  pre.tabIndex = 0;
}

// "On this page", with the section being read marked.
const headings = [...document.querySelectorAll('.prose h2[id], .prose h3[id]')];
const toc = document.querySelector('.toc nav');
if (toc && headings.length > 1) {
  const links = new Map();
  for (const h of headings) {
    const a = document.createElement('a');
    a.href = '#' + h.id;
    a.textContent = h.textContent;
    const li = document.createElement('li');
    li.className = h.localName;
    li.append(a);
    toc.querySelector('ul').append(li);
    links.set(h, a);
    const anchor = a.cloneNode();
    anchor.className = 'anchor';
    anchor.textContent = '#';
    anchor.setAttribute('aria-label', 'Link to this section');
    h.append(anchor);
  }
  toc.hidden = false;
  const mark = () => {
    const atEnd = innerHeight + scrollY >= document.documentElement.scrollHeight - 2;
    const now = atEnd ? headings.at(-1) : headings.filter(h => h.getBoundingClientRect().top < 140).at(-1) ?? headings[0];
    for (const [h, a] of links) a.toggleAttribute('aria-current', h === now);
  };
  addEventListener('scroll', mark, { passive: true });
  mark();
}

addEventListener('DOMContentLoaded', async () => {
  if (!diagrams.length || !window.mermaid) return;
  await document.fonts.ready;
  const font = getComputedStyle(document.body).fontFamily;
  mermaid.initialize({
    startOnLoad: false, theme: 'base', fontFamily: font,
    // Small screens scroll a diagram at its real size instead of shrinking it.
    flowchart: { useMaxWidth: innerWidth > 832 }, state: { useMaxWidth: innerWidth > 832 },
    sequence: { useMaxWidth: innerWidth > 832, mirrorActors: false, actorMargin: 140, width: 190 },
    themeVariables: {
      darkMode: true, fontFamily: font, fontSize: '16px', background: '#000', mainBkg: '#0d0d0d',
      primaryColor: '#0d0d0d', primaryTextColor: '#fff', primaryBorderColor: '#6b6b6b',
      secondaryColor: '#1a1a1a', tertiaryColor: '#000', tertiaryBorderColor: '#3a3a3a', tertiaryTextColor: '#b4b4b4',
      lineColor: '#9a9a9a', textColor: '#d4d4d4', edgeLabelBackground: '#000', clusterBkg: '#000', clusterBorder: '#3a3a3a', titleColor: '#b4b4b4',
      actorBkg: '#fff', actorTextColor: '#000', actorBorder: '#fff', actorLineColor: '#4a4a4a',
      signalColor: '#b4b4b4', signalTextColor: '#e5e5e5', noteBkgColor: '#1a1a1a', noteTextColor: '#fff', noteBorderColor: '#4a4a4a',
    },
  });
  mermaid.run({ nodes: diagrams });
});
