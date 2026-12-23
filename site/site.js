// Copy buttons: [data-copy] on the home page, and every code block in the documentation.
function copyButton(button, text) {
  const label = button.textContent;
  button.addEventListener('click', async () => {
    await navigator.clipboard.writeText(text());
    button.style.minWidth = button.offsetWidth + 'px'; // the shorter label must not move the layout
    button.textContent = 'Copied';
    setTimeout(() => button.textContent = label, 1500);
  });
}
for (const button of document.querySelectorAll('[data-copy]'))
  copyButton(button, () => document.querySelector(button.dataset.copy).textContent);

// Syntax colors that need the neighboring words: control flow and type names in C#, command names in shell.
for (const el of document.querySelectorAll('.highlight .k'))
  if (/^(if|else|return|throw|for|foreach|while|switch|case|try|catch|finally|break|continue)$/.test(el.textContent)) el.classList.add('flow-word');
for (const el of document.querySelectorAll('.highlight :is(.n, .nf)')) {
  const before = el.previousElementSibling?.textContent ?? '', next = el.nextElementSibling;
  if (before === 'new' || el.matches('.n') && /^[A-Z]/.test(el.textContent) && !before.endsWith('.')
      && (before.endsWith('<') || next?.matches('.n, .nf') || /^[.?<>[]/.test(next?.textContent ?? ''))) el.classList.add('type');
}
for (const code of document.querySelectorAll('.language-sh code'))
  for (const node of [...code.childNodes]) {
    const lineStart = !node.previousSibling || node.previousSibling.textContent.endsWith('\n');
    if (node.nodeType !== Node.TEXT_NODE) continue;
    const parts = node.data.split(lineStart ? /(?<=^|\n)([\w./-]+)/ : /(?<=\n)([\w./-]+)/);
    node.replaceWith(...parts.map((text, i) => {
      if (i % 2 === 0) return text;
      const command = document.createElement('span');
      command.className = 'nf';
      command.textContent = text;
      return command;
    }));
  }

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
      darkMode: true, fontFamily: font, fontSize: '16px', background: '#121212', mainBkg: '#262626',
      primaryColor: '#262626', primaryTextColor: '#fff', primaryBorderColor: '#808080',
      secondaryColor: '#333', tertiaryColor: '#121212', tertiaryBorderColor: '#4a4a4a', tertiaryTextColor: '#c2c2c2',
      lineColor: '#a6a6a6', textColor: '#e0e0e0', edgeLabelBackground: '#121212', clusterBkg: '#000', clusterBorder: '#4a4a4a', titleColor: '#c2c2c2',
      actorBkg: '#fff', actorTextColor: '#000', actorBorder: '#fff', actorLineColor: '#5a5a5a',
      signalColor: '#a6a6a6', signalTextColor: '#f0f0f0', noteBkgColor: '#333', noteTextColor: '#fff', noteBorderColor: '#808080',
    },
  });
  mermaid.run({ nodes: diagrams });
});
