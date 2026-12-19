// Keep the existing DOM during polling. Recreating a focused input loses native
// editing state (notably for URL/number inputs and IME, where selection APIs fail).
function identity(node) {
  if (node.nodeType !== 1) return `node:${node.nodeType}`;
  const tag = node.tagName;
  if (node.id) return `${tag}#${node.id}`;
  if (node.hasAttribute('data-render-key')) return `${tag}@${node.getAttribute('data-render-key')}`;
  for (const name of ['data-server-scroll', 'data-work-scroll', 'data-work-details', 'data-server-details']) {
    if (node.hasAttribute(name)) return `${tag}:${name}:${node.getAttribute(name)}`;
  }
  if (node.matches('input,textarea,select')) return `${tag}:${node.getAttribute('name') || ''}:${node.getAttribute('type') || ''}`;
  if (node.hasAttribute('data-action')) return `${tag}:${node.getAttribute('data-action')}:${node.getAttribute('data-profile') || ''}:${node.getAttribute('data-config') || ''}:${node.getAttribute('data-server') || ''}`;
  return `${tag}.${node.classList[0] || ''}`;
}

function patchElement(current, next, active) {
  if (current.nodeType !== 1) {
    if (current.nodeValue !== next.nodeValue) current.nodeValue = next.nodeValue;
    return;
  }
  // Syntax overlay is painted by the editor and never contains controls.
  if (current.hasAttribute('data-editor-mirror')) return;
  const editing = current === active && current.matches('input,textarea,select,[contenteditable]');
  // In particular, do not assign .value, replace <option>s, or change input type
  // while the browser is handling a native edit or an IME composition.
  if (editing) return;
  for (const attribute of [...current.attributes]) {
    if (attribute.name === 'open' && current.tagName === 'DETAILS') continue;
    if (!next.hasAttribute(attribute.name)) current.removeAttribute(attribute.name);
  }
  for (const attribute of next.attributes) {
    if (attribute.name === 'open' && current.tagName === 'DETAILS') continue;
    if (current.getAttribute(attribute.name) !== attribute.value) current.setAttribute(attribute.name, attribute.value);
  }
  if (current.tagName === 'INPUT') {
    if (current.type !== 'file' && current.value !== next.value) current.value = next.value;
    if (current.checked !== next.checked) current.checked = next.checked;
    return;
  }
  if (current.tagName === 'TEXTAREA') {
    if (current.value !== next.value) current.value = next.value;
    return;
  }
  patchChildren(current, next, active);
  if (current.tagName === 'SELECT' && current.value !== next.value) current.value = next.value;
}

function patchChildren(parent, nextParent, active) {
  const previous = [...parent.childNodes];
  const unused = new Set(previous);
  const editingBranch = active?.id ? previous.find(node => node.contains(active)) : null;
  const byIdentity = new Map();
  for (const node of previous) {
    const key = identity(node);
    if (!byIdentity.has(key)) byIdentity.set(key, []);
    byIdentity.get(key).push(node);
  }
  let cursor = parent.firstChild;
  for (const next of [...nextParent.childNodes]) {
    const key = identity(next);
    const candidates = byIdentity.get(key) || [];
    const containsEdit = editingBranch && next.nodeType === 1 &&
      (next.id === active.id || [...next.querySelectorAll('[id]')].some(node => node.id === active.id));
    let current;
    if (containsEdit && editingBranch.nodeName === next.nodeName && unused.has(editingBranch)) {
      current = editingBranch;
    } else {
      const index = candidates.findIndex(node => unused.has(node) && node !== editingBranch);
      if (index !== -1) current = candidates.splice(index, 1)[0];
    }
    if (!current) {
      parent.insertBefore(next.cloneNode(true), cursor);
      continue;
    }
    unused.delete(current);
    if (current !== cursor) {
      if (active && current.contains(active)) {
        // Move siblings around the editing branch, never detach the branch itself.
        const before = [];
        for (let node = cursor; node && node !== current; node = node.nextSibling) before.push(node);
        const after = current.nextSibling;
        for (const node of before) parent.insertBefore(node, after);
      } else parent.insertBefore(current, cursor);
    }
    patchElement(current, next, active);
    cursor = current.nextSibling;
  }
  for (const node of unused) node.remove();
}

export function renderDOM(root, html, scope = '') {
  const document = root.ownerDocument;
  const template = document.createElement('template');
  template.innerHTML = html;
  if (root.dataset.renderScope !== scope) {
    root.replaceChildren(template.content);
    root.dataset.renderScope = scope;
    return;
  }
  const active = document.activeElement;
  const scroll = active && root.contains(active) ? [active.scrollLeft, active.scrollTop] : null;
  patchChildren(root, template.content, active);
  if (scroll && active.isConnected) [active.scrollLeft, active.scrollTop] = scroll;
}
