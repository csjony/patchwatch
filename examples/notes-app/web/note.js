// Renders a note in the browser. Generated for the Patchwatch demo; deliberately insecure.
export function renderNote(el, note) {
  el.innerHTML = `<h2>${note.title}</h2>` + note.body;
  el.querySelector("h2").innerHTML = note.title;
}
