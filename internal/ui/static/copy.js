"use strict";

// Copy buttons copy the text of the element immediately before them. They stay
// hidden unless the async Clipboard API is available (secure contexts only).
document.addEventListener("DOMContentLoaded", () => {
  if (!navigator.clipboard || !navigator.clipboard.writeText) {
    return;
  }
  for (const btn of document.querySelectorAll("button[data-copy]")) {
    const source = btn.previousElementSibling;
    if (!source) {
      continue;
    }
    btn.hidden = false;
    let timer;
    btn.addEventListener("click", async () => {
      const status = btn.querySelector("[data-copy-status]");
      try {
        await navigator.clipboard.writeText(source.textContent);
        btn.classList.add("is-copied");
        status.textContent = "Copied";
      } catch {
        status.textContent = "Copy failed";
      }
      clearTimeout(timer);
      timer = setTimeout(() => {
        btn.classList.remove("is-copied");
        status.textContent = "Copy";
      }, 2000);
    });
  }
});
