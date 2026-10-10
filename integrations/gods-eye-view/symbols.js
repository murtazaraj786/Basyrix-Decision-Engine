// Basyrix-owned paths from design/icons/icons.json; no font service is needed.
const paths = {"send": "<path d='M3 11 21 3l-8 18-2-8z'/><path d='M11 13 21 3'/>", "play": "<path d='M7 4.5v15L19 12z'/>", "engine": "<path d='M6 6h12v12H6z'/><path d='M9.5 9.5h5v5h-5z'/><path d='M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3'/>", "audio": "<path d='M9 18V5l11-2v13'/><path d='M6 15a3 3 0 1 1 0 6 3 3 0 0 1 0-6zM17 13a3 3 0 1 1 0 6 3 3 0 0 1 0-6z'/>", "arrow-left": "<path d='M20 12H5M11 6l-6 6 6 6'/>", "align-center": "<path d='M4 6h16M7 10h10M4 14h16M7 18h10'/>", "edit": "<path d='M4 20h4L19 9l-4-4L4 16z'/><path d='M13 7l4 4'/>", "trigger": "<path d='M13 2.5 5.5 13H11l-1 8.5L18.5 11H13z'/>", "siren": "<path d='M6 19v-6a6 6 0 0 1 12 0v6'/><path d='M4 19h16v2H4zM12 3v2M4.2 6.2l1.4 1.4M19.8 6.2l-1.4 1.4'/><path d='M12 11v4'/>", "forward": "<path d='M14 5l6 6-6 6'/><path d='M20 11H10a6 6 0 0 0-6 6v2'/>", "signal": "<path d='M11.5 11.5h1v1h-1z'/><path d='M8.5 8.5a5 5 0 0 0 0 7M15.5 8.5a5 5 0 0 1 0 7M5.5 5.5a9 9 0 0 0 0 13M18.5 5.5a9 9 0 0 1 0 13'/>", "indent": "<path d='M4 6h16M11 10h9M11 14h9M4 18h16M5 9l3 3-3 3'/>", "arrow-right": "<path d='M4 12h15M13 6l6 6-6 6'/>", "outdent": "<path d='M4 6h16M11 10h9M11 14h9M4 18h16M8 9l-3 3 3 3'/>", "arrow-down": "<path d='M12 4v15M6 13l6 6 6-6'/>", "ai": "<path d='M12 3l2 7 7 2-7 2-2 7-2-7-7-2 7-2z'/>", "globe": "<path d='M12 3a9 9 0 1 1 0 18 9 9 0 0 1 0-18z'/><path d='M3 12h18M12 3c2.5 2.5 3.8 5.5 3.8 9s-1.3 6.5-3.8 9c-2.5-2.5-3.8-5.5-3.8-9S9.5 5.5 12 3z'/>", "external": "<path d='M7 17 17 7M9 7h8v8'/>", "back": "<path d='M15 5l-7 7 7 7'/>", "close": "<path d='M5 5l14 14M19 5 5 19'/>", "clear-format": "<path d='M5 5h12M11 5 7 19'/><path d='M14 14l6 6M20 14l-6 6'/>", "reply": "<path d='M10 5 4 11l6 6'/><path d='M4 11h10a6 6 0 0 1 6 6v2'/>", "eye": "<path d='M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z'/><path d='M12 9a3 3 0 1 1 0 6 3 3 0 0 1 0-6z'/>", "mark": "<path d='M12 6l5 3v6l-5 3-5-3V9z'/>", "arrow-up": "<path d='M12 20V5M6 11l6-6 6 6'/>"};
const aliases = {"adjust": "mark", "arrow_drop_down": "arrow-down", "arrow_forward": "arrow-right", "arrow_left": "arrow-left", "arrow_right": "arrow-right", "bolt": "trigger", "chevron_left": "back", "chevron_right": "arrow-right", "close": "close", "close_fullscreen": "align-center", "dark_mode": "eye", "draw": "edit", "east": "arrow-right", "flare": "ai", "flight": "send", "layers_clear": "clear-format", "light_mode": "eye", "local_fire_department": "siren", "my_location": "mark", "navigation": "arrow-up", "normal": "eye", "on": "play", "open_in_full": "external", "public": "globe", "radar": "signal", "radio": "audio", "right_panel_close": "outdent", "right_panel_open": "indent", "rocket_launch": "trigger", "skip_next": "forward", "skip_previous": "reply", "view_in_ar": "engine"};
export function installSymbols() {
  function paint(node) {
    if (node.nodeType === 3) node = node.parentElement;
    if (!node || node.nodeType !== 1) return;
    const spans = [...node.querySelectorAll('.material-symbols-outlined')];
    if (node.matches('.material-symbols-outlined')) spans.unshift(node);
    for (const span of spans) {
      const name = span.textContent.trim();
      if (span.dataset.bxSymbol === name) continue;
      const shape = paths[aliases[name]] || paths.mark;
      const svg = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="black" stroke-width="1.75" stroke-linecap="square" stroke-linejoin="miter">${shape}</svg>`;
      span.dataset.bxSymbol = name;
      span.style.setProperty('--bx-symbol', `url("data:image/svg+xml,${encodeURIComponent(svg)}")`);
    }
  }
  paint(document.body);
  const observer = new MutationObserver(records => {
    for (const record of records) paint(record.target);
  });
  observer.observe(document.body, { childList: true, characterData: true, subtree: true });
  window.addEventListener('pagehide', () => observer.disconnect(), { once: true });
}
