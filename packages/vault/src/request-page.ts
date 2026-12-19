/** HTML pages for the one-time secret intake. Rendering only: no intake state lives here. */

const HTML_ESCAPES: Record<string, string> = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};

function escapeHTML(value: string): string {
  return value.replace(/[&<>"']/g, (character) => HTML_ESCAPES[character] ?? character);
}

export function page(title: string, body: string): Response {
  return new Response(
    `<!doctype html><html lang="en"><head><meta charset="utf-8">` +
      `<meta name="viewport" content="width=device-width,initial-scale=1">` +
      `<meta name="referrer" content="no-referrer"><meta name="robots" content="noindex,nofollow">` +
      `<title>${escapeHTML(title)}</title><style>${PAGE_STYLE}</style></head>` +
      `<body><main><h1>${escapeHTML(title)}</h1>${body}</main></body></html>`,
    { headers: PAGE_HEADERS },
  );
}

const PAGE_HEADERS: Record<string, string> = {
  "content-type": "text/html; charset=utf-8",
  "cache-control": "no-store, max-age=0",
  pragma: "no-cache",
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  "content-security-policy":
    "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
};

const PAGE_STYLE = `:root{color-scheme:light dark}*{box-sizing:border-box}` +
  `body{margin:0;min-height:100vh;display:grid;place-items:center;padding:1.5rem;` +
  `font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif;background:Canvas;color:CanvasText}` +
  `main{width:min(30rem,100%)}h1{font-size:1.25rem;margin:0 0 .75rem}` +
  `p{margin:0 0 1rem;color:color-mix(in srgb,CanvasText 75%,Canvas)}` +
  `dl{display:grid;grid-template-columns:auto 1fr;gap:.25rem .75rem;margin:0 0 1.25rem;font-size:.9rem}` +
  `dt{color:color-mix(in srgb,CanvasText 60%,Canvas)}dd{margin:0;overflow-wrap:anywhere}` +
  `label{display:block;font-weight:600;margin-bottom:.4rem}` +
  `input[type=password]{width:100%;padding:.7rem .75rem;font:inherit;border-radius:.5rem;` +
  `border:1px solid color-mix(in srgb,CanvasText 30%,Canvas);background:Field;color:FieldText}` +
  `input[type=password]:focus{outline:2px solid Highlight;outline-offset:2px}` +
  `.actions{display:flex;gap:.75rem;align-items:center;margin-top:1rem}` +
  `button{font:inherit;padding:.6rem 1rem;border-radius:.5rem;border:1px solid transparent;cursor:pointer}` +
  `button[type=submit]{background:Highlight;color:HighlightText}` +
  `button[name=action]{background:transparent;color:inherit;` +
  `border-color:color-mix(in srgb,CanvasText 30%,Canvas)}.fine{font-size:.8rem;margin-top:1rem}`;

export function errorResponse(status: number, title: string, message: string): Response {
  const response = page(title, `<p>${escapeHTML(message)}</p>`);
  return new Response(response.body, { status, headers: response.headers });
}

export interface SecretFormView {
  key: string;
  label: string;
  hint: string;
  formToken: string;
  expiresAt: number;
}

export function formPage(view: SecretFormView, path: string, appName: string, now: number, maxValueBytes: number): Response {
  const minutes = Math.max(1, Math.ceil((view.expiresAt - now) / 60_000));
  const hint = view.hint ? `<p>${escapeHTML(view.hint)}</p>` : "";
  const body =
    `<p>${escapeHTML(appName)} is asking for a credential. It is written straight into encrypted ` +
    `storage and is never shown to the agent.</p>` +
    `<dl><dt>Key</dt><dd>${escapeHTML(view.key)}</dd>` +
    `<dt>Expires</dt><dd>${escapeHTML(new Date(view.expiresAt).toISOString())} (${minutes} min)</dd></dl>` +
    hint +
    `<form method="post" action="${escapeHTML(path)}" autocomplete="off">` +
    `<input type="hidden" name="token" value="${escapeHTML(view.formToken)}">` +
    `<label for="value">${escapeHTML(view.label)}</label>` +
    `<input id="value" name="value" type="password" required maxlength="${maxValueBytes}" ` +
    `autocomplete="new-password" autocapitalize="off" autocorrect="off" spellcheck="false">` +
    `<div class="actions"><button type="submit">Store secret</button>` +
    `<button type="submit" name="action" value="cancel" formnovalidate>Cancel</button></div>` +
    `<p class="fine">Use this link once. Close the tab when it says the secret was stored.</p></form>`;
  return page(`Secret requested by ${appName}`, body);
}

export function receivedPage(view: { key: string }, appName: string): Response {
  return page(
    "Secret stored",
    `<p>${escapeHTML(appName)} received <strong>${escapeHTML(view.key)}</strong>. ` +
      `The value was encrypted and the page will not show it again. You can close this tab.</p>`,
  );
}

