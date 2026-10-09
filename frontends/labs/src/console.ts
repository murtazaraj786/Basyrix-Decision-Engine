/** The official Floci UI runs on port 4500 beside the private emulator.
 * A separate origin protects the parent portal. Every request carries an explicit
 * session id, so two learner tabs cannot switch each other's active account.
 */
import type { Provider } from './catalog';
export const CONSOLE_HOST = 'sandbox.basyrix.com';
export interface ConsoleOperation { method: string; path: string; body?: string; body_encoding?: 'base64'; content_type?: string; account?: string }
export function consoleTarget(request: Request): { id: string; url: URL } | null {
  const url = new URL(request.url);
  let id = url.searchParams.get('lab');
  // Module chunks refer to their importing script. Only static assets may use
  // this fallback; resource API calls must name the session explicitly.
  if (!id && url.pathname.startsWith('/assets/')) {
    try { const source = new URL(request.headers.get('referer') ?? ''); if (source.host === url.host) id = source.searchParams.get('lab'); } catch {}
  }
  if (!id || !/^[0-9a-f-]{36}$/i.test(id)) return null;
  url.searchParams.delete('lab'); return { id, url };
}
export function allowedConsolePath(path: string, provider: Provider) {
  if (!path.startsWith('/api/')) return !/\.\.|\\/.test(path);
  return path === '/api/clouds' || path === '/api/clouds/' || path.startsWith(`/api/clouds/${provider}/`) || provider === 'aws' && /^\/api\/(ec2|eks|secretsmanager)(\/|$)/.test(path);
}
export function consoleHtml(html: string, id: string, provider: Provider = 'aws') {
  const encoded = JSON.stringify(id);
  const bootstrap = `<script>
(function(){
 const lab=${encoded};
 function scoped(value){const url=new URL(value,location.href);if(url.origin===location.origin&&url.protocol===location.protocol)url.searchParams.set('lab',lab);return url;}
 if(['/','/console','/dashboard'].includes(location.pathname))history.replaceState(null,'',scoped('/console/'+${JSON.stringify(provider)}));
 const original=window.fetch.bind(window);
 window.fetch=function(input,init){const url=scoped(input instanceof Request?input.url:String(input));return original(input instanceof Request?new Request(url,input):url,init);};
 for(const name of ['pushState','replaceState']){const method=history[name].bind(history);history[name]=function(state,title,url){return method(state,title,url==null?url:scoped(url));};}
 document.addEventListener('click',function(event){const link=event.target.closest('a[href]');if(link){const url=scoped(link.href);if(url.origin===location.origin)link.href=url.toString();}},true);
})();
</script>`;
  // Root asset URLs retain the session through module loading and asset referrers.
  return html.replace('<head>', '<head>' + bootstrap).replace(/((?:src|href)="\/assets\/[^"?]+)(")/g, `$1?lab=${id}$2`);
}
export function consoleHeaders(headers: Headers) {
  const safe = new Headers(headers);
  safe.delete('set-cookie'); safe.delete('access-control-allow-origin'); safe.delete('access-control-allow-credentials');
  safe.delete('x-frame-options'); safe.delete('content-length');
  safe.set('cache-control', 'no-store'); safe.set('x-content-type-options', 'nosniff');
  safe.set('referrer-policy', 'same-origin');
  safe.set('content-security-policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; frame-src 'self' blob:; frame-ancestors https://labs.basyrix.com; object-src 'none'; base-uri 'self'; form-action 'self'");
  return safe;
}
