import { expect, it } from 'vitest';
import { allowedConsolePath, consoleHeaders, consoleHtml, consoleTarget } from '../src/console';
const id='12345678-1234-1234-1234-123456789abc';
it('requires an explicit session for APIs and only permits same-origin asset referrers',()=>{
 expect(consoleTarget(new Request('https://sandbox.basyrix.com/api/clouds'))).toBeNull();
 expect(consoleTarget(new Request('https://sandbox.basyrix.com/api/clouds?lab='+id))?.id).toBe(id);
 expect(consoleTarget(new Request('https://sandbox.basyrix.com/assets/a.js',{headers:{referer:'https://sandbox.basyrix.com/assets/b.js?lab='+id}}))?.id).toBe(id);
 expect(consoleTarget(new Request('https://sandbox.basyrix.com/assets/a.js',{headers:{referer:'https://evil.invalid/?lab='+id}}))).toBeNull();
 expect(allowedConsolePath('/api/clouds/oci/services/storage/resources','aws')).toBe(false);
 expect(allowedConsolePath('/api/clouds/aws/services/storage/resources','aws')).toBe(true);
});
it('pins fetches and navigation to a session and confines browser embedding to Labs',()=>{
 const html=consoleHtml('<html><head><script src="/assets/a.js"></script></head></html>',id);
 expect(html).toContain('/assets/a.js?lab='+id); expect(html).toContain('new Request(url,input)'); expect(html).toContain("url.searchParams.set('lab',lab)");
 const headers=consoleHeaders(new Headers({'set-cookie':'secret=value','access-control-allow-origin':'*','x-frame-options':'DENY'}));
 expect(headers.has('set-cookie')).toBe(false); expect(headers.has('access-control-allow-origin')).toBe(false);
 expect(headers.get('content-security-policy')).toContain('frame-ancestors https://labs.basyrix.com');
});
