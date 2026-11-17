import Link from 'next/link';
import type { ReactNode } from 'react';
import './hub.css';
export function HubLayout({ children }: {children:ReactNode}) {
 return <div className="hub"><header className="hub-nav"><strong><Link href="/">Basyrix</Link></strong><Link href="/shield">Shield</Link><Link href="/secops">SecOps</Link><Link href="/atlas">Atlas</Link><Link href="/marketplace">Marketplace</Link><Link href="/community">Community</Link><a href="https://secops.basyrix.com/marketplace">Open workspace</a></header><main className="hub-main">{children}</main><footer className="hub-footer"><span>© 2026 Basyrix</span><Link href="/enterprise">Enterprise platform</Link><a href="https://spyshield.basyrix.com/spyshield-privacy">Privacy</a><a href="mailto:hello@basyrix.com">Contact</a></footer></div>;
}
