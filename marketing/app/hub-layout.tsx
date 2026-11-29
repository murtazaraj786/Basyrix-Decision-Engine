import Link from "next/link";
import type { ReactNode } from "react";
import { Logo } from "./site-chrome";
import "./hub.css";

const links = [
  ["Platform", "/enterprise"], ["Shield", "/shield"], ["SecOps", "/secops"],
  ["Atlas", "/atlas"], ["Marketplace", "/marketplace"], ["Community", "/community"],
];

function ProductLinks() {
  return links.map(([label, href]) => <Link key={href} href={href}>{label}</Link>);
}

export function HubLayout({ children }: { children: ReactNode }) {
  return (
    <div className="hub" id="top">
      <a className="hub-skip" href="#main-content">Skip to content</a>
      <header className="hub-nav">
        <Logo href="/"/>
        <nav className="hub-wide-nav" aria-label="Products"><ProductLinks /></nav>
        <details className="hub-menu">
          <summary>Products</summary>
          <nav aria-label="Products menu"><ProductLinks /></nav>
        </details>
        <a className="hub-workspace" href="https://secops.basyrix.com/marketplace">Open workspace</a>
      </header>
      <main className="hub-main" id="main-content">{children}</main>
      <footer className="hub-footer">
        <span>© 2026 Basyrix</span>
        <Link href="/">Shield for individuals</Link><Link href="/enterprise">Enterprise platform</Link>
        <a href="https://spyshield.basyrix.com/spyshield-privacy">Privacy</a>
        <a href="mailto:hello@basyrix.com">Contact</a>
      </footer>
    </div>
  );
}
