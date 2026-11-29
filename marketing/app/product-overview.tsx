import Link from "next/link";
import type { ReactNode } from "react";
import { HubLayout } from "./hub-layout";

type Product = {
  name: string;
  heading: string;
  emphasis: string;
  intro: string;
  action: [string, string];
  secondary: [string, string];
  example: { caption: string; lines: string[]; explanation: string };
  details: [string, string][];
  availability: string;
};

export function ProductOverview({ product, children }: { product: Product; children?: ReactNode }) {
  const { name, heading, emphasis, intro, action, secondary, example, details, availability } = product;
  return (
    <HubLayout>
      <header className="product-intro">
        <div><h1>{heading}<br/><span>{emphasis}</span></h1><p>{intro}</p>
          <div className="hub-actions"><a className="hub-action hub-primary" href={action[1]}>{action[0]}</a><Link className="hub-action" href={secondary[1]}>{secondary[0]}</Link></div>
        </div>
        <figure className="product-example">
          <figcaption>{example.caption}</figcaption>
          <pre><code>{example.lines.join("\n")}</code></pre>
          <p>{example.explanation}</p>
        </figure>
      </header>
      <section className="product-details" aria-label={name + " capabilities"}>
        {details.map(([title, body]) => <article key={title}><h2>{title}</h2><p>{body}</p></article>)}
      </section>
      {children}
      <aside className="product-availability"><h2>Availability</h2><p>{availability}</p></aside>
    </HubLayout>
  );
}
