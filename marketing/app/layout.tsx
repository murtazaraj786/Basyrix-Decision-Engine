import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Basyrix Shield",
  description:
    "Basyrix Shield checks iPhone and Android for known indicators and suspicious behaviour linked to Pegasus, Predator and stalkerware, with anti-malware on Pro.",
  other: {
    "codex-preview": "development",
  },
  icons: {
    icon: [
      { url: "/favicon.ico", sizes: "48x48" },
      { url: "/favicon.svg", type: "image/svg+xml" },
    ],
    shortcut: "/favicon.ico",
    apple: "/apple-touch-icon.png",
  },
  manifest: "/site.webmanifest",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="antialiased">
        {children}
      </body>
    </html>
  );
}
