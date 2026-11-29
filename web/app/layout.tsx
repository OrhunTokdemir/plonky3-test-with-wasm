import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "voter_stark test bench",
  description: "Private, post-quantum voter-eligibility proofs: guided run, security tests, benchmarks",
};

// Applies the saved theme (light/dark) before first paint; no attribute = follow the OS (Auto).
// See node_modules/next/dist/docs/01-app/02-guides/preventing-flash-before-hydration.md.
const THEME_SCRIPT = `(function(){try{var t=localStorage.getItem("voter-stark-theme");if(t==="light"||t==="dark")document.documentElement.setAttribute("data-theme",t)}catch(e){}})()`;

export default function RootLayout({ children }: LayoutProps<"/">) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: THEME_SCRIPT }} />
      </head>
      <body>{children}</body>
    </html>
  );
}
