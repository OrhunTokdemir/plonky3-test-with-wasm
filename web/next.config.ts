import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // `next build` also writes .next/standalone (server.js + the node_modules it needs), which
  // `cargo xtask dist` packs into the release archive. `next dev` is not affected.
  output: "standalone",
  // The app has no next/image, so image optimization is off and Next never loads its optional
  // `sharp`. `cargo xtask dist` leaves sharp (and its LGPL libvips binary, ~19 MB) out of the
  // release package; Next's own server trace would otherwise include it.
  images: { unoptimized: true },
  // Upgrade reminders in `next dev` / `next build` only for published security advisories.
  experimental: {
    agentUpgrade: "security",
  },
};

export default nextConfig;
