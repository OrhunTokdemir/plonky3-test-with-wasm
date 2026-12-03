import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // `next build` also writes .next/standalone (server.js + the node_modules it needs), which
  // `cargo xtask dist` packs into the release archive. `next dev` is not affected.
  output: "standalone",
};

export default nextConfig;
