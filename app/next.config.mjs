/** @type {import('next').NextConfig} */
const nextConfig = {
  // Allow the Arena sandbox live-preview host (*.e2b.app) to load Next.js
  // dev resources/HMR; localhost remains allowed by default. This only
  // affects `next dev`, not production builds.
  allowedDevOrigins: ["*.e2b.app"],
  turbopack: {
    root: process.cwd(),
  },
};

export default nextConfig;
