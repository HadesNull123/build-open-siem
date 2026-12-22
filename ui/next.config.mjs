/** Served behind the bootstrap server (FastAPI), which terminates TLS and proxies the pages to 127.0.0.1:3000. */
const nextConfig = {
  output: "standalone",
  poweredByHeader: false,
  reactStrictMode: true,
  // no telemetry, no remote images, no external fonts: the console works without internet access
  images: { unoptimized: true },
};
export default nextConfig;
