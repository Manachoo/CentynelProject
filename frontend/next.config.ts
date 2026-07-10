import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // Preserve trailing slashes so FastAPI canonical URLs don't leak Docker
  // internal hostnames to the browser via 307 redirects.
  trailingSlash: true,

  // Proxy API requests through Next.js to reach the backend via Docker's
  // internal network (solves Windows Docker Desktop localhost port-mapping issues).
  async rewrites() {
    return [
      {
        source: "/api/:path*",
        destination: "http://api:8000/api/:path*",
      },
    ];
  },
};

export default nextConfig;
