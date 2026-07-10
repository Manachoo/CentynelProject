import type { NextConfig } from "next";

const nextConfig: NextConfig = {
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
