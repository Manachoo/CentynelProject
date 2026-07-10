import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // Proxy API requests through Next.js to reach the backend via Docker's
  // internal network (solves Windows Docker Desktop localhost port-mapping issues).
  //
  // Collection endpoints need explicit trailing-slash rules because Next.js
  // rewrites strip trailing slashes from :path* captures, and FastAPI's 307
  // redirect leaks the Docker-internal hostname to the browser.
  async rewrites() {
    return [
      // Collection endpoints — browser sends trailing slash but Next.js
      // normalizes it away (trailingSlash: false). Match without, forward with.
      {
        source: "/api/v1/configs",
        destination: "http://api:8000/api/v1/configs/",
      },
      {
        source: "/api/v1/scans",
        destination: "http://api:8000/api/v1/scans/",
      },
      // Catch-all for all other API routes (individual resources, health, etc.)
      {
        source: "/api/:path*",
        destination: "http://api:8000/api/:path*",
      },
    ];
  },
};

export default nextConfig;
