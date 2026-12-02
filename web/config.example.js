// Where the browser demo gets its system. Copy to config.js and edit.
// Both endpoints must speak DNS over HTTPS (RFC 8484 GET) and allow
// cross-origin reads.
window.DNSDRIVE_CONFIG = {
  // A 32-bit kernel stored as p0.NAME, p1.NAME, ... on the Worker in worker/.
  kernel: { server: "https://YOUR-WORKER.workers.dev/dns-query", name: "kernel32.dnsdrive.test" },
  // The busybox image published with scripts/publish-cloudflare.sh, read
  // through a public resolver.
  root: { server: "https://cloudflare-dns.com/dns-query", name: "linux.example.com" },
};
