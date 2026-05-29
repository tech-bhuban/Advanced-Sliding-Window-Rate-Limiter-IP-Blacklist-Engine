
# ⚡ High-Performance Sliding-Window Rate Limiter & Blacklist Engine

A low-overhead API security layer built natively in Node.js. This application implements a strict **Sliding-Window Log Algorithm** to track granular inbound request intervals per consumer, actively mitigating DDoS, scraping, and brute-force spikes by executing automated edge blacklisting.

## 🛠 Advanced Features
- **Sliding-Window Log Precision**: Bypasses the "reset-boundary" limitation of fixed counters by tracking individual, timestamped request loops within memory buffers.
- **Automated Edge Blacklisting**: Instantly elevates abusive clients to an isolated `Blacklist` Map collection, failing fast to preserve computing threads.
- **Dynamic Header Telemetry**: Injects industry-standard network parameters (`X-RateLimit-Limit`, `X-RateLimit-Remaining`, and `Retry-After`) natively into the HTTP lifecycle.
- **Memory-Safe Compaction**: Purges active tracking stores immediately upon blacklist execution to protect server heap allocations against memory bloat.

## 🚀 Setup & Execution
1. **Initialize Project Space**:
   ```bash
   npm install express
   ```
2. **Start Network Instance**:
   ```bash
   node server.js
   ```
3. **Simulate a Malicious Traffic Burst**:
   Rapidly query the secure target resource to trigger defensive edge blocks:
   ```bash
   for i in {1..12}; do curl -i http://localhost:3000/api/secure-data; done
   ```
4. **Audit Security Metrics**:
   Monitor active ban allocations and V8 memory profiles via the terminal dashboard: `http://localhost:3000/admin/security-metrics`

## ⚙️ Engineering Principles Behind the Code
Relying entirely on single database lookups or counter increments to manage request rates introduces critical latency bottlenecks under load. Shifting data validation to an in-memory sliding window using native ES6 `Map` operations allows for lightning-fast lookups ($O(1)$ amortized), ensuring the security filter remains a shield rather than a bottleneck.

## License
MIT
