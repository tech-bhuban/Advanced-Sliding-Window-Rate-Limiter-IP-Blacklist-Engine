
const express = require('express');
const app = express();
const PORT = process.env.PORT || 3000;

// Core Infrastructure Maps
const requestLogs = new Map(); // Map<IP, Array<Timestamps>>
const blacklist = new Map();   // Map<IP, ExpiryTime>

const WINDOW_MS = 60000;      // 1-minute sliding window
const MAX_REQUESTS = 10;      // Max allowed hits in window
const BAN_DURATION_MS = 30000; // Blacklist duration (30 seconds)

// Defensive Middleware: Core Security Edge Interceptor
const securityEngine = (req, res, next) => {
    const ip = req.ip || req.headers['x-forwarded-for'] || '127.0.0.1';
    const now = Date.now();

    // 1. Enforce active blacklist validation checks
    if (blacklist.has(ip)) {
        const banExpiry = blacklist.get(ip);
        if (now < banExpiry) {
            const remainingBanSec = Math.ceil((banExpiry - now) / 1000);
            res.setHeader('Retry-After', remainingBanSec);
            return res.status(403).json({ 
                error: 'Forbidden', 
                message: `IP temporarily blacklisted due to API abuse. Try again in ${remainingBanSec}s.` 
            });
        }
        // Ban expired, purge from blacklist map cleanly
        blacklist.delete(ip);
    }

    if (!requestLogs.has(ip)) {
        requestLogs.set(ip, []);
    }

    const timestamps = requestLogs.get(ip);

    // 2. Evict expired entries that have fallen out of the sliding window time-frame
    const validWindowStart = now - WINDOW_MS;
    while (timestamps.length > 0 && timestamps[0] < validWindowStart) {
        timestamps.shift(); // O(1) amortized cleanup
    }

    // 3. Evaluate burst limits and execute block trigger sequences
    if (timestamps.length >= MAX_REQUESTS) {
        console.warn(`🚨 [Abuse Detected] IP: ${ip} hit rate limits. Moving to blacklist.`);
        blacklist.set(ip, now + BAN_DURATION_MS);
        requestLogs.delete(ip); // Wipe active logs to reclaim memory

        res.setHeader('Retry-After', BAN_DURATION_MS / 1000);
        return res.status(429).json({ 
            error: 'Too Many Requests', 
            message: `Rate limit breached. IP banned for ${BAN_DURATION_MS / 1000}s.` 
        });
    }

    // 4. Log valid transaction timestamp
    timestamps.push(now);
    
    res.setHeader('X-RateLimit-Limit', MAX_REQUESTS);
    res.setHeader('X-RateLimit-Remaining', MAX_REQUESTS - timestamps.length);
    next();
};

app.use(express.json());
app.use(securityEngine);

// Protected Core Business Route
app.get('/api/secure-data', (req, res) => {
    res.json({ success: true, payload: "Critical core network infrastructure data fetched safely." });
});

// Diagnostic route for administrative infrastructure monitoring
app.get('/admin/security-metrics', (req, res) => {
    res.json({
        totalTrackedIps: requestLogs.size,
        activeBlacklistCount: blacklist.size,
        blacklistedIps: Array.from(blacklist.keys()),
        processMemoryHeap: `${(process.memoryUsage().heapUsed / 1024 / 1024).toFixed(2)} MB`
    });
});

app.listen(PORT, () => console.log(`🚀 Defensive Security Engine online on port ${PORT}`));

// # ⚡ High-Performance Sliding-Window Rate Limiter & Blacklist Engine

// A low-overhead API security layer built natively in Node.js. This application implements a strict **Sliding-Window Log Algorithm** to track granular inbound request intervals per consumer, actively mitigating DDoS, scraping, and brute-force spikes by executing automated edge blacklisting.

// ## 🛠 Advanced Features
// - **Sliding-Window Log Precision**: Bypasses the "reset-boundary" limitation of fixed counters by tracking individual, timestamped request loops within memory buffers.
// - **Automated Edge Blacklisting**: Instantly elevates abusive clients to an isolated `Blacklist` Map collection, failing fast to preserve computing threads.
// - **Dynamic Header Telemetry**: Injects industry-standard network parameters (`X-RateLimit-Limit`, `X-RateLimit-Remaining`, and `Retry-After`) natively into the HTTP lifecycle.
// - **Memory-Safe Compaction**: Purges active tracking stores immediately upon blacklist execution to protect server heap allocations against memory bloat.

// ## 🚀 Setup & Execution
// 1. **Initialize Project Space**:
//    ```bash
//    npm install express
//    ```
// 2. **Start Network Instance**:
//    ```bash
//    node server.js
//    ```
// 3. **Simulate a Malicious Traffic Burst**:
//    Rapidly query the secure target resource to trigger defensive edge blocks:
//    ```bash
//    for i in {1..12}; do curl -i http://localhost:3000/api/secure-data; done
//    ```
// 4. **Audit Security Metrics**:
//    Monitor active ban allocations and V8 memory profiles via the terminal dashboard: `http://localhost:3000/admin/security-metrics`

// ## ⚙️ Engineering Principles Behind the Code
// Relying entirely on single database lookups or counter increments to manage request rates introduces critical latency bottlenecks under load. Shifting data validation to an in-memory sliding window using native ES6 `Map` operations allows for lightning-fast lookups ($O(1)$ amortized), ensuring the security filter remains a shield rather than a bottleneck.

// ## License
// MIT

