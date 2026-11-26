# JMeter Sample Timing Measurements Explained

When JMeter records a sample in a `.jtl` file, four key timing columns (in **milliseconds**) describe where time was spent: `Connect`, `Latency`, `elapsed`, and `IdleTime`.

---

## Visual Timeline

```mermaid
sequenceDiagram
    autonumber
    participant J as JMeter (Client)
    participant S as Target Server

    Note over J,S: Sample starts (t0)
    J->>S: TCP + TLS Handshake
    Note right of J: Connect (TCP/SSL setup)
    J->>S: Send HTTP Request
    S-->>J: First Byte of Response (t_first)
    Note over J,S: Latency = t0 -> t_first (includes Connect)
    S-->>J: Remaining Response Bytes (t_last)
    Note over J,S: elapsed = (t0 -> t_last) - IdleTime
```

```mermaid
flowchart LR
    subgraph elapsed["elapsed (Total Response Time, excludes IdleTime)"]
        direction LR
        subgraph latency["Latency (Time to First Byte)"]
            direction LR
            C["Connect<br/>(TCP + TLS)"] --> W["Send Request +<br/>Server Processing"]
        end
        L["Download Remaining<br/>Response Body"]
        latency --> L
    end
    I["IdleTime<br/>(Excluded from elapsed)"]
```

---

## Metric Definitions

| JTL Column | Meaning | Includes `Connect`? | Included in `elapsed`? | What High Values Usually Mean |
| :--- | :--- | :--- | :--- | :--- |
| **`Connect`** | Time to establish the TCP connection and complete the TLS/SSL handshake. | — | Yes | DNS/network latency, TLS overhead, or connection pool exhaustion (`keepalive` disabled). |
| **`Latency`** | Time from just before sending the request until the **first byte** of the response arrives. | Yes | Yes | If `Latency - Connect` is high: slow backend logic, DB queries, or upstream APIs. |
| **`elapsed`** | Total time from just before sending the request until the **last byte** of the response arrives (minus `IdleTime`). | Yes | — | Overall user-perceived response time. If `elapsed - Latency` is high: large payload or slow bandwidth. |
| **`IdleTime`** | Time JMeter spent *idle* during sample measurement (e.g., internal overhead/pauses excluded from sample timing). | No | **No** (subtracted) | Usually `0` for standard HTTP samplers; non-zero in custom/transaction samplers or paused flows. |

---

## Quick Formulas for Testers

- **Server Think Time (TTFB without network handshake):**  
  `Latency - Connect`
- **Payload Transfer / Download Time:**  
  `elapsed - Latency`
- **How JMeter computes `elapsed`:**  
  `elapsed = (endTime - startTime) - IdleTime`

> **Tip in `jmeter-mcp-server`:** The analyzer (`analyze_jmeter_results` and `get_test_status`) uses **`elapsed`** as each sample's response time when calculating averages, percentiles (`p50`, `p90`, `p95`, `p99`), and bottlenecks.
