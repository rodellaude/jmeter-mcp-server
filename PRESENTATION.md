---
marp: true
theme: default
paginate: true
---

# AI-Assisted Load Testing with JMeter MCP Server
### Running, Monitoring & Analyzing JMeter from Your IDE Chat

**Audience:** Software Testers & QA Engineers  
**Duration:** 10 Minutes  

<!--
Speaker Notes (0:30):
- Welcome everyone. Today I'll show how we can run Apache JMeter load tests, monitor live metrics, and triage bottlenecks directly from an AI chat (VS Code, Cursor, Claude Desktop, Windsurf, or Antigravity) using the JMeter MCP Server.
- No memorizing CLI flags, no waiting for huge JTL files to open in Excel or the JMeter GUI.
-->

---

## 1. The Tester's Everyday Pain Points

- **CLI Flag Fatigue**: Remembering `-n -t test.jmx -l results.jtl -e -o report/ -Jthreads=50 ...`
- **Giant JTL Files**: Opening 100k–300k+ sample rows in JMeter GUI or spreadsheets freezes your machine
- **Slow Triage**: Manually calculating p90/p95/p99, spotting error spikes, and writing stakeholder summaries
- **Long-Running Tests**: No easy way to peek at live error rates mid-test without custom listeners

<!--
Speaker Notes (1:00):
- Raise of hands: who has accidentally launched JMeter GUI for a load test or fought with a 200 MB JTL file?
- JMeter itself is rock-solid, but the workflow around launching, monitoring, and summarizing results is repetitive and slow.
-->

---

## 2. What Is MCP (in 30 Seconds)?

**Model Context Protocol (MCP)** = *"USB-C for AI tools"*

```mermaid
flowchart LR
    A["IDE / AI Client<br/>(VS Code, Cursor, Claude, Antigravity)"] <-->|"JSON-RPC over stdio"| B["JMeter MCP Server<br/>(jmeter_server.py)"]
    B -->|"Subprocess + -J props + UDP Shutdown"| C["Apache JMeter CLI"]
    B -->|"Streaming Parser"| D["JTL Results &<br/>HTML Reports"]
```

- Your AI assistant doesn't guess shell commands—it calls **typed, tested Python tools** exposed by the server.

<!--
Speaker Notes (0:45):
- Think of MCP as a standard plug between your AI chat and external tools.
- Instead of the LLM inventing a bash/PowerShell command and hoping it works, it calls well-defined tools with validated arguments.
-->

---

## 3. What This Server Gives You: 11 MCP Tools

| Category | Tools | What They Do for Testers |
| :--- | :--- | :--- |
| **Foreground Run** (2) | `execute_jmeter_test`<br>`execute_jmeter_test_non_gui` | Launch GUI for authoring, or run quick non-GUI tests with `-J` properties & HTML dashboard |
| **Background Lifecycle** (5) | `start_jmeter_test`, `get_test_status`<br>`stop_jmeter_test`, `get_test_output`<br>`list_test_runs` | Start long tests asynchronously, poll **live metrics**, tail logs, or gracefully stop mid-run |
| **Analysis & Reports** (4) | `analyze_jmeter_results`<br>`identify_performance_bottlenecks`<br>`get_performance_insights`<br>`generate_visualization` | Compute percentiles & throughput, flag slow/error-prone endpoints, detect anomalies, export HTML report |

<!--
Speaker Notes (1:15):
- The server organizes everything into 3 buckets:
  1. Quick foreground runs (great for smoke tests).
  2. Background runs (essential for 10-minute or 1-hour soak tests—you can check live error rate and p95 while it's still running!).
  3. Post-run analysis & reporting.
-->

---

## 4. Live Demo Flow (`sample_test.jmx`)

`sample_test.jmx` is already parameterized with `${__P(threads,...)}`, `rampup`, `duration`, and `host`.

1. **Start a background run**
   > *"Start `sample_test.jmx` in the background with `threads=5`, `rampup=5`, `duration=20`."*  
   *(Calls `start_jmeter_test` -> returns `run_id`)*

2. **Check live progress**
   > *"Check the status and live metrics of that run."*  
   *(Calls `get_test_status` -> shows sample count, recent error %, avg/p95 ms, active threads)*

3. **Analyze & export report**
   > *"Analyze the JTL file with detailed bottlenecks and generate an `html_report`."*  
   *(Calls `analyze_jmeter_results` + `identify_performance_bottlenecks` + `generate_visualization`)*

<!--
Speaker Notes (3:00):
- Walk through the 3 prompts live (or show results/results_20261117_155636_report.html as backup).
- Point out how natural-language prompts translate directly into tool calls with `-J` properties and a clean HTML report at the end.
-->

---

## 5. Under the Hood: Built for Real Load Tests

- **Streaming JTL Parser**: Single-pass CSV/XML parsing + `AnalysisCache`  
  *(Benchmarked in tests: **300,000 rows in ~14s** with **~11 MB peak RAM**)*
- **Live Tail Metrics**: `get_test_status` reads only the tail of a growing CSV JTL—no full file reload
- **Graceful Shutdown**: `stop_jmeter_test` sends JMeter's UDP `Shutdown` packet first, then escalates to process-tree termination (`taskkill /F /T` on Windows, `killpg` on POSIX)
- **Cross-Platform**: Works on **Windows** (`jmeter.bat` auto-resolution) and **Linux/macOS**, backed by **122 unit tests**

<!--
Speaker Notes (1:00):
- Why not just ask an AI to read the JTL file directly? Because a 50 MB JTL file blows up the LLM context window.
- This server streams the file in Python, keeps peak memory around 11 MB, caches results, and returns only the distilled metrics and bottlenecks to the AI.
-->

---

## 6. MCP Tools vs. Custom Agents: Which Should You Use?

| Approach | Role | Best For |
| :--- | :--- | :--- |
| **11 MCP Tools (`stdio`)** | **The Hands** (capabilities) | Portable across VS Code, Cursor, Claude, Windsurf; ideal for ad-hoc test runs & triage |
| **Custom Agent / Skill** | **The Playbook** (workflow) | Enforcing team SLA rules (e.g., *"abort if error rate > 5%"*) or repeatable multi-step test pipelines |

**Takeaway:** Keep the MCP server as your foundation; optionally layer a team Skill/Agent on top for standardized regression pipelines.

<!--
Speaker Notes (0:45):
- Common question: "Should we build an agent or an MCP server?"
- They aren't competitors. MCP tools give any AI client the hands to run JMeter safely; an agent/skill is just the checklist on top if you want automated SLA gates.
-->

---

## 7. Honest Limitations & Gotchas

- **Test Authoring**: No `.jmx` creation/editing tools yet—still author test plans in JMeter GUI (then parameterize with `${__P(...)}`)
- **Charts**: `html_report` produces a full HTML report, but `time_series`, `distribution`, and `comparison` currently output text data dumps rather than PNG/SVG plots
- **Local Prerequisites**: Apache JMeter + Java must still be installed locally (`JMETER_HOME` / `JMETER_BIN` in `.env`)
- **Live Metrics Format**: Live mid-run metrics require CSV JTL output (JMeter's default)

<!--
Speaker Notes (0:45):
- Always good to be upfront about what it doesn't do yet:
  - You still design your `.jmx` in JMeter GUI.
  - Non-HTML chart types are text summaries right now, though `html_report` gives a shareable stakeholder report.
-->

---

## 8. Try It Yourself & Q&A

### 3-Step Quick Setup
1. Install `uv` and Apache JMeter (5.6.3+)
2. Copy `.env.example` -> `.env` and set `JMETER_HOME`
3. Add the `uv run jmeter_server.py` entry to `.vscode/mcp.json` or `mcp_config.json`

### Discussion / Q&A
- Which repetitive JMeter tasks on your team would benefit most from this?
- Would `.jmx` parameterization or SLA pass/fail gates be the most useful next feature?

<!--
Speaker Notes (1:00):
- Share repo link / setup steps and open the floor for questions.
-->
