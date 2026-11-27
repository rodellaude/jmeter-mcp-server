# 🚀 JMeter MCP Server
[![Trust Score](https://archestra.ai/mcp-catalog/api/badge/quality/QAInsights/jmeter-mcp-server)](https://archestra.ai/mcp-catalog/qainsights__jmeter-mcp-server)

This is a Model Context Protocol (MCP) server that allows executing JMeter tests through MCP-compatible clients and analyzing test results.

> [!IMPORTANT]
> 📢 Looking for an AI Assistant inside JMeter? 🚀
> Check out [Feather Wand](https://jmeter.ai)

![Anthropic](./images/Anthropic-MCP.png)
![Cursor](./images/Cursor.png)
![Windsurf](./images/Windsurf.png)

## 📋 Features

### JMeter Execution
- 📊 Execute JMeter tests in non-GUI mode
- 🖥️ Launch JMeter in GUI mode
- 📝 Capture and return execution output
- 📊 Generate JMeter report dashboard

### Test Results Analysis
- 📈 Parse and analyze JMeter test results (JTL files)
- 📊 Calculate comprehensive performance metrics
- 🔍 Identify performance bottlenecks automatically
- 💡 Generate actionable insights and recommendations
- 📊 Create visualizations of test results
- 📑 Generate HTML reports with analysis results

## 🛠️ Installation

### Local Installation

1. Install [`uv`](https://github.com/astral-sh/uv). On Windows, run this in PowerShell:

   ```powershell
   powershell -ExecutionPolicy ByPass -c "irm https://astral.sh/uv/install.ps1 | iex"
   ```

   Verify the installation with `uv --version`. If PowerShell cannot find `uv`, open a new
   terminal (or restart VS Code) so it picks up the updated `PATH`. To update the current
   PowerShell session without restarting, run:

   ```powershell
   $env:Path += ";$env:USERPROFILE\.local\bin"
   ```

2. Ensure JMeter is installed on your system and accessible via the command line.

⚠️ **Important**: Make sure JMeter is executable. You can do this by running:

```bash
chmod +x /path/to/jmeter/bin/jmeter
```

3. Install required Python dependencies:

```bash
pip install -r requirements.txt
```

4. Configure the `.env` file, refer to the `.env.example` file for details.

```bash
# JMeter Configuration
JMETER_HOME=/path/to/apache-jmeter-5.6.3
JMETER_BIN=${JMETER_HOME}/bin/jmeter  # On Windows, jmeter.bat is auto-resolved if present

# Optional: JMeter Java options
JMETER_JAVA_OPTS="-Xms1g -Xmx2g"

# Optional: Server & run management settings
JMETER_TIMEOUT_SECONDS=3600
JMETER_OUTPUT_MAX_LINES=200
JMETER_MCP_WORKDIR=~/.jmeter-mcp
```

### 💻 MCP Usage

1. Connect to the server using an MCP-compatible client (e.g., Claude Desktop, Cursor, Windsurf)

2. Send a prompt to the server:

```
Run JMeter test /path/to/test.jmx
```

3. MCP compatible client will use the available tools:

#### JMeter Execution Tools
- 🖥️ `execute_jmeter_test`: Launches JMeter in GUI mode, but doesn't execute test as per the JMeter design
- 🚀 `execute_jmeter_test_non_gui`: Execute a JMeter test in non-GUI mode (default mode for better performance)

#### Background Run Management Tools
- ▶️ `start_jmeter_test`: Start a JMeter test in the background and return a `run_id` for polling
- 📡 `get_test_status`: Get the status and live metrics (sample count, error rate, avg/p95 response time, active threads) of a background run
- 🛑 `stop_jmeter_test`: Stop a background JMeter run (gracefully via JMeter's UDP shutdown listener, escalating to process termination if needed)
- 📜 `get_test_output`: Tail a background run's stdout/stderr logs
- 📋 `list_test_runs`: List recent background JMeter runs

#### Test Results Analysis Tools
- 📊 `analyze_jmeter_results`: Analyze JMeter test results and provide a summary of key metrics and insights
- 🔍 `identify_performance_bottlenecks`: Identify performance bottlenecks in JMeter test results
- 💡 `get_performance_insights`: Get insights and recommendations for improving performance
- 📈 `generate_visualization`: Generate visualizations of JMeter test results

#### Fiddler `.saz` Authoring & JMX Enhancement Tools
- 🗂️ `inspect_saz_archive`: Inspect a Fiddler `.saz` capture (hosts, status codes, smart static-asset filtering, and Transaction Controller groups from Fiddler Comments)
- 🔗 `find_saz_correlations`: Detect dynamic tokens/IDs (CSRF inputs, JSON tokens, redirect params) flowing from responses into downstream requests
- 🛠️ `convert_saz_to_jmx`: Generate a JMeter 5.6 `.jmx` test plan from a `.saz` archive, grouping highlighted Fiddler Comments into `<TransactionController>` blocks with randomized 3-5 second Flow Control Action pauses between transactions
- 🔎 `inspect_jmx_plan`: Inspect an existing `.jmx` script's variables, managers, Transaction Controllers, samplers, and extractors
- ✨ `enhance_jmx_with_saz`: Enhance an existing `.jmx` script from a `.saz` capture (auto-correlations, header/payload sync, `CookieManager`/`CacheManager`, randomized 3-5 second Flow Control Action pauses between transactions, status assertions, and `${host}` parameterization)

> **Workspace Skill Included:** `.agents/skills/fiddler-saz-jmeter/SKILL.md` provides an end-to-end agent workflow for Fiddler `.saz` → `.jmx` authoring, correlation, enhancement, and 1-user smoke validation.

## 🏗️ VS Code MCP Configuration

To connect from VS Code, create `.vscode/mcp.json` in the workspace root with:

```json
{
  "servers": {
    "jmeter": {
      "type": "stdio",
      "command": "uv",
      "args": [
        "--directory",
        "${workspaceFolder}",
        "run",
        "jmeter_server.py"
      ],
      "cwd": "${workspaceFolder}"
    }
  }
}
```

If VS Code cannot find `uv`, restart VS Code after installing it or set `command` to the
full path of `uv.exe` (for example, `C:\\Users\\<username>\\.local\\bin\\uv.exe` on Windows).
The server loads `.env` from the workspace. `.vscode/` is gitignored, so this configuration
is local to your checkout.

## ✨ Use Cases

### Test Execution
- Run JMeter tests in non-GUI mode for better performance
- Launch JMeter in GUI mode for test development
- Generate JMeter report dashboards

### Test Results Analysis
- Analyze JTL files to understand performance characteristics
- Identify performance bottlenecks and their severity
- Get actionable recommendations for performance improvements
- Generate visualizations for better understanding of results
- Create comprehensive HTML reports for sharing with stakeholders

## 🛑 Error Handling

The server will:

- Validate that the test file exists
- Check that the file has a .jmx extension
- Validate that JTL files exist and have valid formats
- Capture and return any execution or analysis errors

## 📊 Test Results Analyzer

The Test Results Analyzer is a powerful feature that helps you understand your JMeter test results better. It consists of several components:

### Parser Module
- Supports both XML and CSV JTL formats
- Efficiently processes large files with streaming parsers
- Validates file formats and handles errors gracefully

### Metrics Calculator
- Calculates overall performance metrics (average, median, percentiles)
- Provides endpoint-specific metrics for detailed analysis
- Generates time series metrics to track performance over time
- Compares metrics with benchmarks for context

### Bottleneck Analyzer
- Identifies slow endpoints based on response times
- Detects error-prone endpoints with high error rates
- Finds response time anomalies and outliers
- Analyzes the impact of concurrency on performance

### Insights Generator
- Provides specific recommendations for addressing bottlenecks
- Analyzes error patterns and suggests solutions
- Generates insights on scaling behavior and capacity limits
- Prioritizes recommendations based on potential impact

### Visualization Engine
- Creates time series graphs showing performance over time
- Generates distribution graphs for response time analysis
- Produces endpoint comparison charts for identifying issues
- Creates comprehensive HTML reports with all analysis results

## 📝 Example Usage

```
# Run a JMeter test and generate a results file
Run JMeter test sample_test.jmx in non-GUI mode and save results to results.jtl

# Analyze the results
Analyze the JMeter test results in results.jtl and provide detailed insights

# Identify bottlenecks
What are the performance bottlenecks in the results.jtl file?

# Get recommendations
What recommendations do you have for improving performance based on results.jtl?

# Generate visualizations
Create a time series graph of response times from results.jtl
```