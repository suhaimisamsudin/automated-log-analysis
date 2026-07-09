# automated-log-analysis

# Automated Log Analysis Tool

A lightweight, production-ready Python tool designed for Security Operations (SecOps) automation. It parses authentication logs, detects potential brute-force attacks via pattern matching, and triggers automated alerts when predefined security thresholds are crossed.

## 🚀 Features
* **Regex Ingestion:** Automatically extracts source IPv4 addresses from complex Linux auth logs.
* * **Dynamic Thresholds:** Uses environment variables to dynamically tweak security configurations.
  * * **Robust Error Handling:** Safely catches missing logs, unauthorized system permissions, and parsing exceptions.
    * * **Simulated Incident Response:** Generates structured terminal alerts optimized for SIEM ingestion logic.
     
      * ## 🛠️ Installation & Setup
      * Clone this repository to your local machine:
      * ```bash
        git clone https://github.com
        cd automated-log-analyzer
        ```

        ## 💻 Usage
        Run the analysis script by passing the target log file as a command-line argument:
        ```bash
        python log_analyzer.py auth.log
        ```

        ### Advanced: Custom Security Thresholds
        By default, the tool flags an IP after 5 failed login attempts. To lower the tolerance threshold to 3 attempts, pass an environment variable:
        ```bash
        # On Linux/macOS
        LOG_ALERT_THRESHOLD=3 python log_analyzer.py auth.log

        # On Windows (PowerShell)
        $env:LOG_ALERT_THRESHOLD=3; python log_analyzer.py auth.log
        ```

        ## 📋 Sample Output
        ```text
        [*] Analyzing log file: auth.log...
        [*] Evaluating security thresholds (Threshold: 5 attempts)...

        ============================================================
        🚨 [CRITICAL ALERT] Potential Brute-Force Attack Detected!
        👉 Source IP: 203.0.113.5
        👉 Failed Attempts: 5
        👉 Action Advised: Block IP via firewall / Check account lockout status.
        ============================================================
        ```
        
