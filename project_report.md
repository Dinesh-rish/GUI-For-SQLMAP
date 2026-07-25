# Project Report: SQLMap Pro | Cyber Dashboard

## Executive Summary
**SQLMap Pro** is a modernized, interactive web-based dashboard designed to provide a premium interface for the industry-standard [sqlmap](file:///d:/sql-map/app.py#15-81) tool. It transforms raw command-line security scanning into a structured, visually engaging experience, allowing security professionals to perform SQL injection testing, analyze vulnerabilities, and extract data with greater efficiency.

The project features a high-end **Cyberpunk Aesthetic**, a **Live Terminal** for real-time monitoring, and **Structured Data Parsing** to present extracted database information in a readable format.

---

## Technical Architecture

### 1. **System Overview**
The application is built on a modular architecture separating the scanner interface, the parsing logic, and a controlled testing environment.

- **Backend Framework:** Python (Flask)
- **Frontend Technologies:** HTML5, CSS3 (Vanilla + Bootstrap 5), JavaScript
- **Scanning Engine:** SQLMap (integrated via `subprocess`)
- **Data Persistence:** JSON-based history tracking and raw text logging

### 2. **Core Components**

#### **Dashboard Orchestrator ([app.py](file:///d:/sql-map/app.py))**
The central hub of the application. It handles:
- **Routing:** Manages the dashboard, history, and scan endpoints.
- **Process Management:** Executes [sqlmap](file:///d:/sql-map/app.py#15-81) commands asynchronously and captures output.
- **Output Parsing:** Transform raw terminal output into structured JSON using regex-like pattern matching for injection points and ASCII tables.

#### **Security Laboratory ([vul.py](file:///d:/sql-map/vul.py))**
A built-in testbed for validating scanner performance.
- Provides intentional **SQL Injection** vulnerabilities (GET parameters, Login forms).
- Uses a local **SQLite** database ([test.db](file:///d:/sql-map/test.db)) for safe data extraction testing.

#### **Modernized Interface ([index.html](file:///d:/sql-map/templates/index.html) & `script.js`)**
A tabbed, responsive UI featuring:
- **Overview:** High-level summary of the target and database system (DBMS).
- **Vulnerabilities:** Filtered list of detected injection types (Boolean-based, Error-based, etc.).
- **Extracted Data:** Rendered database tables extracted during the scan.
- **Live Terminal:** A simulated "Live Term" card showing real-time logs.

---

## Key Features

### 🚀 Advanced Scanner Dashboard
A sleek, glassmorphic UI that allows users to configure `risk`, `level`, and specific extraction flags (tables, columns, dump) without touching the terminal.

### 📊 Structured Results
The application automatically identifies and extracts:
- **DBMS Identification:** Detects backend database types (SQLite, MySQL, etc.).
- **Injection Parameter Mapping:** Details specific vulnerable parameters and payloads.
- **Data Grids:** Converts SQLMap ASCII tables into interactive web tables.

### 📄 PDF Report Generation
Integrated `jsPDF` support allows users to export scan results into professional PDF reports directly from the browser.

### 📂 Scan History & Logging
- **Persistent History:** Saves every scan with timestamps and target details.
- **Raw Logs:** Stores complete terminal output for every session in the `/logs` directory for deeper forensic analysis.

---

## Technical Implementation Highlights

### **Custom SQLMap Parser**
The project implements a resilient parsing function that handles the complex, non-standard text output of SQLMap.
```python
def parse_sqlmap_output(output):
    # Extracts DBMS, Injection points, and Table data
    # Normalizes ASCII boundaries (+---+---+) into JSON objects
```

### **Premium UI/UX Design**
- **Cyberpunk Theme:** Uses a CSS variable-based design system with neon accents and dark backgrounds.
- **Micro-Animations:** Smooth transitions between tabs and pulse indicators for active scans.
- **Responsive Layout:** Sidebar-based navigation optimized for desktop and tablet views.

---

## Conclusion
The SQLMap Pro Cyber Dashboard successfully bridges the gap between powerful CLI security tools and modern web design. By providing structured data visualization and a premium user experience, it enhances the workflow of security audits and penetration testing.
