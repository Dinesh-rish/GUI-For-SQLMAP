from flask import Flask, render_template, request, jsonify, Response, stream_with_context
import subprocess
import os
import datetime
import json
import sys
import requests
import re
from bs4 import BeautifulSoup

app = Flask(__name__)

# 🔴 CHANGE THIS TO YOUR SQLMAP PATH
SQLMAP_PATH = r"D:\sql-map\sqlmap\sqlmap.py"
HISTORY_FILE = "history.json"

# Global to track the current active scan process
active_process = None


def parse_sqlmap_output(output):
    summary = {
        "dbms": "Unknown",
        "injections": [],
        "extracted_data": [],
        "status": "Secure", # Default to Secure
    }

    current_injection = None
    parsing_injections = False
    
    parsing_table = False # State for ASCII table structure
    current_table = None
    table_title = "Extracted Data"

    lines = output.splitlines()
    for line in lines:
        line = line.strip()

        # ---------------------------------------------------------
        # 1. DBMS & TITLE CAPTURE
        # ---------------------------------------------------------
        if "back-end DBMS:" in line:
            summary["dbms"] = line.split("back-end DBMS:")[-1].strip()

        if line.startswith("Table: "):
            # Capture table name only (excluding database prefix if present)
            table_title = line.replace("Table: ", "").strip()
        elif line.startswith("[") and (" table]" in line or " tables]" in line):
            table_title = "Database Tables"

        # ---------------------------------------------------------
        # 2. INJECTION POINTS PARSING
        # ---------------------------------------------------------
        if line.startswith("---") and not parsing_injections:
            parsing_injections = True
            current_injection = {}
            continue
        
        if parsing_injections:
            if line.startswith("---"):
                if current_injection:
                    summary["injections"].append(current_injection)
                parsing_injections = False
                current_injection = None
            elif line.startswith("Parameter:"):
                current_injection["parameter"] = line.replace("Parameter:", "").strip()
            elif line.startswith("Type:"):
                current_injection["type"] = line.replace("Type:", "").strip()
            elif line.startswith("Title:"):
                current_injection["title"] = line.replace("Title:", "").strip()
            elif line.startswith("Payload:"):
                current_injection["payload"] = line.replace("Payload:", "").strip()

        # ---------------------------------------------------------
        # 3. ASCII TABLE PARSING (+----+----+...)
        # ---------------------------------------------------------
        is_border = re.match(r"^\+[-+]+\+$", line)
        if is_border:
            if not parsing_table:
                parsing_table = True
                current_table = {"title": table_title, "headers": [], "rows": []}
            else:
                # We hit a middle or bottom border. 
                # If we have rows, we might keep it open for more rows or close it.
                # For now, we keep it open and only save when we hit a blank line or a new table.
                pass
            continue

        if parsing_table:
            if line.startswith("|") and not line.startswith("|---"):
                parts = [p.strip() for p in line.split("|") if p.strip()]
                if not parts: continue

                if not current_table["headers"]:
                    current_table["headers"] = parts
                else:
                    if parts != current_table["headers"]:
                        current_table["rows"].append(parts)
            elif parsing_table and (not line or line.startswith("Table:") or line.startswith("[") or line.startswith("---")):
                # Close table on blank line or when a new section starts
                if current_table and current_table["headers"]:
                    # Special Case: Single-column table lists (e.g. from --tables)
                    if current_table["title"] == "Database Tables":
                        # If we have headers and rows, merge them all into rows
                        all_rows = [[h] for h in current_table["headers"]] + current_table["rows"]
                        current_table["headers"] = ["Table Name"]
                        current_table["rows"] = all_rows
                    
                    summary["extracted_data"].append(current_table)
                current_table = None
                parsing_table = False
                
                # Check if this line itself starts a new section
                if line.startswith("Table: "):
                    table_title = line.replace("Table: ", "").strip()
                elif line.startswith("[") and (" table]" in line or " tables]" in line):
                    table_title = "Database Tables"

    # Catch last pending table
    if current_table and current_table["headers"]:
        # Ensure single-column fix applied here too
        if not current_table["rows"] and table_title == "Database Tables":
            row_data = current_table["headers"]
            current_table["headers"] = ["Table Name"]
            current_table["rows"] = [[r] for r in row_data]
        summary["extracted_data"].append(current_table)
    
    # Post-parsing status confirmation
    vuln_keywords = ["is vulnerable", "sql injection found", "confirming the injection"]
    if summary["injections"] or any(k in output.lower() for k in vuln_keywords):
        summary["status"] = "Insecure"
    
    return summary


def perform_login(auth_data):
    """
    Automates the login process:
    1. Fetches the login page.
    2. Extracts CSRF tokens from hidden fields.
    3. Submits credentials.
    4. Returns a cookie string compatible with SQLMap.
    """
    session = requests.Session()
    login_url = auth_data.get("loginUrl")
    username = auth_data.get("username")
    password = auth_data.get("password")
    user_field = auth_data.get("userField")
    pass_field = auth_data.get("passField")

    if not login_url:
        return ""

    try:
        # Step 1: Initial GET to capture CSRF tokens and find form action
        response = session.get(login_url, timeout=15, verify=False)
        soup = BeautifulSoup(response.text, "html.parser")

        # Find the first form
        form = soup.find("form")
        action = form.get("action") if form else None
        
        # Resolve target URL for submission
        from urllib.parse import urljoin
        submit_url = urljoin(login_url, action) if action else login_url

        # Step 2: Build payload from visible and hidden inputs
        payload = {}
        target_form = form if form else soup # Fallback to searching entire page if no form tag
        
        # Extended CSRF/Hidden field detection
        for input_tag in target_form.find_all("input"):
            name = input_tag.get("name")
            value = input_tag.get("value", "")
            if name:
                payload[name] = value

        # Step 3: Inject credentials (overriding if names match)
        if user_field: payload[user_field] = username
        if pass_field: payload[pass_field] = password

        # Step 4: Execute login based on method
        method = auth_data.get("method", "POST").upper()
        if method == "GET":
            session.get(submit_url, params=payload, timeout=15, verify=False)
        else:
            session.post(submit_url, data=payload, timeout=15, verify=False)

        # Step 5: Format cookies for SQLMap
        cookies = session.cookies.get_dict()
        if not cookies:
            return ""
            
        return "; ".join([f"{k}={v}" for k, v in cookies.items()])
    except Exception as e:
        print(f"[!] Auth Error: {e}")
        return ""


def save_history(entry):
    history = []

    if os.path.exists(HISTORY_FILE):
        try:
            with open(HISTORY_FILE, "r") as f:
                history = json.load(f)
        except json.JSONDecodeError:
            history = []

    history.append(entry)

    with open(HISTORY_FILE, "w") as f:
        json.dump(history, f, indent=4)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    try:
        data = request.json
        url = data.get("url")
        risk = data.get("risk")
        level = data.get("level")
        table = data.get("table")
        tables_flag = data.get("tables")
        columns_flag = data.get("columns")
        dump_flag = data.get("dump")
        auth_data = data.get("authData")
        post_data = data.get("postData")
        method = data.get("method")
        custom_headers = data.get("customHeaders", [])
        test_parameters = data.get("testParameters", [])

        if not url:
            return jsonify({"error": "Target URL missing"}), 400

        cookie_str = ""
        if auth_data and auth_data.get("manualCookie"):
            cookie_str = auth_data.get("manualCookie")
        elif auth_data and auth_data.get("enabled"):
            cookie_str = perform_login(auth_data)

        command = [
            sys.executable,
            SQLMAP_PATH,
            "-u", url,
            "--batch",
            "--flush-session",
            f"--risk={risk}",
            f"--level={level}",
            "--random-agent"
        ]

        if cookie_str: command.extend(["--cookie", cookie_str, "--drop-set-cookie"])
        if test_parameters: command.extend(["-p", ",".join(test_parameters)])
        if tables_flag: command.append("--tables")
        if columns_flag:
            if table: command.extend(["-T", table, "--columns"])
            else: command.append("--columns")
        if dump_flag:
            if table: command.extend(["-T", table, "--dump"])
            else: command.append("--dump")
        if post_data: command.extend(["--data", post_data])
        if custom_headers:
            for h in custom_headers:
                if h.strip(): command.extend(["--header", h.strip()])

        def generate():
            global active_process
            
            # 🛡️ Process Guard: Kill previous scan if it exists
            if active_process and active_process.poll() is None:
                print("[SYSTEM] Terminating previous scan process...")
                try:
                    active_process.terminate()
                    active_process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    active_process.kill()

            os.makedirs("logs", exist_ok=True)
            log_file = f"logs/scan_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
            
            full_stdout = []
            active_process = subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, 
                text=True,
                bufsize=1 
            )

            with open(log_file, "w", encoding="utf-8") as f:
                for line in iter(active_process.stdout.readline, ""):
                    full_stdout.append(line)
                    f.write(line)
                    f.flush()
                    yield line

            active_process.stdout.close()
            active_process.wait()

            final_output = "".join(full_stdout)
            summary = parse_sqlmap_output(final_output)
            
            save_history({
                "time": str(datetime.datetime.now()),
                "url": url,
                "dbms": summary["dbms"]
            })

            # Send the final summary as a JSON-encoded line
            import json
            yield f"\n__FINAL_JSON__:{json.dumps(summary)}\n"

        return Response(stream_with_context(generate()), mimetype='text/plain')

    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/history")
def history():
    history_data = []

    if os.path.exists(HISTORY_FILE):
        try:
            with open(HISTORY_FILE, "r") as f:
                history_data = json.load(f)
        except json.JSONDecodeError:
            history_data = []

    return render_template("history.html", history=history_data)


@app.route("/clear-history", methods=["POST"])
def clear_history():
    try:
        # 1. Clear Logs Directory
        if os.path.exists("logs"):
            import shutil
            for filename in os.listdir("logs"):
                file_path = os.path.join("logs", filename)
                try:
                    if os.path.isfile(file_path) or os.path.islink(file_path):
                        os.unlink(file_path)
                    elif os.path.isdir(file_path):
                        shutil.rmtree(file_path)
                except Exception as e:
                    print(f'Failed to delete {file_path}. Reason: {e}')

        # 2. Reset History JSON
        with open(HISTORY_FILE, "w") as f:
            json.dump([], f)

        return jsonify({"message": "History and logs cleared successfully"}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == "__main__":
    app.run(debug=True)