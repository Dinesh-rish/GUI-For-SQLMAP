import re

def parse_sqlmap_output(output):
    summary = {
        "dbms": "Unknown",
        "injections": [],
        "extracted_data": [],
        "status": "Insecure" if "is vulnerable" in output.lower() else "Secure",
    }

    parsing_table = False
    current_table = None
    table_title = "Extracted Data"

    lines = output.splitlines()
    for line in lines:
        line = line.strip()

        if "back-end DBMS:" in line:
            summary["dbms"] = line.split("back-end DBMS:")[-1].strip()

        if line.startswith("Table: "):
            table_title = line.replace("Table: ", "").strip()
        elif line.startswith("[") and " table]" in line:
            table_title = "Database Tables"

        is_border = re.match(r"^\+[-+]+\+$", line)
        if is_border:
            if not parsing_table:
                parsing_table = True
                current_table = {"title": table_title, "headers": [], "rows": []}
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
            elif not line and current_table:
                if current_table["headers"]:
                    if not current_table["rows"] and table_title == "Database Tables":
                        row_data = current_table["headers"]
                        current_table["headers"] = ["Table Name"]
                        current_table["rows"] = [[r] for r in row_data]
                    summary["extracted_data"].append(current_table)
                current_table = None
                parsing_table = False
                table_title = "Extracted Data"

    if current_table and current_table["headers"]:
        summary["extracted_data"].append(current_table)
    
    return summary

# Test with the specific log file content
# Line 64: [1 table], 65: +-------+, 66: | users |, 67: +-------+
log_content = """
back-end DBMS: SQLite
[13:00:39] [INFO] fetching tables for database: 'SQLite_masterdb'
<current>
[1 table]
+-------+
| users |
+-------+

[13:00:39] [INFO] fetched data logged to text files
"""

print("Testing Parser with single-column table...")
result = parse_sqlmap_output(log_content)
import json
print(json.dumps(result["extracted_data"], indent=2))

if any(t["title"] == "Database Tables" for t in result["extracted_data"]):
    print("\nSUCCESS: Database Tables title captured.")
    
if any(t["headers"] == ["Table Name"] for t in result["extracted_data"]):
    print("SUCCESS: Single-column table converted to Row correctly.")

# Test with a dump-style table
dump_content = """
Table: users
[2 entries]
+----+----------+----------+
| id | password | username |
+----+----------+----------+
| 1  | admin123 | admin    |
| 2  | guest123 | guest    |
+----+----------+----------+
"""

print("\nTesting Parser with dump-style table...")
result_dump = parse_sqlmap_output(dump_content)
print(json.dumps(result_dump["extracted_data"], indent=2))

if result_dump["extracted_data"][0]["title"] == "users":
    print("\nSUCCESS: Specific table title captured.")
if len(result_dump["extracted_data"][0]["rows"]) == 2:
    print("SUCCESS: Both rows captured.")
