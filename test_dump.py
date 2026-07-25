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
                # Closing Table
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

# DUMP DATA (Multi Column)
dump_content = """
Table: users
[2 entries]
+----+----------+----------+
| id | password | username |
+----+----------+----------+
| 1  | admin123 | admin    |
| 2  | guest123 | guest    |
+----+----------+----------+
[14:36:58] [INFO] fetched data logged to text files...
"""

print("Testing Parser with multi-column table (No blank line at end)...")
result = parse_sqlmap_output(dump_content)
import json
print(json.dumps(result["extracted_data"], indent=2))

if result["extracted_data"][0]["title"] == "users":
    print("\nSUCCESS: Dump title captured correctly.")
if len(result["extracted_data"][0]["rows"]) == 2:
    print("SUCCESS: Multi-column rows captured.")
