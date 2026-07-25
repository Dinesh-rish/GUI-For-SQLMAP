import re

def parse_sqlmap_output(output):
    summary = {"extracted_data": []}
    parsing_table = False
    current_table = None
    table_title = "Extracted Data"

    for line in output.splitlines():
        line = line.strip()
        if line.startswith("Table: "):
            table_title = line.replace("Table: ", "").strip()
        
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
            elif parsing_table and (not line or line.startswith("Table:") or line.startswith("[")):
                if current_table and current_table["headers"]:
                    summary["extracted_data"].append(current_table)
                current_table = None
                parsing_table = False
    
    if current_table and current_table["headers"]:
        summary["extracted_data"].append(current_table)
    return summary

dump_all = """
Table: users
+----+----------+----------+
| id | password | username |
+----+----------+----------+
| 1  | admin123 | admin    |
+----+----------+----------+
Table: test_table
+------+
| data |
+------+
| val  |
+------+
"""

print("Testing multi-table dump parsing...")
res = parse_sqlmap_output(dump_all)
import json
print(json.dumps(res, indent=2))

if len(res["extracted_data"]) == 2:
    print("\nSUCCESS: Both tables captured correctly.")
if res["extracted_data"][0]["title"] == "users" and res["extracted_data"][1]["title"] == "test_table":
    print("SUCCESS: Titles captured correctly.")
