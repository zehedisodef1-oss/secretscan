"""
Example 2: JSON Report Generation

Scan and export results as JSON for CI/CD integration.
"""

import os
import json
import tempfile

from secretscan.scanner import scan_directory
from secretscan.report import generate_json

# Create a temp directory with sample secrets
with tempfile.TemporaryDirectory() as tmpdir:
    # Simulate leaked credentials
    files = {
        "app.py": 'API_KEY = "AIzaSyDABCDEFGHIJKLmnopqrstuvwxyz123456"\nPASSWORD="super_secret_1234"',
        "database.py": 'DB_URL = "mongodb://admin:password123@prod-db.example.com:27017/mydb"',
        "auth.py": 'token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"',
    }

    for name, content in files.items():
        with open(os.path.join(tmpdir, name), "w") as f:
            f.write(content)

    # Scan
    findings = scan_directory(tmpdir)

    # Generate JSON report
    report = generate_json(findings)
    report_data = json.loads(report)

    print("=" * 60)
    print("JSON REPORT OUTPUT")
    print("=" * 60)
    print(json.dumps(report_data, indent=2))

    print(f"\n--- Summary ---")
    print(f"Total findings: {len(report_data['findings'])}")
    for sev, count in report_data['summary'].items():
        if count > 0:
            print(f"  {sev.upper()}: {count}")
