# FinAudit – Role-Based Financial Ledger & Approval Portal

An enterprise expense governance, approval workflow, and compliance auditing web application built with **Python (FastAPI)**, **SQL (SQLite/PostgreSQL)**, and **HTML/CSS/JavaScript**.

## Key Features
- **Role-Based Access Control (RBAC):** Distinct workspaces and permissions for **Employees**, **Managers**, and **Auditors** with SHA-256 password hashing and session token authentication.
- **Segregation of Duties (SoD):** Backend enforcement blocking users from approving or rejecting their own submitted expense claims.
- **Automated Policy Engine:** Flags high-value claims exceeding ₹5,000 for compliance review and tracks category/department budget utilization.
- **Immutable Audit Trail & CSV Export:** Logs every submission, approval, rejection, and policy violation with timestamps, plus one-click CSV/Excel regulatory exports.

## How to Run Locally
1. Install dependencies:
   ```bash
   pip install fastapi uvicorn
   ```
2. Start the FastAPI server:
   ```bash
   python -m uvicorn main:app --reload
   ```
3. Open `http://127.0.0.1:8000` in your browser.
