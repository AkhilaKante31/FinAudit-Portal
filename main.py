from fastapi import FastAPI, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel
import sqlite3
import hashlib
import secrets
import csv
import io
from datetime import datetime

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

ACTIVE_SESSIONS = {}

def hash_pw(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

def init_db():
    conn = sqlite3.connect("finaudit_secure.db")
    cursor = conn.cursor()
    
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT NOT NULL,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            department TEXT NOT NULL
        )
    """)
    
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS expenses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            invoice_no TEXT NOT NULL,
            submitted_by TEXT NOT NULL,
            employee_name TEXT NOT NULL,
            department TEXT NOT NULL,
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            amount REAL NOT NULL,
            policy_flag TEXT DEFAULT 'Compliant',
            status TEXT DEFAULT 'Pending',
            remarks TEXT DEFAULT 'Awaiting review',
            reviewed_by TEXT DEFAULT '-',
            created_at TEXT NOT NULL
        )
    """)
    
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            expense_id INTEGER,
            actor TEXT NOT NULL,
            role TEXT NOT NULL,
            action TEXT NOT NULL,
            details TEXT,
            timestamp TEXT NOT NULL
        )
    """)

    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] == 0:
        # Distinct corporate users with private passwords
        users_seed = [
            ("Akhila Kante", "akhila.k", hash_pw("Akhila@2026"), "Employee", "Engineering"),
            ("Rahul Sharma", "rahul.m", hash_pw("Rahul@2026"), "Manager", "Engineering"),
            ("Priya Nair", "priya.a", hash_pw("Priya@2026"), "Auditor", "Finance & Audit")
        ]
        cursor.executemany(
            "INSERT INTO users (full_name, username, password_hash, role, department) VALUES (?, ?, ?, ?, ?)",
            users_seed
        )

    conn.commit()
    conn.close()

init_db()

class RegisterRequest(BaseModel):
    full_name: str
    username: str
    password: str
    role: str
    department: str

class LoginRequest(BaseModel):
    username: str
    password: str

class ExpenseCreate(BaseModel):
    invoice_no: str
    title: str
    category: str
    amount: float

class ReviewAction(BaseModel):
    action: str
    remarks: str

def get_current_user(token: str):
    user = ACTIVE_SESSIONS.get(token)
    if not user:
        raise HTTPException(status_code=401, detail="Session expired. Please sign in.")
    return user

def log_audit(cursor, expense_id, actor, role, action, details):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute(
        "INSERT INTO audit_logs (expense_id, actor, role, action, details, timestamp) VALUES (?, ?, ?, ?, ?, ?)",
        (expense_id, actor, role, action, details, timestamp)
    )

@app.get("/")
def serve_home():
    return FileResponse("index.html")

@app.post("/api/register")
def register(data: RegisterRequest):
    if len(data.password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters long.")
    conn = sqlite3.connect("finaudit_secure.db")
    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO users (full_name, username, password_hash, role, department) VALUES (?, ?, ?, ?, ?)",
            (data.full_name, data.username.lower(), hash_pw(data.password), data.role, data.department)
        )
        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        raise HTTPException(status_code=400, detail="Corporate username already exists.")
    conn.close()
    return {"message": "Account provisioned successfully"}

@app.post("/api/login")
def login(data: LoginRequest):
    conn = sqlite3.connect("finaudit_secure.db")
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ?", (data.username.lower(),))
    user = cursor.fetchone()
    conn.close()

    if not user or user["password_hash"] != hash_pw(data.password):
        raise HTTPException(status_code=401, detail="Invalid username or password")

    token = secrets.token_hex(16)
    user_dict = dict(user)
    ACTIVE_SESSIONS[token] = user_dict
    return {
        "token": token,
        "username": user_dict["username"],
        "name": user_dict["full_name"],
        "role": user_dict["role"],
        "department": user_dict["department"]
    }

@app.post("/api/expenses")
def add_expense(expense: ExpenseCreate, authorization: str = Header(None)):
    user = get_current_user(authorization)
    if user["role"] not in ["Employee", "Manager"]:
        raise HTTPException(status_code=403, detail="Auditors have read-only access and cannot submit claims.")

    policy_flag = "High Value (>₹5k)" if expense.amount > 5000 else "Compliant"
    created_at = datetime.now().strftime("%Y-%m-%d %H:%M")

    conn = sqlite3.connect("finaudit_secure.db")
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO expenses (invoice_no, submitted_by, employee_name, department, title, category, amount, policy_flag, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (expense.invoice_no, user["username"], user["full_name"], user["department"], expense.title, expense.category, expense.amount, policy_flag, created_at)
    )
    expense_id = cursor.lastrowid
    log_audit(cursor, expense_id, user["full_name"], user["role"], "CLAIM_CREATED", f"Submitted {expense.invoice_no} (₹{expense.amount:,.0f}) [{policy_flag}]")
    conn.commit()
    conn.close()
    return {"message": "Expense submitted"}


@app.get("/api/dashboard")
def get_dashboard(authorization: str = Header(None)):
    user = get_current_user(authorization)
    conn = sqlite3.connect("finaudit_secure.db")
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    if user["role"] == "Employee":
        cursor.execute("SELECT * FROM expenses WHERE submitted_by = ? ORDER BY id DESC", (user["username"],))
        expenses = [dict(row) for row in cursor.fetchall()]
        logs = []
    else:
        cursor.execute("SELECT * FROM expenses ORDER BY id DESC")
        expenses = [dict(row) for row in cursor.fetchall()]
        cursor.execute("SELECT * FROM audit_logs ORDER BY id DESC")
        logs = [dict(row) for row in cursor.fetchall()]

    conn.close()
    return {"expenses": expenses, "logs": logs}


@app.put("/api/expenses/{expense_id}/review")
def review_expense(expense_id: int, review: ReviewAction, authorization: str = Header(None)):
    user = get_current_user(authorization)
    if user["role"] != "Manager":
        raise HTTPException(status_code=403, detail="Only Managers can review claims.")

    conn = sqlite3.connect("finaudit_secure.db")
    cursor = conn.cursor()
    cursor.execute("SELECT invoice_no, submitted_by FROM expenses WHERE id = ?", (expense_id,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Claim not found")

    inv, submitted_by = row[0], row[1]

    if submitted_by == user["username"]:
        log_audit(cursor, expense_id, user["full_name"], user["role"], "SOD_VIOLATION_BLOCKED", f"Blocked self-approval attempt on {inv}")
        conn.commit()
        conn.close()
        raise HTTPException(status_code=403, detail="Segregation of Duties Violation: You cannot approve or reject your own expense claim.")

    cursor.execute(
        "UPDATE expenses SET status = ?, remarks = ?, reviewed_by = ? WHERE id = ?",
        (review.action, review.remarks, user["full_name"], expense_id)
    )
    log_audit(cursor, expense_id, user["full_name"], user["role"], f"CLAIM_{review.action.upper()}", f"{review.action} {inv} | Note: {review.remarks}")
    conn.commit()
    conn.close()
    return {"message": f"Expense {review.action}"}


@app.get("/api/export")
def export_csv():
    conn = sqlite3.connect("finaudit_secure.db")
    cursor = conn.cursor()
    cursor.execute("SELECT invoice_no, employee_name, department, title, category, amount, policy_flag, status, remarks, reviewed_by, created_at FROM expenses")
    rows = cursor.fetchall()
    conn.close()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Invoice No", "Employee", "Department", "Title", "Category", "Amount", "Policy Flag", "Status", "Manager Remarks", "Reviewed By", "Timestamp"])
    writer.writerows(rows)
    output.seek(0)

    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=FinAudit_Ledger_Export.csv"}
    )
