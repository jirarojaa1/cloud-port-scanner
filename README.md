# CloudPort Sentinel — Public Cloud Port & Exposure Risk Scanner

เครื่องมือตรวจสอบพอร์ตและบริการที่เปิดออกสู่สาธารณะ (Public Exposure & Drift Monitor) สำหรับ Multi-Cloud รองรับ **INET Cloud (VMware Cloud Director / NSX-T Edge Gateway & CSV Inventory)**, **AWS**, **GCP**, และ **Azure**

## โครงสร้างโปรเจกต์
- `config/risk_rules.json` — นิยามพอร์ตเสี่ยง (Critical/High/Medium/Low) พร้อมคำแนะนำแก้ไข
- `config/allowlist.json` — รายการข้อยกเว้น (IP:Port ที่อนุญาตพร้อมวันหมดอายุและผู้อนุมัติ)
- `config/inet_inventory_sample.csv` — ตัวอย่างไฟล์ Export Inventory จาก INET Cloud Portal
- `app/scanner.py` — Async TCP Connect + Banner Grabbing Scanner พร้อม Scope Guard และ Rate Limiting
- `app/risk_engine.py` — ระบบประเมินความเสี่ยง, สร้างคำสั่ง Remediation เฉพาะแต่ละ Cloud, และตรวจจับ Drift (พอร์ตเปิดใหม่/ปิดแล้ว)
- `app/collectors/` — ตัวดึง Asset Metadata (Owner, Team, Firewall/Edge Gateway) จาก INET Cloud, AWS, GCP, Azure
- `app/storage.py` — SQLite Storage สำหรับเก็บประวัติการสแกนและ Drift Events
- `app/main.py` — FastAPI REST API + เสิร์ฟหน้า Web Dashboard (`static/index.html`)

## วิธีรันในเครื่องพัฒนา (Local)
```bash
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```
แล้วเปิดเบราว์เซอร์ไปที่ `http://localhost:8000` (เอกสาร API ที่ `/docs`)

## การรันทดสอบ
```bash
python3 -m unittest discover -s tests -v
```
