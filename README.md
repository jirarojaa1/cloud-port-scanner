# CloudPort Sentinel — Public Cloud Port & Exposure Risk Monitor

เครื่องมือตรวจสอบพอร์ตและบริการที่มีความเสี่ยงบน **Public Cloud** พร้อมระบบระบุตัวตนผู้รับผิดชอบ (Owner / Team / Firewall Rule), ตรวจจับการเปลี่ยนแปลง (Exposure Drift), **ตั้งเวลาสแกนอัตโนมัติ (Auto-Scan Polling)**, และ **Web Dashboard พร้อมหน้า Login + 2FA (TOTP) + สิทธิ์ Admin / Viewer**

รองรับ Multi-Cloud โดยเฉพาะการใช้งานในประเทศไทย: **INET Cloud (VMware Cloud Director / NSX-T Edge Gateway & CSV Inventory)**, **AWS**, **GCP**, **Azure**, และ **Custom Public IP / CIDR**

---

## สถาปัตยกรรมระบบ (System Architecture)

```mermaid
flowchart LR
    U["User Browser (HTTPS :443)"] --> N["Nginx Reverse Proxy (TLS)"]
    N --> API["FastAPI Backend (:8000)\nLogin + TOTP 2FA + RBAC"]
    API --> DB[("SQLite Database\nTargets, Findings, Drift, Users")]
    API --> SCHED["Auto-Scan Polling Loop\n(Default: Every 60 min)"]
    SCHED --> SCAN["Async TCP + Banner Scanner\n(Rate Limit + Scope Guard)"]
    API --> SCAN
    COL["Cloud Collectors (Read-Only)\nINET Cloud / AWS / GCP / Azure"] --> API
    SCAN --> RISK["Risk Policy & Drift Engine"]
    RISK --> DB
```

---

## ฟีเจอร์หลัก (Key Features)

1. **Public Cloud Exposure Dashboard**
   - แสดงภาพรวมความเสี่ยง (Critical / High / Medium / Low), คะแนน Exposure Score, และกราฟแยกตาม Cloud Provider / Risky Services
   - แสดงต้นตอการเปิดพอร์ต (Owner, Team, Firewall / Edge Gateway Rule, Service Banner) พร้อมคำสั่งแก้ไข (Remediation CLI) เฉพาะแต่ละ Cloud
   - รองรับ Export รายงานเป็น **CSV**
2. **จัดการ Public IP / CIDR และ Auto-Scan Polling**
   - เพิ่ม Public IP เดี่ยว, ช่วง CIDR (จำกัดความปลอดภัยไม่เกิน `/24` ต่อรายการ), หรือนำเข้าหลาย IP พร้อมกันแบบ **Bulk Paste / CSV**
   - มี **Auto-Scan Polling Scheduler** ฝังในตัว (ไม่ต้องตั้ง `cron` แยก) ปรับรอบสแกนได้ตั้งแต่ **15 / 30 / 60 / 120 / 240 / 1,440 นาที**
   - สั่ง **"สแกนทันที"** ราย IP ได้โดยไม่ล้างผลการสแกนของ IP อื่น
3. **Async TCP + Banner Grabbing Scanner & Guardrails**
   - สแกนแบบ Asynchronous พร้อมจำกัด Concurrency และ Timeout เพื่อไม่ให้กระทบเครื่องเป้าหมายหรืออุปกรณ์ Firewall/IPS
   - อ่าน Service Banner พื้นฐาน (SSH, HTTP, Redis `PING`, MariaDB/MySQL ฯลฯ) และมี **Scope Guard** ตรวจสอบ IP ก่อนสแกน
4. **Exposure Drift & Allowlist Management**
   - เปรียบเทียบผลสแกนแต่ละรอบเพื่อตรวจจับ **พอร์ตเปิดใหม่ (`PORT_OPENED`)** และ **พอร์ตที่ปิดแล้ว (`PORT_CLOSED`)**
   - รองรับ **Allowlist / Exceptions** พร้อมเหตุผล, ผู้อนุมัติ, และวันหมดอายุ
5. **Authentication, Offline 2FA (TOTP) และ RBAC (Admin / Viewer)**
   - หน้า Login ในแอปพร้อมรหัสผ่านแบบ `PBKDF2-SHA256` (260,000 iterations), Session Cookie (`HttpOnly`, `SameSite=Lax`), และ Brute-Force Rate Limiting
   - **2FA มาตรฐาน RFC 6238 (TOTP):** สร้าง **QR Code SVG แบบ Offline 100%** ภายในเซิร์ฟเวอร์ (ไม่ส่ง Secret ออกเน็ต) ใช้ร่วมกับ Google Authenticator, Microsoft Authenticator, Authy, Apple Passwords พร้อม Replay Protection
   - **Admin:** จัดการเป้าหมาย IP, สั่งสแกน, ตั้งเวลา Polling, จัดการ Risk Rules / Allowlist, และจัดการผู้ใช้งาน (สร้าง/สลับสิทธิ์/ระงับ/รีเซ็ตรหัส/รีเซ็ต 2FA/ลบ)
   - **Viewer:** ดู Dashboard, กรองข้อมูล, Export CSV, และเปลี่ยนรหัสผ่าน/ตั้งค่า 2FA ของตนเองเท่านั้น

---

## โครงสร้างโปรเจกต์ (Project Structure)

```text
cloud-port-scanner/
├── app/
│   ├── main.py                  # FastAPI REST API, Auth/RBAC, Auto-Scan Scheduler
│   ├── auth.py                  # PBKDF2 password hashing, Session tokens, RFC 6238 TOTP 2FA
│   ├── qrcode_svg.py            # Offline ISO/IEC 18004 QR Code SVG generator (Zero dependencies)
│   ├── scanner.py               # Async TCP connect + banner grabbing + Scope Guard
│   ├── risk_engine.py           # Risk scoring, remediation generator, drift diff engine
│   ├── storage.py               # SQLite persistence (scans, findings, targets, users, sessions)
│   ├── models.py                # Pydantic data schemas
│   └── collectors/
│       ├── base.py              # Base CloudCollector interface
│       ├── inet_cloud.py        # INET Cloud collector (CSV inventory & VCD/NSX-T API hook)
│       ├── hyperscalers.py      # AWS, GCP, Azure Read-Only collector adapters
│       └── demo_seed.py         # Multi-cloud sample dataset
├── config/
│   ├── risk_rules.json          # Default risky port policy rules
│   ├── allowlist.json           # Initial approved exceptions
│   └── inet_inventory_sample.csv# Sample INET Cloud CSV inventory format
├── static/
│   └── index.html               # Single-page Web Dashboard (Login, 2FA, RBAC, Targets, Drift)
├── deploy/
│   ├── setup_ubuntu24.sh        # All-in-One Ubuntu 24.04 installer/upgrader (systemd + Nginx HTTPS)
│   ├── cloudport-sentinel.service
│   └── nginx-sentinel.conf      # Example Nginx reverse proxy config with IP allowlist
├── tests/
│   └── test_scanner_and_api.py  # Automated unit & end-to-end API tests
├── Dockerfile
├── docker-compose.yml
└── requirements.txt
```

---

## การติดตั้งบน Ubuntu 24.04 LTS (แนะนำ — ไม่ต้องเปิด SSH)

> **คำแนะนำด้านความปลอดภัย:** ใช้ VM Console ของ Cloud Provider แทนการเปิดพอร์ต `22/tcp` และเปิดเฉพาะพอร์ต `443/tcp` (HTTPS) ให้เข้าได้เฉพาะ IP ออฟฟิศหรือ Corporate VPN

### 1. ตั้งค่า Firewall (UFW) และเวลาไทยบน VM
```bash
timedatectl set-timezone Asia/Bangkok
systemctl disable --now ssh

ufw default deny incoming
ufw default allow outgoing
# แนะนำให้จำกัดเฉพาะ IP ออฟฟิศ/VPN ของคุณ (เปลี่ยน 203.150.x.x เป็น IP จริง)
ufw allow from 203.150.x.x/32 to any port 443 proto tcp
# หรือถ้ายังไม่ระบุ IP ชั่วคราว: ufw allow 443/tcp
ufw --force enable
ufw status numbered
```

### 2. ดึงโค้ดและติดตั้งด้วยสคริปต์เดียวจบ
```bash
apt-get update && apt-get install -y git
git clone https://github.com/jirarojaa1/cloud-port-scanner.git
bash cloud-port-scanner/deploy/setup_ubuntu24.sh
```
สคริปต์จะติดตั้ง Python Virtual Environment, ตั้งค่า `systemd` service (`cloudport-sentinel`) รันบน `127.0.0.1:8000`, สร้าง Self-Signed SSL Certificate, และตั้งค่า Nginx Reverse Proxy บนพอร์ต `443` ให้โดยอัตโนมัติ

### 3. การอัปเดตเวอร์ชันใหม่ในอนาคต
```bash
cd /path/to/cloud-port-scanner && git pull
bash deploy/setup_ubuntu24.sh
```
*(สคริปต์จะคงฐานข้อมูลเดิมที่ `/opt/cloud-port-scanner/data/sentinel.db` ไว้ให้โดยไม่ทับข้อมูล)*

---

## การติดตั้งด้วย Docker Compose (ทางเลือก)

```bash
git clone https://github.com/jirarojaa1/cloud-port-scanner.git
cd cloud-port-scanner
docker compose up -d --build
```
Container จะผูกพอร์ตไว้ที่ `127.0.0.1:8000` เพื่อความปลอดภัย (วางหลัง Nginx/Caddy HTTPS ก่อนเปิดให้ทีมใช้งาน)

---

## การเข้าใช้งานครั้งแรกและตั้งค่าความปลอดภัย

1. เปิดเบราว์เซอร์ไปที่ `https://<VM_PUBLIC_IP>` *(กด Proceed สำหรับ Self-Signed SSL หรือผูกโดเมนพร้อม Let's Encrypt SSL)*
2. ล็อกอินด้วยบัญชีเริ่มต้น:
   - **Username:** `admin`
   - **Password:** `Admin@2026!` *(สามารถกำหนดผ่าน Environment Variable `SENTINEL_ADMIN_PASSWORD` ก่อนเริ่มรันครั้งแรกได้)*
3. **ทำทันทีหลังล็อกอินครั้งแรก** ที่แท็บ **ผู้ใช้งาน & 2FA**:
   - เปลี่ยนรหัสผ่านของ `admin`
   - กด **สร้าง QR Code เพื่อเปิดใช้งาน 2FA** แล้วสแกนด้วย Google / Microsoft Authenticator
   - เพิ่มบัญชีให้ทีมงานพร้อมกำหนดสิทธิ์ **Admin** หรือ **Viewer**
4. ไปที่แท็บ **จัดการ Public IP & Polling**:
   - เพิ่ม Public IP / CIDR จริงขององค์กร (INET Cloud, AWS, GCP, Azure)
   - ตั้งรอบ **Auto-Scan Polling** (แนะนำทุก `60 นาที`, โหมด `Live TCP + Banner Scan`)
5. **แจ้ง Static IP ของ VM ตัวนี้ให้ทีม SOC / Network ทราบ** เพื่อไม่ให้ระบบ IDS/IPS เข้าใจผิดว่าเป็นผู้โจมตีภายนอก

---

## REST API Endpoints หลัก

| หมวดหมู่ | Method & Path | สิทธิ์ที่ต้องใช้ | คำอธิบาย |
| :--- | :--- | :--- | :--- |
| Health | `GET /api/health` | Public | ตรวจสอบสถานะการทำงานของ API |
| Auth & 2FA | `POST /api/auth/login` | Public | เข้าสู่ระบบ (ส่งคืน `2fa_required` หากเปิด 2FA) |
| Auth & 2FA | `POST /api/auth/verify-2fa` | Public (`mfa_token`) | ยืนยันรหัส TOTP 6 หลักเพื่อรับ Session Cookie |
| Auth & 2FA | `POST /api/auth/logout` | Authenticated | ออกจากระบบและล้าง Session |
| Auth & 2FA | `POST /api/auth/change-password` | Authenticated | เปลี่ยนรหัสผ่านของตนเอง |
| Auth & 2FA | `POST /api/auth/2fa/setup` | Authenticated | สร้าง Secret + Offline SVG QR Code |
| Auth & 2FA | `POST /api/auth/2fa/enable` | Authenticated | ยืนยันรหัส 6 หลักเพื่อเปิดใช้ 2FA |
| Auth & 2FA | `POST /api/auth/2fa/disable` | Authenticated | ปิดใช้ 2FA (ต้องยืนยันรหัสผ่าน + รหัส 6 หลัก) |
| Users | `GET / POST /api/users` | **Admin** | ดูรายชื่อ / สร้างผู้ใช้งานใหม่ (`ADMIN` / `VIEWER`) |
| Users | `PATCH / DELETE /api/users/{id}` | **Admin** | เปลี่ยนสิทธิ์, ระงับ, รีเซ็ตรหัส/2FA, ลบผู้ใช้ |
| Dashboard | `GET /api/overview` | Viewer / Admin | ดึงข้อมูลภาพรวม, Findings, Targets, Drift, Scheduler |
| Targets | `GET /api/targets` | Viewer / Admin | ดูรายการ Public IP ที่ติดตาม |
| Targets | `POST /api/targets` | **Admin** | เพิ่ม Public IP เดี่ยว หรือช่วง CIDR (สูงสุด `/24`) |
| Targets | `POST /api/targets/bulk` | **Admin** | นำเข้าหลาย Public IP พร้อมกันแบบ CSV/บรรทัด |
| Targets | `DELETE /api/targets/{id}` | **Admin** | ลบเป้าหมาย Public IP |
| Scanner | `POST /api/scans/run` | **Admin** | สั่งสแกนทันที (`live_tcp` หรือ `demo`) |
| Scheduler | `GET / PUT /api/scheduler` | Viewer / **Admin** | ดู / ปรับรอบเวลา Auto-Scan Polling (นาที) |
| Findings | `PATCH /api/findings/{id}/status` | **Admin** | เปลี่ยนสถานะ (`OPEN`, `ALLOWLISTED`, `RESOLVED`) |
| Policy | `POST / DELETE /api/allowlist` | **Admin** | จัดการรายการ Allowlist / Exceptions |
| Policy | `POST /api/rules` | **Admin** | เพิ่ม/แก้ไขกติกาความเสี่ยงของพอร์ต |

---

## คำสั่งดูแลระบบบน Ubuntu VM (Operations Cheat Sheet)

```bash
# ดูสถานะ Service
systemctl status cloudport-sentinel

# ดู Log การทำงานและรอบ Auto-Scan แบบเรียลไทม์
journalctl -u cloudport-sentinel -f

# รีสตาร์ตระบบ
systemctl restart cloudport-sentinel

# รันชุดทดสอบอัตโนมัติ (Unit & API Tests)
cd /opt/cloud-port-scanner
.venv/bin/python -m unittest discover -s tests -v
```

---

## ข้อควรระวังการใช้งาน (Authorized Use Only)

- ใช้เครื่องมือนี้สแกนเฉพาะ **Public IP และระบบที่เป็นกรรมสิทธิ์หรือได้รับอนุญาตอย่างเป็นทางการจากองค์กรของคุณเท่านั้น**
- บน Public Cloud ควรอัปเดต/ลบ Public IP ที่ยกเลิกใช้งานแล้วออกจากรายการ `Targets` เสมอ เพื่อป้องกันไม่ให้สแกนพลาดไปยัง IP ที่ถูกหมุนเวียนไปให้ลูกค้ารายอื่น
- ควรจำกัดการเข้าถึงหน้า Dashboard ด้วย Firewall / VPN และบังคับเปิดใช้งาน **2FA** สำหรับทุกบัญชีที่มีสิทธิ์เข้าถึง
