# CloudPort Sentinel v2 — คู่มือสถาปัตยกรรม การติดตั้ง และการใช้งาน

> **Repository:** https://github.com/jirarojaa1/cloud-port-scanner  
> **Target OS:** Ubuntu 24.04 LTS  
> **Supported Clouds:** INET Cloud (VCD/NSX-T & CSV Inventory), AWS, GCP, Azure, Custom Public IP / CIDR

---

## 1. ภาพรวมระบบ (Overview)

**CloudPort Sentinel** คือเครื่องมือสำหรับตรวจสอบพอร์ตและบริการที่มีความเสี่ยงบน **Public Cloud** เพื่อตอบโจทย์ทีม SecOps / DevSecOps ในการ:
- ค้นหาว่า **มี Public IP ใดเปิดพอร์ตที่มีความเสี่ยง** (เช่น Redis `6379`, MongoDB `27017`, MySQL `3306`, PostgreSQL `5432`, RDP `3389`, Docker API `2375`, Elasticsearch `9200`, SMB `445`, SSH `22`)
- ระบุ **ผู้รับผิดชอบ (Owner / Team)** และ **กฎ Firewall / Edge Gateway / Security Group** ที่เปิดพอร์ตนั้น
- ตรวจจับการเปลี่ยนแปลงอัตโนมัติ (**Exposure Drift**: พอร์ตเปิดใหม่ / ปิดแล้ว) ตามรอบเวลาที่กำหนด (**Auto-Scan Polling**)
- บริหารจัดการสิทธิ์การเข้าถึงด้วย **หน้า Login + 2FA (TOTP Authenticator) + RBAC (Admin / Viewer)**

---

## 2. สถาปัตยกรรมระบบ (Architecture)

```mermaid
flowchart LR
    U["User Browser (HTTPS :443)"] --> N["Nginx Reverse Proxy (TLS)"]
    N --> API["FastAPI Backend (127.0.0.1:8000)"]
    API --> AUTH["Auth + PBKDF2 + TOTP 2FA + RBAC"]
    API --> DB[("SQLite (data/sentinel.db)")]
    API --> SCHED["Auto-Scan Polling Loop"]
    SCHED --> SCAN["Async TCP + Banner Scanner"]
    API --> SCAN
    COL["Cloud Collectors\n(INET Cloud / AWS / GCP / Azure)"] --> API
    SCAN --> RISK["Risk Policy & Drift Engine"]
    RISK --> DB
```

---

## 3. สเปกและการเตรียม VM (Ubuntu 24.04 LTS)

| หัวข้อ | คำแนะนำ |
| :--- | :--- |
| **OS** | Ubuntu 24.04 LTS (64-bit) |
| **Spec ขั้นต่ำ** | 2 vCPU, 2–4 GB RAM, Disk 20 GB |
| **Inbound Firewall** | เปิดเฉพาะ `443/tcp` (จำกัด Source IP เฉพาะ Office / Corporate VPN) — **ไม่จำเป็นต้องเปิด SSH (`22/tcp`)** หากใช้ VM Console |
| **Outbound Firewall** | อนุญาต Outbound TCP ไปยังช่วง Public IP ที่ต้องการสแกน และ `443/tcp` (สำหรับ `apt`/`git`) |
| **SOC Allowlist** | แจ้ง Static Public IP ของ VM ตัวนี้ให้ทีม SOC / Firewall ทราบว่าเป็นเครื่อง Audit Scanner |

---

## 4. ขั้นตอนการติดตั้งแบบครบวงจร (ผ่าน VM Console — ไม่เปิด SSH)

### ขั้นที่ 1: ปิด SSH, ตั้งเวลาไทย, และเปิด Firewall (UFW)
```bash
timedatectl set-timezone Asia/Bangkok
systemctl disable --now ssh

ufw default deny incoming
ufw default allow outgoing
# จำกัดการเข้าหน้า Dashboard เฉพาะ IP ออฟฟิศ/VPN ของคุณ
ufw allow from <OFFICE_OR_VPN_IP>/32 to any port 443 proto tcp
# (หรือเปิดชั่วคราวก่อน: ufw allow 443/tcp)
ufw --force enable
ufw status numbered
```

### ขั้นที่ 2: ดึงโค้ดจาก GitHub และติดตั้งอัตโนมัติ
```bash
apt-get update && apt-get install -y git
git clone https://github.com/jirarojaa1/cloud-port-scanner.git
bash cloud-port-scanner/deploy/setup_ubuntu24.sh
```
สคริปต์ `setup_ubuntu24.sh` จะดำเนินการให้อัตโนมัติครบทั้ง 6 ขั้นตอน:
1. ติดตั้ง `python3-venv`, `python3-pip`, `nginx`, `openssl`, `curl`
2. ตั้ง Timezone เป็น `Asia/Bangkok`
3. คัดลอกแอปไปที่ `/opt/cloud-port-scanner` (พร้อมสงวนฐานข้อมูลเดิมใน `data/sentinel.db`)
4. สร้าง Virtual Environment (`.venv`) และลงแพ็กเกจจาก `requirements.txt`
5. สร้างและเปิด Service `cloudport-sentinel` (`systemd`) ผูกไว้ที่ `127.0.0.1:8000`
6. สร้าง Self-Signed SSL Certificate และตั้งค่า Nginx Reverse Proxy พอร์ต `443`

### ขั้นที่ 3: การอัปเดตเวอร์ชันใหม่ภายหลัง
```bash
cd /home/user01/cloud-port-scanner && git pull
bash deploy/setup_ubuntu24.sh
```

---

## 5. การเข้าใช้งานครั้งแรกและตั้งค่า 2FA / ผู้ใช้งาน

1. เปิดเบราว์เซอร์ไปที่ `https://<VM_PUBLIC_IP>`
2. ล็อกอินด้วยบัญชี Admin เริ่มต้น:
   - **Username:** `admin`
   - **Password:** `Admin@2026!`
3. เข้าแท็บ **ผู้ใช้งาน & 2FA** แล้วดำเนินการทันที:
   - **เปลี่ยนรหัสผ่านของ `admin`** (ขั้นต่ำ 8 ตัวอักษร)
   - **เปิดใช้งาน 2FA:** กด **"สร้าง QR Code เพื่อเปิดใช้งาน 2FA"** → สแกนด้วย **Google Authenticator / Microsoft Authenticator / Authy / Apple Passwords** → กรอกรหัส 6 หลักเพื่อยืนยัน *(QR Code ถูกสร้างแบบ Offline 100% บนเซิร์ฟเวอร์ Secret ไม่ถูกส่งออกภายนอก)*
   - **เพิ่มผู้ใช้งานให้ทีมงาน:** เลือกสิทธิ์ได้ 2 ระดับ:
     - **`ADMIN`**: สั่งสแกน, เพิ่ม/ลบ Public IP, ตั้งเวลา Polling, จัดการ Risk Rules / Allowlist, และจัดการผู้ใช้งานทั้งหมด (สร้าง/เปลี่ยนสิทธิ์/ระงับ/รีเซ็ตรหัส/รีเซ็ต 2FA/ลบ)
     - **`VIEWER`**: ดู Dashboard, กรองข้อมูล, Export CSV, และเปลี่ยนรหัสผ่าน/ตั้งค่า 2FA ของตนเองได้เท่านั้น

---

## 6. การใช้งานฟีเจอร์สแกนและ Auto-Scan Polling

1. ไปที่แท็บ **จัดการ Public IP & Polling**:
   - **เพิ่ม IP เดี่ยว หรือ ช่วง CIDR:** เช่น `203.154.82.55` หรือ `203.154.82.40/29` (จำกัดสูงสุด `/24` ต่อครั้ง) พร้อมระบุ Cloud (`INET Cloud`, `AWS`, `GCP`, `Azure`, `Custom`), ชื่อเครื่อง, VDC/Account, Owner และ Edge Gateway
   - **Bulk Paste / CSV:** วางหลายรายการพร้อมกันในรูปแบบ `IP,ResourceName,Owner,Provider`
   - **ตั้งรอบ Auto-Scan Polling:** เลือกความถี่ได้ตั้งแต่ `15 / 30 / 60 / 120 / 240 / 1,440 นาที` (แนะนำ `60 นาที` โหมด `Live TCP + Banner Scan`)
   - **สแกนราย IP:** กด **"สแกนทันที"** ที่แถวของ IP นั้นเพื่อตรวจพอร์ตสดทันทีโดยไม่กระทบผลของ IP อื่น
2. ไปที่แท็บ **พอร์ตที่เปิดเสี่ยง**:
   - คลิก **"ดูรายละเอียด"** เพื่อดู Owner, กฎ Firewall/Edge Gateway, Banner และคำสั่ง Remediation CLI
   - Admin สามารถกด **Resolved** หรือเพิ่มเข้า **Allowlist ชั่วคราว** (ระบุเหตุผลและวันหมดอายุ) ได้

---

## 7. สรุป REST API Endpoints

| หมวดหมู่ | Method & Path | สิทธิ์ | หน้าที่ |
| :--- | :--- | :--- | :--- |
| Health | `GET /api/health` | Public | ตรวจสอบสถานะระบบ |
| Auth | `POST /api/auth/login` | Public | ล็อกอินด้วย Username/Password |
| Auth | `POST /api/auth/verify-2fa` | Public (`mfa_token`) | ยืนยันรหัส TOTP 6 หลัก |
| Auth | `POST /api/auth/logout` | Authenticated | ออกจากระบบ |
| Auth | `GET /api/auth/me` | Authenticated | ข้อมูลผู้ใช้ปัจจุบัน |
| Auth | `POST /api/auth/change-password` | Authenticated | เปลี่ยนรหัสผ่านตนเอง |
| 2FA | `POST /api/auth/2fa/setup` | Authenticated | สร้าง Secret + Offline QR Code SVG |
| 2FA | `POST /api/auth/2fa/enable` | Authenticated | ยืนยันเปิดใช้งาน 2FA |
| 2FA | `POST /api/auth/2fa/disable` | Authenticated | ปิดใช้งาน 2FA |
| Users | `GET / POST /api/users` | **Admin** | ดูรายชื่อ / สร้างผู้ใช้งาน |
| Users | `PATCH / DELETE /api/users/{id}` | **Admin** | แก้สิทธิ์/ระงับ/รีเซ็ตรหัส/รีเซ็ต 2FA/ลบผู้ใช้ |
| Overview | `GET /api/overview` | Viewer / Admin | ดึงข้อมูล Dashboard ทั้งหมด |
| Targets | `GET / POST / DELETE /api/targets` | Viewer / **Admin** | จัดการรายการ Public IP / CIDR |
| Targets | `POST /api/targets/bulk` | **Admin** | นำเข้าหลาย IP พร้อมกัน |
| Scans | `POST /api/scans/run` | **Admin** | สั่งสแกน (`live_tcp` หรือ `demo`) |
| Scheduler | `GET / PUT /api/scheduler` | Viewer / **Admin** | ดู / ตั้งค่ารอบ Auto-Scan Polling |
| Findings | `PATCH /api/findings/{id}/status` | **Admin** | เปลี่ยนสถานะ (`OPEN` / `ALLOWLISTED` / `RESOLVED`) |
| Policy | `POST / DELETE /api/allowlist` | **Admin** | จัดการ Allowlist |
| Policy | `POST /api/rules` | **Admin** | เพิ่ม/แก้ Risk Rules |

---

## 8. คำสั่งดูแลระบบ (Troubleshooting & Operations)

```bash
# ตรวจสอบสถานะ Service และ Nginx
systemctl status cloudport-sentinel
systemctl status nginx

# ดู Log การทำงานแบบเรียลไทม์
journalctl -u cloudport-sentinel -f

# ทดสอบ API ภายในเครื่อง
curl -s http://127.0.0.1:8000/api/health

# รีสตาร์ตระบบหลังแก้ไข config
systemctl restart cloudport-sentinel

# รันชุดทดสอบอัตโนมัติ (6 Test Suites)
cd /opt/cloud-port-scanner
.venv/bin/python -m unittest discover -s tests -v
```

### การลบกฎ UFW (ลบจากเลขมากไปหาน้อยเสมอ)
```bash
ufw status numbered
ufw --force delete <หมายเลขมากสุดก่อน>
```

---

## 9. ข้อควรระวังด้านความปลอดภัย (Security Best Practices)

1. **Authorized Scope Only:** สแกนเฉพาะ Public IP ที่เป็นขององค์กรหรือได้รับอนุญาตเป็นลายลักษณ์อักษรเท่านั้น
2. **Ephemeral Cloud IPs:** หากลบ VM บน Public Cloud แล้ว ให้ลบ Public IP นั้นออกจากแท็บ `Targets` ทันที เพื่อไม่ให้สแกนพลาดไปยัง IP ที่ Cloud หมุนเวียนให้ลูกค้ารายอื่น
3. **Hardening Dashboard:** เปลี่ยนรหัส `admin` ทันที, บังคับใช้ **2FA** ทุกบัญชี, และจำกัดการเข้าถึงพอร์ต `443` เฉพาะ IP ออฟฟิศ/VPN
4. **No Real Data in Public Git:** อย่า commit ไฟล์ `data/sentinel.db` หรือไฟล์รายการ IP จริงขององค์กรขึ้น Public Repository
