"""
Engineering Faculty Biometric Attendance & 70% Exam Eligibility System
Production Backend API (Python FastAPI + PostgreSQL / SQLite fallback)
Supports 300L, 400L, and 500L Departmental Core Courses across all 13 Engineering Departments,
First & Second Semester filtering, Course Deletion, HOD Profile Customization, and JWT Role Security.
"""
import os
import json
import math
import time
import hashlib
import logging
import secrets
import tempfile
from collections import defaultdict, deque
from pathlib import Path
from datetime import datetime, timezone, timedelta
from typing import List, Optional, Dict, Any

import jwt
from fastapi import FastAPI, APIRouter, HTTPException, Depends, Query, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import (
    create_engine, Column, Integer, String, Float, Boolean,
    DateTime, ForeignKey, Text, UniqueConstraint, text, func
)
from sqlalchemy.orm import declarative_base, sessionmaker, Session
from sqlalchemy.exc import IntegrityError
from sqlalchemy.pool import NullPool
from dotenv import load_dotenv

load_dotenv()

JWT_SECRET = os.getenv("JWT_SECRET", "eng-biometric-attendance-prod-secret-2026")
JWT_ALGORITHM = "HS256"

# Database Setup: Uses Supabase PostgreSQL in production if DATABASE_URL is reachable,
# with automatic resilient fallback to serverless SQLite (/tmp/eng_attendance_v2.db)
RAW_DB_URL = os.getenv("DATABASE_URL", "").strip()
if RAW_DB_URL.startswith("postgres://"):
    RAW_DB_URL = RAW_DB_URL.replace("postgres://", "postgresql://", 1)

ACTIVE_DB_LABEL = "SQLite (Serverless/Local)"
IS_VERCEL = os.getenv("VERCEL") == "1"
engine = None

if RAW_DB_URL:
    preferred_url = (
        RAW_DB_URL.replace("pooler.supabase.com:5432", "pooler.supabase.com:6543")
        if "pooler.supabase.com:5432" in RAW_DB_URL
        else RAW_DB_URL
    )
    if IS_VERCEL:
        # On Vercel production, stay bound to Supabase PostgreSQL (Transaction Mode + NullPool)
        # so a brief cold-start blip never traps a worker on an empty ephemeral /tmp SQLite file.
        engine = create_engine(
            preferred_url,
            poolclass=NullPool,
            connect_args={"connect_timeout": 10},
        )
        DATABASE_URL = preferred_url
        ACTIVE_DB_LABEL = "PostgreSQL (Supabase Production)"
    else:
        candidate_urls = [preferred_url] if preferred_url == RAW_DB_URL else [preferred_url, RAW_DB_URL]
        for cand_url in candidate_urls:
            try:
                test_engine = create_engine(
                    cand_url,
                    poolclass=NullPool,
                    connect_args={"connect_timeout": 6},
                )
                with test_engine.connect() as conn:
                    pass
                engine = test_engine
                DATABASE_URL = cand_url
                ACTIVE_DB_LABEL = "PostgreSQL (Supabase Production)"
                break
            except Exception as db_err:
                print(f"Supabase direct connection notice ({db_err}); trying next or fallback.")

if engine is None:
    db_path = str(Path(tempfile.gettempdir()) / "eng_attendance_v2.db") if os.name != "nt" else "./eng_attendance_v2.db"
    DATABASE_URL = f"sqlite:///{db_path}"
    engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()


# =====================================================================
# DATABASE MODELS
# =====================================================================

class Department(Base):
    __tablename__ = "departments"
    id = Column(Integer, primary_key=True, index=True)
    code = Column(String(20), unique=True, index=True, nullable=False)  # PEE, CHE, CVE, CPE, EEE, MEE, PRE, STE, AGE, MME, MCE, INE, MRE
    name = Column(String(120), unique=True, nullable=False)
    hod_name = Column(String(120), nullable=False)
    hod_email = Column(String(120), nullable=True)
    hod_pin_hash = Column(String(128), nullable=False)
    min_attendance_pct = Column(Float, default=70.0)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class Course(Base):
    __tablename__ = "courses"
    id = Column(Integer, primary_key=True, index=True)
    department_id = Column(Integer, ForeignKey("departments.id"), nullable=False, index=True)
    course_code = Column(String(20), index=True, nullable=False)        # e.g., PEE 401
    course_title = Column(String(200), nullable=False)
    level = Column(Integer, nullable=False, index=True)                 # 300, 400, or 500
    semester = Column(Integer, default=1, nullable=False, index=True)   # 1 = First Semester, 2 = Second Semester
    credit_units = Column(Integer, default=3)
    lecturer_name = Column(String(120), nullable=False)
    lecturer_staff_id = Column(String(50), nullable=False)
    lecturer_pin_hash = Column(String(128), nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class CourseRep(Base):
    __tablename__ = "course_reps"
    id = Column(Integer, primary_key=True, index=True)
    department_id = Column(Integer, ForeignKey("departments.id"), nullable=False, index=True)
    level = Column(Integer, nullable=False, index=True)                 # 300, 400, or 500
    full_name = Column(String(120), nullable=False)
    matric_no = Column(String(64), unique=True, nullable=False)
    pin_hash = Column(String(128), nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class Student(Base):
    __tablename__ = "students"
    id = Column(Integer, primary_key=True, index=True)
    department_id = Column(Integer, ForeignKey("departments.id"), nullable=False, index=True)
    level = Column(Integer, nullable=False, index=True)                 # 300, 400, or 500
    matric_no = Column(String(64), unique=True, index=True, nullable=False)  # Flexible: ENG/123/4567, UB6474386, B1222329, PG2307676
    full_name = Column(String(120), nullable=False)
    email = Column(String(150), nullable=False)                         # Institutional email for HOD warning alerts
    face_descriptor_json = Column(Text, nullable=True)
    face_photo_b64 = Column(Text, nullable=True)                        # Enrolled face reference thumbnail (base64 JPEG)
    webauthn_credential_id = Column(String(255), nullable=True)
    biometric_enrolled_at = Column(DateTime, nullable=True)
    enrolled_by_rep = Column(String(120), nullable=True)
    consent_accepted = Column(Boolean, default=False)
    consent_accepted_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class LectureSession(Base):
    __tablename__ = "lecture_sessions"
    id = Column(Integer, primary_key=True, index=True)
    session_uid = Column(String(64), unique=True, index=True, nullable=False)
    course_id = Column(Integer, ForeignKey("courses.id"), nullable=False, index=True)
    department_id = Column(Integer, ForeignKey("departments.id"), nullable=False, index=True)
    level = Column(Integer, nullable=False, index=True)
    semester = Column(Integer, default=1, nullable=False, index=True)   # 1 = First Semester, 2 = Second Semester
    topic = Column(String(200), nullable=False)
    week_number = Column(Integer, default=1)
    started_by = Column(String(120), nullable=False)
    status = Column(String(20), default="ACTIVE")                       # ACTIVE, CLOSED (Immutable once CLOSED)
    latitude = Column(Float, nullable=True)
    longitude = Column(Float, nullable=True)
    geofence_radius_m = Column(Float, default=150.0)
    session_secret = Column(String(64), nullable=False)                 # 4-digit Classroom Attendance PIN
    pin_generation_count = Column(Integer, default=1)                   # Max 5 generations (2 mins each = 10 mins total)
    pin_expires_at = Column(DateTime, nullable=True)                    # Current 2-minute PIN expiry
    session_hard_expires_at = Column(DateTime, nullable=True)           # Absolute 10-minute attendance window
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    closed_at = Column(DateTime, nullable=True)


class AttendanceRecord(Base):
    __tablename__ = "attendance_records"
    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(Integer, ForeignKey("lecture_sessions.id"), nullable=False, index=True)
    course_id = Column(Integer, ForeignKey("courses.id"), nullable=False, index=True)
    student_id = Column(Integer, ForeignKey("students.id"), nullable=False, index=True)
    matric_no = Column(String(64), nullable=False, index=True)
    verification_method = Column(String(50), nullable=False)            # FACE_BIOMETRIC_KIOSK, DEVICE_FINGERPRINT_PASSKEY
    confidence_score = Column(Float, default=0.98)
    captured_offline = Column(Boolean, default=False)
    client_timestamp = Column(String(64), nullable=True)
    synced_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))

    __table_args__ = (
        UniqueConstraint("session_id", "student_id", name="uq_session_student_attendance"),
    )


class StudentCgpaRecord(Base):
    __tablename__ = "student_cgpa_records"
    id = Column(Integer, primary_key=True, index=True)
    student_id = Column(Integer, ForeignKey("students.id"), unique=True, nullable=False, index=True)
    matric_no = Column(String(64), unique=True, nullable=False, index=True)
    payload_json = Column(Text, nullable=False, default='{"grades":{},"units":{},"custom":[],"prevGpa":"","prevUnits":""}')
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))


# =====================================================================
# HELPERS, MIGRATIONS & SEED DATA FOR ALL 13 ENGINEERING DEPARTMENTS
# =====================================================================

ALL_13_ENGINEERING_DEPARTMENTS = [
    ("PEE", "Petroleum Engineering", "Prof. E. O. Adewale"),
    ("CHE", "Chemical Engineering", "Prof. S. U. Eze"),
    ("CVE", "Civil Engineering", "Prof. T. K. Danjuma"),
    ("CPE", "Computer Engineering", "Dr. A. M. Nsofor"),
    ("EEE", "Electrical/Electronic Engineering", "Prof. I. A. Bello"),
    ("MEE", "Mechanical Engineering", "Prof. C. N. Okafor"),
    ("PRE", "Production Engineering", "Prof. O. A. Ibhadode"),
    ("STE", "Structural Engineering", "Prof. K. O. Olusola"),
    ("AGE", "Agricultural Engineering", "Prof. A. O. Olatunji"),
    ("MME", "Metallurgical and Materials Engineering", "Prof. M. N. Nebo"),
    ("MCE", "Mechatronics Engineering", "Prof. S. A. Lawal"),
    ("INE", "Industrial Engineering", "Prof. B. O. Akinnuli"),
    ("MRE", "Marine Engineering", "Prof. D. T. Tamuno"),
]


def hash_pin(pin: str) -> str:
    return hashlib.sha256(f"eng_salt_2026:{pin.strip()}".encode()).hexdigest()


def create_access_token(data: Dict[str, Any]) -> str:
    payload = data.copy()
    payload["exp"] = datetime.now(timezone.utc) + timedelta(hours=18)
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def verify_access_token(authorization: Optional[str] = Header(None)) -> Dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Sign in first to access this section."
        )
    token = authorization.split(" ", 1)[1].strip()
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except Exception:
        raise HTTPException(
            status_code=401,
            detail="Your session expired. Sign in again."
        )


def verify_optional_access_token(authorization: Optional[str] = Header(None)) -> Optional[Dict[str, Any]]:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.split(" ", 1)[1].strip()
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except Exception:
        return None


def mask_email(email: Optional[str]) -> str:
    if not email or "@" not in email:
        return "-"
    local, domain = email.split("@", 1)
    prefix = local[:2] if len(local) > 2 else (local[:1] if local else "*")
    return f"{prefix}***@{domain}"


_RATE_LIMIT_BUCKETS: Dict[str, deque] = defaultdict(deque)


def enforce_rate_limit(bucket_key: str, max_requests: int, window_seconds: int = 60) -> None:
    now_ts = time.monotonic()
    q = _RATE_LIMIT_BUCKETS[bucket_key]
    while q and (now_ts - q[0]) > window_seconds:
        q.popleft()
    if len(q) >= max_requests:
        raise HTTPException(
            status_code=429,
            detail="Too many attempts in a short time. Wait a minute and try again."
        )
    q.append(now_ts)


def compute_cosine_similarity(vec_a: List[float], vec_b: List[float]) -> float:
    if not vec_a or not vec_b or len(vec_a) != len(vec_b):
        return 0.0
    dot = sum(a * b for a, b in zip(vec_a, vec_b))
    norm_a = math.sqrt(sum(a * a for a in vec_a))
    norm_b = math.sqrt(sum(b * b for b in vec_b))
    if norm_a == 0 or norm_b == 0:
        return 0.0
    return dot / (norm_a * norm_b)


def compute_euclidean_distance(vec_a: List[float], vec_b: List[float]) -> float:
    """Computes L2 Euclidean distance between two 128D dlib/ResNet-34 facial embeddings."""
    if not vec_a or not vec_b or len(vec_a) != len(vec_b):
        return 999.0
    return math.sqrt(sum((a - b) ** 2 for a, b in zip(vec_a, vec_b)))


def generate_4digit_classroom_pin() -> str:
    """Generates a cryptographically random 4-digit Classroom Attendance PIN (1000-9999)."""
    return f"{secrets.randbelow(9000) + 1000:04d}"


def compute_haversine_meters(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Computes physical great-circle distance in meters between two GPS coordinates (Lecturer vs Student)."""
    r = 6371000.0  # Earth mean radius in meters
    phi1 = math.radians(lat1)
    phi2 = math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlambda = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2.0) ** 2 + math.cos(phi1) * math.cos(phi2) * (math.sin(dlambda / 2.0) ** 2)
    return 2.0 * r * math.atan2(math.sqrt(a), math.sqrt(max(0.0, 1.0 - a)))


def ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def sync_session_lifecycle(sess: LectureSession, db: Session) -> Dict[str, Any]:
    """
    Enforces Layer 1 & Layer 3 rules:
    - Each 4-digit PIN expires after 2 minutes (120 seconds).
    - Up to 5 generations maximum (5 x 2 mins = 10 minutes total attendance window).
    - Once the 10-minute total attendance window elapses (or 5th PIN expires), the session
      automatically transitions to CLOSED and is permanently locked.
    """
    now = datetime.now(timezone.utc)
    created = ensure_utc(sess.created_at) or now
    hard_exp = ensure_utc(sess.session_hard_expires_at) or (created + timedelta(minutes=10))
    pin_exp = ensure_utc(sess.pin_expires_at) or (created + timedelta(minutes=2))
    gen_count = sess.pin_generation_count or 1

    changed = False
    if sess.session_hard_expires_at is None:
        sess.session_hard_expires_at = hard_exp
        changed = True
    if sess.pin_expires_at is None:
        sess.pin_expires_at = pin_exp
        changed = True

    if sess.status == "ACTIVE":
        # Check if absolute 10-minute attendance window has elapsed, or if 5th PIN generation has expired
        if now >= hard_exp or (now >= pin_exp and gen_count >= 5):
            sess.status = "CLOSED"
            sess.closed_at = now
            changed = True

    if changed:
        db.commit()
        db.refresh(sess)

    pin_rem_sec = max(0, int((pin_exp - now).total_seconds())) if sess.status == "ACTIVE" else 0
    total_rem_sec = max(0, int((hard_exp - now).total_seconds())) if sess.status == "ACTIVE" else 0
    pin_is_expired = (sess.status == "ACTIVE") and (pin_rem_sec <= 0)

    return {
        "pin_generation_count": gen_count,
        "max_pin_generations": 5,
        "generations_remaining": max(0, 5 - gen_count) if sess.status == "ACTIVE" else 0,
        "pin_remaining_seconds": pin_rem_sec,
        "total_remaining_seconds": total_rem_sec,
        "pin_is_expired": pin_is_expired,
        "pin_expires_at": pin_exp.isoformat(),
        "session_hard_expires_at": hard_exp.isoformat(),
    }


def generate_deterministic_signature(seed_text: str, dims: int = 32) -> List[float]:
    vals = []
    for i in range(dims):
        h = hashlib.sha256(f"{seed_text}:{i}".encode()).digest()
        val = (int.from_bytes(h[:4], "big") / 0xFFFFFFFF) * 2.0 - 1.0
        vals.append(round(val, 5))
    norm = math.sqrt(sum(v * v for v in vals)) or 1.0
    return [round(v / norm, 5) for v in vals]


def normalize_course_code(code: str) -> str:
    """Formats course codes consistently (e.g. 'pee571' or 'PEE  571' -> 'PEE 571')."""
    import re
    raw = re.sub(r"\s+", "", code.strip().upper())
    m = re.match(r"^([A-Z]{2,4})(\d{3}[A-Z]?)$", raw)
    if m:
        return f"{m.group(1)} {m.group(2)}"
    return re.sub(r"\s+", " ", code.strip().upper())


def parse_assigned_lecturers(lecturer_field: str) -> List[str]:
    """
    Splits a course's lecturer_name field into individual assigned co-lecturers.
    Supports formats like: 'Prof. Oyeneyin & Engr. Omoregbe', 'Prof. Oyeneyin, Engr. Omoregbe',
    'Prof. Oyeneyin / Engr. Omoregbe', or 'Prof. Oyeneyin and Engr. Omoregbe'.
    """
    import re
    if not lecturer_field:
        return ["Course Lecturer"]
    parts = re.split(r"\s*(?:,|&|/|;|\band\b)\s*", lecturer_field.strip(), flags=re.IGNORECASE)
    cleaned = [p.strip() for p in parts if p and p.strip()]
    return cleaned if cleaned else [lecturer_field.strip()]


def deduplicate_courses_in_db(db: Session):
    """Merges any duplicate courses (like multiple PEE 571 entries) and keeps only 1 clean record."""
    all_courses = db.query(Course).order_by(Course.id.asc()).all()
    seen = {}
    removed_any = False
    for c in all_courses:
        norm_code = normalize_course_code(c.course_code)
        if c.course_code != norm_code:
            c.course_code = norm_code
            removed_any = True
        key = (c.department_id, norm_code)
        if key in seen:
            primary = seen[key]
            # Reassign any lecture sessions or attendance records to the primary course before deleting duplicate
            db.query(LectureSession).filter(LectureSession.course_id == c.id).update({"course_id": primary.id})
            db.query(AttendanceRecord).filter(AttendanceRecord.course_id == c.id).update({"course_id": primary.id})
            db.delete(c)
            removed_any = True
        else:
            seen[key] = c
    if removed_any:
        db.commit()


def run_schema_migrations():
    """Safely adds new columns to existing Supabase PostgreSQL & SQLite tables."""
    with engine.begin() as conn:
        migrations = [
            "ALTER TABLE courses ADD COLUMN IF NOT EXISTS semester INTEGER DEFAULT 1 NOT NULL",
            "ALTER TABLE lecture_sessions ADD COLUMN IF NOT EXISTS semester INTEGER DEFAULT 1 NOT NULL",
            "ALTER TABLE students ADD COLUMN IF NOT EXISTS face_photo_b64 TEXT",
            "ALTER TABLE lecture_sessions ADD COLUMN IF NOT EXISTS geofence_radius_m FLOAT DEFAULT 150.0",
            "ALTER TABLE lecture_sessions ADD COLUMN IF NOT EXISTS pin_generation_count INTEGER DEFAULT 1",
            "ALTER TABLE lecture_sessions ADD COLUMN IF NOT EXISTS pin_expires_at TIMESTAMP",
            "ALTER TABLE lecture_sessions ADD COLUMN IF NOT EXISTS session_hard_expires_at TIMESTAMP",
            "ALTER TABLE students ADD COLUMN IF NOT EXISTS consent_accepted BOOLEAN DEFAULT FALSE",
            "ALTER TABLE students ADD COLUMN IF NOT EXISTS consent_accepted_at TIMESTAMP",
            "CREATE INDEX IF NOT EXISTS idx_students_dept_level ON students (department_id, level)",
            "CREATE INDEX IF NOT EXISTS idx_courses_dept_lvl_sem ON courses (department_id, level, semester)",
            "CREATE INDEX IF NOT EXISTS idx_sessions_course_status ON lecture_sessions (course_id, status)",
            "CREATE INDEX IF NOT EXISTS idx_attendance_course_student ON attendance_records (course_id, student_id)",
            "CREATE INDEX IF NOT EXISTS idx_attendance_session ON attendance_records (session_id)",
        ]
        for sql in migrations:
            try:
                conn.execute(text(sql))
            except Exception:
                try:
                    conn.execute(text(sql.replace(" IF NOT EXISTS", "")))
                except Exception as mig_err:
                    err_text = str(mig_err).lower()
                    if "duplicate column" in err_text or "already exists" in err_text:
                        logging.getLogger("eng_attendance").debug("Migration already applied: %s", sql)
                    else:
                        logging.getLogger("eng_attendance").warning("Migration skipped (%s): %s", sql, mig_err)


def init_and_seed_db():
    Base.metadata.create_all(bind=engine)
    run_schema_migrations()
    db = SessionLocal()
    try:
        # Remove PEE310 / PEE 310 as explicitly requested by the user
        pee310_courses = db.query(Course).filter(
            Course.course_code.in_(["PEE310", "PEE 310", "PET310", "PET 310"])
        ).all()
        for c_del in pee310_courses:
            db.query(AttendanceRecord).filter(AttendanceRecord.course_id == c_del.id).delete()
            db.query(LectureSession).filter(LectureSession.course_id == c_del.id).delete()
            db.delete(c_del)
        if pee310_courses:
            db.commit()

        # Deduplicate any duplicate courses (such as multiple PEE 571 entries)
        deduplicate_courses_in_db(db)

        # Migrate legacy PET code to PEE if present, and ensure all 13 departments exist
        legacy_pet = db.query(Department).filter(Department.code == "PET").first()
        if legacy_pet:
            legacy_pet.code = "PEE"
            legacy_pet.name = "Petroleum Engineering"
            db.commit()

        # Ensure all 13 Engineering department shells exist
        for code, name, hod in ALL_13_ENGINEERING_DEPARTMENTS:
            existing = db.query(Department).filter(Department.code == code).first()
            if not existing:
                db.add(Department(
                    code=code,
                    name=name,
                    hod_name=hod,
                    hod_email=f"hod.{code.lower()}@eng.edu.ng",
                    hod_pin_hash=hash_pin("1234"),
                    min_attendance_pct=70.0,
                ))
                db.flush()

        # Also ensure any legacy courses with PET prefix are updated to PEE
        pet_courses = db.query(Course).filter(Course.course_code.like("PET %")).all()
        for pc in pet_courses:
            pc.course_code = pc.course_code.replace("PET ", "PEE ", 1)

        # Production cleanup: remove legacy seeded demo sessions, demo students, and unedited demo courses
        demo_session_uids = [
            "SESS-PEE401-W1",
            "SESS-PEE401-W2",
            "SESS-PEE401-W3",
            "SESS-PEE401-W4",
            "SESS-PEE401-W5",
        ]
        demo_sessions = db.query(LectureSession).filter(LectureSession.session_uid.in_(demo_session_uids)).all()
        if demo_sessions:
            demo_sids = [s.id for s in demo_sessions]
            db.query(AttendanceRecord).filter(AttendanceRecord.session_id.in_(demo_sids)).delete(synchronize_session=False)
            db.query(LectureSession).filter(LectureSession.id.in_(demo_sids)).delete(synchronize_session=False)

        demo_student_matrics = [
            "ENG/220/4001", "ENG/123/4567", "UB6474386", "B1222329",
            "PG2307676", "ENG/220/4006", "UB6474390", "B1222388",
            "ENG/220/4009", "UB6474412", "B1222405", "PG2307701",
            "ENG/230/1001", "UB6501122", "B1230455", "UB6474301",
            "ENG/210/5002", "PG2108844",
        ]
        demo_students = db.query(Student).filter(Student.matric_no.in_(demo_student_matrics)).all()
        if demo_students:
            demo_st_ids = [st.id for st in demo_students]
            db.query(AttendanceRecord).filter(AttendanceRecord.student_id.in_(demo_st_ids)).delete(synchronize_session=False)
            db.query(Student).filter(Student.id.in_(demo_st_ids)).delete(synchronize_session=False)

        demo_rep = db.query(CourseRep).filter(
            CourseRep.full_name == "Chidi Okafor (300L Rep)",
            CourseRep.matric_no == "ENG/230/1001",
        ).first()
        if demo_rep:
            demo_rep.full_name = "300 Level Course Rep (PEE)"
            demo_rep.matric_no = "PEE/300/REP01"

        demo_course_pairs = {
            ("STF-PEE-07", "Reservoir Rock & Fluid Properties Lab (2nd Sem)"),
            ("STF-PEE-08", "Natural Gas Transmission & Processing (2nd Sem)"),
            ("STF-PEE-09", "Subsea & Offshore Drilling Engineering (2nd Sem)"),
            ("STF-PEE-10", "Enhanced Oil Recovery & Reservoir Simulation (2nd Sem)"),
            ("STF-CHE-01", "Chemical Engineering Thermodynamics"),
            ("STF-CHE-02", "Chemical Reaction Kinetics & Reactor Design"),
            ("STF-CHE-03", "Process Dynamics, Control & Plant Design"),
            ("STF-CVE-01", "Structural Mechanics & Analysis I"),
            ("STF-CVE-02", "Design of Reinforced Concrete Structures"),
            ("STF-CVE-03", "Geotechnical & Highway Foundation Engineering"),
            ("STF-CPE-01", "Microprocessors & Embedded Systems"),
            ("STF-CPE-02", "Computer Architecture & Digital System Design"),
            ("STF-CPE-03", "Distributed Computing & Cyber-Physical Systems"),
            ("STF-EEE-01", "Electromagnetic Fields & Waves"),
            ("STF-EEE-02", "Control Engineering & Instrumentation"),
            ("STF-EEE-03", "Power Systems Analysis & High Voltage"),
            ("STF-MEE-01", "Fluid Mechanics II"),
            ("STF-MEE-02", "Applied Thermodynamics & Heat Transfer"),
            ("STF-MEE-03", "Tribology & Power Plant Engineering"),
            ("STF-PRE-01", "Manufacturing Technology & Machine Tools"),
            ("STF-STE-01", "Advanced Matrix & Finite Element Structural Analysis"),
            ("STF-AGE-01", "Irrigation, Drainage & Soil Water Engineering"),
            ("STF-MME-01", "Physical Metallurgy & Phase Transformations"),
            ("STF-MCE-01", "Robotics, Actuators & Mechatronic System Design"),
            ("STF-INE-01", "Operations Research & Ergonomics"),
            ("STF-MRE-01", "Marine Propulsion Systems & Naval Architecture"),
        }
        demo_staff_ids = [pair[0] for pair in demo_course_pairs]
        cand_demo_courses = db.query(Course).filter(Course.lecturer_staff_id.in_(demo_staff_ids)).all()
        for dc in cand_demo_courses:
            if (dc.lecturer_staff_id, dc.course_title) in demo_course_pairs:
                has_sess = db.query(LectureSession).filter(LectureSession.course_id == dc.id).count()
                if has_sess == 0:
                    db.query(AttendanceRecord).filter(AttendanceRecord.course_id == dc.id).delete(synchronize_session=False)
                    db.delete(dc)

        db.commit()
    except Exception as e:
        db.rollback()
        print(f"Seed warning: {e}")
    finally:
        db.close()


try:
    init_and_seed_db()
except Exception as startup_err:
    logging.getLogger("eng_attendance").warning("Startup DB init notice: %s", startup_err)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# =====================================================================
# FASTAPI APPLICATION & SCHEMAS
# =====================================================================

app = FastAPI(
    title="Engine Gates API",
    description="Engineering Attendance and 70% Exam Eligibility API",
    version="1.3.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(self), geolocation=(self)"
    return response


class AuthLoginRequest(BaseModel):
    role: str = Field(..., description="hod, lecturer, courserep, or student")
    department_id: int
    pin: Optional[str] = None
    matric_no: Optional[str] = None
    level: Optional[int] = 400
    course_id: Optional[int] = Field(default=None, description="Assigned course ID when role=='lecturer'")
    lecturer_name: Optional[str] = Field(default=None, description="Specific co-lecturer signing in for the course")


class DepartmentCreate(BaseModel):
    code: str = Field(..., example="PEE")
    name: str = Field(..., example="Petroleum Engineering")
    hod_name: str = Field(..., example="Prof. E. O. Adewale")
    hod_email: Optional[str] = None
    hod_pin: str = Field(default="1234")


class DepartmentHodUpdate(BaseModel):
    hod_name: str
    hod_email: Optional[str] = None
    new_pin: Optional[str] = None


class CourseCreate(BaseModel):
    department_id: int
    course_code: str = Field(..., example="PEE 405")
    course_title: str = Field(..., example="Drilling Engineering II")
    level: int = Field(..., description="Must be 300, 400, or 500")
    semester: int = Field(default=1, description="1 = First Semester, 2 = Second Semester")
    credit_units: int = Field(default=3)
    lecturer_name: str
    lecturer_staff_id: Optional[str] = None
    lecturer_pin: str = Field(default="1234")


class CourseUpdate(BaseModel):
    """Allows the HOD to edit the exact details that were inputted when adding the course."""
    course_code: str
    course_title: str
    level: int
    semester: int = 1
    lecturer_name: str
    credit_units: Optional[int] = 3
    lecturer_pin: Optional[str] = None


class CourseLecturerPinUpdate(BaseModel):
    """Allows the assigned Course Lecturer(s) or HOD to customize the private PIN for their isolated course."""
    new_pin: str
    lecturer_name: Optional[str] = None


class CourseRepUpdate(BaseModel):
    """Allows the 300L, 400L, or 500L Course Rep (or HOD) to customize that level's Course Rep Name, Matric No, and PIN."""
    full_name: str
    matric_no: Optional[str] = None
    new_pin: Optional[str] = None


class StudentEnrollRequest(BaseModel):
    department_id: int
    level: int = Field(..., description="300, 400, or 500")
    matric_no: str = Field(..., description="Flexible format: ENG/123/4567, UB6474386, B1222329, PG2307676, etc.")
    full_name: str
    email: str = Field(..., description="Institutional email required for HOD attendance warnings")
    face_descriptor: Optional[List[float]] = None
    face_photo_b64: Optional[str] = None
    webauthn_credential_id: Optional[str] = None
    enrolled_by_rep: str = "Course Rep"
    consent_accepted: bool = Field(default=False, description="Explicit student consent for personal and biometric data processing")


class SessionCreateRequest(BaseModel):
    course_id: int
    topic: str
    week_number: int = 1
    started_by: str
    pin: str = "1234"
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    geofence_radius_m: float = 150.0


class BiometricCheckInRequest(BaseModel):
    session_uid: str
    matric_no: str
    classroom_pin: Optional[str] = Field(default=None, description="4-digit Classroom Attendance PIN called out by the Course Lecturer")
    latitude: Optional[float] = Field(default=None, description="Student live phone GPS latitude")
    longitude: Optional[float] = Field(default=None, description="Student live phone GPS longitude")
    gps_accuracy_m: Optional[float] = Field(default=None, description="Student phone GPS accuracy in meters")
    verification_method: str = "FACE_BIOMETRIC_KIOSK"
    face_descriptor: Optional[List[float]] = None
    face_photo_b64: Optional[str] = None
    webauthn_credential_id: Optional[str] = None
    captured_offline: bool = False
    client_timestamp: Optional[str] = None


class OfflineBulkSyncRequest(BaseModel):
    records: List[BiometricCheckInRequest]


# =====================================================================
# API ENDPOINTS
# =====================================================================

router = APIRouter()


def get_or_create_course_rep(db: Session, dept: Department, level: int) -> CourseRep:
    """Ensures an isolated CourseRep record exists for the given (department_id, level) in (300, 400, 500)."""
    rep = db.query(CourseRep).filter(
        CourseRep.department_id == dept.id,
        CourseRep.level == level
    ).first()
    if not rep:
        default_matric = f"{dept.code}/{level}/REP01"
        # Ensure matric_no is unique if another row already used it
        if db.query(CourseRep).filter(CourseRep.matric_no == default_matric).first():
            default_matric = f"{dept.code}/{level}/REP-{dept.id}-{level}"
        rep = CourseRep(
            department_id=dept.id,
            level=level,
            full_name=f"{level} Level Course Rep ({dept.code})",
            matric_no=default_matric,
            pin_hash=hash_pin("1234"),
        )
        db.add(rep)
        db.commit()
        db.refresh(rep)
    return rep


@router.get("/health")
@router.get("/api/health")
def health_check(db: Session = Depends(get_db)):
    return {
        "status": "ok",
        "database_engine": ACTIVE_DB_LABEL,
        "supported_levels": [300, 400, 500],
        "supported_semesters": [1, 2],
        "departments_count": db.query(Department).count(),
        "courses_count": db.query(Course).count(),
        "students_count": db.query(Student).count(),
    }


@router.post("/auth/login")
@router.post("/api/auth/login")
def role_portal_login(payload: AuthLoginRequest, request: Request, db: Session = Depends(get_db)):
    """
    Authenticates access to the 4 protected role portals:
    1. HOD Portal (Department HOD PIN)
    2. Course Lecturer Portal (Lecturer Staff PIN)
    3. Level Course Rep Portal (Course Rep PIN + Matric No)
    4. Student Profile Portal (Student Matric No verification)
    """
    role = payload.role.strip().lower()
    client_ip = (request.headers.get("x-forwarded-for") or (request.client.host if request.client else "local")).split(",")[0].strip()
    scope_id = payload.course_id or payload.level or (payload.matric_no or "").strip().upper() or "dept"
    enforce_rate_limit(f"login:{client_ip}:{role}:{payload.department_id}:{scope_id}", max_requests=12, window_seconds=60)
    dept = db.query(Department).filter(Department.id == payload.department_id).first()
    if not dept:
        raise HTTPException(status_code=404, detail="Department not found.")

    if role == "hod":
        if not payload.pin:
            raise HTTPException(status_code=400, detail="Enter the HOD PIN.")
        if hash_pin(payload.pin) != dept.hod_pin_hash:
            raise HTTPException(status_code=401, detail="Wrong HOD PIN for this department.")
        token = create_access_token({
            "role": "hod",
            "department_id": dept.id,
            "department_code": dept.code,
            "actor_name": dept.hod_name,
        })
        return {
            "message": f"Signed in as {dept.hod_name} ({dept.code})",
            "token": token,
            "role": "hod",
            "department_id": dept.id,
            "actor_name": dept.hod_name,
        }

    elif role == "lecturer":
        if not payload.pin:
            raise HTTPException(status_code=400, detail="Enter your course PIN.")
        if not payload.course_id:
            raise HTTPException(status_code=400, detail="Select a course first.")

        matched_course = db.query(Course).filter(
            Course.id == payload.course_id,
            Course.department_id == dept.id,
        ).first()
        if not matched_course:
            raise HTTPException(status_code=404, detail="Course not found in this department.")

        pin_h = hash_pin(payload.pin)
        if pin_h != matched_course.lecturer_pin_hash:
            raise HTTPException(
                status_code=401,
                detail=f"Wrong PIN for {matched_course.course_code}."
            )

        assigned_list = parse_assigned_lecturers(matched_course.lecturer_name)
        chosen_lecturer = (payload.lecturer_name or "").strip()
        if not chosen_lecturer or chosen_lecturer not in assigned_list:
            chosen_lecturer = assigned_list[0]

        actor = f"{chosen_lecturer} ({matched_course.course_code})"
        token = create_access_token({
            "role": "lecturer",
            "department_id": dept.id,
            "department_code": dept.code,
            "course_id": matched_course.id,
            "course_code": matched_course.course_code,
            "lecturer_name": chosen_lecturer,
            "actor_name": actor,
        })
        return {
            "message": f"Signed in: {matched_course.course_code} ({chosen_lecturer})",
            "token": token,
            "role": "lecturer",
            "department_id": dept.id,
            "course_id": matched_course.id,
            "course_code": matched_course.course_code,
            "course_title": matched_course.course_title,
            "level": matched_course.level,
            "semester": matched_course.semester or 1,
            "lecturer_name": chosen_lecturer,
            "assigned_lecturers": assigned_list,
            "actor_name": actor,
        }

    elif role == "courserep":
        if not payload.pin:
            raise HTTPException(status_code=400, detail="Enter the Course Rep PIN.")
        if payload.level not in (300, 400, 500):
            raise HTTPException(
                status_code=400,
                detail="Select your level (300, 400, or 500) first."
            )
        rep = get_or_create_course_rep(db, dept, payload.level)
        pin_h = hash_pin(payload.pin)
        if pin_h != rep.pin_hash:
            raise HTTPException(
                status_code=401,
                detail=f"Wrong PIN for {payload.level}L Course Rep ({dept.code})."
            )
        actor = f"{rep.full_name} ({rep.level}L)"
        token = create_access_token({
            "role": "courserep",
            "department_id": dept.id,
            "department_code": dept.code,
            "level": rep.level,
            "rep_name": rep.full_name,
            "rep_matric": rep.matric_no,
            "actor_name": actor,
        })
        return {
            "message": f"Signed in: {rep.full_name} ({rep.level}L)",
            "token": token,
            "role": "courserep",
            "department_id": dept.id,
            "level": rep.level,
            "rep_name": rep.full_name,
            "rep_matric": rep.matric_no,
            "actor_name": actor,
        }

    elif role == "student":
        if not payload.matric_no:
            raise HTTPException(status_code=400, detail="Enter your matric number.")
        matric = payload.matric_no.strip().upper()
        st = db.query(Student).filter(Student.matric_no == matric).first()
        if not st:
            raise HTTPException(
                status_code=404,
                detail=f"Matric number {matric} is not registered yet. Ask your Course Rep to enroll you."
            )
        token = create_access_token({
            "role": "student",
            "department_id": st.department_id,
            "student_id": st.id,
            "matric_no": st.matric_no,
            "actor_name": st.full_name,
        })
        return {
            "message": f"Signed in as {st.full_name} ({st.matric_no})",
            "token": token,
            "role": "student",
            "department_id": st.department_id,
            "matric_no": st.matric_no,
            "actor_name": st.full_name,
        }

    raise HTTPException(status_code=400, detail="Invalid role specified.")


@router.get("/departments")
@router.get("/api/departments")
def list_departments(db: Session = Depends(get_db)):
    depts = db.query(Department).order_by(Department.id).all()
    course_counts = dict(
        db.query(Course.department_id, func.count(Course.id)).group_by(Course.department_id).all()
    )
    student_counts = dict(
        db.query(Student.department_id, func.count(Student.id)).group_by(Student.department_id).all()
    )
    return [
        {
            "id": d.id,
            "code": d.code,
            "name": d.name,
            "hod_name": d.hod_name,
            "hod_email": d.hod_email,
            "min_attendance_pct": d.min_attendance_pct,
            "courses_count": course_counts.get(d.id, 0),
            "students_count": student_counts.get(d.id, 0),
        }
        for d in depts
    ]


@router.post("/departments")
@router.post("/api/departments")
def register_department(
    payload: DepartmentCreate,
    claims: Dict[str, Any] = Depends(verify_access_token),
    db: Session = Depends(get_db)
):
    if claims.get("role") != "hod":
        raise HTTPException(status_code=403, detail="Only an authenticated HOD can register a department.")
    code = payload.code.strip().upper()
    existing = db.query(Department).filter(Department.code == code).first()
    if existing:
        raise HTTPException(status_code=400, detail=f"Department {code} is already registered.")
    dept = Department(
        code=code,
        name=payload.name.strip(),
        hod_name=payload.hod_name.strip(),
        hod_email=payload.hod_email,
        hod_pin_hash=hash_pin(payload.hod_pin),
        min_attendance_pct=70.0,
    )
    db.add(dept)
    db.commit()
    db.refresh(dept)
    return {"message": f"Department of {dept.name} ({dept.code}) registered successfully.", "department": {
        "id": dept.id, "code": dept.code, "name": dept.name, "hod_name": dept.hod_name
    }}


@router.put("/departments/{department_id}/hod")
@router.put("/api/departments/{department_id}/hod")
def update_department_hod_profile(
    department_id: int,
    payload: DepartmentHodUpdate,
    claims: Dict[str, Any] = Depends(verify_access_token),
    db: Session = Depends(get_db),
):
    """Allows the HOD to replace the default/demo HOD name, email, and security PIN for their department."""
    if claims.get("role") != "hod":
        raise HTTPException(status_code=403, detail="Only an authenticated HOD can update HOD profile & security settings.")
    dept = db.query(Department).filter(Department.id == department_id).first()
    if not dept:
        raise HTTPException(status_code=404, detail="Department not found.")
    dept.hod_name = payload.hod_name.strip()
    if payload.hod_email is not None:
        dept.hod_email = payload.hod_email.strip()
    if payload.new_pin and len(payload.new_pin.strip()) >= 4:
        dept.hod_pin_hash = hash_pin(payload.new_pin.strip())
    db.commit()
    db.refresh(dept)
    return {
        "message": f"Updated HOD profile & security settings for {dept.name} ({dept.code}).",
        "department": {
            "id": dept.id,
            "code": dept.code,
            "name": dept.name,
            "hod_name": dept.hod_name,
            "hod_email": dept.hod_email,
        }
    }


@router.get("/courses")
@router.get("/api/courses")
def list_courses(
    department_id: Optional[int] = Query(None),
    level: Optional[int] = Query(None),
    semester: Optional[int] = Query(None),
    db: Session = Depends(get_db),
):
    q = db.query(Course)
    if department_id:
        q = q.filter(Course.department_id == department_id)
    if level:
        q = q.filter(Course.level == level)
    if semester in (1, 2):
        q = q.filter(Course.semester == semester)
    courses = q.order_by(Course.level, Course.semester, Course.course_code).all()
    if not courses:
        return []
    course_ids = [c.id for c in courses]
    session_counts_map = dict(
        db.query(LectureSession.course_id, func.count(LectureSession.id))
        .filter(LectureSession.course_id.in_(course_ids))
        .group_by(LectureSession.course_id)
        .all()
    )
    active_rows = (
        db.query(LectureSession.course_id, LectureSession.session_uid)
        .filter(LectureSession.course_id.in_(course_ids), LectureSession.status == "ACTIVE")
        .order_by(LectureSession.id.desc())
        .all()
    )
    active_map: Dict[int, str] = {}
    for cid, uid in active_rows:
        if cid not in active_map:
            active_map[cid] = uid
    out = []
    for c in courses:
        out.append({
            "id": c.id,
            "department_id": c.department_id,
            "course_code": c.course_code,
            "course_title": c.course_title,
            "level": c.level,
            "semester": c.semester or 1,
            "credit_units": c.credit_units,
            "lecturer_name": c.lecturer_name,
            "assigned_lecturers": parse_assigned_lecturers(c.lecturer_name),
            "lecturer_staff_id": c.lecturer_staff_id,
            "total_sessions": session_counts_map.get(c.id, 0),
            "active_session_uid": active_map.get(c.id),
        })
    return out


@router.post("/courses")
@router.post("/api/courses")
def create_course(
    payload: CourseCreate,
    claims: Dict[str, Any] = Depends(verify_access_token),
    db: Session = Depends(get_db),
):
    if claims.get("role") != "hod":
        raise HTTPException(status_code=403, detail="Only an authenticated Department HOD can add courses.")
    if payload.level not in (300, 400, 500):
        raise HTTPException(
            status_code=400,
            detail="Only 300L, 400L, and 500L departmental core courses are supported."
        )
    if payload.semester not in (1, 2):
        raise HTTPException(status_code=400, detail="Semester must be 1 (First Semester) or 2 (Second Semester).")

    code_clean = normalize_course_code(payload.course_code)
    existing_course = db.query(Course).filter(
        Course.department_id == payload.department_id,
        Course.course_code == code_clean
    ).first()
    if existing_course:
        sem_label = "First Semester" if existing_course.semester == 1 else "Second Semester"
        return {
            "message": f"Course {existing_course.course_code} ({sem_label}) is already registered.",
            "id": existing_course.id,
            "already_existed": True,
        }

    staff_id = (payload.lecturer_staff_id or f"STF-{code_clean.replace(' ', '')}").strip().upper()
    c = Course(
        department_id=payload.department_id,
        course_code=code_clean,
        course_title=payload.course_title.strip(),
        level=payload.level,
        semester=payload.semester,
        credit_units=payload.credit_units,
        lecturer_name=payload.lecturer_name.strip(),
        lecturer_staff_id=staff_id,
        lecturer_pin_hash=hash_pin(payload.lecturer_pin),
    )
    db.add(c)
    db.commit()
    db.refresh(c)
    sem_label = "First Semester" if c.semester == 1 else "Second Semester"
    return {"message": f"Course {c.course_code} ({sem_label}) added successfully.", "id": c.id}


@router.put("/courses/{course_id}")
@router.put("/api/courses/{course_id}")
def update_course_details(
    course_id: int,
    payload: CourseUpdate,
    claims: Dict[str, Any] = Depends(verify_access_token),
    db: Session = Depends(get_db),
):
    """Allows the HOD to edit the exact details inputted when adding a course (Code, Level, Semester, Title, Lecturer, PIN)."""
    if claims.get("role") != "hod":
        raise HTTPException(status_code=403, detail="Only an authenticated Department HOD can edit course details.")
    course = db.query(Course).filter(Course.id == course_id).first()
    if not course:
        raise HTTPException(status_code=404, detail="Course not found.")
    if payload.level not in (300, 400, 500):
        raise HTTPException(status_code=400, detail="Course level must be 300, 400, or 500.")
    if payload.semester not in (1, 2):
        raise HTTPException(status_code=400, detail="Semester must be 1 (First Semester) or 2 (Second Semester).")

    course.course_code = normalize_course_code(payload.course_code)
    course.course_title = payload.course_title.strip()
    course.level = payload.level
    course.semester = payload.semester
    course.lecturer_name = payload.lecturer_name.strip()
    if payload.credit_units is not None:
        course.credit_units = payload.credit_units

    sessions = db.query(LectureSession).filter(LectureSession.course_id == course.id).all()
    for s in sessions:
        s.level = course.level
        s.semester = course.semester

    db.commit()
    db.refresh(course)
    return {
        "message": f"Course {course.course_code} updated successfully.",
        "course": {
            "id": course.id,
            "course_code": course.course_code,
            "course_title": course.course_title,
            "level": course.level,
            "semester": course.semester,
            "lecturer_name": course.lecturer_name,
            "assigned_lecturers": parse_assigned_lecturers(course.lecturer_name),
        }
    }


@router.put("/courses/{course_id}/lecturer-pin")
@router.put("/api/courses/{course_id}/lecturer-pin")
def update_course_lecturer_pin(
    course_id: int,
    payload: CourseLecturerPinUpdate,
    claims: Dict[str, Any] = Depends(verify_access_token),
    db: Session = Depends(get_db),
):
    """
    Allows an authenticated Course Lecturer (for their own assigned course only) or the HOD
    to set a private Course Access PIN so no other lecturer can unlock this course.
    """
    role = claims.get("role")
    if role != "lecturer":
        raise HTTPException(status_code=403, detail="Only the assigned Course Lecturer can change this course's PIN.")
    if claims.get("course_id") != course_id:
        raise HTTPException(
            status_code=403,
            detail="You can only change the PIN for your own course."
        )
    course = db.query(Course).filter(Course.id == course_id).first()
    if not course:
        raise HTTPException(status_code=404, detail="Course not found.")
    if not payload.new_pin or len(payload.new_pin.strip()) < 4:
        raise HTTPException(status_code=400, detail="New Course PIN must be at least 4 characters.")

    course.lecturer_pin_hash = hash_pin(payload.new_pin.strip())
    if payload.lecturer_name and payload.lecturer_name.strip():
        course.lecturer_name = payload.lecturer_name.strip()
    db.commit()
    db.refresh(course)
    return {
        "message": f"Updated PIN for {course.course_code}.",
        "course_id": course.id,
        "course_code": course.course_code,
        "lecturer_name": course.lecturer_name,
        "assigned_lecturers": parse_assigned_lecturers(course.lecturer_name),
    }


@router.delete("/courses/{course_id}")
@router.delete("/api/courses/{course_id}")
def delete_course(
    course_id: int,
    claims: Dict[str, Any] = Depends(verify_access_token),
    db: Session = Depends(get_db),
):
    """Allows the HOD to permanently remove a course and its associated sessions."""
    if claims.get("role") != "hod":
        raise HTTPException(status_code=403, detail="Only an authenticated Department HOD can remove courses.")
    course = db.query(Course).filter(Course.id == course_id).first()
    if not course:
        raise HTTPException(status_code=404, detail="Course not found.")
    code = course.course_code
    db.query(AttendanceRecord).filter(AttendanceRecord.course_id == course.id).delete()
    db.query(LectureSession).filter(LectureSession.course_id == course.id).delete()
    db.delete(course)
    db.commit()
    return {"message": f"Course {code} has been permanently removed."}


@router.get("/course-reps")
@router.get("/api/course-reps")
def list_course_reps(
    department_id: int = Query(...),
    db: Session = Depends(get_db),
):
    dept = db.query(Department).filter(Department.id == department_id).first()
    if not dept:
        raise HTTPException(status_code=404, detail="Department not found")
    existing_reps = {
        r.level: r for r in db.query(CourseRep).filter(CourseRep.department_id == dept.id).all()
    }
    level_counts = dict(
        db.query(Student.level, func.count(Student.id))
        .filter(Student.department_id == dept.id)
        .group_by(Student.level)
        .all()
    )
    out = []
    for lvl in (300, 400, 500):
        rep = existing_reps.get(lvl) or get_or_create_course_rep(db, dept, lvl)
        out.append({
            "id": rep.id,
            "department_id": dept.id,
            "department_code": dept.code,
            "level": rep.level,
            "full_name": rep.full_name,
            "matric_no": rep.matric_no,
            "students_count": level_counts.get(lvl, 0),
        })
    return out


@router.put("/course-reps/{department_id}/{level}")
@router.put("/api/course-reps/{department_id}/{level}")
def update_level_course_rep(
    department_id: int,
    level: int,
    payload: CourseRepUpdate,
    claims: Dict[str, Any] = Depends(verify_access_token),
    db: Session = Depends(get_db),
):
    """Allows the authenticated Level Course Rep (for their own level only) or HOD to customize their Name, Matric No, and private PIN."""
    role = claims.get("role")
    if role not in ("courserep", "hod"):
        raise HTTPException(status_code=403, detail="Only the Level Course Rep or HOD can update this level's Course Rep settings.")
    if role == "courserep" and (claims.get("department_id") != department_id or claims.get("level") != level):
        raise HTTPException(
            status_code=403,
            detail=f"You are signed in as {claims.get('level')}L Course Rep and cannot edit {level}L settings."
        )
    if level not in (300, 400, 500):
        raise HTTPException(status_code=400, detail="Level must be 300, 400, or 500.")
    dept = db.query(Department).filter(Department.id == department_id).first()
    if not dept:
        raise HTTPException(status_code=404, detail="Department not found")

    rep = get_or_create_course_rep(db, dept, level)
    if payload.full_name and payload.full_name.strip():
        rep.full_name = payload.full_name.strip()
    if payload.matric_no and payload.matric_no.strip():
        new_m = payload.matric_no.strip().upper()
        conflict = db.query(CourseRep).filter(CourseRep.matric_no == new_m, CourseRep.id != rep.id).first()
        if not conflict:
            rep.matric_no = new_m
    if payload.new_pin and len(payload.new_pin.strip()) >= 4:
        rep.pin_hash = hash_pin(payload.new_pin.strip())
    db.commit()
    db.refresh(rep)
    return {
        "message": f"Updated {level} Level Course Rep profile & security PIN for {dept.code}.",
        "course_rep": {
            "id": rep.id,
            "department_id": dept.id,
            "level": rep.level,
            "full_name": rep.full_name,
            "matric_no": rep.matric_no,
        }
    }


@router.get("/students")
@router.get("/api/students")
def list_students(
    department_id: Optional[int] = Query(None),
    level: Optional[int] = Query(None),
    include_templates: bool = Query(False),
    claims: Optional[Dict[str, Any]] = Depends(verify_optional_access_token),
    db: Session = Depends(get_db),
):
    q = db.query(Student)
    if department_id:
        q = q.filter(Student.department_id == department_id)
    if level:
        q = q.filter(Student.level == level)
    students = q.order_by(Student.matric_no).all()
    role = claims.get("role") if claims else None
    is_hod = role == "hod"
    is_staff_or_rep = role in ("hod", "lecturer", "courserep")
    result = []
    for s in students:
        parsed_vec = json.loads(s.face_descriptor_json) if s.face_descriptor_json else None
        is_neural_128d = bool(parsed_vec and len(parsed_vec) == 128)
        item = {
            "id": s.id,
            "department_id": s.department_id,
            "level": s.level,
            "matric_no": s.matric_no,
            "full_name": s.full_name,
            "email": s.email if is_hod else mask_email(s.email),
            "has_face_biometric": bool(s.face_descriptor_json),
            "is_neural_128d": is_neural_128d,
            "face_photo_b64": s.face_photo_b64 if is_staff_or_rep else None,
            "has_passkey": bool(s.webauthn_credential_id),
            "biometric_enrolled_at": s.biometric_enrolled_at.isoformat() if s.biometric_enrolled_at else None,
            "enrolled_by_rep": s.enrolled_by_rep,
            "consent_accepted": bool(s.consent_accepted),
            "consent_accepted_at": s.consent_accepted_at.isoformat() if s.consent_accepted_at else None,
        }
        result.append(item)
    return result


@router.post("/students/enroll")
@router.post("/api/students/enroll")
def enroll_student_biometrics(
    payload: StudentEnrollRequest,
    claims: Dict[str, Any] = Depends(verify_access_token),
    db: Session = Depends(get_db),
):
    role = claims.get("role")
    if role not in ("courserep", "hod", "lecturer"):
        raise HTTPException(status_code=403, detail="Only an authenticated Course Rep, Lecturer, or HOD can enroll students.")
    if not payload.consent_accepted:
        raise HTTPException(
            status_code=400,
            detail="Student privacy and biometric consent is required before saving."
        )
    if payload.level not in (300, 400, 500):
        raise HTTPException(status_code=400, detail="Student level must be 300, 400, or 500.")
    if role == "courserep" and claims.get("level") and claims.get("level") != payload.level:
        raise HTTPException(
            status_code=403,
            detail=f"You can only enroll {claims.get('level')}L students."
        )

    matric = payload.matric_no.strip().upper()
    if len(matric) < 3:
        raise HTTPException(status_code=400, detail="Enter a valid matric number.")

    email_clean = payload.email.strip().lower()
    if not email_clean or "@" not in email_clean:
        raise HTTPException(
            status_code=400,
            detail="Enter a valid student email address."
        )

    face_vec = payload.face_descriptor
    if not face_vec or len(face_vec) != 128:
        raise HTTPException(
            status_code=400,
            detail="Capture a clear face photo before saving."
        )

    # 1:N Duplicate Face Check
    other_students = db.query(Student).filter(Student.matric_no != matric, Student.face_descriptor_json.isnot(None)).all()
    for other in other_students:
        try:
            other_vec = json.loads(other.face_descriptor_json)
            if other_vec and len(other_vec) == 128:
                d_other = compute_euclidean_distance(face_vec, other_vec)
                s_other = compute_cosine_similarity(face_vec, other_vec)
                if d_other <= 0.42 or s_other >= 0.91:
                    raise HTTPException(
                        status_code=403,
                        detail=f"This face is already registered to {other.full_name} ({other.matric_no})."
                    )
        except HTTPException:
            raise
        except Exception as vec_err:
            logging.getLogger("eng_attendance").warning("Skipped invalid biometric template for %s: %s", other.matric_no, vec_err)

    student = db.query(Student).filter(Student.matric_no == matric).first()

    if student:
        student.full_name = payload.full_name.strip()
        student.level = payload.level
        student.department_id = payload.department_id
        student.email = email_clean
        student.face_descriptor_json = json.dumps(face_vec)
        if payload.face_photo_b64:
            student.face_photo_b64 = payload.face_photo_b64
        if payload.webauthn_credential_id:
            student.webauthn_credential_id = payload.webauthn_credential_id
        now_utc = datetime.now(timezone.utc)
        student.biometric_enrolled_at = now_utc
        student.enrolled_by_rep = payload.enrolled_by_rep
        student.consent_accepted = True
        student.consent_accepted_at = now_utc
    else:
        now_utc = datetime.now(timezone.utc)
        student = Student(
            department_id=payload.department_id,
            level=payload.level,
            matric_no=matric,
            full_name=payload.full_name.strip(),
            email=email_clean,
            face_descriptor_json=json.dumps(face_vec),
            face_photo_b64=payload.face_photo_b64,
            webauthn_credential_id=payload.webauthn_credential_id or f"passkey-{matric.replace('/', '-')}",
            biometric_enrolled_at=now_utc,
            enrolled_by_rep=payload.enrolled_by_rep,
            consent_accepted=True,
            consent_accepted_at=now_utc,
        )
        db.add(student)

    db.commit()
    db.refresh(student)
    return {
        "message": f"Enrolled {student.full_name} ({student.matric_no}, {student.level}L).",
        "student": {
            "id": student.id,
            "matric_no": student.matric_no,
            "full_name": student.full_name,
            "email": student.email,
            "level": student.level,
            "has_face_biometric": True,
            "is_neural_128d": len(face_vec) == 128,
            "face_photo_b64": student.face_photo_b64,
            "face_descriptor": face_vec,
        },
    }


@router.post("/sessions")
@router.post("/api/sessions")
def start_lecture_session(
    payload: SessionCreateRequest,
    claims: Dict[str, Any] = Depends(verify_access_token),
    db: Session = Depends(get_db),
):
    role = claims.get("role")
    if role not in ("lecturer", "hod", "courserep"):
        raise HTTPException(status_code=403, detail="Only an authenticated Course Lecturer, HOD, or Course Rep can start a session.")

    # Strict Course Isolation for Lecturers: can only launch sessions for their own authenticated course
    if role == "lecturer" and claims.get("course_id") and claims.get("course_id") != payload.course_id:
        raise HTTPException(
            status_code=403,
            detail=f"You are signed in to {claims.get('course_code')} and cannot start sessions for another course."
        )

    course = db.query(Course).filter(Course.id == payload.course_id).first()
    if not course:
        raise HTTPException(status_code=404, detail="Course not found")

    if role == "courserep" and claims.get("level") and claims.get("level") != course.level:
        raise HTTPException(
            status_code=403,
            detail=f"{claims.get('level')}L Course Rep cannot start sessions for a {course.level}L course."
        )

    assigned_list = parse_assigned_lecturers(course.lecturer_name)
    requested_lecturer = (payload.started_by or claims.get("lecturer_name") or "").strip()
    if not requested_lecturer:
        requested_lecturer = assigned_list[0]

    uid = f"SESS-{course.course_code.replace(' ', '')}-W{payload.week_number}-{secrets.token_hex(3).upper()}"
    now = datetime.now(timezone.utc)
    pin_4digit = generate_4digit_classroom_pin()
    pin_exp = now + timedelta(minutes=2)
    hard_exp = now + timedelta(minutes=10)
    radius_m = max(30.0, min(1000.0, float(payload.geofence_radius_m or 150.0)))

    sess = LectureSession(
        session_uid=uid,
        course_id=course.id,
        department_id=course.department_id,
        level=course.level,
        semester=course.semester or 1,
        topic=payload.topic.strip(),
        week_number=payload.week_number,
        started_by=requested_lecturer,
        status="ACTIVE",
        latitude=payload.latitude,
        longitude=payload.longitude,
        geofence_radius_m=radius_m,
        session_secret=pin_4digit,
        pin_generation_count=1,
        pin_expires_at=pin_exp,
        session_hard_expires_at=hard_exp,
        created_at=now,
    )
    db.add(sess)
    db.commit()
    db.refresh(sess)
    return {
        "message": f"Session started for {course.course_code}. Class PIN (1/5): {pin_4digit}",
        "session": {
            "id": sess.id,
            "session_uid": sess.session_uid,
            "course_id": course.id,
            "course_code": course.course_code,
            "course_title": course.course_title,
            "level": course.level,
            "semester": sess.semester,
            "topic": sess.topic,
            "week_number": sess.week_number,
            "started_by": sess.started_by,
            "status": sess.status,
            "classroom_pin": sess.session_secret,
            "pin_generation_count": sess.pin_generation_count,
            "max_pin_generations": 5,
            "pin_expires_at": pin_exp.isoformat(),
            "session_hard_expires_at": hard_exp.isoformat(),
            "has_geofence": bool(sess.latitude is not None and sess.longitude is not None),
            "latitude": sess.latitude,
            "longitude": sess.longitude,
            "geofence_radius_m": sess.geofence_radius_m,
            "created_at": sess.created_at.isoformat(),
        },
    }


@router.get("/sessions")
@router.get("/api/sessions")
def list_sessions(
    department_id: Optional[int] = Query(None),
    course_id: Optional[int] = Query(None),
    level: Optional[int] = Query(None),
    semester: Optional[int] = Query(None),
    authorization: Optional[str] = Header(None),
    db: Session = Depends(get_db),
):
    caller_claims: Dict[str, Any] = {}
    if authorization and authorization.startswith("Bearer "):
        try:
            caller_claims = jwt.decode(authorization.split(" ", 1)[1].strip(), JWT_SECRET, algorithms=[JWT_ALGORITHM])
        except Exception:
            caller_claims = {}

    caller_role = caller_claims.get("role")
    caller_course_id = caller_claims.get("course_id")

    q = db.query(LectureSession)
    if department_id:
        q = q.filter(LectureSession.department_id == department_id)
    if course_id:
        q = q.filter(LectureSession.course_id == course_id)
    if level:
        q = q.filter(LectureSession.level == level)
    if semester in (1, 2):
        q = q.filter(LectureSession.semester == semester)
    sessions = q.order_by(LectureSession.id.desc()).limit(50).all()
    if not sessions:
        return []

    course_ids = list({s.course_id for s in sessions})
    session_ids = [s.id for s in sessions]
    dept_ids = list({s.department_id for s in sessions})

    course_map = {
        c.id: c for c in db.query(Course).filter(Course.id.in_(course_ids)).all()
    }
    present_map = dict(
        db.query(AttendanceRecord.session_id, func.count(AttendanceRecord.id))
        .filter(AttendanceRecord.session_id.in_(session_ids))
        .group_by(AttendanceRecord.session_id)
        .all()
    )
    level_student_map = {
        (d_id, lvl): cnt
        for d_id, lvl, cnt in db.query(Student.department_id, Student.level, func.count(Student.id))
        .filter(Student.department_id.in_(dept_ids))
        .group_by(Student.department_id, Student.level)
        .all()
    }
    student_checked_in_sids = set()
    if caller_role == "student" and caller_claims.get("student_id"):
        student_checked_in_sids = {
            sid for (sid,) in db.query(AttendanceRecord.session_id)
            .filter(
                AttendanceRecord.student_id == caller_claims.get("student_id"),
                AttendanceRecord.session_id.in_(session_ids),
            )
            .all()
        }

    out = []
    for s in sessions:
        lifecycle = sync_session_lifecycle(s, db)
        course = course_map.get(s.course_id)
        present_count = present_map.get(s.id, 0)
        total_level_students = level_student_map.get((s.department_id, s.level), 0)

        # Only expose the 4-digit classroom_pin to the authenticated Course Lecturer of that course (or HOD)
        can_view_pin = (
            s.status == "ACTIVE"
            and (
                caller_role == "hod"
                or (caller_role == "lecturer" and caller_course_id == s.course_id)
            )
        )
        pin_4d = s.session_secret if (s.session_secret and len(s.session_secret) == 4 and s.session_secret.isdigit()) else None

        out.append({
            "id": s.id,
            "session_uid": s.session_uid,
            "course_id": s.course_id,
            "course_code": course.course_code if course else "N/A",
            "course_title": course.course_title if course else "N/A",
            "level": s.level,
            "semester": s.semester or (course.semester if course else 1),
            "topic": s.topic,
            "week_number": s.week_number,
            "started_by": s.started_by,
            "status": s.status,
            "present_count": present_count,
            "total_class_size": total_level_students,
            "classroom_pin": pin_4d if can_view_pin else None,
            "pin_generation_count": lifecycle["pin_generation_count"],
            "max_pin_generations": lifecycle["max_pin_generations"],
            "generations_remaining": lifecycle["generations_remaining"],
            "pin_remaining_seconds": lifecycle["pin_remaining_seconds"],
            "total_remaining_seconds": lifecycle["total_remaining_seconds"],
            "pin_is_expired": lifecycle["pin_is_expired"],
            "pin_expires_at": lifecycle["pin_expires_at"],
            "session_hard_expires_at": lifecycle["session_hard_expires_at"],
            "has_geofence": bool(s.latitude is not None and s.longitude is not None),
            "geofence_radius_m": s.geofence_radius_m or 150.0,
            "already_checked_in": s.id in student_checked_in_sids,
            "created_at": s.created_at.isoformat() if s.created_at else None,
            "closed_at": s.closed_at.isoformat() if s.closed_at else None,
        })
    return out


@router.post("/sessions/{session_uid}/regenerate-pin")
@router.post("/api/sessions/{session_uid}/regenerate-pin")
def regenerate_classroom_pin(
    session_uid: str,
    claims: Dict[str, Any] = Depends(verify_access_token),
    db: Session = Depends(get_db),
):
    role = claims.get("role")
    if role not in ("lecturer", "hod"):
        raise HTTPException(status_code=403, detail="Only an authenticated Course Lecturer or HOD can generate the 4-digit Classroom PIN.")
    sess = db.query(LectureSession).filter(LectureSession.session_uid == session_uid).first()
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found.")

    if role == "lecturer" and claims.get("course_id") and claims.get("course_id") != sess.course_id:
        raise HTTPException(
            status_code=403,
            detail="You cannot generate a PIN for another course."
        )

    lifecycle = sync_session_lifecycle(sess, db)
    if sess.status != "ACTIVE":
        raise HTTPException(
            status_code=403,
            detail="This session is closed and cannot be reopened."
        )

    current_gen = sess.pin_generation_count or 1
    if current_gen >= 5:
        raise HTTPException(
            status_code=403,
            detail="All 5 PINs have been used for this session (10-minute limit)."
        )

    now = datetime.now(timezone.utc)
    hard_exp = ensure_utc(sess.session_hard_expires_at) or (now + timedelta(minutes=2))
    new_pin = generate_4digit_classroom_pin()
    # Ensure new PIN differs from previous PIN
    while new_pin == sess.session_secret:
        new_pin = generate_4digit_classroom_pin()

    sess.session_secret = new_pin
    sess.pin_generation_count = current_gen + 1
    # Each PIN lasts 2 minutes, capped at the absolute 10-minute session hard expiry
    next_pin_exp = min(now + timedelta(minutes=2), hard_exp)
    sess.pin_expires_at = next_pin_exp
    db.commit()
    db.refresh(sess)

    updated = sync_session_lifecycle(sess, db)
    return {
        "message": f"New class PIN ({sess.pin_generation_count}/5): {new_pin} (valid for 2 minutes).",
        "classroom_pin": new_pin,
        "pin_generation_count": sess.pin_generation_count,
        "max_pin_generations": 5,
        "generations_remaining": updated["generations_remaining"],
        "pin_remaining_seconds": updated["pin_remaining_seconds"],
        "total_remaining_seconds": updated["total_remaining_seconds"],
    }


@router.post("/sessions/{session_uid}/close")
@router.post("/api/sessions/{session_uid}/close")
def close_session(
    session_uid: str,
    claims: Dict[str, Any] = Depends(verify_access_token),
    db: Session = Depends(get_db),
):
    role = claims.get("role")
    if role not in ("lecturer", "hod"):
        raise HTTPException(status_code=403, detail="Only an authenticated Course Lecturer or HOD can lock a session.")
    sess = db.query(LectureSession).filter(LectureSession.session_uid == session_uid).first()
    if not sess:
        raise HTTPException(status_code=404, detail="Session not found")

    if role == "lecturer" and claims.get("course_id") and claims.get("course_id") != sess.course_id:
        raise HTTPException(
            status_code=403,
            detail="You cannot close a session for another course."
        )

    if sess.status == "CLOSED":
        return {"message": f"Session {session_uid} is already closed."}

    sess.status = "CLOSED"
    sess.closed_at = datetime.now(timezone.utc)
    db.commit()
    return {"message": f"Session {session_uid} closed."}


@router.post("/sessions/{session_uid}/reopen")
@router.post("/api/sessions/{session_uid}/reopen")
def reopen_session_forbidden(session_uid: str):
    """Rejects attempts to reopen a closed lecture session."""
    raise HTTPException(
        status_code=403,
        detail="Closed sessions cannot be reopened."
    )


def _process_single_checkin(
    item: BiometricCheckInRequest,
    db: Session,
    allowed_course_id: Optional[int] = None,
    allowed_level: Optional[int] = None,
) -> Dict[str, Any]:
    sess = db.query(LectureSession).filter(LectureSession.session_uid == item.session_uid).first()
    if not sess:
        raise HTTPException(status_code=404, detail=f"Session {item.session_uid} not found.")

    # Enforce Layer 1 & Layer 3 lifecycle (2-min PIN expiry, 10-min hard window, permanent lock)
    lifecycle = sync_session_lifecycle(sess, db)

    # Check session lock & 10-minute window
    if sess.status != "ACTIVE":
        raise HTTPException(
            status_code=403,
            detail="This session is closed and no longer taking attendance."
        )

    if allowed_course_id is not None and sess.course_id != allowed_course_id:
        raise HTTPException(
            status_code=403,
            detail="You can only record attendance for your own course."
        )
    if allowed_level is not None and sess.level != allowed_level:
        raise HTTPException(
            status_code=403,
            detail=f"You can only record attendance for {allowed_level}L sessions."
        )

    # 4-digit Classroom PIN check (2 mins per PIN, max 5 PINs = 10 mins)
    submitted_pin = (item.classroom_pin or "").strip()
    if not submitted_pin:
        raise HTTPException(
            status_code=400,
            detail="Enter the 4-digit class PIN from your lecturer."
        )
    if lifecycle["pin_is_expired"]:
        if lifecycle["generations_remaining"] > 0:
            raise HTTPException(
                status_code=403,
                detail=f"That PIN expired. Ask your lecturer for PIN #{(sess.pin_generation_count or 1) + 1}."
            )
        else:
            sess.status = "CLOSED"
            sess.closed_at = datetime.now(timezone.utc)
            db.commit()
            raise HTTPException(
                status_code=403,
                detail="Attendance has closed (10-minute limit reached)."
            )
    if submitted_pin != sess.session_secret:
        raise HTTPException(
            status_code=403,
            detail="Wrong 4-digit class PIN."
        )

    # Classroom GPS geofence check
    distance_from_class_m: Optional[float] = None
    if sess.latitude is not None and sess.longitude is not None:
        if item.latitude is None or item.longitude is None:
            raise HTTPException(
                status_code=403,
                detail="Allow location access on your phone to confirm you are in the classroom."
            )
        distance_from_class_m = round(
            compute_haversine_meters(sess.latitude, sess.longitude, item.latitude, item.longitude), 1
        )
        allowed_radius_m = float(sess.geofence_radius_m or 150.0)
        if distance_from_class_m > allowed_radius_m:
            raise HTTPException(
                status_code=403,
                detail=f"You are {distance_from_class_m:.0f}m from the classroom (limit: {allowed_radius_m:.0f}m). Sign in from inside the hall."
            )

    matric = item.matric_no.strip().upper()
    student = db.query(Student).filter(Student.matric_no == matric).first()
    if not student:
        raise HTTPException(status_code=404, detail=f"Student {matric} not found.")

    if student.department_id != sess.department_id or student.level != sess.level:
        raise HTTPException(
            status_code=403,
            detail=f"Level mismatch: {matric} is {student.level}L, session is {sess.level}L."
        )

    if not student.face_descriptor_json:
        raise HTTPException(
            status_code=403,
            detail=f"{matric} has no registered face yet. Meet your Course Rep to enroll."
        )

    if not item.face_descriptor or len(item.face_descriptor) != 128:
        raise HTTPException(
            status_code=400,
            detail="Scan your face with the live camera to sign in."
        )

    stored_vec = json.loads(student.face_descriptor_json)
    if not stored_vec or len(stored_vec) != 128:
        raise HTTPException(
            status_code=403,
            detail=f"{student.full_name} needs a fresh face registration from the Course Rep."
        )

    euclidean_dist = compute_euclidean_distance(item.face_descriptor, stored_vec)
    sim = compute_cosine_similarity(item.face_descriptor, stored_vec)

    # 1:N Impersonation Cross-Check
    other_students = db.query(Student).filter(
        Student.id != student.id,
        Student.face_descriptor_json.isnot(None)
    ).all()
    for other in other_students:
        try:
            o_vec = json.loads(other.face_descriptor_json)
            if o_vec and len(o_vec) == 128:
                o_dist = compute_euclidean_distance(item.face_descriptor, o_vec)
                if o_dist < euclidean_dist and o_dist <= 0.44:
                    raise HTTPException(
                        status_code=403,
                        detail=f"Face matches {other.full_name} ({other.matric_no}), not {student.full_name}."
                    )
        except HTTPException:
            raise
        except Exception as vec_err:
            logging.getLogger("eng_attendance").warning("Skipped invalid biometric template for %s: %s", other.matric_no, vec_err)

    if euclidean_dist > 0.42 or sim < 0.905:
        raise HTTPException(
            status_code=403,
            detail=f"Face does not match {student.full_name} ({student.matric_no}). Face the light and try again."
        )
    confidence = round(max(sim, min(0.998, 1.0 - (euclidean_dist * 0.45))), 4)

    existing = db.query(AttendanceRecord).filter(
        AttendanceRecord.session_id == sess.id,
        AttendanceRecord.student_id == student.id
    ).first()
    if existing:
        raise HTTPException(
            status_code=409,
            detail=f"Attendance already recorded for {student.full_name} in this session. Duplicate check-ins are not allowed."
        )

    rec = AttendanceRecord(
        session_id=sess.id,
        course_id=sess.course_id,
        student_id=student.id,
        matric_no=student.matric_no,
        verification_method=item.verification_method,
        confidence_score=confidence,
        captured_offline=item.captured_offline,
        client_timestamp=item.client_timestamp or datetime.now(timezone.utc).isoformat(),
    )
    db.add(rec)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail=f"Attendance already recorded for {student.full_name} in this session. Duplicate check-ins are not allowed."
        )
    return {
        "status": "verified",
        "matric_no": student.matric_no,
        "full_name": student.full_name,
        "verification_method": item.verification_method,
        "confidence_score": confidence,
        "euclidean_distance": round(euclidean_dist, 4),
        "distance_from_class_m": distance_from_class_m,
        "pin_generation_used": sess.pin_generation_count or 1,
        "captured_offline": item.captured_offline,
        "lecturer_on_duty": sess.started_by,
        "session_uid": sess.session_uid,
    }


@router.post("/attendance/checkin")
@router.post("/api/attendance/checkin")
def check_in_student(
    payload: BiometricCheckInRequest,
    request: Request,
    claims: Dict[str, Any] = Depends(verify_access_token),
    db: Session = Depends(get_db),
):
    client_ip = (request.headers.get("x-forwarded-for") or (request.client.host if request.client else "local")).split(",")[0].strip()
    clean_matric = payload.matric_no.strip().upper()
    enforce_rate_limit(f"checkin:{client_ip}:{clean_matric}", max_requests=10, window_seconds=60)
    if claims.get("role") == "student" and claims.get("matric_no") != clean_matric:
        raise HTTPException(
            status_code=403,
            detail="You can only sign in with your own student account."
        )
    allowed_cid = claims.get("course_id") if claims.get("role") == "lecturer" else None
    allowed_lvl = claims.get("level") if claims.get("role") == "courserep" else None
    result = _process_single_checkin(payload, db, allowed_course_id=allowed_cid, allowed_level=allowed_lvl)
    return {
        "message": f"Attendance recorded for {result['full_name']}.",
        "record": result
    }


@router.post("/attendance/sync-offline")
@router.post("/api/attendance/sync-offline")
def sync_offline_attendance(
    payload: OfflineBulkSyncRequest,
    claims: Dict[str, Any] = Depends(verify_access_token),
    db: Session = Depends(get_db),
):
    if claims.get("role") not in ("courserep", "lecturer", "hod"):
        raise HTTPException(status_code=403, detail="Only an authenticated Course Rep, Lecturer, or HOD can sync offline logs.")
    allowed_cid = claims.get("course_id") if claims.get("role") == "lecturer" else None
    allowed_lvl = claims.get("level") if claims.get("role") == "courserep" else None
    synced = []
    errors = []
    for item in payload.records:
        try:
            item.captured_offline = True
            res = _process_single_checkin(item, db, allowed_course_id=allowed_cid, allowed_level=allowed_lvl)
            synced.append(res)
        except HTTPException as he:
            errors.append({"matric_no": item.matric_no, "error": he.detail})
        except Exception as e:
            errors.append({"matric_no": item.matric_no, "error": str(e)})
    return {
        "message": f"Synced {len(synced)} offline biometric attendance records to HOD database.",
        "synced_count": len(synced),
        "error_count": len(errors),
        "synced": synced,
        "errors": errors,
    }


@router.get("/hod/eligibility")
@router.get("/api/hod/eligibility")
def hod_exam_eligibility_report(
    department_id: int = Query(...),
    level: Optional[int] = Query(None),
    semester: Optional[int] = Query(None),
    course_id: Optional[int] = Query(None),
    claims: Optional[Dict[str, Any]] = Depends(verify_optional_access_token),
    db: Session = Depends(get_db),
):
    dept = db.query(Department).filter(Department.id == department_id).first()
    if not dept:
        raise HTTPException(status_code=404, detail="Department not found")

    courses_q = db.query(Course).filter(Course.department_id == department_id)
    if level:
        courses_q = courses_q.filter(Course.level == level)
    if semester in (1, 2):
        courses_q = courses_q.filter(Course.semester == semester)
    if course_id:
        courses_q = courses_q.filter(Course.id == course_id)
    courses = courses_q.order_by(Course.level, Course.semester, Course.course_code).all()
    if not courses:
        return {
            "department": {
                "id": dept.id,
                "code": dept.code,
                "name": dept.name,
                "hod_name": dept.hod_name,
                "hod_email": dept.hod_email,
                "min_attendance_pct": dept.min_attendance_pct,
            },
            "summary": {
                "courses_analyzed": 0,
                "total_eligible_entries": 0,
                "total_barred_entries": 0,
            },
            "courses": [],
        }

    course_ids = [c.id for c in courses]
    course_levels = list({c.level for c in courses})

    all_sessions = (
        db.query(LectureSession)
        .filter(LectureSession.course_id.in_(course_ids))
        .order_by(LectureSession.week_number.asc(), LectureSession.id.asc())
        .all()
    )
    sessions_by_course: Dict[int, List[LectureSession]] = defaultdict(list)
    session_ids = []
    for s in all_sessions:
        sessions_by_course[s.course_id].append(s)
        session_ids.append(s.id)

    session_present_counts: Dict[int, int] = {}
    if session_ids:
        session_present_counts = dict(
            db.query(AttendanceRecord.session_id, func.count(AttendanceRecord.id))
            .filter(AttendanceRecord.session_id.in_(session_ids))
            .group_by(AttendanceRecord.session_id)
            .all()
        )

    dept_students = (
        db.query(Student)
        .filter(Student.department_id == department_id, Student.level.in_(course_levels))
        .order_by(Student.matric_no)
        .all()
    )
    students_by_level: Dict[int, List[Student]] = defaultdict(list)
    student_neural_map: Dict[int, bool] = {}
    for st in dept_students:
        students_by_level[st.level].append(st)
        try:
            st_vec = json.loads(st.face_descriptor_json) if st.face_descriptor_json else None
            student_neural_map[st.id] = bool(st_vec and len(st_vec) == 128)
        except Exception:
            student_neural_map[st.id] = False

    attended_by_course_student: Dict[tuple, int] = {
        (cid, sid): cnt
        for cid, sid, cnt in db.query(
            AttendanceRecord.course_id,
            AttendanceRecord.student_id,
            func.count(AttendanceRecord.id),
        )
        .filter(AttendanceRecord.course_id.in_(course_ids))
        .group_by(AttendanceRecord.course_id, AttendanceRecord.student_id)
        .all()
    }

    caller_role = claims.get("role") if claims else None
    course_reports = []
    total_eligible_instances = 0
    total_barred_instances = 0

    for c in courses:
        course_sessions = sessions_by_course.get(c.id, [])
        total_sessions = len(course_sessions)
        assigned_list = parse_assigned_lecturers(c.lecturer_name)

        lect_stats_map: Dict[str, Dict[str, Any]] = {
            ln: {"lecturer_name": ln, "sessions_taught": 0, "weeks": []} for ln in assigned_list
        }
        sessions_summary = []
        for s in course_sessions:
            teacher = (s.started_by or assigned_list[0]).strip()
            if teacher not in lect_stats_map:
                lect_stats_map[teacher] = {"lecturer_name": teacher, "sessions_taught": 0, "weeks": []}
            lect_stats_map[teacher]["sessions_taught"] += 1
            lect_stats_map[teacher]["weeks"].append(s.week_number)
            present_cnt = session_present_counts.get(s.id, 0)
            sessions_summary.append({
                "session_uid": s.session_uid,
                "week_number": s.week_number,
                "topic": s.topic,
                "taught_by": teacher,
                "status": s.status,
                "present_count": present_cnt,
                "created_at": s.created_at.isoformat() if s.created_at else None,
            })

        students = students_by_level.get(c.level, [])
        student_rows = []
        eligible_count = 0
        barred_count = 0

        for st in students:
            attended = attended_by_course_student.get((c.id, st.id), 0)
            pct = round((attended / total_sessions) * 100.0, 1) if total_sessions > 0 else 100.0
            is_eligible = pct >= dept.min_attendance_pct
            if total_sessions > 0:
                if is_eligible:
                    eligible_count += 1
                    total_eligible_instances += 1
                else:
                    barred_count += 1
                    total_barred_instances += 1

            classes_needed = 0
            if not is_eligible and total_sessions > 0:
                target = math.ceil((dept.min_attendance_pct / 100.0) * total_sessions)
                classes_needed = max(0, target - attended)

            if caller_role in ("hod", "lecturer"):
                student_rows.append({
                    "student_id": st.id,
                    "matric_no": st.matric_no,
                    "full_name": st.full_name,
                    "email": st.email if caller_role == "hod" else mask_email(st.email),
                    "biometric_enrolled": bool(st.face_descriptor_json),
                    "is_neural_128d": student_neural_map.get(st.id, False),
                    "attended_classes": attended,
                    "total_classes": total_sessions,
                    "attendance_pct": pct,
                    "exam_eligible": is_eligible,
                    "status_badge": "ELIGIBLE (≥70%)" if is_eligible else "BARRED (<70%)",
                    "shortfall_classes": classes_needed,
                })

        course_reports.append({
            "course_id": c.id,
            "course_code": c.course_code,
            "course_title": c.course_title,
            "level": c.level,
            "semester": c.semester or 1,
            "credit_units": c.credit_units,
            "lecturer_name": c.lecturer_name,
            "assigned_lecturers": assigned_list,
            "lecturer_breakdown": list(lect_stats_map.values()),
            "sessions_log": sessions_summary,
            "total_sessions_held": total_sessions,
            "total_students": len(students),
            "eligible_count": eligible_count,
            "barred_count": barred_count,
            "students": student_rows,
        })

    return {
        "department": {
            "id": dept.id,
            "code": dept.code,
            "name": dept.name,
            "hod_name": dept.hod_name,
            "hod_email": dept.hod_email,
            "min_attendance_pct": dept.min_attendance_pct,
        },
        "summary": {
            "courses_analyzed": len(course_reports),
            "total_eligible_entries": total_eligible_instances,
            "total_barred_entries": total_barred_instances,
        },
        "courses": course_reports,
    }


@router.get("/student/lookup")
@router.get("/api/student/lookup")
def student_personal_status(
    matric_no: str = Query(...),
    semester: Optional[int] = Query(None),
    claims: Dict[str, Any] = Depends(verify_access_token),
    db: Session = Depends(get_db),
):
    matric = matric_no.strip().upper()
    caller_role = claims.get("role")
    if caller_role == "student" and (claims.get("matric_no") or "").strip().upper() != matric:
        raise HTTPException(status_code=403, detail="You can only view your own attendance record.")
    st = db.query(Student).filter(Student.matric_no == matric).first()
    if not st:
        raise HTTPException(status_code=404, detail=f"Matric number {matric} not found.")

    dept = db.query(Department).filter(Department.id == st.department_id).first()
    courses_q = db.query(Course).filter(
        Course.department_id == st.department_id,
        Course.level == st.level
    )
    if semester in (1, 2):
        courses_q = courses_q.filter(Course.semester == semester)
    courses = courses_q.order_by(Course.semester, Course.course_code).all()
    c_ids = [c.id for c in courses]
    sess_counts: Dict[int, int] = {}
    att_counts: Dict[int, int] = {}
    if c_ids:
        sess_counts = dict(
            db.query(LectureSession.course_id, func.count(LectureSession.id))
            .filter(LectureSession.course_id.in_(c_ids))
            .group_by(LectureSession.course_id)
            .all()
        )
        att_counts = dict(
            db.query(AttendanceRecord.course_id, func.count(AttendanceRecord.id))
            .filter(AttendanceRecord.course_id.in_(c_ids), AttendanceRecord.student_id == st.id)
            .group_by(AttendanceRecord.course_id)
            .all()
        )

    course_breakdown = []
    for c in courses:
        total_sessions = sess_counts.get(c.id, 0)
        attended = att_counts.get(c.id, 0)
        pct = round((attended / total_sessions) * 100.0, 1) if total_sessions > 0 else 100.0
        eligible = pct >= (dept.min_attendance_pct if dept else 70.0)
        course_breakdown.append({
            "course_code": c.course_code,
            "course_title": c.course_title,
            "semester": c.semester or 1,
            "lecturer_name": c.lecturer_name,
            "attended": attended,
            "total_sessions": total_sessions,
            "percentage": pct,
            "exam_eligible": eligible,
        })

    st_vec = json.loads(st.face_descriptor_json) if st.face_descriptor_json else None
    return {
        "student": {
            "id": st.id,
            "matric_no": st.matric_no,
            "full_name": st.full_name,
            "email": st.email if caller_role in ("hod", "student") else mask_email(st.email),
            "level": st.level,
            "department_name": dept.name if dept else "Engineering",
            "department_code": dept.code if dept else "ENG",
            "has_face_biometric": bool(st.face_descriptor_json),
            "is_neural_128d": bool(st_vec and len(st_vec) == 128),
            "face_photo_b64": st.face_photo_b64,
            "has_passkey": bool(st.webauthn_credential_id),
        },
        "courses": course_breakdown,
    }


class StudentCgpaPayload(BaseModel):
    grades: Dict[str, Any] = Field(default_factory=dict)
    units: Dict[str, Any] = Field(default_factory=dict)
    custom: List[Dict[str, Any]] = Field(default_factory=list)
    prevGpa: str = ""
    prevUnits: str = ""


@router.get("/student/cgpa")
@router.get("/api/student/cgpa")
def get_student_cgpa(
    claims: Dict[str, Any] = Depends(verify_access_token),
    db: Session = Depends(get_db),
):
    if claims.get("role") != "student":
        raise HTTPException(status_code=403, detail="CGPA records are saved only for signed-in student accounts.")
    matric = (claims.get("matric_no") or "").strip().upper()
    st = db.query(Student).filter(Student.matric_no == matric).first()
    if not st:
        raise HTTPException(status_code=404, detail="Student not found.")

    rec = db.query(StudentCgpaRecord).filter(StudentCgpaRecord.student_id == st.id).first()
    if not rec:
        return {
            "saved": False,
            "data": {"grades": {}, "units": {}, "custom": [], "prevGpa": "", "prevUnits": ""},
            "updated_at": None,
        }
    try:
        parsed = json.loads(rec.payload_json)
    except Exception:
        parsed = {"grades": {}, "units": {}, "custom": [], "prevGpa": "", "prevUnits": ""}
    return {
        "saved": True,
        "data": {
            "grades": parsed.get("grades", {}),
            "units": parsed.get("units", {}),
            "custom": parsed.get("custom", []),
            "prevGpa": str(parsed.get("prevGpa", "")),
            "prevUnits": str(parsed.get("prevUnits", "")),
        },
        "updated_at": rec.updated_at.isoformat() if rec.updated_at else None,
    }


@router.put("/student/cgpa")
@router.put("/api/student/cgpa")
def save_student_cgpa(
    payload: StudentCgpaPayload,
    claims: Dict[str, Any] = Depends(verify_access_token),
    db: Session = Depends(get_db),
):
    if claims.get("role") != "student":
        raise HTTPException(status_code=403, detail="CGPA records are saved only for signed-in student accounts.")
    matric = (claims.get("matric_no") or "").strip().upper()
    st = db.query(Student).filter(Student.matric_no == matric).first()
    if not st:
        raise HTTPException(status_code=404, detail="Student not found.")

    clean_payload = {
        "grades": payload.grades,
        "units": payload.units,
        "custom": payload.custom[:40],
        "prevGpa": str(payload.prevGpa or "")[:10],
        "prevUnits": str(payload.prevUnits or "")[:10],
    }
    now_utc = datetime.now(timezone.utc)
    rec = db.query(StudentCgpaRecord).filter(StudentCgpaRecord.student_id == st.id).first()
    if rec:
        rec.payload_json = json.dumps(clean_payload)
        rec.updated_at = now_utc
    else:
        rec = StudentCgpaRecord(
            student_id=st.id,
            matric_no=st.matric_no,
            payload_json=json.dumps(clean_payload),
            updated_at=now_utc,
        )
        db.add(rec)
    db.commit()
    return {
        "status": "saved",
        "updated_at": now_utc.isoformat(),
    }


app.include_router(router)

PUBLIC_DIR = Path(__file__).resolve().parent.parent / "public"


@app.get("/", response_class=HTMLResponse)
def serve_spa_root():
    index_file = PUBLIC_DIR / "index.html"
    if index_file.exists():
        return HTMLResponse(
            content=index_file.read_text(encoding="utf-8"),
            headers={"Permissions-Policy": "camera=(self), geolocation=(self)"}
        )
    return "<h1>Engine Gates API Active</h1>"


@app.get("/manifest.json")
def serve_manifest():
    return FileResponse(PUBLIC_DIR / "manifest.json", media_type="application/json")


@app.get("/sw.js")
def serve_sw():
    return FileResponse(PUBLIC_DIR / "sw.js", media_type="application/javascript")


@app.get("/robots.txt")
def serve_robots():
    return FileResponse(PUBLIC_DIR / "robots.txt", media_type="text/plain")


@app.get("/sitemap.xml")
def serve_sitemap():
    return FileResponse(PUBLIC_DIR / "sitemap.xml", media_type="application/xml")


@app.get("/tailwind.css")
def serve_tailwind_css():
    return FileResponse(PUBLIC_DIR / "tailwind.css", media_type="text/css")


@app.get("/assets/uniben-logo.png")
def serve_uniben_logo():
    return FileResponse(PUBLIC_DIR / "assets" / "uniben-logo.png", media_type="image/png")


@app.get("/assets/nuesa-logo.png")
def serve_nuesa_logo():
    return FileResponse(PUBLIC_DIR / "assets" / "nuesa-logo.png", media_type="image/png")
