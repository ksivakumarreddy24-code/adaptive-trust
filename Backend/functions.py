
from sqlalchemy import Integer, String, Column, create_engine, ForeignKey
from sqlalchemy.orm import declarative_base, Session
from datetime import datetime
import hashlib
import secrets


# DATABASE CONNECTION

DB_PATH = "hospital.db"

engine = create_engine(
    f"sqlite:///{DB_PATH}",
    connect_args={"check_same_thread": False}
)

Base = declarative_base()


# TABLE 1 - USERS

class Users(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String)
    email = Column(String, unique=True)
    password = Column(String)
    role = Column(String, default="doctor")


# TABLE 2 - SESSIONS

class Sessions(Base):
    __tablename__ = "sessions"

    id = Column(String, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    active = Column(Integer, default=1)
    device_id = Column(String)


# TABLE 3 - PATIENTS

class Patients(Base):
    __tablename__ = "patients"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String)
    age = Column(Integer)
    diagnosis = Column(String)
    doctor_id = Column(Integer, ForeignKey("users.id"))


# TABLE 4 - ALERTS

class Alerts(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer)
    message = Column(String)
    risk_score = Column(Integer)
    decision = Column(String)
    created_at = Column(String)


# CREATE TABLES

Base.metadata.create_all(engine)


# PASSWORD HASHING

def hash_password(password):

    salt = secrets.token_hex(16)

    hashed = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt.encode(),
        200000
    ).hex()

    return salt + ":" + hashed


def verify_password(password, stored_password):

    try:
        salt, saved_hash = stored_password.split(":")

        hashed = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode(),
            salt.encode(),
            200000
        ).hex()

        return secrets.compare_digest(hashed, saved_hash)

    except ValueError:
        return False


# E1 - REGISTER USER

def register_user(name, email, password):

    session = Session(engine)

    existing = session.query(Users).filter(
        Users.email == email
    ).first()

    if existing:
        session.close()
        return None

    user = Users(
        name=name,
        email=email,
        password=hash_password(password),
        role="doctor"
    )

    session.add(user)
    session.commit()

    response = {
        "id": user.id,
        "name": user.name,
        "email": user.email,
        "role": user.role
    }

    session.close()

    return response


# E2 - LOGIN USER

def login_user(email, password):

    session = Session(engine)

    user = session.query(Users).filter(
        Users.email == email
    ).first()

    if not user:
        session.close()
        return None

    if not verify_password(password, user.password):
        session.close()
        return None

    response = {
        "id": user.id,
        "name": user.name,
        "email": user.email,
        "role": user.role
    }

    session.close()

    return response


# E3 - GET ALL USERS

def get_all_users():

    session = Session(engine)

    users = session.query(Users).all()

    response = []

    for user in users:
        response.append({
            "id": user.id,
            "name": user.name,
            "email": user.email,
            "role": user.role
        })

    session.close()

    return response


# E4 - GET USER BY ID

def get_user(user_id):

    session = Session(engine)

    user = session.query(Users).filter(
        Users.id == user_id
    ).first()

    if not user:
        session.close()
        return None

    response = {
        "id": user.id,
        "name": user.name,
        "email": user.email,
        "role": user.role
    }

    session.close()

    return response


# E5 - UPDATE USER ROLE

def update_role(user_id, role):

    session = Session(engine)

    user = session.query(Users).filter(
        Users.id == user_id
    ).first()

    if not user:
        session.close()
        return None

    user.role = role

    session.commit()

    response = {
        "id": user.id,
        "name": user.name,
        "role": user.role
    }

    session.close()

    return response


# E6 - LOGOUT USER

def logout_user(session_id):

    session = Session(engine)

    record = session.query(Sessions).filter(
        Sessions.id == session_id
    ).first()

    if not record:
        session.close()
        return None

    record.active = 0

    session.commit()

    session.close()

    return True


# E7 - GET ALL SESSIONS

def get_all_sessions():

    session = Session(engine)

    records = session.query(Sessions).all()

    response = []

    for record in records:
        response.append({
            "id": record.id,
            "user_id": record.user_id,
            "active": record.active,
            "device_id": record.device_id
        })

    session.close()

    return response


# E8 - REVOKE SESSION

def revoke_session(session_id):

    session = Session(engine)

    record = session.query(Sessions).filter(
        Sessions.id == session_id
    ).first()

    if not record:
        session.close()
        return None

    record.active = 0

    session.commit()

    response = {
        "id": record.id,
        "user_id": record.user_id,
        "active": record.active
    }

    session.close()

    return response


# E9 - ADD PATIENT

def add_patient(name, age, diagnosis, doctor_id):

    session = Session(engine)

    patient = Patients(
        name=name,
        age=age,
        diagnosis=diagnosis,
        doctor_id=doctor_id
    )

    session.add(patient)
    session.commit()

    response = {
        "id": patient.id,
        "name": patient.name,
        "age": patient.age,
        "diagnosis": patient.diagnosis,
        "doctor_id": patient.doctor_id
    }

    session.close()

    return response


# E10 - GET ALL PATIENTS

def get_all_patients():

    session = Session(engine)

    patients = session.query(Patients).all()

    response = []

    for patient in patients:
        response.append({
            "id": patient.id,
            "name": patient.name,
            "age": patient.age,
            "diagnosis": patient.diagnosis,
            "doctor_id": patient.doctor_id
        })

    session.close()

    return response


# E11 - GET PATIENT BY ID

def get_patient(patient_id):

    session = Session(engine)

    patient = session.query(Patients).filter(
        Patients.id == patient_id
    ).first()

    if not patient:
        session.close()
        return None

    response = {
        "id": patient.id,
        "name": patient.name,
        "age": patient.age,
        "diagnosis": patient.diagnosis,
        "doctor_id": patient.doctor_id
    }

    session.close()

    return response


# E12 - UPDATE PATIENT

def update_patient(patient_id, name=None, age=None, diagnosis=None):

    session = Session(engine)

    patient = session.query(Patients).filter(
        Patients.id == patient_id
    ).first()

    if not patient:
        session.close()
        return None

    if name is not None:
        patient.name = name

    if age is not None:
        patient.age = age

    if diagnosis is not None:
        patient.diagnosis = diagnosis

    session.commit()

    response = {
        "id": patient.id,
        "name": patient.name,
        "age": patient.age,
        "diagnosis": patient.diagnosis,
        "doctor_id": patient.doctor_id
    }

    session.close()

    return response


# E13 - CHECK SECURITY RISK

def check_risk(user_id, activity):

    session = Session(engine)

    if activity == "unusual_access":
        risk_score = 40
        decision = "STEP-UP"

    elif activity == "restricted_data":
        risk_score = 70
        decision = "RESTRICT"

    elif activity == "multiple_failed_attempts":
        risk_score = 90
        decision = "RESTRICT"

    else:
        risk_score = 0
        decision = "ALLOW"

    alert = Alerts(
        user_id=user_id,
        message=activity,
        risk_score=risk_score,
        decision=decision,
        created_at=str(datetime.now())
    )

    session.add(alert)
    session.commit()

    response = {
        "user_id": user_id,
        "activity": activity,
        "risk_score": risk_score,
        "decision": decision
    }

    session.close()

    return response


# E14 - GET SECURITY ALERTS

def get_alerts():

    session = Session(engine)

    alerts = session.query(Alerts).all()

    response = []

    for alert in alerts:
        response.append({
            "id": alert.id,
            "user_id": alert.user_id,
            "message": alert.message,
            "risk_score": alert.risk_score,
            "decision": alert.decision,
            "created_at": alert.created_at
        })

    session.close()

    return response


# E15 - ADMIN DASHBOARD

def get_dashboard():

    session = Session(engine)

    total_users = session.query(Users).count()

    total_doctors = session.query(Users).filter(
        Users.role == "doctor"
    ).count()

    total_patients = session.query(Patients).count()

    active_sessions = session.query(Sessions).filter(
        Sessions.active == 1
    ).count()

    total_alerts = session.query(Alerts).count()

    response = {
        "total_users": total_users,
        "total_doctors": total_doctors,
        "total_patients": total_patients,
        "active_sessions": active_sessions,
        "total_alerts": total_alerts
    }

    session.close()

    return response

