
from fastapi import FastAPI, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import Optional
from datetime import datetime
import functions
import uuid


app = FastAPI(
    title="AdaptiveTrust Hospital Security API",
    description="Continuous Session Security and Adaptive Access Platform"
)


# CORS CONFIGURATION
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173"
    ],
    allow_methods=["*"],
    allow_headers=["*"],
)


ROLES = ["doctor", "staff", "admin", "super_admin"]


# AUTHORIZATION FUNCTION
# Here, the token is the session_id returned during login.
def authorize(token, allowed_roles):

    if not token:
        raise HTTPException(
            status_code=401,
            detail="Token is required"
        )

    db = functions.Session()

    session = db.query(functions.Sessions).filter(
        functions.Sessions.id == token,
        functions.Sessions.active == 1
    ).first()

    if not session:
        db.close()
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired session"
        )

    user = db.query(functions.Users).filter(
        functions.Users.id == session.user_id
    ).first()

    if not user:
        db.close()
        raise HTTPException(
            status_code=401,
            detail="User not found"
        )

    payload = {
        "user_id": user.id,
        "name": user.name,
        "role": user.role
    }

    db.close()

    if payload["role"] not in allowed_roles:
        raise HTTPException(
            status_code=403,
            detail="You do not have permission to do this"
        )

    return payload


# PYDANTIC MODELS

class Register(BaseModel):
    name: str = Field(min_length=1)
    email: str
    password: str = Field(min_length=8)


class Login(BaseModel):
    email: str
    password: str
    device_id: str = "hospital-tablet"


class RoleUpdate(BaseModel):
    role: str


class PatientCreate(BaseModel):
    name: str
    age: int = Field(gt=0, le=120)
    diagnosis: str
    doctor_id: int


class PatientUpdate(BaseModel):
    name: Optional[str] = None
    age: Optional[int] = Field(default=None, gt=0, le=120)
    diagnosis: Optional[str] = None


class RiskCheck(BaseModel):
    user_id: int
    activity: str


# E1 - REGISTER USER
@app.post("/register")
def register(data: Register):

    if functions.register_user(
        data.name,
        data.email,
        data.password
    ):
        return {
            "message": "User registered successfully"
        }

    raise HTTPException(
        status_code=400,
        detail="User already exists"
    )


# E2 - LOGIN
@app.post("/login")
def login(data: Login):

    user = functions.login_user(
        data.email,
        data.password
    )

    if not user:
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password"
        )

    session_id = str(uuid.uuid4())

    db = functions.Session()

    new_session = functions.Sessions(
        id=session_id,
        user_id=user["id"],
        active=1,
        device_id=data.device_id
    )

    db.add(new_session)
    db.commit()
    db.close()

    return {
        "message": "Login successful",
        "session_id": session_id,
        "user": user
    }


# E3 - GET ALL USERS
@app.get("/users")
def get_users(token=Header(None)):

    authorize(token, ["admin", "super_admin"])

    return functions.get_all_users()


# E4 - GET USER BY ID
@app.get("/users/{user_id}")
def get_user(user_id: int, token=Header(None)):

    authorize(token, ["admin", "super_admin"])

    response = functions.get_user(user_id)

    if response is None:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    return response


# E5 - UPDATE USER ROLE
@app.patch("/users/{user_id}/role")
def update_role(
    user_id: int,
    data: RoleUpdate,
    token=Header(None)
):

    authorize(token, ["super_admin"])

    if data.role not in ROLES:
        raise HTTPException(
            status_code=422,
            detail="Invalid role"
        )

    response = functions.update_role(
        user_id,
        data.role
    )

    if response is None:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    return {
        "message": "Role updated successfully",
        "user": response
    }


# E6 - LOGOUT
@app.post("/logout/{session_id}")
def logout(session_id: str, token=Header(None)):

    payload = authorize(
        token,
        ["doctor", "staff", "admin", "super_admin"]
    )

    if token != session_id and payload["role"] not in [
        "admin", "super_admin"
    ]:
        raise HTTPException(
            status_code=403,
            detail="You cannot logout another user's session"
        )

    response = functions.logout_user(session_id)

    if not response:
        raise HTTPException(
            status_code=404,
            detail="Session not found"
        )

    return {
        "message": "Logged out successfully"
    }


# E7 - GET ALL SESSIONS
@app.get("/sessions")
def get_sessions(token=Header(None)):

    authorize(token, ["admin", "super_admin"])

    return functions.get_all_sessions()


# E8 - REVOKE SESSION
@app.post("/sessions/{session_id}/revoke")
def revoke_session(session_id: str, token=Header(None)):

    authorize(token, ["admin", "super_admin"])

    response = functions.revoke_session(session_id)

    if not response:
        raise HTTPException(
            status_code=404,
            detail="Session not found"
        )

    return {
        "message": "Session revoked successfully"
    }


# E9 - ADD PATIENT
@app.post("/patients")
def add_patient(
    data: PatientCreate,
    token=Header(None)
):

    payload = authorize(
        token,
        ["doctor", "admin", "super_admin"]
    )

    doctor_id = data.doctor_id

    if payload["role"] == "doctor":
        doctor_id = payload["user_id"]

    response = functions.add_patient(
        data.name,
        data.age,
        data.diagnosis,
        doctor_id
    )

    return {
        "message": "Patient added successfully",
        "patient": response
    }


# E10 - GET ALL PATIENTS
@app.get("/patients")
def get_patients(token=Header(None)):

    authorize(
        token,
        ["doctor", "staff", "admin", "super_admin"]
    )

    return functions.get_all_patients()


# E11 - GET PATIENT BY ID
@app.get("/patients/{patient_id}")
def get_patient(patient_id: int, token=Header(None)):

    authorize(
        token,
        ["doctor", "staff", "admin", "super_admin"]
    )

    response = functions.get_patient(patient_id)

    if response is None:
        raise HTTPException(
            status_code=404,
            detail="Patient not found"
        )

    return response


# E12 - UPDATE PATIENT
@app.patch("/patients/{patient_id}")
def update_patient(
    patient_id: int,
    data: PatientUpdate,
    token=Header(None)
):

    authorize(
        token,
        ["doctor", "admin", "super_admin"]
    )

    if not any([
        data.name is not None,
        data.age is not None,
        data.diagnosis is not None
    ]):
        raise HTTPException(
            status_code=422,
            detail="Provide at least one field to update"
        )

    response = functions.update_patient(
        patient_id,
        data.name,
        data.age,
        data.diagnosis
    )

    if response is None:
        raise HTTPException(
            status_code=404,
            detail="Patient not found"
        )

    return {
        "message": "Patient updated successfully",
        "patient": response
    }


# E13 - SECURITY RISK CHECK
@app.post("/security/check")
def security_check(
    data: RiskCheck,
    token=Header(None)
):

    payload = authorize(
        token,
        ["doctor", "staff", "admin", "super_admin"]
    )

    if payload["user_id"] != data.user_id and payload["role"] not in [
        "admin", "super_admin"
    ]:
        raise HTTPException(
            status_code=403,
            detail="You cannot check another user's activity"
        )

    response = functions.check_risk(
        data.user_id,
        data.activity
    )

    return response


# E14 - GET SECURITY ALERTS
@app.get("/security/alerts")
def security_alerts(token=Header(None)):

    authorize(token, ["admin", "super_admin"])

    return functions.get_alerts()


# E15 - ADMIN DASHBOARD
@app.get("/admin/dashboard")
def admin_dashboard(token=Header(None)):

    authorize(token, ["admin", "super_admin"])

    return functions.get_dashboard()


# HOME
@app.get("/")
def home():

    return {
        "message": "Welcome to AdaptiveTrust Hospital Security API"
    }
