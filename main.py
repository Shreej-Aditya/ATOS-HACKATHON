from fastapi import FastAPI, Body, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from typing import Dict, List, Optional
import pyotp
import qrcode
import base64
import json
from io import BytesIO
from datetime import datetime, timedelta
import hashlib
import random
from collections import deque

app = FastAPI(title="Campus Fortress - Advanced Security", version="2.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# -------- ADVANCED STORAGE --------
STATE: Dict = {}
TOTP: Dict = {}
ANALYTICS: Dict = {"events": [], "blocked_attempts": 0, "verified_count": 0}
DEVICE_PROFILES: Dict = {}  # ML-ready device fingerprints
IP_REPUTATION: Dict = {}  # Geo-location & behavior tracking

# -------- MODELS --------
class RequestData(BaseModel):
    login_attempts: int
    session_duration_mins: int
    device_id: str
    user_agent: Optional[str] = None
    ip_address: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None

class FaceVerificationData(BaseModel):
    device_id: str
    is_human: bool
    confidence: Optional[float] = 0.0

class OTPData(BaseModel):
    device_id: str
    otp: str

# -------- ADVANCED RISK ENGINE --------
class RiskScorer:
    """ML-Ready Risk Scoring Engine"""
    
    @staticmethod
    def compute_behavioral_risk(data: RequestData, device: str) -> dict:
        """Analyze behavioral patterns"""
        score = 0
        factors = {}
        
        # 1. LOGIN PATTERN ANALYSIS
        login_risk = min(50, data.login_attempts * 8)
        factors["login_pattern"] = login_risk
        score += login_risk
        
        # 2. SESSION ANOMALY DETECTION
        prev_data = STATE.get(device, {})
        prev_duration = prev_data.get("last_duration", 0)
        duration_jump = abs(data.session_duration_mins - prev_duration)
        
        if duration_jump > 10:
            factors["session_anomaly"] = 20
            score += 20
        elif duration_jump > 5:
            factors["session_anomaly"] = 10
            score += 10
        
        # 3. VELOCITY CHECK (time-based anomalies)
        last_seen = prev_data.get("last_seen", datetime.now())
        time_diff = (datetime.now() - last_seen).total_seconds() / 60
        
        if time_diff < 2:  # Too fast
            factors["velocity_anomaly"] = 15
            score += 15
        
        # 4. GEOLOCATION VELOCITY (impossible travel)
        if data.latitude and data.longitude:
            prev_lat = prev_data.get("latitude")
            prev_lon = prev_data.get("longitude")
            
            if prev_lat and prev_lon:
                distance = ((data.latitude - prev_lat)**2 + (data.longitude - prev_lon)**2)**0.5
                if distance > 0.5:  # ~50km
                    factors["impossible_travel"] = 25
                    score += 25
        
        # 5. DEVICE CONSISTENCY
        if data.user_agent:
            prev_ua = prev_data.get("user_agent")
            if prev_ua and prev_ua != data.user_agent:
                factors["device_change"] = 10
                score += 10
        
        # 6. PENALTY ACCUMULATION
        penalty = prev_data.get("penalty", 0)
        factors["accumulated_penalty"] = penalty
        score += penalty
        
        # 7. TIME-BASED DECAY (good behavior reduces score)
        if time_diff > 60:  # No activity for 60+ mins
            decay = min(15, time_diff / 10)
            score = max(0, score - decay)
            factors["time_decay"] = -decay
        
        return {
            "total_score": min(100, score),
            "factors": factors,
            "timestamp": datetime.now().isoformat()
        }
    
    @staticmethod
    def compute_face_risk(is_human: bool, confidence: float) -> int:
        """Face verification risk adjustment"""
        if not is_human:
            return 35  # Strong penalty for non-human
        if confidence < 0.7:
            return 10  # Lower confidence = some risk
        return -10  # Reduce risk for verified human

# -------- DECISION ENGINE --------
class SecurityDecider:
    """Intelligent decision making with context awareness"""
    
    @staticmethod
    def decide_action(score: int, device_risk_level: str) -> str:
        """Context-aware action decisions"""
        
        if score <= 20:
            return "ALLOW"
        elif score <= 40:
            return "FACE"  # Light verification
        elif score <= 65:
            return "TOTP"  # Multi-factor
        elif score <= 85:
            return "CHALLENGE"  # Advanced challenge
        else:
            return "DENY"  # Block access
    
    @staticmethod
    def get_challenge_type(score: int, prev_challenges: List[str]) -> str:
        """Return dynamic challenge types"""
        challenges = ["FACE", "TOTP", "BIOMETRIC", "SECURITY_QUESTIONS"]
        
        # Rotate challenges to prevent pattern exploitation
        for challenge in challenges:
            if challenge not in prev_challenges[-3:]:
                return challenge
        
        return random.choice(challenges)

# -------- ENDPOINTS --------

@app.post("/auth")
async def auth(data: RequestData):
    """Enhanced authentication endpoint with behavior analysis"""
    
    device = data.device_id
    
    # Compute risk with new engine
    risk_analysis = RiskScorer.compute_behavioral_risk(data, device)
    new_score = risk_analysis["total_score"]
    
    # Prevent artificial score manipulation
    prev_score = STATE.get(device, {}).get("score", 0)
    
    # Smart score adjustment: allow gradual reduction but prevent drops > 30%
    if new_score < prev_score:
        min_allowed = prev_score * 0.7  # Can't drop more than 30%
        score = max(new_score, min_allowed)
    else:
        score = new_score
    
    action = SecurityDecider.decide_action(int(score), "standard")
    
    # Initialize device state
    if device not in STATE:
        STATE[device] = {
            "created_at": datetime.now().isoformat(),
            "attempts": 0,
            "verified_count": 0,
            "challenges": deque(maxlen=5)
        }
    
    # Update state
    STATE[device].update({
        "score": score,
        "action": action,
        "last_duration": data.session_duration_mins,
        "last_seen": datetime.now(),
        "user_agent": data.user_agent,
        "latitude": data.latitude,
        "longitude": data.longitude,
        "risk_factors": risk_analysis["factors"],
        "attempts": STATE[device].get("attempts", 0) + 1
    })
    
    # Log analytics
    ANALYTICS["events"].append({
        "timestamp": datetime.now().isoformat(),
        "device": device,
        "score": score,
        "action": action,
        "factors": risk_analysis["factors"]
    })
    
    return {
        "score": int(score),
        "action": action,
        "risk_level": "HIGH" if score > 70 else "MEDIUM" if score > 40 else "LOW",
        "factors": risk_analysis["factors"],
        "next_challenge": SecurityDecider.get_challenge_type(int(score), list(STATE[device]["challenges"]))
    }

@app.post("/face")
async def face(data: FaceVerificationData):
    """Enhanced face verification with confidence scoring"""
    
    device = data.device_id
    
    if device not in STATE:
        STATE[device] = {"penalty": 0, "verified_count": 0}
    
    if not data.is_human:
        STATE[device]["penalty"] = min(100, STATE[device].get("penalty", 0) + 15)
        ANALYTICS["blocked_attempts"] += 1
        
        return {
            "status": "DENIED",
            "reason": "Face verification failed - not human detected",
            "confidence": data.confidence
        }
    
    # Reduce risk on successful verification
    STATE[device]["penalty"] = max(0, STATE[device].get("penalty", 0) - 5)
    STATE[device]["verified_count"] = STATE[device].get("verified_count", 0) + 1
    STATE[device]["challenges"].append("FACE")
    ANALYTICS["verified_count"] += 1
    
    return {
        "status": "VERIFIED",
        "message": "Face verification successful",
        "confidence": data.confidence
    }

@app.get("/qr/{device}")
async def generate_qr(device: str):
    """Generate TOTP QR code with device metadata"""
    
    if device not in TOTP:
        TOTP[device] = {
            "secret": pyotp.random_base32(),
            "created_at": datetime.now().isoformat(),
            "attempts": 0,
            "verified": False
        }
    
    secret = TOTP[device]["secret"]
    uri = f"otpauth://totp/CampusFortress:{device}?secret={secret}&issuer=CampusFortress"
    
    img = qrcode.make(uri)
    buf = BytesIO()
    img.save(buf, format="PNG")
    
    return {"qr": base64.b64encode(buf.getvalue()).decode()}

@app.post("/otp")
async def verify_otp(data: OTPData):
    """Enhanced OTP verification"""
    
    device = data.device_id
    code = data.otp
    
    if device not in TOTP:
        raise HTTPException(status_code=404, detail="Device not registered for TOTP")
    
    totp = pyotp.TOTP(TOTP[device]["secret"])
    
    # Allow 30-second window
    if totp.verify(code, valid_window=1):
        if device not in STATE:
            STATE[device] = {"penalty": 0}
        
        STATE[device]["penalty"] = max(0, STATE[device].get("penalty", 0) - 10)
        STATE[device]["challenges"].append("TOTP")
        TOTP[device]["verified"] = True
        ANALYTICS["verified_count"] += 1
        
        return {
            "status": "VERIFIED",
            "message": "OTP verification successful"
        }
    
    if device not in STATE:
        STATE[device] = {"penalty": 0}
    
    TOTP[device]["attempts"] = TOTP[device].get("attempts", 0) + 1
    
    # Progressive penalties
    penalty_increase = 10 if TOTP[device]["attempts"] < 3 else 20
    STATE[device]["penalty"] = min(100, STATE[device].get("penalty", 0) + penalty_increase)
    ANALYTICS["blocked_attempts"] += 1
    
    return {
        "status": "DENIED",
        "message": "Invalid OTP",
        "attempts_remaining": max(0, 3 - TOTP[device]["attempts"])
    }

@app.get("/status/{device}")
async def get_status(device: str):
    """Get device status with analytics"""
    
    if device not in STATE:
        return {
            "score": 0,
            "action": "INIT",
            "status": "NOT_INITIALIZED"
        }
    
    state = STATE[device]
    return {
        "score": state.get("score", 0),
        "action": state.get("action", "INIT"),
        "risk_level": "HIGH" if state.get("score", 0) > 70 else "MEDIUM" if state.get("score", 0) > 40 else "LOW",
        "verified_count": state.get("verified_count", 0),
        "attempts": state.get("attempts", 0),
        "last_seen": state.get("last_seen"),
        "risk_factors": state.get("risk_factors", {})
    }

@app.get("/analytics")
async def get_analytics():
    """Dashboard analytics endpoint"""
    
    total_events = len(ANALYTICS["events"])
    blocked_rate = (ANALYTICS["blocked_attempts"] / max(total_events, 1)) * 100
    
    return {
        "total_events": total_events,
        "blocked_attempts": ANALYTICS["blocked_attempts"],
        "verified_count": ANALYTICS["verified_count"],
        "block_rate_percent": round(blocked_rate, 2),
        "active_devices": len(STATE),
        "recent_events": ANALYTICS["events"][-20:]
    }

@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "devices_monitored": len(STATE),
        "timestamp": datetime.now().isoformat()
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8000)
