import requests
import time
import random
import os
from datetime import datetime

DEVICE = os.getenv("DEVICE_ID", "device-1")
SERVER_URL = os.getenv("SERVER_URL", "http://127.0.0.1:8000")

# Simulated device context
USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
DEVICE_FEATURES = {
    "device_id": DEVICE,
    "user_agent": USER_AGENT,
    "ip_address": "192.168.1.100",  # In production, get real IP
    "latitude": 12.9716,  # Bangalore
    "longitude": 77.5946
}

login_attempts = 1
session_duration = 1
failed_attempts = 0
max_retries = 3

def send_auth_request():
    """Send authentication request with enhanced data"""
    global login_attempts, session_duration, failed_attempts
    
    try:
        payload = {
            "login_attempts": login_attempts,
            "session_duration_mins": session_duration,
            "device_id": DEVICE,
            "user_agent": USER_AGENT,
            "ip_address": DEVICE_FEATURES["ip_address"],
            "latitude": DEVICE_FEATURES["latitude"],
            "longitude": DEVICE_FEATURES["longitude"]
        }
        
        response = requests.post(
            f"{SERVER_URL}/auth",
            json=payload,
            timeout=5
        )
        
        result = response.json()
        
        # Adaptive logging
        status_emoji = {
            "ALLOW": "✅",
            "FACE": "👤",
            "TOTP": "🔐",
            "CHALLENGE": "⚠️",
            "DENY": "🚫"
        }
        
        emoji = status_emoji.get(result.get("action"), "❓")
        print(f"[{datetime.now().strftime('%H:%M:%S')}] {emoji} Score: {result.get('score')}/100 | "
              f"Action: {result.get('action')} | Risk: {result.get('risk_level')}")
        
        # Only increase on clean responses
        if response.status_code == 200:
            session_duration += 1
            failed_attempts = 0
        
        return result
        
    except requests.exceptions.RequestException as e:
        print(f"❌ Connection error: {e}")
        failed_attempts += 1
        
        if failed_attempts > max_retries:
            print(f"⚠️ Max retries exceeded. Backing off...")
            time.sleep(30)
            failed_attempts = 0

def check_health():
    """Health check to ensure server is running"""
    try:
        response = requests.get(f"{SERVER_URL}/health", timeout=2)
        return response.status_code == 200
    except:
        return False

# Main loop
print(f"🛡️ Campus Fortress Client Agent Started")
print(f"📍 Device: {DEVICE} | Server: {SERVER_URL}")
print("-" * 60)

wait_time = 10

while True:
    try:
        if not check_health():
            print("⚠️ Server not responding. Retrying...")
            time.sleep(5)
            continue
        
        send_auth_request()
        time.sleep(wait_time)
        
    except KeyboardInterrupt:
        print("\n👋 Client agent stopped.")
        break
    except Exception as e:
        print(f"❌ Unexpected error: {e}")
        time.sleep(10)
