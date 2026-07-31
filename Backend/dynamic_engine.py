"""
Dynamic Analysis Engine Module (Kernel-Level Edition)
Role: Automate the ADB Sandbox, execute Scorched Earth teardown, capture low-level 
    Linux syscalls using `strace`, and run XGBoost Inference.
"""

import os
import subprocess
import time
import pandas as pd
import xgboost as xgb
import joblib
from androguard.core.apk import APK

# ==========================================
# 1. SYSTEM PATHS & CONFIGURATION
# ==========================================
ADB_PATH = r"D:\Android\SDK\platform-tools\adb.exe" # Assuming ADB is in system PATH, or provide full path

# Dynamic paths for the newly trained Brain 2 Champion Models
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODELS_DIR = os.path.join(BASE_DIR, 'models')
MODEL_PATH = os.path.join(MODELS_DIR, 'brain2_xgb_champion.json')
FEATURES_PATH = os.path.join(MODELS_DIR, 'kronodroid_feature_columns.joblib')

# ==========================================
# 2. AUTONOMOUS SELF-HEALING LOGIC
# ==========================================
def ensure_emulator_alive():
    print("\n[System] Verifying Sandbox integrity before detonation...")
    try:
        # Elevate to root so we have permissions to attach strace to processes
        subprocess.run([ADB_PATH, "root"], capture_output=True, check=False)
        result = subprocess.run([ADB_PATH, "devices"], capture_output=True, text=True, timeout=10)
        
        if "emulator-" not in result.stdout:
            print("[System Warning] Emulator is offline! Please start it via app.py or manually.")
            return False
            
        subprocess.run([ADB_PATH, "shell", "setenforce", "0"], capture_output=True, check=False)
        return True
    except Exception as e:
        print(f"[System Error] Health check failed: {e}")
        return False

# ==========================================
# 3. CORE HELPER FUNCTIONS
# ==========================================
def get_package_name(apk_path):
    try:
        apk = APK(apk_path)
        return apk.get_package()
    except Exception as e:
        print(f"[Sandbox Error] Could not extract package name: {e}")
        return None

def parse_strace_output(strace_text, target_syscalls):
    """
    Scans the raw output table from `strace -c` and extracts exact call frequencies.
    """
    frequencies = {syscall: 0 for syscall in target_syscalls}
    
    for line in strace_text.split('\n'):
        parts = line.strip().split()
        if len(parts) >= 4:
            syscall_name = parts[-1]
            if syscall_name in target_syscalls:
                try:
                    calls_str = parts[-2] if len(parts) == 5 else parts[-3]
                    if not calls_str.isdigit() and len(parts) >= 6:
                        calls_str = parts[-4]
                        
                    if calls_str.isdigit():
                        frequencies[syscall_name] += int(calls_str)
                except Exception:
                    continue
                    
    total_extracted = sum(frequencies.values())
    print(f"[Brain 2] Extracted {total_extracted} total target syscalls.")
    
    print(f"\n[Sandbox Debug] RAW STRACE OS OUTPUT:\n{strace_text.strip()}\n")
        
    return frequencies

# ==========================================
# 4. MAIN DETONATION PIPELINE
# ==========================================
def run_dynamic_analysis(apk_path: str) -> dict:
    if not os.path.exists(apk_path):
        return {"status": "error", "dynamic_score": 0.0, "message": "File not found"}

    package_name = get_package_name(apk_path)
    if not package_name:
        return {"status": "error", "dynamic_score": 0.0, "message": "Invalid APK package"}

    ensure_emulator_alive()
    print(f"\n[Sandbox] === STARTING DYNAMIC DETONATION: {package_name} ===")
    
    try:
        # Step 1: Install with the "-g" cheat code to auto-grant all permissions
        print(f"[Sandbox] Installing {package_name} with auto-granted permissions...")
        subprocess.run([ADB_PATH, "install", "-t", "-g", apk_path], capture_output=True, timeout=60)
        
        # Step 2: Wake up the app gently to generate a Process ID (PID)
        print(f"[Sandbox] Waking up {package_name} to generate PID...")
        try:
            subprocess.run([ADB_PATH, "shell", "monkey", "-p", package_name, "1"], capture_output=True, timeout=10)
        except subprocess.TimeoutExpired:
            print(f"[Sandbox Warning] Initial wake-up command timed out, but app is likely awake. Proceeding...")
        
        time.sleep(2)
        
        # Step 3: Isolate the Process ID (PID)
        pid_result = subprocess.run(
            [ADB_PATH, "shell", "pidof", package_name], 
            capture_output=True, text=True
        )
        app_pid = pid_result.stdout.strip()

        raw_strace = ""
        if app_pid and app_pid.isdigit():
            print(f"[Sandbox] PID {app_pid} isolated. Starting background strace surveillance (60s strict window)...")
            
            # Step 4: Start strace (Enforcing exactly 60 seconds to match the AI training data)
            strace_cmd = [ADB_PATH, "shell", f"timeout -s 2 60 strace -c -p {app_pid}"]
            strace_process = subprocess.Popen(strace_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            
            # Step 5: Unleash Monkey attack
            # 🚨 FIX 1: Added --throttle 100 so it mimics a real human for ~50 seconds!
            print(f"[Sandbox] Triggering payload with Monkey tool (Human speed: 500 events)...")
            try:
                subprocess.run(
                    [ADB_PATH, "shell", "monkey", "-p", package_name, "--throttle", "100", "--ignore-crashes", "--ignore-timeouts", "--ignore-security-exceptions", "-v", "500"], 
                    capture_output=True, timeout=60
                )
            except subprocess.TimeoutExpired:
                print(f"[Sandbox Warning] Monkey tool reached 60s limit. Proceeding to evidence extraction...")
            
            # Step 6: Wait for strace to finish recording and grab the math table
            # 🚨 FIX 2 & 3: Waiting out the full 60 seconds and gracefully killing to prevent data wipes!
            print(f"[Sandbox] Finalizing 60-second surveillance window and compiling math table...")
            try:
                # We give Python 75 seconds total to wait for the 60-second Android process to finish
                stdout, stderr = strace_process.communicate(timeout=75)
                raw_strace = stderr + "\n" + stdout
            except subprocess.TimeoutExpired:
                # 🚨 If it hangs, we gracefully send an INT signal via ADB instead of brutally killing it
                subprocess.run([ADB_PATH, "shell", "pkill", "-2", "strace"], capture_output=True)
                stdout, stderr = strace_process.communicate()
                raw_strace = stderr + "\n" + stdout
        else:
            print(f"[Sandbox Warning] App crashed immediately. Cannot attach strace.")

        print(f"[Brain 2] Loading KronoDroid feature alignment...")
        target_syscalls = []
        if os.path.exists(FEATURES_PATH):
            target_syscalls = joblib.load(FEATURES_PATH)
            if hasattr(target_syscalls, 'tolist'):
                target_syscalls = target_syscalls.tolist()
        else:
            print("[Brain 2 Error] Feature sequence missing! Inference will fail.")
            
        # Parse the raw math
        syscall_frequencies = parse_strace_output(raw_strace, target_syscalls)
        
        calculated_score = 0.0
        try:
            if not os.path.exists(MODEL_PATH):
                raise FileNotFoundError("Champion model not found!")
                
            features_list = [syscall_frequencies.get(api, 0) for api in target_syscalls]
            features_df = pd.DataFrame([features_list], columns=target_syscalls)
            
            model = xgb.XGBClassifier()
            model.load_model(MODEL_PATH)
            
            prediction = model.predict_proba(features_df)
            malware_probability = prediction[0][1] 
            
            calculated_score = float(round(malware_probability * 100, 2))
            print(f"[Brain 2] ✅ XGBoost Inference Complete. True Behavioral Score: {calculated_score}%")
            
        except Exception as ml_err:
            print(f"[Brain 2 Warning] ML Failed: {ml_err}")
            calculated_score = 0.0

        return {
            "status": "success",
            "dynamic_score": calculated_score,
            "message": "Detonation successful."
        }

    except Exception as e:
        print(f"[Sandbox Error] Fatal exception: {e}")
        return {"status": "error", "dynamic_score": 0.0, "message": str(e)}

    finally:
        print(f"[Sandbox] Executing Scorched Earth Teardown...")
        try:
            subprocess.run([ADB_PATH, "uninstall", package_name], capture_output=True, timeout=30)
            print(f"[Sandbox] === ENVIRONMENT STERILIZED ===\n")
        except Exception as teardown_err:
            print(f"[Sandbox Error] Teardown failed: {teardown_err}\n")