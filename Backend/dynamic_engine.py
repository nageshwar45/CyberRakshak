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
ADB_PATH = r"C:\Users\Laxman\AppData\Local\Android\Sdk\platform-tools\adb.exe"
EMULATOR_PATH = r"C:\Users\Laxman\AppData\Local\Android\Sdk\emulator\emulator.exe"
AVD_NAME = "Pixel_5"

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
        # Check active ADB devices
        subprocess.run([ADB_PATH, "root"], capture_output=True, check=False)
        result = subprocess.run([ADB_PATH, "devices"], capture_output=True, text=True, timeout=10)
        
        # Verify if an emulator is online in 'device' mode (not offline)
        device_online = False
        for line in result.stdout.splitlines():
            if "emulator-" in line and "device" in line and "offline" not in line:
                device_online = True
                break
                
        if not device_online:
            print("[System Warning] Emulator is offline or not running. Attempting self-healing...")
            
            # Kill stale offline emulator processes if present
            if "emulator-" in result.stdout and "offline" in result.stdout:
                print("[System] Clearing stale offline emulator process...")
                subprocess.run(["taskkill", "/F", "/IM", "qemu-system-x86_64-headless.exe"], capture_output=True)
                subprocess.run(["taskkill", "/F", "/IM", "qemu-system-x86_64.exe"], capture_output=True)
                subprocess.run(["taskkill", "/F", "/IM", "emulator.exe"], capture_output=True)
                subprocess.run([ADB_PATH, "kill-server"], capture_output=True)
                time.sleep(2)
                subprocess.run([ADB_PATH, "start-server"], capture_output=True)
                time.sleep(1)

            # Boot emulator if available
            if os.path.exists(EMULATOR_PATH):
                print(f"[System] Booting emulator {AVD_NAME}...")
                subprocess.Popen([
                    EMULATOR_PATH,
                    "-avd", AVD_NAME,
                    "-no-window",
                    "-no-audio"
                ])
                print("[System] Waiting for emulator to respond to ADB...")
                try:
                    subprocess.run([ADB_PATH, "wait-for-device"], timeout=45)
                except subprocess.TimeoutExpired:
                    print("[System Warning] ADB wait-for-device timed out.")
                
                # Poll sys.boot_completed
                for _ in range(30):
                    boot_check = subprocess.run([ADB_PATH, "shell", "getprop", "sys.boot_completed"], capture_output=True, text=True)
                    if "1" in boot_check.stdout:
                        print("[System] Emulator fully booted!")
                        break
                    time.sleep(2)
            else:
                print("[System Error] Emulator binary not found!")
                return False

        # Elevate root so we have permissions to attach strace to processes
        subprocess.run([ADB_PATH, "root"], capture_output=True, check=False)
        time.sleep(1)
        subprocess.run([ADB_PATH, "shell", "setenforce", "0"], capture_output=True, check=False)
        return True
    except Exception as e:
        print(f"[System Error] Health check failed: {e}")
        return False

# ==========================================
# 3. CORE HELPER FUNCTIONS
# ==========================================
def get_package_info(apk_path):
    """
    Extracts package name and launcher main activity using androguard.
    """
    try:
        apk = APK(apk_path)
        package_name = apk.get_package()
        main_activity = apk.get_main_activity()
        return package_name, main_activity
    except Exception as e:
        print(f"[Sandbox Error] Could not extract APK metadata: {e}")
        return None, None

def get_app_pid(package_name):
    """
    Robustly queries the PID of the package using pidof and ps fallback.
    """
    # 1. Try pidof
    try:
        pid_result = subprocess.run(
            [ADB_PATH, "shell", "pidof", package_name], 
            capture_output=True, text=True, timeout=5
        )
        stdout_str = pid_result.stdout.strip()
        if stdout_str:
            pids = [p for p in stdout_str.split() if p.isdigit()]
            if pids:
                return pids[0]
    except Exception:
        pass

    # 2. Try ps -A fallback
    try:
        ps_result = subprocess.run(
            [ADB_PATH, "shell", "ps", "-A"], 
            capture_output=True, text=True, timeout=5
        )
        for line in ps_result.stdout.splitlines():
            if package_name in line:
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    return parts[1]
    except Exception:
        pass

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

    package_name, main_activity = get_package_info(apk_path)
    if not package_name:
        return {"status": "error", "dynamic_score": 0.0, "message": "Invalid APK package"}

    is_alive = ensure_emulator_alive()
    if not is_alive:
        print("[Sandbox Error] Cannot continue dynamic detonation without an active emulator.")
        return {"status": "error", "dynamic_score": 0.0, "message": "Emulator offline or unresponsive"}

    print(f"\n[Sandbox] === STARTING DYNAMIC DETONATION: {package_name} ===")
    
    try:
        # Step 1: Install with "-r -t -g" flags
        print(f"[Sandbox] Installing {package_name} with auto-granted permissions...")
        install_res = subprocess.run([ADB_PATH, "install", "-r", "-t", "-g", apk_path], capture_output=True, text=True, timeout=60)
        if install_res.returncode != 0 and "Success" not in install_res.stdout:
            err_msg = install_res.stderr.strip() or install_res.stdout.strip()
            print(f"[Sandbox Error] Installation failed: {err_msg}")
            return {"status": "error", "dynamic_score": 0.0, "message": f"APK Install Failed: {err_msg}"}
        
        # Step 2: Launch the main activity or trigger launcher event
        print(f"[Sandbox] Launching {package_name} (Activity: {main_activity or 'Launcher'})...")
        if main_activity:
            subprocess.run([ADB_PATH, "shell", "am", "start", "-n", f"{package_name}/{main_activity}"], capture_output=True, timeout=10)
        else:
            subprocess.run([ADB_PATH, "shell", "monkey", "-p", package_name, "-c", "android.intent.category.LAUNCHER", "1"], capture_output=True, timeout=10)
        
        time.sleep(2)
        
        # Step 3: Isolate PID
        app_pid = get_app_pid(package_name)
        if not app_pid:
            # Fallback launch if app needed an extra second to create its process
            print(f"[Sandbox] PID not found on initial check. Triggering secondary wake-up...")
            subprocess.run([ADB_PATH, "shell", "monkey", "-p", package_name, "1"], capture_output=True, timeout=10)
            time.sleep(1)
            app_pid = get_app_pid(package_name)

        raw_strace = ""
        if app_pid:
            print(f"[Sandbox] PID {app_pid} isolated. Starting background strace surveillance (60s strict window)...")
            
            # Step 4: Start strace (-f to follow threads/forks)
            strace_cmd = [ADB_PATH, "shell", f"timeout -s 2 60 strace -f -c -p {app_pid}"]
            strace_process = subprocess.Popen(strace_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            
            # Step 5: Unleash Monkey payload
            print(f"[Sandbox] Triggering payload with Monkey tool (Human speed: 500 events)...")
            try:
                subprocess.run(
                    [ADB_PATH, "shell", "monkey", "-p", package_name, "--throttle", "100", "--ignore-crashes", "--ignore-timeouts", "--ignore-security-exceptions", "-v", "500"], 
                    capture_output=True, timeout=60
                )
            except subprocess.TimeoutExpired:
                print(f"[Sandbox Warning] Monkey tool reached 60s limit. Proceeding to evidence extraction...")
            
            # Step 6: Finalize strace
            print(f"[Sandbox] Finalizing 60-second surveillance window and compiling math table...")
            try:
                stdout, stderr = strace_process.communicate(timeout=75)
                raw_strace = stderr + "\n" + stdout
            except subprocess.TimeoutExpired:
                subprocess.run([ADB_PATH, "shell", "pkill", "-2", "strace"], capture_output=True)
                stdout, stderr = strace_process.communicate()
                raw_strace = stderr + "\n" + stdout
        else:
            print(f"[Sandbox Warning] Could not isolate active process PID for {package_name}. App may require manual UI interaction or background service.")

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