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
        # Elevate root so we have permissions to attach strace to processes
        subprocess.run([ADB_PATH, "root"], capture_output=True, check=False)
        time.sleep(1)
        subprocess.run([ADB_PATH, "shell", "setenforce", "0"], capture_output=True, check=False)
        
        # Clean the entire temporary disk of the emulator so it remains safe & saves space
        print("[System] Cleaning emulator disk space...")
        subprocess.run([ADB_PATH, "shell", "rm", "-rf", "/data/local/tmp/*"], capture_output=True, check=False)
        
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
        # Dynamic timeout: base 180s + 1s per MB of APK size (handles 300MB+ APKs)
        apk_size_mb = os.path.getsize(apk_path) / (1024 * 1024)
        install_timeout = max(180, int(120 + apk_size_mb * 2))  # e.g. 271MB -> 662s
        print(f"[Sandbox] Installing {package_name} (APK size: {apk_size_mb:.1f} MB, timeout: {install_timeout}s)...")

        install_success = False

        # --- Strategy 1: Direct ADB install (works for most APKs) ---
        try:
            install_res = subprocess.run(
                [ADB_PATH, "install", "-r", "-t", "-g", "-d", apk_path],
                capture_output=True, text=True, timeout=install_timeout
            )
            if install_res.returncode == 0 or "Success" in install_res.stdout:
                install_success = True
                print(f"[Sandbox] Direct install succeeded.")
            else:
                err_msg = install_res.stderr.strip() or install_res.stdout.strip()
                print(f"[Sandbox Warning] Direct install failed: {err_msg}. Trying push fallback...")
        except subprocess.TimeoutExpired:
            print(f"[Sandbox Warning] Direct install timed out after {install_timeout}s. Trying push fallback...")

        # --- Strategy 2: Push to device + pm install (reliable for very large APKs) ---
        if not install_success:
            remote_apk_path = f"/data/local/tmp/{os.path.basename(apk_path)}"
            push_timeout = max(180, int(apk_size_mb * 3))  # generous push window
            try:
                print(f"[Sandbox] Pushing APK to device ({push_timeout}s window)...")
                push_res = subprocess.run(
                    [ADB_PATH, "push", apk_path, remote_apk_path],
                    capture_output=True, text=True, timeout=push_timeout
                )
                if push_res.returncode == 0:
                    print(f"[Sandbox] Push complete. Running on-device pm install...")
                    pm_res = subprocess.run(
                        [ADB_PATH, "shell", "pm", "install", "-r", "-t", "-g", "-d", remote_apk_path],
                        capture_output=True, text=True, timeout=install_timeout
                    )
                    if pm_res.returncode == 0 or "Success" in pm_res.stdout:
                        install_success = True
                        print(f"[Sandbox] Push+pm install succeeded.")
                    else:
                        pm_err = pm_res.stderr.strip() or pm_res.stdout.strip()
                        print(f"[Sandbox Error] pm install failed: {pm_err}")
                else:
                    print(f"[Sandbox Error] ADB push failed: {push_res.stderr.strip()}")
            except subprocess.TimeoutExpired:
                print(f"[Sandbox Error] Push/pm install timed out.")
            finally:
                # Clean up the pushed APK from device regardless
                subprocess.run([ADB_PATH, "shell", "rm", "-f", remote_apk_path], capture_output=True, timeout=10)

        if not install_success:
            print(f"[Sandbox Error] All installation strategies exhausted for {package_name}.")
            return {"status": "error", "dynamic_score": 0.0, "message": f"APK Install Failed - all strategies exhausted ({apk_size_mb:.0f}MB file)"}
        
        # Step 2: Launch the main activity or trigger launcher event
        print(f"[Sandbox] Launching {package_name} (Activity: {main_activity or 'Launcher'})...")
        try:
            if main_activity:
                subprocess.run([ADB_PATH, "shell", "am", "start", "-n", f"{package_name}/{main_activity}"], capture_output=True, timeout=20)
            else:
                subprocess.run([ADB_PATH, "shell", "monkey", "-p", package_name, "-c", "android.intent.category.LAUNCHER", "1"], capture_output=True, timeout=20)
        except subprocess.TimeoutExpired:
            print(f"[Sandbox Warning] Launch command timed out, but app might still be starting...")
        
        time.sleep(2)
        
        # Step 3: Isolate PID
        app_pid = get_app_pid(package_name)
        if not app_pid:
            # Fallback launch if app needed an extra second to create its process
            print(f"[Sandbox] PID not found on initial check. Triggering secondary wake-up...")
            try:
                subprocess.run([ADB_PATH, "shell", "monkey", "-p", package_name, "1"], capture_output=True, timeout=20)
            except subprocess.TimeoutExpired:
                print(f"[Sandbox Warning] Secondary wake-up command timed out.")
            
            time.sleep(2)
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
