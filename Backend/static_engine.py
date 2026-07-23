import os
import numpy as np
import pandas as pd
import joblib
import warnings
from androguard.core.apk import APK
from sklearn.exceptions import InconsistentVersionWarning

# ==========================================
# 0. WARNING SUPPRESSION
# ==========================================
# Suppress the scikit-learn version mismatch warning
warnings.filterwarnings("ignore", category=InconsistentVersionWarning)


# ==========================================
# 1. PATH SETUP & CONFIGURATION
# ==========================================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODELS_DIR = os.path.join(BASE_DIR, 'models')

# Paths to the ML model and the saved training columns
MODEL_PATH = os.path.join(MODELS_DIR, 'brain1_rf.joblib')
FEATURES_PATH = os.path.join(MODELS_DIR, 'drebin_feature_column.joblib')

# Load the feature columns dynamically
try:
    if os.path.exists(FEATURES_PATH):
        DREBIN_FEATURE_COLUMNS = joblib.load(FEATURES_PATH)
        # Ensure it's a standard Python list
        if hasattr(DREBIN_FEATURE_COLUMNS, 'tolist'):
            DREBIN_FEATURE_COLUMNS = DREBIN_FEATURE_COLUMNS.tolist()
    else:
        print(f"⚠️ Warning: Feature columns not found at {FEATURES_PATH}. Using empty list. Model will likely fail.")
        DREBIN_FEATURE_COLUMNS = []
except Exception as e:
    print(f"❌ FATAL ERROR loading feature columns: {e}")
    DREBIN_FEATURE_COLUMNS = []


# ==========================================
# 2. CORE FUNCTIONS
# ==========================================
def extract_permissions(apk_path):
    """
    Uses Androguard to extract requested permissions from the AndroidManifest.xml.
    """
    print(f"[Brain 1] Extracting permissions for: {os.path.basename(apk_path)}...")
    try:
        # Load the APK without fully decompiling the heavy java code
        apk_obj = APK(apk_path)
        permissions = apk_obj.get_permissions()
        
        # Extra safety check: ensure Androguard didn't silently return None
        permissions = permissions or []
        
        print(f"[Brain 1] Found {len(permissions)} permissions.")
        return permissions
    except Exception as e:
        print(f"[Brain 1] ❌ Error extracting permissions via Androguard: {e}")
        return []

def vectorize_and_pad(extracted_permissions):
    """
    Dimensionality Padding: Matches extracted permissions to the model's exact shape.
    Converts to a 2D Pandas DataFrame to suppress scikit-learn feature name warnings.
    """
    # 100% Bulletproof Fallback: If None is passed, convert it to an empty list
    extracted_permissions = extracted_permissions or []
    
    # Create an array of zeros matching the exact size of our training data
    feature_vector = np.zeros(len(DREBIN_FEATURE_COLUMNS))
    
    # CLEANING: Strip packages to just the core name (e.g., 'android.permission.INTERNET' -> 'INTERNET')
    cleaned_model_features = [str(f).split('.')[-1].upper() for f in DREBIN_FEATURE_COLUMNS]
    cleaned_extracted_perms = [str(p).split('.')[-1].upper() for p in extracted_permissions]
    
    # Flip to 1 if the APK requested the permission
    matches_found = 0
    for i, feature in enumerate(cleaned_model_features):
        if feature in cleaned_extracted_perms:
            feature_vector[i] = 1
            matches_found += 1
            
    print(f"[Brain 1] Mapped {matches_found} permissions to model features. Padding the rest.")
    
    # Return as a Pandas DataFrame with original column names to fix the UserWarning
    return pd.DataFrame(feature_vector.reshape(1, -1), columns=DREBIN_FEATURE_COLUMNS)

def run_static_analysis(apk_path):
    """
    Main orchestration function to be called by Niranjan's app.py.
    Takes an APK path, extracts, pads, and returns a malware probability score.
    """
    # 1. Ensure the model exists
    if not os.path.exists(MODEL_PATH):
        print(f"[Brain 1] ❌ Model not found at {MODEL_PATH}.")
        return 0.0, [] # Return safe 0.0 if model is missing to prevent full server crash

    # 2. Extract raw permissions
    permissions = extract_permissions(apk_path)
    
    if not permissions:
        print("[Brain 1] ⚠️ No permissions found or APK is malformed. Vectorizing as all zeros.")
        
    # 3. Vectorize and Pad (Fixing Dimensionality)
    vector_df = vectorize_and_pad(permissions)
    
    # 4. Load Model and Predict
    try:
        model = joblib.load(MODEL_PATH)
        
        # predict_proba returns [[prob_benign, prob_malicious]]
        prediction = model.predict_proba(vector_df)
        malware_probability = prediction[0][1] 
        
        # Convert to percentage (e.g., 0.987 -> 98.7)
        score_percentage = round(malware_probability * 100, 2)
        
        print(f"[Brain 1] ✅ Static Analysis Complete. Threat Score: {score_percentage}%")
        return score_percentage, permissions

    except Exception as e:
        print(f"[Brain 1] ❌ Fatal ML Error during Static Analysis inference: {e}")
        return 0.0, permissions

# ==========================================
# 3. STANDALONE TESTING
# ==========================================
if __name__ == "__main__":
    # If Nageshwar runs `python static_engine.py` directly, it will test a dummy file.
    test_apk = os.path.join(BASE_DIR, 'uploads', 'Clock.apk')
    
    print("\n--- CyberRakshak Brain 1 Local Diagnostics ---")
    if os.path.exists(test_apk):
        score, perms = run_static_analysis(test_apk)
        print(f"Final Output Score: {score}%")
        print(f"Extracted Permissions: {perms}")
    else:
        print(f"To test this script directly, place an APK file at: {test_apk}")