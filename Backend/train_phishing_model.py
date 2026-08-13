import os
import json
import joblib
import pandas as pd
import numpy as np
import xgboost as xgb
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

# ==========================================
# CONFIGURATION
# ==========================================
MODELS_DIR = "models"
MODEL_OUTPUT_PATH = os.path.join(MODELS_DIR, "phishing_xgb.json")
FEATURES_OUTPUT_PATH = os.path.join(MODELS_DIR, "phishing_feature_columns.joblib")

# The exact 30 features expected by Layer 6 in phishing_engine.py
FEATURE_COLUMNS = [
    "url_length", "dot_count", "hyphen_count", "has_at_symbol", "is_ip_address",
    "domain_entropy", "path_depth", "query_param_count", "has_https",
    "high_risk_tld", "brand_impersonation", "domain_age_days", "whois_privacy",
    "ssl_valid", "cert_age_days", "is_shortener", "has_login_form",
    "has_password_field", "redirect_count", "external_form_actions",
    "js_obfuscation_indicators", "hidden_iframes", "title_brand_mismatch",
    "suspicious_keyword_count", "has_homoglyphs", "is_punycode",
    "non_standard_port", "subdomain_count", "san_count", "dangerous_protocol"
]

def generate_synthetic_data(num_samples=10000):
    """
    Generates a synthetic dataset for demonstration purposes.
    In a real scenario (like Google Colab), replace this with loading a real dataset
    like the PhiUSIIL Phishing URL Dataset (https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)
    """
    print(f"Generating synthetic dataset with {num_samples} samples...")
    np.random.seed(42)
    
    # 50% phishing (label=1), 50% safe (label=0)
    labels = np.random.randint(0, 2, num_samples)
    data = []
    
    for label in labels:
        if label == 1:
            # Phishing-like features
            row = [
                np.random.randint(50, 250), # url_length
                np.random.randint(2, 8),    # dot_count
                np.random.randint(1, 5),    # hyphen_count
                np.random.choice([0, 1], p=[0.8, 0.2]), # has_at_symbol
                np.random.choice([0, 1], p=[0.9, 0.1]), # is_ip_address
                np.random.uniform(3.5, 5.0), # domain_entropy (higher)
                np.random.randint(1, 6),    # path_depth
                np.random.randint(0, 4),    # query_param_count
                np.random.choice([0, 1], p=[0.4, 0.6]), # has_https (less likely)
                np.random.choice([0, 1], p=[0.7, 0.3]), # high_risk_tld
                np.random.choice([0, 1], p=[0.6, 0.4]), # brand_impersonation
                np.random.randint(1, 100),  # domain_age_days (young)
                np.random.choice([0, 1], p=[0.3, 0.7]), # whois_privacy (likely)
                np.random.choice([0, 1], p=[0.6, 0.4]), # ssl_valid
                np.random.randint(1, 30),   # cert_age_days (young)
                np.random.choice([0, 1], p=[0.8, 0.2]), # is_shortener
                np.random.choice([0, 1], p=[0.4, 0.6]), # has_login_form
                np.random.choice([0, 1], p=[0.5, 0.5]), # has_password_field
                np.random.randint(0, 4),    # redirect_count
                np.random.choice([0, 1], p=[0.7, 0.3]), # external_form_actions
                np.random.randint(0, 3),    # js_obfuscation_indicators
                np.random.randint(0, 2),    # hidden_iframes
                np.random.choice([0, 1], p=[0.8, 0.2]), # title_brand_mismatch
                np.random.randint(1, 5),    # suspicious_keyword_count
                np.random.choice([0, 1], p=[0.9, 0.1]), # has_homoglyphs
                np.random.choice([0, 1], p=[0.95, 0.05]), # is_punycode
                np.random.choice([0, 1], p=[0.9, 0.1]), # non_standard_port
                np.random.randint(0, 5),    # subdomain_count
                np.random.randint(1, 10),   # san_count
                np.random.choice([0, 1], p=[0.95, 0.05]), # dangerous_protocol
            ]
        else:
            # Safe-like features
            row = [
                np.random.randint(20, 80),  # url_length
                np.random.randint(1, 3),    # dot_count
                np.random.randint(0, 2),    # hyphen_count
                0,                          # has_at_symbol
                0,                          # is_ip_address
                np.random.uniform(2.0, 3.5), # domain_entropy (lower)
                np.random.randint(0, 3),    # path_depth
                np.random.randint(0, 2),    # query_param_count
                np.random.choice([0, 1], p=[0.05, 0.95]), # has_https (likely)
                0,                          # high_risk_tld
                0,                          # brand_impersonation
                np.random.randint(365, 3650), # domain_age_days (old)
                np.random.choice([0, 1], p=[0.8, 0.2]), # whois_privacy
                np.random.choice([0, 1], p=[0.05, 0.95]), # ssl_valid
                np.random.randint(90, 365), # cert_age_days
                np.random.choice([0, 1], p=[0.95, 0.05]), # is_shortener
                np.random.choice([0, 1], p=[0.8, 0.2]), # has_login_form
                np.random.choice([0, 1], p=[0.9, 0.1]), # has_password_field
                np.random.randint(0, 2),    # redirect_count
                0,                          # external_form_actions
                0,                          # js_obfuscation_indicators
                0,                          # hidden_iframes
                0,                          # title_brand_mismatch
                np.random.randint(0, 2),    # suspicious_keyword_count
                0,                          # has_homoglyphs
                0,                          # is_punycode
                0,                          # non_standard_port
                np.random.randint(0, 2),    # subdomain_count
                np.random.randint(10, 100), # san_count
                0,                          # dangerous_protocol
            ]
        data.append(row)
        
    df = pd.DataFrame(data, columns=FEATURE_COLUMNS)
    df['label'] = labels
    return df

def main():
    print("=== CyberRakshak Phishing ML Model Trainer ===")
    
    # 1. Load or Generate Data
    # To use a real dataset, uncomment and modify below:
    # df = pd.read_csv("path/to/real_phishing_dataset.csv")
    # Make sure to map the dataset columns to FEATURE_COLUMNS
    df = generate_synthetic_data(num_samples=20000)
    
    X = df[FEATURE_COLUMNS]
    y = df['label']
    
    # 2. Split Data
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    print(f"Training on {len(X_train)} samples, testing on {len(X_test)} samples.")
    
    # 3. Train XGBoost Model
    print("Training XGBoost Classifier...")
    model = xgb.XGBClassifier(
        n_estimators=100,
        learning_rate=0.1,
        max_depth=6,
        subsample=0.8,
        colsample_bytree=0.8,
        random_state=42,
        eval_metric='logloss',
        use_label_encoder=False
    )
    
    model.fit(X_train, y_train)
    
    # 4. Evaluate Model
    print("\nEvaluating model...")
    y_pred = model.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    print(f"Accuracy: {accuracy * 100:.2f}%")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred))
    
    # 5. Save Model and Features
    if not os.path.exists(MODELS_DIR):
        os.makedirs(MODELS_DIR)
        
    print(f"\nSaving model to {MODEL_OUTPUT_PATH}...")
    model.save_model(MODEL_OUTPUT_PATH)
    
    print(f"Saving feature columns to {FEATURES_OUTPUT_PATH}...")
    joblib.dump(FEATURE_COLUMNS, FEATURES_OUTPUT_PATH)
    
    print("\n✅ Training complete! The Phishing Fortress Layer 6 is now ready.")
    print("Move the models/ directory contents to the Backend/models/ directory of CyberRakshak.")

if __name__ == "__main__":
    main()
