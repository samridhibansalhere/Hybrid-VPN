import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split, GridSearchCV
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
from imblearn.over_sampling import SMOTE
import joblib

# -------------------------
# LABEL MAPPING
# -------------------------
def map_label(x):
    x = str(x).strip().lower()
    if x == "tor":
        return 2
    elif x == "vpn":
        return 1
    else:
        return 0

# -------------------------
# LOAD DATA
# -------------------------
data = pd.read_csv("darknet.csv")
data["target"] = data.iloc[:, -2]

# -------------------------
# FEATURE ENGINEERING
# -------------------------
data["packet_count"] = data["Total Fwd Packet"] + data["Total Bwd packets"]
data["byte_count"] = data["Total Length of Fwd Packet"] + data["Total Length of Bwd Packet"]
data["avg"] = data["Packet Length Mean"]
data["std"] = data["Packet Length Std"]
data["min"] = data["Packet Length Min"]
data["max"] = data["Packet Length Max"]
data["duration"] = data["Flow Duration"]

data["pps"] = data["packet_count"] / (data["duration"] + 1)

data["fwd"] = data["Total Fwd Packet"]
data["bwd"] = data["Total Bwd packets"]
data["fwd_bytes"] = data["Total Length of Fwd Packet"]
data["bwd_bytes"] = data["Total Length of Bwd Packet"]
data["ratio"] = data["fwd"] / (data["bwd"] + 1)

# -------------------------
# LABEL
# -------------------------
data["label"] = data["target"].apply(map_label)

# -------------------------
# FEATURES
# -------------------------
features = [
    "packet_count","byte_count","avg","std","min","max",
    "duration","pps",
    "fwd","bwd","fwd_bytes","bwd_bytes","ratio"
]

X = data[features].fillna(0)
y = data["label"]

# -------------------------
# TRAIN TEST SPLIT
# -------------------------
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

# -------------------------
# SMOTE (ONLY ON TRAIN)
# -------------------------
smote = SMOTE(random_state=42)
X_train_res, y_train_res = smote.fit_resample(X_train, y_train)

print("Before SMOTE:", y_train.value_counts())
print("After SMOTE:", pd.Series(y_train_res).value_counts())

# -------------------------
# MODEL TUNING (GRID SEARCH)
# -------------------------
param_grid = {
    "n_estimators": [200, 300],
    "max_depth": [10, 15, None],
    "min_samples_split": [2, 5],
    "min_samples_leaf": [1, 2]
}

rf = RandomForestClassifier(random_state=42)

grid = GridSearchCV(
    rf,
    param_grid,
    cv=3,                 # keep small (fast)
    scoring="f1_weighted",
    n_jobs=-1
)

grid.fit(X_train_res, y_train_res)

# best model
model = grid.best_estimator_

print("\n🔥 Best Parameters:", grid.best_params_)

# -------------------------
# PREDICTION
# -------------------------
y_pred = model.predict(X_test)

# -------------------------
# EVALUATION
# -------------------------
print("\n✅ Accuracy:", accuracy_score(y_test, y_pred))

print("\n📊 Classification Report:")
print(classification_report(y_test, y_pred))

print("\n📉 Confusion Matrix:")
print(confusion_matrix(y_test, y_pred))

# -------------------------
# SAVE MODEL
# -------------------------
joblib.dump(model, "model.pkl")

print("\n💾 Model saved as model.pkl")