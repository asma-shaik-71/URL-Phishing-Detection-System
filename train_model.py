import joblib
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from allowlist import load_tranco
from features import NUM_COLS, make_row

# 1. Dataset (1 = legit hai, isliye ulta)
df = pd.read_csv("dataset.csv", usecols=["URL", "label"])
rows = pd.DataFrame([make_row(u) for u in df["URL"]])
rows["phish"] = (1 - df["label"]).values

# 2. Tranco: rank 2001 se 50000 training ke liye, top 2000 sirf test ke liye
tr = load_tranco()
top2000 = tr[tr["rank"] <= 2000]["domain"].tolist()
mid = tr[(tr["rank"] > 2000) & (tr["rank"] <= 50000)]["domain"]

tr_rows = pd.DataFrame([make_row(d) for d in mid])
tr_rows["phish"] = 0

rows = pd.concat([rows, tr_rows], ignore_index=True)
rows = rows[rows["host"] != ""].drop_duplicates(subset="host")

top_rows = pd.DataFrame([make_row(d) for d in top2000])
rows = rows[~rows["host"].isin(set(top_rows["host"]))]   # top 2000 training se bahar

print("Training hosts:", len(rows), "| phishing share:", round(rows["phish"].mean(), 3))

X = rows[["host"] + NUM_COLS]
y = rows["phish"]
X_tr, X_te, y_tr, y_te = train_test_split(
    X, y, test_size=0.2, stratify=y, random_state=42
)

# 3. Model
pre = ColumnTransformer([
    ("txt", TfidfVectorizer(analyzer="char", ngram_range=(3, 5), min_df=20,
                            max_features=60000, sublinear_tf=True), "host"),
    ("num", StandardScaler(), NUM_COLS),
])
model = Pipeline([
    ("pre", pre),
    ("clf", LogisticRegression(max_iter=500, class_weight="balanced")),
])

print("Training (1 se 3 minute)...")
model.fit(X_tr, y_tr)

pred = model.predict(X_te)
print("\n===== Test set =====")
print(classification_report(y_te, pred, target_names=["legit", "phishing"]))
print("Confusion matrix:\n", confusion_matrix(y_te, pred))

# 4. Fair check: model ne top-2000 popular sites kabhi nahi dekhe
p = model.predict_proba(top_rows[["host"] + NUM_COLS])[:, 1]
print(f"\nTop-2000 popular sites jinhe model ne legit maana (<50%): "
      f"{round((p < 0.5).mean() * 100, 1)}%")
top_rows["p"] = p
print("Sabse zyada galat flag hue:")
print(top_rows.sort_values("p", ascending=False)[["host", "p"]].head(10).to_string(index=False))

joblib.dump(model, "model.pkl")
print("\nSaved: model.pkl")