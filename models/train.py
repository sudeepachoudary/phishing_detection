import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
import joblib
from features import extract_features

# Generate synthetic dataset
legitimate_urls = [
    'https://www.google.com',
    'https://www.facebook.com',
    'https://www.amazon.com',
    'https://www.youtube.com',
    'https://www.wikipedia.org',
    'https://www.twitter.com',
    'https://www.instagram.com',
    'https://www.linkedin.com',
    'https://www.github.com',
    'https://www.stackoverflow.com'
] * 50  # 500 samples

phishing_urls = [
    'http://www.g00gle.com/login',
    'https://faceb00k.com/secure',
    'http://amaz0n-update.com/account',
    'https://y0utube-free.com/win',
    'http://wikipedi4.org/password',
    'https://twitt3r-login.com',
    'https://instagrarn.com/update',
    'http://link3din.com/bank',
    'https://githu6.com/paypal',
    'http://stack0verflow.com/secure'
] * 50  # 500 samples

urls = legitimate_urls + phishing_urls
labels = [0] * len(legitimate_urls) + [1] * len(phishing_urls)  # 0: legitimate, 1: phishing

# Extract features
data = []
for url in urls:
    features, _ = extract_features(url)
    data.append(features)

df = pd.DataFrame(data)
df['label'] = labels

# Split data
X = df.drop('label', axis=1)
y = df['label']
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# Train model
model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X_train, y_train)

# Evaluate
y_pred = model.predict(X_test)
accuracy = accuracy_score(y_test, y_pred)
print(f'Model Accuracy: {accuracy:.2f}')

# Save model
joblib.dump(model, 'models/model.pkl')
print('Model saved to models/model.pkl')
