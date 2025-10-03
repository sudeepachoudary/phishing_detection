from flask import Flask, render_template, request, redirect
import joblib
import numpy as np
import os
import json
from models.features import extract_features

app = Flask(__name__)

# Load the trained model
model = joblib.load('models/model.pkl')

# Load blacklist
blacklist = set()
if os.path.exists('blacklist.json'):
    with open('blacklist.json') as f:
        blacklist = set(json.load(f))

@app.route('/', methods=['GET', 'POST'])
def index():
    result = None
    url = ''
    detected_words = []
    if request.method == 'POST':
        url = request.form['url']
        if url in blacklist:
            result = 'URL is blocked by the prevention system. Access denied.'
        else:
            features, detected_words = extract_features(url)
            feature_values = np.array(list(features.values())).reshape(1, -1)
            prediction = model.predict(feature_values)[0]
            prob = model.predict_proba(feature_values)[0]
            if prediction == 1:
                result = f'Phishing URL detected! Confidence: {prob[1]*100:.2f}%'
            else:
                result = f'URL appears to be safe. Confidence: {prob[0]*100:.2f}%'
    return render_template('index.html', result=result, url=url, detected_words=detected_words, blacklist=list(blacklist))

@app.route('/add_block', methods=['POST'])
def add_block():
    block_url = request.form['block_url']
    if block_url not in blacklist:
        blacklist.add(block_url)
        with open('blacklist.json', 'w') as f:
            json.dump(list(blacklist), f)
    return redirect('/')

@app.route('/unblock', methods=['POST'])
def unblock():
    unblock_url = request.form['unblock_url']
    if unblock_url in blacklist:
        blacklist.remove(unblock_url)
        with open('blacklist.json', 'w') as f:
            json.dump(list(blacklist), f)
    return redirect('/')

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port)
