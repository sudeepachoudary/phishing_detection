from flask import Flask, render_template, request, redirect, flash
import joblib
import numpy as np
import os
import json
import socket
import platform
from urllib.parse import urlparse
from models.features import extract_features, extract_email_features

app = Flask(__name__)

# Load the trained model
model = joblib.load('models/model.pkl')

# Load blacklist
blacklist = set()
if os.path.exists('blacklist.json'):
    with open('blacklist.json') as f:
        blacklist = set(json.load(f))

def normalize_url(url):
    """Normalize URL for consistent comparison"""
    if not url:
        return url
    # Remove protocol for comparison
    url = url.lower().strip()
    if url.startswith(('http://', 'https://')):
        url = url.split('://', 1)[1]
    # Remove trailing slash
    url = url.rstrip('/')
    return url

@app.route('/', methods=['GET', 'POST'])
def index():
    try:
        result_url = None
        result_email = None
        url = ''
        email_subject = ''
        email_body = ''
        detected_words_url = []
        detected_words_email = []
        if request.method == 'POST':
            if 'url' in request.form and request.form['url'].strip():
                url = request.form['url']
                normalized_url = normalize_url(url)
                # Check if URL is blocked (try both original and normalized)
                is_blocked = url in blacklist or any(normalize_url(blocked_url) == normalized_url for blocked_url in blacklist)
                if is_blocked:
                    result_url = 'URL is blocked by the prevention system. Access denied.'
                else:
                    features, detected_words_url = extract_features(url)
                    feature_values = np.array(list(features.values())).reshape(1, -1)
                    prediction = model.predict(feature_values)[0]
                    prob = model.predict_proba(feature_values)[0]
                    if prediction == 1:
                        result_url = f'Phishing URL detected! Confidence: {prob[1]*100:.2f}%'
                    else:
                        result_url = f'URL appears to be safe. Confidence: {prob[0]*100:.2f}%'
            elif 'email' in request.form:
                try:
                    email_text = request.form['email']
                    lines = email_text.split('\n', 1)
                    email_subject = lines[0] if lines else ''
                    email_body = lines[1] if len(lines) > 1 else ''
                    features, detected_words_email = extract_email_features(email_subject, email_body)
                    # Note: Using the same model for simplicity, but in practice, email features differ
                    # For demo, we'll pad or truncate features to match model's expected input
                    # Assuming URL model has 12 features, email has 11, so pad with zeros
                    feature_values = np.array(list(features.values()) + [0] * (12 - len(features))).reshape(1, -1)
                    prediction = model.predict(feature_values)[0]
                    prob = model.predict_proba(feature_values)[0]
                    if prediction == 1:
                        result_email = f'Phishing email detected! Confidence: {prob[1]*100:.2f}%'
                    else:
                        result_email = f'Email appears to be safe. Confidence: {prob[0]*100:.2f}%'
                except Exception as e:
                    app.logger.error(f'Error analyzing email: {str(e)}')
                    result_email = f'Error analyzing email: {str(e)}'
        return render_template('index.html', result_url=result_url, result_email=result_email, url=url, email_subject=email_subject, email_body=email_body, detected_words_url=detected_words_url, detected_words_email=detected_words_email, blacklist=list(blacklist))
    except Exception as e:
        app.logger.error(f'Internal server error: {str(e)}')
        return f'Internal server error: {str(e)}', 500

@app.route('/add_block', methods=['POST'])
def add_block():
    block_url = request.form['block_url']
    if block_url not in blacklist:
        blacklist.add(block_url)
        with open('blacklist.json', 'w') as f:
            json.dump(list(blacklist), f)

        # Also block the IP address in the system hosts file
        try:
            # Extract domain from URL
            parsed = urlparse(block_url)
            domain = parsed.netloc if parsed.netloc else block_url

            # Resolve domain to IP
            try:
                ip = socket.gethostbyname(domain)
            except socket.gaierror:
                ip = domain  # Use domain if resolution fails

            # Get hosts file path
            if platform.system() == 'Windows':
                hosts_path = r'C:\Windows\System32\drivers\etc\hosts'
            else:
                hosts_path = '/etc/hosts'

            # Read current hosts file
            try:
                with open(hosts_path, 'r', encoding='utf-8') as f:
                    lines = f.readlines()
            except FileNotFoundError:
                flash('Hosts file not found. IP blocking not applied.', 'warning')
                return redirect('/')
            except PermissionError:
                flash('Permission denied accessing hosts file. Run app as administrator to enable IP blocking.', 'warning')
                return redirect('/')

            # Check if already blocked
            blocked_domains = set()
            for line in lines:
                line = line.strip()
                if line and not line.startswith('#'):
                    parts = line.split()
                    if len(parts) >= 2 and parts[0] == '127.0.0.1':
                        for d in parts[1:]:
                            blocked_domains.add(d.lower())

            if domain.lower() in blocked_domains:
                flash(f'Domain {domain} already blocked in hosts file.', 'info')
            else:
                # Add block entry
                lines.append(f'\n# Blocked by AI phishing detection: {domain}\n')
                lines.append(f'127.0.0.1 {domain}\n')

                # Write back to hosts file
                try:
                    with open(hosts_path, 'w', encoding='utf-8') as f:
                        f.writelines(lines)
                    flash(f'Successfully blocked {domain} ({ip}) in system hosts file.', 'success')
                except PermissionError:
                    flash('Permission denied writing to hosts file. Run app as administrator to enable IP blocking.', 'warning')

        except Exception as e:
            flash(f'Error blocking IP: {str(e)}', 'warning')

    return redirect('/')

@app.route('/unblock', methods=['POST'])
def unblock():
    unblock_url = request.form['unblock_url']
    if unblock_url in blacklist:
        blacklist.remove(unblock_url)
        with open('blacklist.json', 'w') as f:
            json.dump(list(blacklist), f)
    return redirect('/')

@app.route('/api/blacklist', methods=['GET'])
def get_blacklist():
    return {'blacklist': list(blacklist)}

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='0.0.0.0', port=port)
