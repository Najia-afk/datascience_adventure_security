import os
import re
import time
import threading
import json
import requests
from datetime import datetime
from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from flask_sqlalchemy import SQLAlchemy
from google.oauth2 import id_token
from google.auth.transport import requests as google_requests
import plotly.express as px
import plotly.utils
import pandas as pd
from user_agents import parse

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev_secret_key")

# Database Configuration
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:////app/data/security.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

# --- Models ---
class NginxLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(50))
    timestamp = db.Column(db.DateTime)
    method = db.Column(db.String(10))
    path = db.Column(db.String(255))
    status_code = db.Column(db.Integer)
    user_agent = db.Column(db.String(255))
    browser = db.Column(db.String(50))
    os = db.Column(db.String(50))
    device = db.Column(db.String(50))

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    name = db.Column(db.String(120))
    picture = db.Column(db.String(255))

# --- Log Parsing ---
LOG_FILE_PATH = '/var/log/nginx/access.log'
# Regex for standard Nginx log format
LOG_PATTERN = re.compile(r'(?P<ip>[\d\.]+) - - \[(?P<time>.*?)\] "(?P<method>\w+) (?P<path>.*?) HTTP/.*?" (?P<status>\d+) \d+ ".*?" "(?P<agent>.*?)"')

def parse_log_line(line):
    match = LOG_PATTERN.match(line)
    if match:
        data = match.groupdict()
        try:
            # Convert timestamp: 06/Dec/2025:10:00:00 +0000
            ts = datetime.strptime(data['time'].split()[0], '%d/%b/%Y:%H:%M:%S')
            
            ua_string = data['agent']
            user_agent = parse(ua_string)
            
            return NginxLog(
                ip_address=data['ip'],
                timestamp=ts,
                method=data['method'],
                path=data['path'],
                status_code=int(data['status']),
                user_agent=ua_string,
                browser=user_agent.browser.family,
                os=user_agent.os.family,
                device=user_agent.device.family
            )
        except Exception as e:
            print(f"Error parsing line: {e}")
    return None

def log_monitor():
    """Background task to monitor and parse new log lines."""
    # Wait for file to exist
    while not os.path.exists(LOG_FILE_PATH):
        time.sleep(5)
        print(f"Waiting for log file at {LOG_FILE_PATH}...")

    print(f"Monitoring {LOG_FILE_PATH}")
    with open(LOG_FILE_PATH, 'r') as f:
        # Move to end of file to only read new logs on startup
        f.seek(0, 2)
        
        while True:
            line = f.readline()
            if not line:
                time.sleep(1)
                continue
            
            with app.app_context():
                log_entry = parse_log_line(line)
                if log_entry:
                    db.session.add(log_entry)
                    db.session.commit()

# Start background thread
monitor_thread = threading.Thread(target=log_monitor, daemon=True)

# --- Routes ---

@app.route('/')
def index():
    google_client_id = os.environ.get("GOOGLE_CLIENT_ID", "")
    # If HTMX request, return partial
    if request.headers.get('HX-Request'):
        if 'user_id' in session:
            return dashboard_content()
        else:
            return render_template('login.html', google_client_id=google_client_id)
    
    # Full page load (if accessed directly, though mostly via proxy)
    if 'user_id' in session:
        return render_template('base_dashboard.html') # Wrapper for dashboard
    return render_template('base_login.html', google_client_id=google_client_id) # Wrapper for login

@app.route('/login', methods=['POST'])
def login():
    # Simple password check for demo
    data = request.form
    password = data.get('password')
    if password == "admin123": # Replace with secure check or env var
        session['user_id'] = 'admin'
        session['user_name'] = 'Admin'
        return dashboard_content()
    
    return "<div class='alert alert-danger'>Invalid password</div>"

@app.route('/auth/google', methods=['POST'])
def google_auth():
    token = request.json.get('credential')
    if not token:
        return jsonify({'error': 'No token provided'}), 400
        
    try:
        # Verify token
        client_id = os.environ.get("GOOGLE_CLIENT_ID")
        id_info = id_token.verify_oauth2_token(token, google_requests.Request(), client_id)
        
        email = id_info['email']
        name = id_info.get('name', '')
        picture = id_info.get('picture', '')
        
        # Create or update user
        user = User.query.filter_by(email=email).first()
        if not user:
            user = User(email=email, name=name, picture=picture)
            db.session.add(user)
            db.session.commit()
            
        session['user_id'] = user.id
        session['user_name'] = user.name
        session['user_picture'] = user.picture
        
        return jsonify({'status': 'success'})
        
    except ValueError as e:
        return jsonify({'error': str(e)}), 400

@app.route('/dashboard')
def dashboard_content():
    if 'user_id' not in session:
        return render_template('login.html')
        
    # Fetch stats
    total_requests = NginxLog.query.count()
    unique_visitors = db.session.query(NginxLog.ip_address).distinct().count()
    
    # Recent logs
    recent_logs = NginxLog.query.order_by(NginxLog.timestamp.desc()).limit(10).all()
    
    # Charts data
    # 1. Requests over time (last 24h)
    # Simplified for demo: Group by hour
    
    # 2. Status codes
    status_counts = db.session.query(NginxLog.status_code, db.func.count(NginxLog.status_code)).group_by(NginxLog.status_code).all()
    status_df = pd.DataFrame(status_counts, columns=['Status', 'Count'])
    fig_status = px.pie(status_df, values='Count', names='Status', title='Status Codes')
    graph_status = json.dumps(fig_status, cls=plotly.utils.PlotlyJSONEncoder)

    return render_template('dashboard.html', 
                           total_requests=total_requests,
                           unique_visitors=unique_visitors,
                           recent_logs=recent_logs,
                           graph_status=graph_status,
                           user_name=session.get('user_name'),
                           user_picture=session.get('user_picture'))

@app.route('/logout')
def logout():
    session.clear()
    google_client_id = os.environ.get("GOOGLE_CLIENT_ID", "")
    return render_template('login.html', google_client_id=google_client_id)

# Initialize DB
with app.app_context():
    db.create_all()
    if not monitor_thread.is_alive():
        monitor_thread.start()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5001, debug=True)
