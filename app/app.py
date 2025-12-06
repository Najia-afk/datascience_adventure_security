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

# Simple in-memory cache for GeoIP
GEOIP_CACHE = {}

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'dev_secret_key')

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
LOG_FILE_PATH = '/var/log/nginx/access_file.log'
LOG_PATTERN = re.compile(r'(?P<ip>[\d\.]+) - - \[(?P<time>.*?)\] "(?P<method>\w+) (?P<path>.*?) HTTP/.*?" (?P<status>\d+) \d+ ".*?" "(?P<agent>.*?)"')

def parse_log_line(line):
    match = LOG_PATTERN.match(line)
    if match:
        data = match.groupdict()
        try:
            ts = datetime.strptime(data['time'].split()[0], '%d/%b/%Y:%H:%M:%S')
            ua_string = data['agent']
            user_agent = parse(ua_string)
            return NginxLog(ip_address=data['ip'], timestamp=ts, method=data['method'], path=data['path'], status_code=int(data['status']), user_agent=ua_string, browser=user_agent.browser.family, os=user_agent.os.family, device=user_agent.device.family)
        except Exception as e:
            print(f'Error parsing line: {e}')
    return None

def log_monitor():
    while not os.path.exists(LOG_FILE_PATH):
        time.sleep(5)
    print(f'Monitoring {LOG_FILE_PATH}')
    try:
        with open(LOG_FILE_PATH, 'r') as f:
            f.seek(0, 2)
            while True:
                line = f.readline()
                if not line:
                    time.sleep(1)
                    continue
                try:
                    with app.app_context():
                        log_entry = parse_log_line(line)
                        if log_entry:
                            db.session.add(log_entry)
                            db.session.commit()
                except Exception as e:
                    print(f'Error processing line: {e}')
    except Exception as e:
        print(f'Monitor thread crashed: {e}')

monitor_thread = threading.Thread(target=log_monitor, daemon=True)

# --- Helpers ---
def get_overview_data():
    total_requests = NginxLog.query.count()
    unique_visitors = db.session.query(NginxLog.ip_address).distinct().count()
    recent_logs = NginxLog.query.order_by(NginxLog.timestamp.desc()).limit(10).all()
    
    # Time Series Bar Chart (Requests per Hour)
    # SQLite specific date truncation
    time_counts = db.session.query(
        db.func.strftime('%Y-%m-%d %H:00:00', NginxLog.timestamp).label('hour'), 
        db.func.count(NginxLog.id)
    ).group_by('hour').order_by('hour').all()
    
    if time_counts:
        time_df = pd.DataFrame(time_counts, columns=['Time', 'Requests'])
        fig_status = px.bar(time_df, x='Time', y='Requests', title='Traffic Volume (Hourly)')
        fig_status.update_layout(xaxis_title='Time', yaxis_title='Requests')
        graph_status = json.dumps(fig_status, cls=plotly.utils.PlotlyJSONEncoder)
    else:
        graph_status = '{}'
    
    # Get top IPs for the map
    top_ips = db.session.query(NginxLog.ip_address, db.func.count(NginxLog.ip_address)).group_by(NginxLog.ip_address).order_by(db.func.count(NginxLog.ip_address).desc()).limit(20).all()
    top_ips_list = [{'ip': ip, 'count': count} for ip, count in top_ips]

    return {
        'total_requests': total_requests, 
        'unique_visitors': unique_visitors, 
        'recent_logs': recent_logs, 
        'graph_status': graph_status, 
        'top_ips': top_ips_list
    }

def get_system_stats():
    try:
        # CPU Load (1 min avg)
        with open('/proc/loadavg', 'r') as f:
            load_avg = float(f.read().split()[0])
        cpu_percent = min(int(load_avg * 100), 100) 
        
        # Memory
        mem_info = {}
        with open('/proc/meminfo', 'r') as f:
            for line in f:
                parts = line.split(':')
                if len(parts) == 2:
                    mem_info[parts[0].strip()] = int(parts[1].strip().split()[0])
        
        total_mem = mem_info.get('MemTotal', 1) // 1024 # MB
        avail_mem = mem_info.get('MemAvailable', 0) // 1024 # MB
        used_mem = total_mem - avail_mem
        mem_percent = int((used_mem / total_mem) * 100)
        
        return {
            'cpu_percent': cpu_percent,
            'memory_percent': mem_percent,
            'memory_used': used_mem,
            'memory_total': total_mem
        }
    except:
        return {
            'cpu_percent': 0,
            'memory_percent': 0,
            'memory_used': 0,
            'memory_total': 0
        }

# --- Routes ---

@app.route('/api/geoip/<ip_address>')
def get_geoip(ip_address):
    if ip_address in GEOIP_CACHE:
        return jsonify(GEOIP_CACHE[ip_address])
    
    if ip_address.startswith('127.') or ip_address.startswith('172.') or ip_address.startswith('192.168.') or ip_address.startswith('10.'):
         data = {"status": "fail", "message": "private range", "lat": 0, "lon": 0, "city": "Internal", "country": "Local Network"}
         GEOIP_CACHE[ip_address] = data
         return jsonify(data)

    try:
        response = requests.get(f'http://ip-api.com/json/{ip_address}', timeout=5)
        if response.status_code == 200:
            data = response.json()
            GEOIP_CACHE[ip_address] = data
            return jsonify(data)
        else:
            return jsonify({"status": "fail", "message": "upstream error"}), 502
    except Exception as e:
        return jsonify({"status": "fail", "message": str(e)}), 500

@app.route('/')
def index():
    google_client_id = os.environ.get('GOOGLE_CLIENT_ID', '')
    
    # If HTMX request, return partial content
    if request.headers.get('HX-Request'):
        if 'user_id' in session:
            # If logged in, return the dashboard content directly
            return dashboard_content()
        else:
            # If not logged in, return the login form partial
            return render_template('login.html', google_client_id=google_client_id)
    
    # Full page load (if accessed directly)
    if 'user_id' in session:
        data = get_overview_data()
        return render_template('base_dashboard.html', 
                               user_name=session.get('user_name'),
                               user_picture=session.get('user_picture'),
                               **data)
    
    return render_template('base_login.html', google_client_id=google_client_id)

@app.route('/login', methods=['POST'])
def login():
    # Handle Google Login
    token = request.form.get('credential')
    if token:
        try:
            id_info = id_token.verify_oauth2_token(token, google_requests.Request(), os.environ.get('GOOGLE_CLIENT_ID'))
            session['user_id'] = id_info['sub']
            session['user_email'] = id_info['email']
            session['user_name'] = id_info.get('name')
            session['user_picture'] = id_info.get('picture')
            
            # Check if user exists in DB, if not add them
            user = User.query.filter_by(email=session['user_email']).first()
            if not user:
                user = User(email=session['user_email'], name=session['user_name'], picture=session['user_picture'])
                db.session.add(user)
                db.session.commit()
                
            return redirect(url_for('index'))
        except ValueError:
            return 'Invalid token', 400

    # Handle Password Login (Dev Mode)
    password = request.form.get('password')
    if password:
        if password == os.environ.get('ADMIN_PASSWORD', 'admin'):
            session['user_id'] = 'admin'
            session['user_email'] = 'admin@localhost'
            session['user_name'] = 'Administrator'
            session['user_picture'] = None 
            return redirect('/security/')
        else:
            google_client_id = os.environ.get('GOOGLE_CLIENT_ID', '')
            return render_template('login.html', error="Invalid password", google_client_id=google_client_id)

    return 'Missing credentials', 400

@app.route('/logout')
def logout():
    session.clear()
    # Return the login partial for HTMX to swap
    google_client_id = os.environ.get('GOOGLE_CLIENT_ID', '')
    return render_template('login.html', google_client_id=google_client_id)

@app.route('/dashboard')
def dashboard_content():
    if 'user_id' not in session:
        return render_template('login.html', google_client_id=os.environ.get('GOOGLE_CLIENT_ID', ''))
    
    data = get_overview_data()
    return render_template('dashboard.html', 
                           user_name=session.get('user_name'),
                           user_picture=session.get('user_picture'),
                           **data)

@app.route('/dashboard/overview')
def dashboard_overview():
    if 'user_id' not in session: return 'Unauthorized', 401
    data = get_overview_data()
    return render_template('overview.html', **data)

@app.route('/dashboard/logs')
def dashboard_logs():
    if 'user_id' not in session: return 'Unauthorized', 401
    logs = NginxLog.query.order_by(NginxLog.timestamp.desc()).limit(20).all()
    return render_template('logs.html', logs=logs)

@app.route('/dashboard/logs/search')
def dashboard_logs_search():
    if 'user_id' not in session: return 'Unauthorized', 401
    query = request.args.get('search', '')
    if query:
        search = f'%{query}%'
        logs = NginxLog.query.filter(
            (NginxLog.path.like(search)) | 
            (NginxLog.ip_address.like(search)) | 
            (NginxLog.method.like(search))
        ).order_by(NginxLog.timestamp.desc()).limit(50).all()
    else:
        logs = NginxLog.query.order_by(NginxLog.timestamp.desc()).limit(50).all()
    return render_template('log_rows.html', logs=logs)

@app.route('/dashboard/system')
def dashboard_system():
    if 'user_id' not in session: return 'Unauthorized', 401
    data = get_system_stats()
    return render_template('system.html', **data)

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    monitor_thread.start()
    app.run(host='0.0.0.0', port=5001, debug=True)

