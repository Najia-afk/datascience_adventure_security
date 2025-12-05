import dash
from dash import html, dcc, Input, Output, State
import dash_bootstrap_components as dbc
import pandas as pd
import re
import os
from pathlib import Path
from datetime import datetime, timedelta
import sqlite3
from flask import Flask
import plotly.express as px
import plotly.graph_objects as go
from collections import defaultdict
import time

# Database setup
DATABASE_PATH = Path(__file__).parent.parent / "logs.db"

def init_db():
    """Initialize SQLite database for logs"""
    conn = sqlite3.connect(DATABASE_PATH)
    c = conn.cursor()
    c.execute('''CREATE TABLE IF NOT EXISTS nginx_logs
                 (id INTEGER PRIMARY KEY AUTOINCREMENT,
                  timestamp TEXT,
                  ip TEXT,
                  method TEXT,
                  url TEXT,
                  status_code INTEGER,
                  user_agent TEXT,
                  level TEXT,
                  message TEXT)''')
    conn.commit()
    conn.close()

def parse_nginx_log_line(line):
    """Parse a single nginx log line"""
    # Common nginx log format: IP - - [timestamp] "METHOD URL" status_code bytes "referer" "user_agent"
    pattern = r'(\d+\.\d+\.\d+\.\d+) - - \[(.*?)\] "(.*?) (.*?) HTTP/.*?" (\d+) .*? "(.*?)" "(.*?)"'
    match = re.match(pattern, line.strip())

    if match:
        ip, timestamp, method, url, status_code, referer, user_agent = match.groups()
        return {
            'ip': ip,
            'timestamp': timestamp,
            'method': method,
            'url': url,
            'status_code': int(status_code),
            'user_agent': user_agent,
            'level': 'WARNING' if status_code.startswith(('4', '5')) else 'INFO',
            'message': f"{method} {url} - {status_code}"
        }
    return None

def analyze_logs(log_content):
    """Analyze nginx log content and return insights"""
    lines = log_content.split('\n')
    parsed_logs = []
    warnings = []
    errors = []

    for line in lines:
        if not line.strip():
            continue

        parsed = parse_nginx_log_line(line)
        if parsed:
            parsed_logs.append(parsed)
            if parsed['level'] == 'WARNING':
                warnings.append(parsed)
            if parsed['status_code'] >= 500:
                errors.append(parsed)

    return parsed_logs, warnings, errors

def save_logs_to_db(logs):
    """Save parsed logs to SQLite database"""
    if not logs:
        return

    conn = sqlite3.connect(DATABASE_PATH)
    c = conn.cursor()

    for log in logs:
        c.execute('''INSERT INTO nginx_logs
                     (timestamp, ip, method, url, status_code, user_agent, level, message)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
                  (log['timestamp'], log['ip'], log['method'], log['url'],
                   log['status_code'], log['user_agent'], log['level'], log['message']))

    conn.commit()
    conn.close()

def get_logs_from_db(hours=24):
    """Get logs from database for the last N hours"""
    conn = sqlite3.connect(DATABASE_PATH)
    df = pd.read_sql_query(f'''
        SELECT * FROM nginx_logs
        WHERE datetime(timestamp) > datetime('now', '-{hours} hours')
        ORDER BY timestamp DESC
    ''', conn)
    conn.close()
    return df

# Initialize database
init_db()

# Create Dash app
server = Flask(__name__)
app = dash.Dash(__name__, server=server, external_stylesheets=[dbc.themes.BOOTSTRAP])

# App layout
app.layout = dbc.Container([
    dbc.Row([
        dbc.Col([
            html.H1("🔍 Nginx Log Analyzer", className="text-center my-4"),
            html.P("Lightweight log analysis for your microservices", className="text-center text-muted")
        ])
    ]),

    dbc.Row([
        dbc.Col([
            dbc.Card([
                dbc.CardHeader("📤 Upload Nginx Logs"),
                dbc.CardBody([
                    dcc.Upload(
                        id='upload-logs',
                        children=html.Div([
                            'Drag and Drop or ',
                            html.A('Select Files')
                        ]),
                        style={
                            'width': '100%',
                            'height': '60px',
                            'lineHeight': '60px',
                            'borderWidth': '1px',
                            'borderStyle': 'dashed',
                            'borderRadius': '5px',
                            'textAlign': 'center',
                            'margin': '10px'
                        },
                        multiple=False
                    ),
                    html.Div(id='upload-status')
                ])
            ])
        ], width=12)
    ], className="mb-4"),

    dbc.Row([
        dbc.Col([
            dbc.Card([
                dbc.CardHeader("📊 Log Statistics"),
                dbc.CardBody([
                    html.Div(id='stats-content')
                ])
            ])
        ], width=12)
    ], className="mb-4"),

    dbc.Row([
        dbc.Col([
            dbc.Card([
                dbc.CardHeader("⚠️ Warnings & Errors"),
                dbc.CardBody([
                    html.Div(id='warnings-content')
                ])
            ])
        ], width=6),
        dbc.Col([
            dbc.Card([
                dbc.CardHeader("🌐 Top IPs"),
                dbc.CardBody([
                    dcc.Graph(id='ip-chart')
                ])
            ])
        ], width=6)
    ], className="mb-4"),

    dbc.Row([
        dbc.Col([
            dbc.Card([
                dbc.CardHeader("📋 Recent Logs"),
                dbc.CardBody([
                    html.Div(id='logs-table')
                ])
            ])
        ], width=12)
    ]),

    dcc.Store(id='logs-store'),
    dcc.Interval(
        id='interval-component',
        interval=30*1000,  # 30 seconds
        n_intervals=0
    )
], fluid=True)

@app.callback(
    [Output('upload-status', 'children'),
     Output('stats-content', 'children'),
     Output('warnings-content', 'children'),
     Output('logs-store', 'data')],
    [Input('upload-logs', 'contents')],
    [State('upload-logs', 'filename')]
)
def process_uploaded_logs(contents, filename):
    if contents is None:
        # Load existing logs from database
        df = get_logs_from_db()
        if df.empty:
            return "No logs uploaded yet", "No data available", "No warnings", []
        logs = df.to_dict('records')
    else:
        # Process uploaded content
        content_type, content_string = contents.split(',')
        import base64
        decoded = base64.b64decode(content_string)

        try:
            log_content = decoded.decode('utf-8')
            parsed_logs, warnings, errors = analyze_logs(log_content)

            if parsed_logs:
                save_logs_to_db(parsed_logs)
                logs = parsed_logs
                upload_msg = f"✅ Processed {len(parsed_logs)} log entries"
            else:
                logs = []
                upload_msg = "❌ No valid log entries found"
        except Exception as e:
            logs = []
            upload_msg = f"❌ Error processing file: {str(e)}"

    # Generate statistics
    if logs:
        df = pd.DataFrame(logs)
        total_logs = len(df)
        warnings_count = len(df[df['level'] == 'WARNING'])
        errors_count = len(df[df['status_code'] >= 500])

        stats = dbc.Row([
            dbc.Col([html.H4(f"{total_logs}"), html.P("Total Logs")], width=3),
            dbc.Col([html.H4(f"{warnings_count}"), html.P("Warnings")], width=3),
            dbc.Col([html.H4(f"{errors_count}"), html.P("Errors")], width=3),
            dbc.Col([html.H4(f"{df['ip'].nunique()}"), html.P("Unique IPs")], width=3),
        ])

        # Warnings and errors display
        warning_items = []
        for w in df[df['level'] == 'WARNING'].head(10).to_dict('records'):
            warning_items.append(html.Li(f"[{w['timestamp']}] {w['ip']} - {w['message']}"))

        warnings_display = html.Ul(warning_items) if warning_items else html.P("No warnings found")

        upload_msg = upload_msg if 'upload_msg' in locals() else f"Loaded {len(logs)} logs from database"
    else:
        stats = html.P("No data available")
        warnings_display = html.P("No warnings")
        upload_msg = "No logs available"

    return upload_msg, stats, warnings_display, logs

@app.callback(
    Output('ip-chart', 'figure'),
    [Input('logs-store', 'data')]
)
def update_ip_chart(logs):
    if not logs:
        return go.Figure()

    df = pd.DataFrame(logs)
    ip_counts = df['ip'].value_counts().head(10)

    fig = px.bar(
        x=ip_counts.index,
        y=ip_counts.values,
        title="Top 10 IP Addresses",
        labels={'x': 'IP Address', 'y': 'Request Count'}
    )
    fig.update_layout(height=300)
    return fig

@app.callback(
    Output('logs-table', 'children'),
    [Input('logs-store', 'data')]
)
def update_logs_table(logs):
    if not logs:
        return html.P("No logs available")

    df = pd.DataFrame(logs)
    recent_logs = df.head(20)

    table = dbc.Table([
        html.Thead([
            html.Tr([
                html.Th("Time"),
                html.Th("IP"),
                html.Th("Method"),
                html.Th("URL"),
                html.Th("Status"),
                html.Th("Level")
            ])
        ]),
        html.Tbody([
            html.Tr([
                html.Td(row['timestamp'][-8:]),  # Just time part
                html.Td(row['ip']),
                html.Td(row['method']),
                html.Td(row['url'][:50] + "..." if len(row['url']) > 50 else row['url']),
                html.Td(row['status_code']),
                html.Td(html.Span(row['level'],
                    className="badge bg-warning" if row['level'] == 'WARNING' else "badge bg-info"))
            ]) for _, row in recent_logs.iterrows()
        ])
    ], bordered=True, hover=True, responsive=True, striped=True)

    return table

if __name__ == '__main__':
    app.run_server(debug=True, host='0.0.0.0', port=5001)

# Use a single absolute MLflow tracking dir for both training and serving
TRACKING_DIR = (PROJECT_ROOT / "mlruns").resolve()

# Check if MLFLOW_TRACKING_URI is already set (e.g. by Docker)
if os.environ.get("MLFLOW_TRACKING_URI"):
    TRACKING_URI = os.environ["MLFLOW_TRACKING_URI"]
else:
    # Force forward slashes for Windows compatibility
    TRACKING_URI = "file:///" + str(TRACKING_DIR).replace("\\", "/")

mlflow.set_tracking_uri(TRACKING_URI)

def ensure_experiment_ready(name: str = "Security_Scan"):
    from mlflow.tracking import MlflowClient
    from mlflow.entities import ViewType
    # Explicitly pass the URI to the client to avoid environment variable conflicts
    client = MlflowClient(tracking_uri=TRACKING_URI)
    # Look across active and deleted experiments
    exps = client.search_experiments(view_type=ViewType.ALL, filter_string=f"name = '{name}'")
    if exps:
        exp = exps[0]
        if getattr(exp, "lifecycle_stage", "active") == "deleted":
            client.restore_experiment(exp.experiment_id)
        return exp.experiment_id
    return client.create_experiment(name)

# Ensure experiment is usable on app start
ensure_experiment_ready("Security_Scan")

CACHE_DIR = PROJECT_ROOT / "cache"
CACHE_DIR.mkdir(exist_ok=True)

class SecurityScanner:
    def __init__(self):
        self.client = docker.from_env()
        self.scan_results = {}
        self.scan_history = []

    def scan_containers(self):
        """Scan all running containers for CVEs"""
        results = {}
        try:
            containers = self.client.containers.list()
            for container in containers:
                image = container.image
                image_id = image.id
                # Run Trivy scan
                cmd = f"trivy image --format json --severity HIGH,CRITICAL {image_id}"
                result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
                if result.returncode == 0:
                    vulnerabilities = json.loads(result.stdout)
                    results[container.name] = vulnerabilities
                else:
                    results[container.name] = {"error": result.stderr}
        except Exception as e:
            results["error"] = str(e)
        
        self.scan_results = results
        self.scan_history.append({
            "timestamp": datetime.utcnow().isoformat(),
            "results": results
        })
        return results

    def get_system_info(self):
        """Get system security information"""
        return {
            "cpu": psutil.cpu_percent(interval=1),
            "memory": psutil.virtual_memory().percent,
            "disk": psutil.disk_usage('/').percent,
            "network_connections": len(psutil.net_connections()),
            "running_processes": len(psutil.process_iter()),
            "timestamp": datetime.utcnow().isoformat()
        }

class SecurityMonitor:
    def __init__(self, history_file='data/security_metrics.json', interval=300):
        self.history_file = PROJECT_ROOT / history_file
        self.interval = interval
        self.history_file.parent.mkdir(exist_ok=True)
        self.scanner = SecurityScanner()
        self._stop_event = threading.Event()

    def start(self):
        t = threading.Thread(target=self._loop, daemon=True)
        t.start()

    def _loop(self):
        while not self._stop_event.is_set():
            try:
                self._collect()
            except Exception as e:
                print(f"Monitor error: {e}")
            time.sleep(self.interval)

    def _collect(self):
        data = self.scanner.get_system_info()
        data["cve_scan"] = self.scanner.scan_containers()
        
        history = []
        if self.history_file.exists():
            try:
                history = json.loads(self.history_file.read_text(encoding='utf-8'))
            except:
                pass
        
        history.append(data)
        if len(history) > 96:  # Keep last 24 hours (96 * 15min)
            history = history[-96:]
            
        self.history_file.write_text(json.dumps(history, indent=2), encoding='utf-8')

    def get_history(self):
        if self.history_file.exists():
            try:
                return json.loads(self.history_file.read_text(encoding='utf-8'))
            except:
                pass
        return []

app = Flask(__name__, static_folder='static', static_url_path='', template_folder='templates')
monitor = SecurityMonitor(interval=300)  # 5 minutes
monitor.start()

app.secret_key = os.environ.get("FLASK_SECRET_KEY", "dev_key_please_change")
GOOGLE_CLIENT_ID = os.environ.get("GOOGLE_CLIENT_ID", "")
GOOGLE_CLIENT_SECRET = os.environ.get("GOOGLE_CLIENT_SECRET", "")
GOOGLE_REDIRECT_URI = os.environ.get("GOOGLE_REDIRECT_URI", "http://localhost:8082")
ALLOWED_EMAILS = [e.strip() for e in os.environ.get("ALLOWED_EMAILS", "").split(",") if e.strip()]

@app.route('/auth/google/login', methods=['POST'])
def auth_google_login():
    code = request.json.get('code')
    if not code:
        return jsonify({'error': 'No code provided'}), 400
    
    try:
        token_url = "https://oauth2.googleapis.com/token"
        payload = {
            'code': code,
            'client_id': GOOGLE_CLIENT_ID,
            'client_secret': GOOGLE_CLIENT_SECRET,
            'redirect_uri': GOOGLE_REDIRECT_URI,
            'grant_type': 'authorization_code'
        }
        res = requests.post(token_url, json=payload)
        token_data = res.json()
        
        if 'error' in token_data:
            return jsonify({'error': token_data['error']}), 400
            
        id_token_str = token_data.get('id_token')
        access_token = token_data.get('access_token')
        
        id_info = id_token.verify_oauth2_token(id_token_str, google_requests.Request(), GOOGLE_CLIENT_ID)
        
        email = id_info.get('email')
        if ALLOWED_EMAILS and email not in ALLOWED_EMAILS:
            print(f"Access denied for email: {email}")
            return jsonify({'error': 'Access denied: Email not authorized'}), 403

        session['user_id'] = id_info['sub']
        session['email'] = email
        session['name'] = id_info.get('name')
        session['token'] = id_token_str
        session['ip'] = request.remote_addr
        
        return jsonify({'status': 'success', 'user': session['name']})
    except Exception as e:
        print(f"Auth error: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/auth/logout', methods=['POST'])
def auth_logout():
    session.clear()
    return jsonify({'status': 'success'})

@app.route('/auth/check')
def auth_check():
    if 'user_id' in session:
        return 'OK', 200
    return 'Unauthorized', 401

@app.route('/')
def index():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    return render_template('dashboard.html', google_client_id=GOOGLE_CLIENT_ID, user=session.get('name'))

@app.route('/login')
def login():
    return render_template('login.html', google_client_id=GOOGLE_CLIENT_ID)

@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    return render_template('dashboard.html', google_client_id=GOOGLE_CLIENT_ID, user=session.get('name'))

@app.route('/cve-scan')
def cve_scan():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    return render_template('cve_scan.html', google_client_id=GOOGLE_CLIENT_ID, user=session.get('name'))

@app.route('/api/cve/scan', methods=['POST'])
def api_cve_scan():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    try:
        results = monitor.scanner.scan_containers()
        return jsonify({'results': results, 'timestamp': datetime.utcnow().isoformat()})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/security/metrics')
def api_security_metrics():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    try:
        current = monitor.scanner.get_system_info()
        history = monitor.get_history()
        return jsonify({
            'current': current,
            'history': history[-24:]  # Last 24 entries
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/access/log')
def api_access_log():
    if 'user_id' not in session:
        return jsonify({'error': 'Unauthorized'}), 401
    # Simple access log - in production, use proper logging
    return jsonify({
        'current_user': {
            'name': session.get('name'),
            'email': session.get('email'),
            'ip': session.get('ip'),
            'login_time': session.get('login_time', datetime.utcnow().isoformat())
        }
    })

@app.route('/<path:filename>')
def serve_static(filename):
    return send_from_directory('static', filename)

@app.route('/health')
def health():
    return jsonify({'status': 'ok'})

@app.after_request
def add_header(response):
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, post-check=0, pre-check=0, max-age=0'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '-1'
    return response

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5001, debug=True)