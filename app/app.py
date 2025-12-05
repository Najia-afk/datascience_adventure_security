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
DATABASE_PATH = Path("/app/data/logs.db")

def init_db():
    """Initialize SQLite database for logs"""
    print(f"Initializing database at: {DATABASE_PATH}")
    print(f"Database path exists: {DATABASE_PATH.exists()}")
    print(f"Database parent exists: {DATABASE_PATH.parent.exists()}")

    # Ensure the directory exists
    DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
    print(f"Created parent directory: {DATABASE_PATH.parent}")

    try:
        conn = sqlite3.connect(str(DATABASE_PATH))
        print("Database connection successful")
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
        c.execute('''CREATE TABLE IF NOT EXISTS security_events
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      timestamp TEXT,
                      event_type TEXT,
                      severity TEXT,
                      source TEXT,
                      details TEXT)''')
        conn.commit()
        conn.close()
        print("Database initialized successfully")
    except Exception as e:
        print(f"Database error: {e}")
        raise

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

def analyze_security_events(logs):
    """Analyze logs for security events"""
    events = []
    suspicious_patterns = [
        (r'(?i)(union.*select|script|javascript|onload|onerror)', 'XSS/SQL Injection Attempt'),
        (r'(?i)(\.\./|\.\.\\|etc/passwd|wp-admin|phpmyadmin)', 'Path Traversal'),
        (r'(?i)(admin|root|login)', 'Admin Access Attempt'),
        (r'(\d+\.\d+\.\d+\.\d+)', 'IP Address in URL'),
    ]

    for log in logs:
        for pattern, event_type in suspicious_patterns:
            if re.search(pattern, log['url']):
                events.append({
                    'timestamp': log['timestamp'],
                    'event_type': event_type,
                    'severity': 'HIGH' if 'union' in log['url'].lower() or 'script' in log['url'].lower() else 'MEDIUM',
                    'source': log['ip'],
                    'details': f"URL: {log['url']}, User-Agent: {log['user_agent']}"
                })
                break

        # Check for unusual status codes
        if log['status_code'] in [403, 404, 500, 502, 503]:
            events.append({
                'timestamp': log['timestamp'],
                'event_type': f'HTTP {log["status_code"]} Error',
                'severity': 'HIGH' if log['status_code'] >= 500 else 'MEDIUM',
                'source': log['ip'],
                'details': f"URL: {log['url']}, Method: {log['method']}"
            })

    return events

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

def save_security_events(events):
    """Save security events to database"""
    if not events:
        return

    conn = sqlite3.connect(DATABASE_PATH)
    c = conn.cursor()

    for event in events:
        c.execute('''INSERT INTO security_events
                     (timestamp, event_type, severity, source, details)
                     VALUES (?, ?, ?, ?, ?)''',
                  (event['timestamp'], event['event_type'], event['severity'],
                   event['source'], event['details']))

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

def get_security_events(hours=24):
    """Get security events from database"""
    conn = sqlite3.connect(DATABASE_PATH)
    df = pd.read_sql_query(f'''
        SELECT * FROM security_events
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
            html.H1("🔒 Security Log Analyzer", className="text-center my-4"),
            html.P("Lightweight security monitoring for your microservices stack", className="text-center text-muted")
        ])
    ]),

    dbc.Tabs([
        dbc.Tab(label="📊 Dashboard", tab_id="dashboard"),
        dbc.Tab(label="📋 Logs", tab_id="logs"),
        dbc.Tab(label="🚨 Security Events", tab_id="security"),
        dbc.Tab(label="📤 Upload", tab_id="upload"),
    ], id="tabs", active_tab="dashboard"),

    html.Div(id="tab-content", className="mt-4")
], fluid=True)

@app.callback(
    Output("tab-content", "children"),
    [Input("tabs", "active_tab")]
)
def render_tab_content(active_tab):
    if active_tab == "dashboard":
        return dbc.Container([
            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardHeader("📈 Security Overview"),
                        dbc.CardBody([
                            html.Div(id='dashboard-stats')
                        ])
                    ])
                ], width=12)
            ], className="mb-4"),

            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardHeader("🚨 Recent Security Events"),
                        dbc.CardBody([
                            html.Div(id='dashboard-events')
                        ])
                    ])
                ], width=6),
                dbc.Col([
                    dbc.Card([
                        dbc.CardHeader("🌐 Top Suspicious IPs"),
                        dbc.CardBody([
                            dcc.Graph(id='dashboard-ip-chart')
                        ])
                    ])
                ], width=6)
            ])
        ])

    elif active_tab == "logs":
        return dbc.Container([
            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardHeader("📋 Nginx Access Logs"),
                        dbc.CardBody([
                            html.Div(id='logs-content')
                        ])
                    ])
                ], width=12)
            ])
        ])

    elif active_tab == "security":
        return dbc.Container([
            dbc.Row([
                dbc.Col([
                    dbc.Card([
                        dbc.CardHeader("🚨 Security Events"),
                        dbc.CardBody([
                            html.Div(id='security-content')
                        ])
                    ])
                ], width=12)
            ])
        ])

    elif active_tab == "upload":
        return dbc.Container([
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
                            html.Br(),
                            html.Hr(),
                            html.H5("🔍 Monitor External Logs"),
                            html.P("Load logs from datascience_adventure nginx server"),
                            dbc.Button(
                                "📊 Load Nginx Logs",
                                id="load-nginx-btn",
                                color="primary",
                                className="me-2"
                            ),
                            html.Div(id='nginx-load-status')
                        ])
                    ])
                ], width=12)
            ])
        ])

@app.callback(
    [Output('upload-status', 'children'),
     Output('dashboard-stats', 'children'),
     Output('dashboard-events', 'children'),
     Output('logs-content', 'children'),
     Output('security-content', 'children')],
    [Input('upload-logs', 'contents'),
     Input('tabs', 'active_tab'),
     Input('load-nginx-btn', 'n_clicks')],
    [State('upload-logs', 'filename')]
)
def update_content(contents, active_tab, nginx_clicks, filename):
    # Load data
    logs_df = get_logs_from_db()
    events_df = get_security_events()

    upload_msg = "Ready to upload logs"

    if contents is not None:
        # Process uploaded content
        content_type, content_string = contents.split(',')
        import base64
        decoded = base64.b64decode(content_string)

        try:
            log_content = decoded.decode('utf-8')
            lines = log_content.split('\n')
            parsed_logs = []

            for line in lines:
                if not line.strip():
                    continue
                parsed = parse_nginx_log_line(line)
                if parsed:
                    parsed_logs.append(parsed)

            if parsed_logs:
                save_logs_to_db(parsed_logs)
                security_events = analyze_security_events(parsed_logs)
                save_security_events(security_events)

                logs_df = get_logs_from_db()
                events_df = get_security_events()
                upload_msg = f"✅ Processed {len(parsed_logs)} logs, found {len(security_events)} security events"
            else:
                upload_msg = "❌ No valid log entries found"
        except Exception as e:
            upload_msg = f"❌ Error processing file: {str(e)}"

    # Generate dashboard stats
    if not logs_df.empty:
        total_logs = len(logs_df)
        warnings = len(logs_df[logs_df['level'] == 'WARNING'])
        errors = len(logs_df[logs_df['status_code'] >= 500])
        security_events = len(events_df)

        stats = dbc.Row([
            dbc.Col([html.H4(f"{total_logs}"), html.P("Total Logs")], width=3),
            dbc.Col([html.H4(f"{warnings}"), html.P("Warnings")], width=3),
            dbc.Col([html.H4(f"{errors}"), html.P("Errors")], width=3),
            dbc.Col([html.H4(f"{security_events}"), html.P("Security Events")], width=3),
        ])
    else:
        stats = html.P("No data available - upload some logs first")

    # Recent security events
    if not events_df.empty:
        recent_events = events_df.head(5)
        event_items = []
        for _, event in recent_events.iterrows():
            severity_class = "badge bg-danger" if event['severity'] == 'HIGH' else "badge bg-warning"
            event_items.append(html.Li([
                html.Span(event['event_type'], className="fw-bold me-2"),
                html.Span(event['severity'], className=f"badge {severity_class} me-2"),
                html.Small(f"[{event['timestamp']}] {event['source']}")
            ]))
        events_display = html.Ul(event_items)
    else:
        events_display = html.P("No security events detected")

    # Logs table
    if not logs_df.empty:
        recent_logs = logs_df.head(20)
        logs_table = dbc.Table([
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
                    html.Td(row['timestamp'][-8:]),
                    html.Td(row['ip']),
                    html.Td(row['method']),
                    html.Td(row['url'][:50] + "..." if len(row['url']) > 50 else row['url']),
                    html.Td(row['status_code']),
                    html.Td(html.Span(row['level'],
                        className="badge bg-warning" if row['level'] == 'WARNING' else "badge bg-info"))
                ]) for _, row in recent_logs.iterrows()
            ])
        ], bordered=True, hover=True, responsive=True, striped=True)
    else:
        logs_table = html.P("No logs available")

    # Security events table
    if not events_df.empty:
        security_table = dbc.Table([
            html.Thead([
                html.Tr([
                    html.Th("Time"),
                    html.Th("Event Type"),
                    html.Th("Severity"),
                    html.Th("Source"),
                    html.Th("Details")
                ])
            ]),
            html.Tbody([
                html.Tr([
                    html.Td(row['timestamp'][-8:]),
                    html.Td(row['event_type']),
                    html.Td(html.Span(row['severity'],
                        className="badge bg-danger" if row['severity'] == 'HIGH' else "badge bg-warning")),
                    html.Td(row['source']),
                    html.Td(row['details'][:100] + "..." if len(row['details']) > 100 else row['details'])
                ]) for _, row in events_df.iterrows()
            ])
        ], bordered=True, hover=True, responsive=True, striped=True)
    else:
        security_table = html.P("No security events detected")

    return upload_msg, stats, events_display, logs_table, security_table

@app.callback(
    Output('nginx-load-status', 'children'),
    [Input('load-nginx-btn', 'n_clicks')]
)
def load_nginx_logs(n_clicks):
    if n_clicks is None:
        return ""
    
    try:
        import subprocess
        
        # Get nginx logs from Docker
        result = subprocess.run(
            ['docker', 'compose', 'logs', 'nginx'], 
            cwd='/app/../datascience_adventure',
            capture_output=True, 
            text=True,
            timeout=30
        )
        
        if result.returncode != 0:
            return f"❌ Failed to get nginx logs: {result.stderr}"
        
        log_content = result.stdout
        
        # Extract access log lines (they contain IP addresses and HTTP status)
        lines = log_content.split('\n')
        access_lines = [line for line in lines if ' - - [' in line and 'GET ' in line or 'POST ' in line]
        
        parsed_logs = []
        
        for line in access_lines:
            # Parse the Docker log format
            # Example: datascience_nginx  | 172.20.0.1 - - [05/Dec/2025:23:05:05 +0000] "GET / HTTP/1.1" 200 1592 "-" "Mozilla/5.0..."
            if ' | ' in line:
                log_part = line.split(' | ', 1)[1]
                parsed = parse_nginx_log_line(log_part)
                if parsed:
                    parsed_logs.append(parsed)
        
        if parsed_logs:
            save_logs_to_db(parsed_logs)
            security_events = analyze_security_events(parsed_logs)
            save_security_events(security_events)
            
            return f"✅ Loaded {len(parsed_logs)} logs from nginx, found {len(security_events)} security events"
        else:
            return "❌ No valid log entries found in nginx logs"
            
    except Exception as e:
        return f"❌ Error loading nginx logs: {str(e)}"

@app.callback(
    Output('dashboard-ip-chart', 'figure'),
    [Input('tabs', 'active_tab')]
)
def update_ip_chart(active_tab):
    if active_tab != "dashboard":
        return go.Figure()

    events_df = get_security_events()
    if events_df.empty:
        return go.Figure()

    ip_counts = events_df['source'].value_counts().head(10)

    fig = px.bar(
        x=ip_counts.index,
        y=ip_counts.values,
        title="Top 10 Suspicious IPs",
        labels={'x': 'IP Address', 'y': 'Security Events'}
    )
    fig.update_layout(height=300)
    return fig

if __name__ == '__main__':
    app.run_server(debug=True, host='0.0.0.0', port=5001)