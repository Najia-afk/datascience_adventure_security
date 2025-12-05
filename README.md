# 🔒 Security Log Analyzer

A lightweight security monitoring tool for analyzing nginx logs and detecting security events in your microservices stack.

## Features

- **Nginx Log Analysis**: Parse and analyze nginx access logs
- **Security Event Detection**: Identify XSS, SQL injection, path traversal, and other attacks
- **SQLite Database**: Store logs and security events locally
- **Dash Web Interface**: Interactive dashboard for log analysis
- **Real-time Monitoring**: Live updates and alerts
- **Lightweight**: Optimized for 1GB servers

## Quick Start

1. **Build and run:**
   ```bash
   docker-compose up --build
   ```

2. **Access the dashboard:**
   - Open http://localhost:5001
   - Upload nginx log files for analysis

3. **Upload logs:**
   - Use the "Upload" tab to drag & drop nginx log files
   - The analyzer will automatically detect security events

## Log Format

The analyzer expects nginx logs in the standard format:
```
IP - - [timestamp] "METHOD URL HTTP/version" status_code bytes "referer" "user_agent"
```

Example:
```
192.168.1.100 - - [05/Dec/2025:10:30:45 +0000] "GET /admin HTTP/1.1" 404 162 "-" "Mozilla/5.0..."
```

## Security Events Detected

- **XSS/SQL Injection**: Script tags, union select statements
- **Path Traversal**: ../ directory traversal attempts
- **Admin Access**: Attempts to access admin/login pages
- **HTTP Errors**: 4xx and 5xx status codes
- **Suspicious URLs**: Malformed or malicious URLs

## Database

Logs and security events are stored in `logs.db`:
- `nginx_logs`: Raw log entries with parsed data
- `security_events`: Detected security incidents

## API Endpoints

- `GET /`: Main dashboard
- `POST /upload`: Upload log files for analysis

## Configuration

Edit `.env` file:
```env
DATABASE_URL=sqlite:///logs.db
LOG_RETENTION_HOURS=168  # 7 days
MAX_LOG_FILE_SIZE=10     # MB
```

## Architecture

- **Dash**: Web framework for interactive dashboards
- **SQLite**: Local database for log storage
- **Plotly**: Data visualization
- **Bootstrap**: Responsive UI components

## Resource Usage

- **Memory**: ~200MB RAM
- **Storage**: ~50MB for database and logs
- **CPU**: Minimal background processing

Perfect for resource-constrained environments!