import sys
import os
sys.path.append('/app')
from app.app import app, db, NginxLog

with app.app_context():
    count = NginxLog.query.count()
    print(f'Total logs in DB: {count}')
    logs = NginxLog.query.order_by(NginxLog.timestamp.desc()).limit(5).all()
    for log in logs:
        print(f'{log.timestamp} - {log.path}')
