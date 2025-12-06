
import sys
import os
sys.path.append('/app')
from app.app import app, db, NginxLog, get_overview_data
import json

with app.app_context():
    print("Checking NginxLog count...")
    count = NginxLog.query.count()
    print(f"Total logs: {count}")
    
    print("Checking status counts...")
    status_counts = db.session.query(NginxLog.status_code, db.func.count(NginxLog.status_code)).group_by(NginxLog.status_code).all()
    print(f"Status counts: {status_counts}")
    
    print("Generating overview data...")
    data = get_overview_data()
    graph_json = data.get('graph_status')
    print(f"Graph JSON length: {len(graph_json)}")
    print(f"Graph JSON start: {graph_json[:100]}")
    
    try:
        parsed = json.loads(graph_json)
        print("JSON is valid.")
        if 'data' in parsed:
            print("JSON has 'data' key.")
        else:
            print("JSON MISSING 'data' key.")
        if 'layout' in parsed:
            print("JSON has 'layout' key.")
    except Exception as e:
        print(f"JSON invalid: {e}")

    print("Checking top_ips...")
    top_ips = data.get('top_ips')
    print(f"Top IPs count: {len(top_ips)}")
    print(f"Top IPs sample: {top_ips[:2]}")
