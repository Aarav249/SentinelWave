from flask import (
    Flask,
    render_template,
    jsonify,
    request,
    redirect,
    session,
    url_for
)

from flask import make_response

from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer
)

from reportlab.lib.styles import getSampleStyleSheet

import io

from werkzeug.security import (
    generate_password_hash,
    check_password_hash
)
from database import (
    create_tables,
    insert_alert,
    get_recent_alerts,
    create_user,
    get_user ,
    get_all_users ,
    insert_audit_log,
    get_audit_logs,
    insert_scan_history,
    get_scan_history,
    get_scan_by_id
)
import random
import json
import socket
from services.nmap_service import run_nmap_scan
from services.discovery_service import discover_hosts
import subprocess
from datetime import datetime
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

template_dir = os.path.join(
    BASE_DIR,
    "..",
    "frontend",
    "pages",
    "templates"
)

static_dir = os.path.join(
    BASE_DIR,
    "..",
    "frontend",
    "pages",
    "static"
)

app = Flask(
    __name__,
    template_folder=template_dir,
    static_folder=static_dir
)
RISKY_PORTS = {

    21: {
        "severity": "medium",
        "message": "FTP is insecure and unencrypted"
    },

    23: {
        "severity": "critical",
        "message": "Telnet transmits credentials in plaintext"
    },

    135: {
        "severity": "medium",
        "message": "RPC services are common attack targets"
    },

    139: {
        "severity": "high",
        "message": "NetBIOS exposure increases attack surface"
    },

    445: {
        "severity": "high",
        "message": "SMB exposure may allow lateral movement"
    },

    3389: {
        "severity": "critical",
        "message": "RDP exposure increases remote access risk"
    }
}
SUSPICIOUS_VENDORS = [

    "Unknown",

    "VMware",

    "VirtualBox",

    "QEMU",

    "Xen",

    "Parallels"
]
def scan_common_ports(target_ip):

    common_ports = {

        21: "FTP",
        22: "SSH",
        23: "Telnet",
        25: "SMTP",
        53: "DNS",
        80: "HTTP",
        110: "POP3",
        135: "RPC",
        139: "NetBIOS",
        143: "IMAP",
        443: "HTTPS",
        445: "SMB",
        3306: "MySQL",
        3389: "RDP",
        8080: "HTTP-Alt"
    }

    open_ports = []

    for port, service in common_ports.items():

        try:

            sock = socket.socket(
                socket.AF_INET,
                socket.SOCK_STREAM
            )

            sock.settimeout(0.5)

            result = sock.connect_ex(
                (target_ip, port)
            )

            if result == 0:

                risk = "safe"

                warning = ""

                if port in RISKY_PORTS:

                    risk = RISKY_PORTS[port]["severity"]

                    warning = RISKY_PORTS[port]["message"]

                    insert_alert(

                        "Exposed Service Detection",

                        f"{service} exposure detected on {target_ip}:{port}",

                        "warning"
                    )

                open_ports.append({

                    "port": port,

                    "service": service,

                    "risk": risk,

                    "warning": warning
                })

            sock.close()

        except:

            pass

    return open_ports
app.secret_key = "sentinelwave_secret_key"
@app.route('/login', methods=['GET', 'POST'])
def login():

    error = None

    if(request.method == 'POST'):

        username = request.form.get('username')
        password = request.form.get('password')

        user = get_user(username)

        if(
            user and
            check_password_hash(
                user['password'],
                password
            )
        ):

            session['logged_in'] = True
            insert_audit_log(
    username,
    "User logged in"
)
            session['role'] = user['role']
            session['username'] = username

            return redirect('/')

        else:

            error = "Invalid username or password"

    return render_template(
        'login.html',
        error=error
    )
@app.route('/')
def dashboard():

    if not session.get('logged_in'):

        return redirect('/login')

    return render_template('dashboard.html')
@app.route('/api/discover-hosts', methods=['POST'])
def discover_network():

    if not session.get('logged_in'):

        return jsonify({
            "error": "Unauthorized"
        }), 401

    try:

        data = request.get_json()

        network = data.get('network')

        if not network:

            return jsonify({
                "error": "No network provided"
            }), 400

        hosts = discover_hosts(network)

        return jsonify({
            "success": True,
            "hosts": hosts
        })

    except Exception as error:

        return jsonify({
            "success": False,
            "error": str(error)
        }), 500


@app.route('/api/stats')
def stats():

    data = {
        "total_networks": random.randint(20, 40),
        "high_risk": random.randint(1, 10),
        "open_networks": random.randint(1, 6),
        "active_alerts": random.randint(3, 15),
        "timestamp": datetime.now().strftime("%H:%M:%S")
    }

    return jsonify(data)

@app.route('/api/nmap-scan', methods=['POST'])
def nmap_scan():

    if not session.get('logged_in'):

        return jsonify({
            "error": "Unauthorized"
        }), 401

    try:

        data = request.get_json()

        target = data.get('target')
        scan_type = data.get('scan_type', 'fast')

        if not target:

            return jsonify({
                "error": "No target provided"
            }), 400

        results = run_nmap_scan(
            target,
            scan_type
        )

        open_ports = 0

        host_status = "unknown"

        for host in results:

            host_status = host.get(
                "state",
                "unknown"
            )

            for protocol in host.get(
                "protocols",
                []
            ):

                for port in protocol.get(
                    "ports",
                    []
                ):

                    if port.get("state") == "open":

                        open_ports += 1

        insert_scan_history(
            target,
            scan_type,
            host_status,
            open_ports,
            json.dumps(results)
        )
        if open_ports > 10:

            insert_alert(

                "High Port Exposure",

                f"{target} has {open_ports} open ports",

                "HIGH"
            )

        return jsonify({
            "success": True,
            "results": results
        })

    except Exception as error:

        return jsonify({
            "success": False,
            "error": str(error)
        }), 500

@app.route('/network-scanner')
def network_scanner():

    if not session.get('logged_in'):

        return redirect('/login')

    return render_template(
        'network_scanner.html'
    )
@app.route('/scan-history')
def scan_history():

    if not session.get('logged_in'):

        return redirect(
            url_for('login')
        )

    scans = get_scan_history()

    return render_template(

        'scan_history.html',

        scans=scans
    )
@app.route('/api/dashboard-metrics')
def dashboard_metrics():

    if not session.get('logged_in'):

        return jsonify({
            "error": "Unauthorized"
        }), 401

    try:

        result = subprocess.check_output(
            ['sudo', '/usr/sbin/arp-scan', '--localnet'],
            text=True
        )

        device_count = 0

        suspicious_count = 0

        lines = result.splitlines()

        for line in lines:

            parts = line.split()

            if len(parts) >= 3:

                ip_address = parts[0]

                vendor = " ".join(parts[2:])

                if "." in ip_address:

                    device_count += 1

                    for suspicious in SUSPICIOUS_VENDORS:

                        if suspicious.lower() in vendor.lower():

                            suspicious_count += 1

        recent_alerts = get_recent_alerts()

        alert_count = len(recent_alerts)

        return jsonify({

            "devices": device_count,

            "suspicious_devices": suspicious_count,

            "active_alerts": alert_count
        })

    except Exception as error:

        return jsonify({
            "error": str(error)
        }), 500

@app.route('/api/network-scan')
def network_scan():

    if not session.get('logged_in'):

        return jsonify({
            "error": "Unauthorized"
        }), 401

    try:

        result = subprocess.check_output(
            ['sudo', '/usr/sbin/arp-scan', '--localnet'],
            text=True
        )

        devices = []

        lines = result.splitlines()

        for line in lines:

            parts = line.split()

            if len(parts) >= 3:

                ip_address = parts[0]

                mac_address = parts[1]

                vendor = " ".join(parts[2:])

                if "." in ip_address:

                    risk = "safe"

                    analysis = "Trusted device"

                    for suspicious in SUSPICIOUS_VENDORS:

                        if suspicious.lower() in vendor.lower():

                            risk = "warning"

                            analysis = (
                                "Suspicious or virtualized device detected"
                            )

                            insert_alert(

                                "Suspicious Device Detection",

                                f"{vendor} detected on {ip_address}",

                                "warning"
                            )

                    devices.append({

                        "ip": ip_address,

                        "mac": mac_address,

                        "vendor": vendor,

                        "risk": risk,

                        "analysis": analysis
                    })

        return jsonify(devices)

    except Exception as error:

        return jsonify({
            "error": str(error)
        }), 500

@app.route('/api/port-scan/<target_ip>')
def port_scan(target_ip):

    if not session.get('logged_in'):

        return jsonify({
            "error": "Unauthorized"
        }), 401

    try:

        open_ports = scan_common_ports(target_ip)

        return jsonify({

            "target": target_ip,

            "open_ports": open_ports
        })

    except Exception as error:

        return jsonify({
            "error": str(error)
        }), 500

@app.route('/alerts')
def alerts_page():

    if not session.get('logged_in'):

        return redirect('/login')

    return render_template('alerts.html')
@app.route('/admin')
def admin_panel():

    if not session.get('logged_in'):

        return redirect('/login')

    if session.get('role') != 'admin':

        return "Access Denied", 403

    return render_template('admin.html')
@app.route('/admin/users', methods=['GET', 'POST'])
def manage_users():

    if not session.get('logged_in'):

        return redirect('/login')

    if session.get('role') != 'admin':

        return "Access Denied", 403

    if request.method == 'POST':

        username = request.form.get('username')

        password = request.form.get('password')

        role = request.form.get('role')

        existing_user = get_user(username)

        if not existing_user:

            hashed_password = generate_password_hash(
                password
            )

            create_user(
                username,
                hashed_password,
                role
            )
            insert_audit_log(
    session.get('username'),
    f"Created user: {username}"
)

    users = get_all_users()

    return render_template(
        'manage_users.html',
        users=users
    )

@app.route('/report/<int:scan_id>')
def report(scan_id):

    if not session.get('logged_in'):

        return redirect(
            url_for('login')
        )

    scan = get_scan_by_id(scan_id)

    if not scan:

        return "Report not found", 404

    return render_template(
        'report.html',
        scan=scan
    )

@app.route('/report/<int:scan_id>/pdf')
def download_report(scan_id):

    if not session.get('logged_in'):

        return redirect(
            url_for('login')
        )

    scan = get_scan_by_id(scan_id)

    if not scan:

        return "Report not found", 404

    buffer = io.BytesIO()

    doc = SimpleDocTemplate(buffer)

    styles = getSampleStyleSheet()

    content = []

    content.append(
        Paragraph(
            "SentinelWave Security Report",
            styles['Title']
        )
    )

    content.append(Spacer(1, 12))

    content.append(
        Paragraph(
            f"Target: {scan['target']}",
            styles['Normal']
        )
    )

    content.append(
        Paragraph(
            f"Scan Type: {scan['scan_type']}",
            styles['Normal']
        )
    )

    content.append(
        Paragraph(
            f"Status: {scan['host_status']}",
            styles['Normal']
        )
    )

    content.append(
        Paragraph(
            f"Open Ports: {scan['open_ports']}",
            styles['Normal']
        )
    )

    content.append(
        Paragraph(
            f"Date: {scan['created_at']}",
            styles['Normal']
        )
    )

    doc.build(content)

    pdf = buffer.getvalue()

    buffer.close()

    response = make_response(pdf)

    response.headers[
        'Content-Type'
    ] = 'application/pdf'

    response.headers[
        'Content-Disposition'
    ] = (
        f'attachment; '
        f'filename=sentinelwave_report_{scan_id}.pdf'
    )

    return response

@app.route('/api/alerts')
def alerts_api():

    recent_alerts = get_recent_alerts()

    formatted_alerts = []

    for alert in recent_alerts:

        formatted_alerts.append({

            "id": alert["id"],

            "title": alert["title"],

            "message": alert["message"],

            "level": alert["level"],

            "created_at": alert["created_at"]
        })

    return jsonify(formatted_alerts)

@app.route('/logout')
def logout():

    username = session.get(
        'username',
        'unknown'
    )

    insert_audit_log(
        username,
        "User logged out"
    )

    session.clear()

    return redirect('/login')

def initialize_admin():

    existing_user = get_user('admin')

    if not existing_user:

        hashed_password = generate_password_hash(
            'admin123'
        )

        create_user(
    'admin',
    hashed_password,
    'admin'
)
def initialize_analyst():

    existing_user = get_user('analyst')

    if not existing_user:

        hashed_password = generate_password_hash(
            'analyst123'
        )

        create_user(
            'analyst',
            hashed_password,
            'analyst'
        )

@app.route('/admin/audit-logs')
def audit_logs():

    if not session.get('logged_in'):

        return redirect('/login')

    if session.get('role') != 'admin':

        return "Access Denied", 403

    logs = get_audit_logs()

    return render_template(
        'audit_logs.html',
        logs=logs
    )

if __name__ == '__main__':

    create_tables()

    initialize_admin()

    initialize_analyst()

    app.run(debug=True)