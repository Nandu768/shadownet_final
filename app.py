import streamlit as st
import pandas as pd
import plotly.express as px
import time
import random
from datetime import datetime, timedelta
import re
import scapy
import hashlib
import json
import threading
from collections import deque

# Configure Streamlit page
st.set_page_config(
    page_title="Shadow Net",
    page_icon="🌐",
    layout="wide",
    initial_sidebar_state="collapsed"
)

# Initialize session state
if 'users' not in st.session_state:
    st.session_state.users = {}
if 'logged_in' not in st.session_state:
    st.session_state.logged_in = False
if 'current_user' not in st.session_state:
    st.session_state.current_user = None
if 'page' not in st.session_state:
    st.session_state.page = 'login'
if 'traffic_data' not in st.session_state:
    st.session_state.traffic_data = deque(maxlen=1000)
if 'saved_ips' not in st.session_state:
    st.session_state.saved_ips = ["192.168.1.100", "10.0.0.1", "172.16.0.1"]

# User Authentication Functions
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def register_user(username, email, phone, password):
    if username in st.session_state.users:
        return False, "Username already exists"
    
    st.session_state.users[username] = {
        'email': email,
        'phone': phone,
        'password': hash_password(password),
        'created_at': datetime.now()
    }
    return True, "Registration successful"

def authenticate_user(username, password):
    if username in st.session_state.users:
        if st.session_state.users[username]['password'] == hash_password(password):
            return True
    return False

# Network Traffic Analysis Functions
def generate_realistic_packet():
    protocols = ['TCP', 'UDP', 'ICMP', 'HTTP', 'HTTPS', 'FTP', 'DNS']
    anomaly_types = ['Normal', 'DDoS', 'DoS', 'Port Scan', 'Malware', 'Intrusion']
    
    # Generate more realistic traffic patterns
    current_time = datetime.now()
    
    packet = {
        'timestamp': current_time,
        'source_ip': f"{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}",
        'destination_ip': f"{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}",
        'packet_size': random.randint(64, 1500),
        'protocol': random.choice(protocols),
        'port': random.randint(1, 65535),
        'anomaly': random.choices(anomaly_types, weights=[0.75, 0.08, 0.07, 0.05, 0.03, 0.02])[0],
        'bytes_transferred': random.randint(100, 50000),
        'connection_duration': random.uniform(0.1, 30.0)
    }
    return packet

def analyze_traffic_realtime(ip_address, duration=30):
    """Simulate real-time traffic analysis"""
    packets = []
    start_time = time.time()
    
    # Create progress bar
    progress_bar = st.progress(0)
    status_text = st.empty()
    
    while time.time() - start_time < duration:
        current_progress = (time.time() - start_time) / duration
        progress_bar.progress(current_progress)
        status_text.text(f'Analyzing traffic... {int(current_progress * 100)}%')
        
        # Generate packets for the specific IP
        for _ in range(random.randint(5, 15)):  # Burst of packets
            packet = generate_realistic_packet()
            packet['target_ip'] = ip_address
            packets.append(packet)
        
        time.sleep(0.5)  # Simulate real-time delay
    
    progress_bar.progress(1.0)
    status_text.text('Analysis complete!')
    
    return pd.DataFrame(packets)

def detect_anomalies(df):
    """Detect various network anomalies"""
    anomalies = df[df['anomaly'] != 'Normal'].copy()
    
    # Add severity levels
    severity_map = {
        'DDoS': 'Critical',
        'DoS': 'High',
        'Port Scan': 'Medium',
        'Malware': 'Critical',
        'Intrusion': 'High'
    }
    
    anomalies['severity'] = anomalies['anomaly'].map(severity_map)
    anomalies['description'] = anomalies.apply(lambda row: generate_anomaly_description(row), axis=1)
    
    return anomalies[['timestamp', 'source_ip', 'destination_ip', 'protocol', 'anomaly', 'severity', 'description']]

def generate_anomaly_description(row):
    descriptions = {
        'DDoS': f"Distributed Denial of Service attack detected from {row['source_ip']} using {row['protocol']} protocol",
        'DoS': f"Denial of Service attack detected from {row['source_ip']} targeting port {row['port']}",
        'Port Scan': f"Port scanning activity detected from {row['source_ip']} on multiple ports",
        'Malware': f"Potential malware communication detected from {row['source_ip']}",
        'Intrusion': f"Unauthorized access attempt detected from {row['source_ip']}"
    }
    return descriptions.get(row['anomaly'], "Unknown anomaly type")

def generate_alerts(df):
    """Generate security alerts based on anomalies"""
    critical_anomalies = df[df['anomaly'].isin(['DDoS', 'Malware', 'Intrusion'])]
    
    alerts = []
    for _, row in critical_anomalies.iterrows():
        alert = {
            'timestamp': row['timestamp'],
            'alert_type': row['anomaly'],
            'source_ip': row['source_ip'],
            'severity': 'Critical' if row['anomaly'] in ['DDoS', 'Malware'] else 'High',
            'action_required': get_recommended_action(row['anomaly'])
        }
        alerts.append(alert)
    
    return pd.DataFrame(alerts).tail(10)

def get_recommended_action(anomaly_type):
    actions = {
        'DDoS': 'Block source IP and implement rate limiting',
        'DoS': 'Block source IP and monitor traffic',
        'Port Scan': 'Monitor source IP and log activity',
        'Malware': 'Quarantine affected systems immediately',
        'Intrusion': 'Block access and audit security logs'
    }
    return actions.get(anomaly_type, 'Monitor and investigate')

def generate_logs(df):
    """Generate detailed network logs"""
    logs = df.tail(20).copy()
    logs['log_level'] = logs['anomaly'].apply(lambda x: 'ERROR' if x != 'Normal' else 'INFO')
    logs['message'] = logs.apply(lambda row: f"{row['protocol']} packet from {row['source_ip']} to {row['destination_ip']} - {row['packet_size']} bytes", axis=1)
    
    return logs[['timestamp', 'source_ip', 'destination_ip', 'protocol', 'packet_size', 'log_level', 'message']]

# Fixed CSS with black input text
def load_css():
    st.markdown("""
    <style>
    @import url('https://fonts.googleapis.com/css2?family=Orbitron:wght@400;700&family=Roboto:wght@300;400;500&display=swap');
    
    .stApp {
        background: linear-gradient(135deg, #0c0c0c 0%, #1a1a2e 50%, #16213e 100%);
        font-family: 'Roboto', sans-serif;
    }
    
    .login-container {
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        min-height: 70vh;
        padding: 1rem;
    }
    
    .logo {
        font-family: 'Orbitron', monospace;
        font-size: 2.5rem;
        font-weight: 700;
        color: #00ccff;
        text-align: center;
        margin-bottom: 0.5rem;
        text-shadow: 0 0 3px rgba(0, 204, 255, 0.5);
    }
    
    .subtitle {
        color: #a0a0a0;
        font-size: 0.9rem;
        text-align: center;
        margin-bottom: 2rem;
        font-family: 'Orbitron', monospace;
        letter-spacing: 1px;
    }
    
    
    
    .stTextInput > div > div > input {
        background: rgba(255, 255, 255, 0.1) !important;
        border: 1px solid rgba(0, 204, 255, 0.3) !important;
        border-radius: 8px !important;
        color: #000000 !important;
        font-size: 14px !important;
        padding: 12px !important;
        height: 45px !important;
        width: 100% !important;
        box-sizing: border-box !important;
    }
    
    .stTextInput > div > div > input:focus {
        border-color: #00ccff !important;
        box-shadow: 0 0 5px rgba(0, 204, 255, 0.3) !important;
    }
    
    .stTextInput > div > div > input::placeholder {
        color: rgba(0, 0, 0, 0.6) !important;
    }
    
    /* Input field labels */
    .stTextInput > label {
        color: #ffffff !important;
        font-weight: 500 !important;
    }
    
    .stButton > button {
        background: linear-gradient(45deg, #00ccff, #0080ff) !important;
        color: #000000 !important;
        border: none !important;
        border-radius: 8px !important;
        padding: 12px 16px !important;
        font-weight: 600 !important;
        font-size: 14px !important;
        width: 100% !important;
        height: 45px !important;
        text-transform: uppercase !important;
        letter-spacing: 0.5px !important;
        transition: transform 0.2s ease !important;
        margin-top: 0.5rem !important;
    }
    
    .stButton > button:hover {
        transform: translateY(-1px) !important;
        box-shadow: 0 4px 10px rgba(0, 204, 255, 0.3) !important;
    }
    
    .stForm {
        width: 100% !important;
    }
    
    .stForm > div {
        width: 100% !important;
    }
    
    .register-link {
        text-align: center;
        margin-top: 1rem;
        color: #00ccff;
        font-size: 14px;
        text-decoration: underline;
        cursor: pointer;
    }
    
    .dashboard-header {
        background: rgba(0, 0, 0, 0.3);
        padding: 1rem;
        border-radius: 8px;
        margin-bottom: 1rem;
        border: 1px solid rgba(0, 204, 255, 0.2);
    }
    
    .metric-card {
        background: rgba(255, 255, 255, 0.05);
        padding: 1rem;
        border-radius: 8px;
        border: 1px solid rgba(0, 204, 255, 0.2);
        text-align: center;
        margin-bottom: 0.5rem;
    }
    
    .alert-high {
        background: rgba(255, 165, 0, 0.1);
        border-left: 3px solid #ffa500;
        padding: 8px;
        margin: 3px 0;
        border-radius: 4px;
        font-size: 14px;
        color: #ffffff !important;
    }
    
    .alert-critical {
        background: rgba(255, 0, 0, 0.1);
        border-left: 3px solid #ff0000;
        padding: 8px;
        margin: 3px 0;
        border-radius: 4px;
        font-size: 14px;
        color: #ffffff !important;
    }
    
    .stSelectbox > div > div {
        background: rgba(255, 255, 255, 0.1) !important;
        border: 1px solid rgba(0, 204, 255, 0.3) !important;
        border-radius: 8px !important;
    }
    
    .stSelectbox > div > div > div {
        color: #000000 !important;
    }
    
    /* Selectbox label */
    .stSelectbox > label {
        color: #ffffff !important;
        font-weight: 500 !important;
    }
    
    /* Slider label */
    .stSlider > label {
        color: #ffffff !important;
        font-weight: 500 !important;
    }
    
    /* Metric labels and values */
    .stMetric > div {
        color: #ffffff !important;
    }
    
    .stMetric > div > div {
        color: #ffffff !important;
    }
    
    .stMetric label {
        color: #ffffff !important;
    }
    
    .stMetric > div > div > div {
        color: #ffffff !important;
    }
    
    /* Text content */
    .stMarkdown p {
        color: #ffffff !important;
    }
    
    .stText {
        color: #ffffff !important;
    }
    
    /* Progress text */
    .stProgress > div > div > div {
        color: #ffffff !important;
    }
    
    /* Success/error messages */
    .stSuccess {
        color: #ffffff !important;
    }
    
    .stError {
        color: #ffffff !important;
    }
    
    /* Tab labels */
    .stTabs > div > div > div > div {
        color: #ffffff !important;
    }
    
    /* DataFrames */
    .stDataFrame {
        color: #ffffff !important;
    }
    
    .stDataFrame table {
        color: #ffffff !important;
    }
    
    .stDataFrame th {
        color: #ffffff !important;
        background-color: rgba(0, 204, 255, 0.2) !important;
    }
    
    .stDataFrame td {
        color: #ffffff !important;
    }
    
    h1, h2, h3 {
        color: #00ccff !important;
        font-family: 'Orbitron', monospace !important;
    }
    
    .stDataFrame {
        background: rgba(255, 255, 255, 0.05) !important;
        border-radius: 8px !important;
        font-size: 12px !important;
    }
    
    /* Mobile-specific styles */
    @media (max-width: 768px) {
        .logo {
            font-size: 2rem;
        }
        
        .form-container {
            margin: 0.5rem;
            padding: 1.5rem 1rem;
            max-width: 300px;
        }
        
        .login-container {
            padding: 0.5rem;
            min-height: 60vh;
        }
        
        .dashboard-header {
            padding: 0.75rem;
        }
        
        .metric-card {
            padding: 0.75rem;
            margin-bottom: 0.75rem;
        }
        
        .stButton > button {
            font-size: 13px !important;
            padding: 10px 12px !important;
            height: 42px !important;
        }
        
        .stTextInput > div > div > input {
            font-size: 16px !important; /* Prevents zoom on iOS */
            height: 42px !important;
            padding: 10px !important;
        }
        
        h1 {
            font-size: 1.5rem !important;
        }
        
        h2 {
            font-size: 1.3rem !important;
        }
        
        h3 {
            font-size: 1.1rem !important;
        }
        
        .alert-critical, .alert-high {
            font-size: 12px;
            padding: 6px;
        }
    }
    
    @media (max-width: 480px) {
        .logo {
            font-size: 1.8rem;
            margin-bottom: 0.5rem;
        }
        
        .subtitle {
            margin-bottom: 1.5rem;
        }
        
       
        
        .stColumns {
            gap: 0.5rem;
        }
        
        .metric-card {
            padding: 0.5rem;
        }
        
        .dashboard-header {
            padding: 0.5rem;
        }
    }
    
    /* Form validation styles */
    .stTextInput input:invalid {
        border-color: rgba(255, 0, 0, 0.5) !important;
    }
    
    .stTextInput input:valid {
        border-color: rgba(0, 255, 0, 0.3) !important;
    }
    
    /* Loading spinner */
    .stSpinner {
        color: #00ccff !important;
    }
    </style>
    """, unsafe_allow_html=True)

def login_page():
    load_css()
    
    st.markdown('<div class="login-container">', unsafe_allow_html=True)
    st.markdown('<div class="logo">🌐 SHADOW NET</div>', unsafe_allow_html=True)
    st.markdown('<div class="subtitle">NETWORK INTELLIGENCE</div>', unsafe_allow_html=True)
    
    st.markdown('<div class="form-container">', unsafe_allow_html=True)
    
    with st.form("login_form", clear_on_submit=False):
        username = st.text_input("Username", placeholder="Enter username", key="login_user")
        password = st.text_input("Password", type="password", placeholder="Enter password", key="login_pass")
        
        login_button = st.form_submit_button(" LOGIN")
        
        if login_button:
            if username and password:
                if authenticate_user(username, password):
                    st.session_state.logged_in = True
                    st.session_state.current_user = username
                    st.session_state.page = 'dashboard'
                    st.success("Login successful!")
                    time.sleep(1)
                    st.rerun()
                else:
                    st.error(" Invalid credentials")
            else:
                st.error(" Please fill in all fields")
    
    # Register link outside the form
    if st.button("Don't have an account? Register", key="register_link", use_container_width=True):
        st.session_state.page = 'register'
        st.rerun()
    
    st.markdown('</div>', unsafe_allow_html=True)
    st.markdown('</div>', unsafe_allow_html=True)

def register_page():
    load_css()
    
    st.markdown('<div class="login-container">', unsafe_allow_html=True)
    st.markdown('<div class="logo">🌐 SHADOW NET</div>', unsafe_allow_html=True)
    st.markdown('<div class="subtitle">CREATE ACCOUNT</div>', unsafe_allow_html=True)
    
    st.markdown('<div class="form-container">', unsafe_allow_html=True)
    
    with st.form("register_form", clear_on_submit=False):
        username = st.text_input("Username", placeholder="Choose username", key="reg_user")
        email = st.text_input("Email", placeholder="Enter email", key="reg_email")
        phone = st.text_input("Phone", placeholder="Enter phone", key="reg_phone")
        password = st.text_input("Password", type="password", placeholder="Create password", key="reg_pass")
        
        register_button = st.form_submit_button(" REGISTER")
        
        if register_button:
            if username and password:
                # Validate email
                if email and not re.match(r"[^@]+@[^@]+\.[^@]+", email):
                    st.error(" Invalid email format")
                # Validate phone
                elif phone and not re.match(r"^\+?\d{10,15}$", phone):
                    st.error(" Invalid phone number")
                else:
                    success, message = register_user(username, email, phone, password)
                    if success:
                        st.success("✅ Registration successful!")
                        time.sleep(1)
                        st.session_state.page = 'login'
                        st.rerun()
                    else:
                        st.error(f" {message}")
            else:
                st.error("⚠️ Username and password are required")
    
    # Back link outside the form
    if st.button(" Back to Login", key="back_link", use_container_width=True):
        st.session_state.page = 'login'
        st.rerun()
    
    st.markdown('</div>', unsafe_allow_html=True)
    st.markdown('</div>', unsafe_allow_html=True)

def dashboard_page():
    load_css()
    
    # Mobile-friendly header
    st.markdown('<div class="dashboard-header">', unsafe_allow_html=True)
    
    # Stack elements vertically on mobile
    col1, col2 = st.columns([3, 1])
    with col1:
        st.markdown('<h1>🌐 SHADOW NET</h1>', unsafe_allow_html=True)
        st.markdown(f'<p style="color: #00ccff;">Welcome, <strong>{st.session_state.current_user}</strong></p>', unsafe_allow_html=True)
    
    with col2:
        if st.button(" LOGOUT", key="logout_btn"):
            st.session_state.logged_in = False
            st.session_state.current_user = None
            st.session_state.page = 'login'
            st.rerun()
    
    st.markdown('</div>', unsafe_allow_html=True)
    
    # Status indicator
    st.markdown('<div class="metric-card">', unsafe_allow_html=True)
    st.metric("🔴 System Status", "ONLINE", delta="Active")
    st.markdown('</div>', unsafe_allow_html=True)
    
    # Main Analysis Section
    st.markdown("###  NETWORK ANALYZER")
    
    # Mobile-friendly form layout
    ip_option = st.selectbox(
        " Target IP",
        ["Custom IP", "192.168.1.100", "10.0.0.1", "172.16.0.1"],
        help="Select or enter IP address to analyze"
    )
    
    if ip_option == "Custom IP":
        target_ip = st.text_input("Enter IP Address", placeholder="192.168.1.1")
    else:
        target_ip = ip_option
    
    analysis_duration = st.slider("Duration (sec)", 10, 60, 20)
    
    # Analysis Button
    if st.button(" START ANALYSIS", key="analyze_btn", use_container_width=True):
        if not target_ip or (ip_option == "Custom IP" and not re.match(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$", target_ip)):
            st.error(" Please enter a valid IP address")
        else:
            st.markdown(f"###  Analyzing **{target_ip}**")
            
            # Perform analysis
            with st.spinner("🔄 Analyzing traffic..."):
                df = analyze_traffic_realtime(target_ip, analysis_duration)
            
            # Store results in session state
            st.session_state.analysis_results = df
            st.session_state.analysis_ip = target_ip
            
            # Display results
            display_analysis_results(df, target_ip)

def display_analysis_results(df, target_ip):
    if df.empty:
        st.warning("No traffic data available")
        return
    
    # Mobile-friendly metrics layout
    col1, col2 = st.columns(2)
    
    with col1:
        st.markdown('<div class="metric-card">', unsafe_allow_html=True)
        st.metric(" Packets", len(df))
        st.markdown('</div>', unsafe_allow_html=True)
        
        st.markdown('<div class="metric-card">', unsafe_allow_html=True)
        protocols = df['protocol'].nunique()
        st.metric(" Protocols", protocols)
        st.markdown('</div>', unsafe_allow_html=True)
    
    with col2:
        st.markdown('<div class="metric-card">', unsafe_allow_html=True)
        anomaly_count = len(df[df['anomaly'] != 'Normal'])
        st.metric(" Anomalies", anomaly_count)
        st.markdown('</div>', unsafe_allow_html=True)
        
        st.markdown('<div class="metric-card">', unsafe_allow_html=True)
        total_bytes = df['bytes_transferred'].sum()
        st.metric(" Data", f"{total_bytes/1024:.1f} KB")
        st.markdown('</div>', unsafe_allow_html=True)
    
    # Traffic Analysis Chart
    st.markdown("### 📈 TRAFFIC OVERVIEW")
    
    anomaly_counts = df.groupby('anomaly').size().reset_index(name='count')
    
    fig = px.bar(
        anomaly_counts,
        x='anomaly',
        y='count',
        title=f"Traffic Analysis - {target_ip}",
        color='anomaly',
        color_discrete_map={
            'Normal': '#00ff00',
            'DDoS': '#ff0000',
            'DoS': '#ff4500',
            'Port Scan': '#ffa500',
            'Malware': '#8b0000',
            'Intrusion': '#dc143c'
        }
    )
    
    fig.update_layout(
        plot_bgcolor='rgba(0,0,0,0)',
        paper_bgcolor='rgba(0,0,0,0)',
        font_color='#ffffff',
        title_font_color='#00ccff',
        height=300,  # Reduced height for mobile
        margin=dict(l=20, r=20, t=40, b=20)
    )
    
    st.plotly_chart(fig, use_container_width=True)
    
    # Detailed Analysis Tabs
    st.markdown("###  DETAILED ANALYSIS")
    
    tab1, tab2, tab3 = st.tabs([" ALERTS", " ANOMALIES", " LOGS"])
    
    with tab1:
        alerts = generate_alerts(df)
        if not alerts.empty:
            st.markdown("#### Security Alerts")
            for _, alert in alerts.head(5).iterrows():  # Show only top 5 on mobile
                severity_class = "alert-critical" if alert['severity'] == 'Critical' else "alert-high"
                st.markdown(f"""
                <div class="{severity_class}">
                    <strong> {alert['alert_type']}</strong><br>
                    <strong>Source:</strong> {alert['source_ip']}<br>
                    <strong>Action:</strong> {alert['action_required'][:50]}...
                </div>
                """, unsafe_allow_html=True)
        else:
            st.success("✅ No critical alerts")
    
    with tab2:
        anomalies = detect_anomalies(df)
        if not anomalies.empty:
            st.markdown("#### Network Anomalies")
            
            # Show summary instead of full table on mobile
            for anomaly_type in anomalies['anomaly'].unique():
                type_count = len(anomalies[anomalies['anomaly'] == anomaly_type])
                st.markdown(f"**{anomaly_type}:** {type_count} instances")
            
            # Show detailed table with limited columns
            display_cols = ['timestamp', 'source_ip', 'anomaly', 'severity']
            st.dataframe(anomalies[display_cols].head(10), use_container_width=True)
        else:
            st.success("✅ No anomalies detected")
    
    with tab3:
        logs = generate_logs(df)
        st.markdown("#### Network Logs")
        
        # Show limited logs for mobile
        display_logs = logs[['timestamp', 'source_ip', 'protocol', 'log_level']].head(10)
        st.dataframe(display_logs, use_container_width=True)

# Main Application Logic
def main():
    # Check if user is logged in
    if not st.session_state.logged_in:
        if st.session_state.page == 'register':
            register_page()
        else:
            login_page()
    else:
        dashboard_page()

if __name__ == "__main__":
    main()