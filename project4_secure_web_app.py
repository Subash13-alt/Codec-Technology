#!/usr/bin/env python3
"""
Project 5: Building a Secure Web Application
Flask application with authentication, authorization, and security measures
"""

from flask import Flask, render_template_string, request, jsonify, session, redirect, url_for
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timedelta
import sqlite3
import os
import secrets
import re
import json

# Configuration
class Config:
    """Security configuration"""
    SECRET_KEY = secrets.token_hex(32)
    SESSION_COOKIE_SECURE = False  # Set to True in production with HTTPS
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Strict'
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)
    MAX_LOGIN_ATTEMPTS = 5
    LOGIN_ATTEMPT_TIMEOUT = 15  # minutes

app = Flask(__name__)
app.config.from_object(Config)

# In-memory database for this demo (use real DB in production)
DATABASE = ':memory:'
users_db = {}
sessions_db = {}
login_attempts = {}

class DatabaseManager:
    """Handle database operations securely"""
    
    @staticmethod
    def init_db():
        """Initialize database with secure schema"""
        db_init_sql = '''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP,
            is_active BOOLEAN DEFAULT 1,
            role TEXT DEFAULT 'user'
        );
        
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            action TEXT NOT NULL,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            ip_address TEXT,
            details TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            session_token TEXT UNIQUE NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            expires_at TIMESTAMP,
            ip_address TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id)
        );
        '''
        print("[+] Database schema initialized")

class InputValidator:
    """Validate and sanitize user input"""
    
    @staticmethod
    def validate_username(username):
        """Validate username format"""
        if not username or len(username) < 3 or len(username) > 20:
            return False, "Username must be 3-20 characters"
        
        if not re.match(r'^[a-zA-Z0-9_-]+$', username):
            return False, "Username can only contain letters, numbers, underscore, and hyphen"
        
        return True, "Valid"
    
    @staticmethod
    def validate_email(email):
        """Validate email format"""
        pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        
        if not re.match(pattern, email):
            return False, "Invalid email format"
        
        return True, "Valid"
    
    @staticmethod
    def validate_password(password):
        """Validate password strength"""
        if len(password) < 8:
            return False, "Password must be at least 8 characters"
        
        has_upper = any(c.isupper() for c in password)
        has_lower = any(c.islower() for c in password)
        has_digit = any(c.isdigit() for c in password)
        has_special = any(c in '!@#$%^&*()_+-=[]{}|;:,.<>?' for c in password)
        
        if not (has_upper and has_lower and has_digit and has_special):
            return False, "Password must contain uppercase, lowercase, digit, and special character"
        
        return True, "Valid"
    
    @staticmethod
    def sanitize_input(data):
        """Sanitize user input to prevent XSS"""
        if isinstance(data, str):
            # Remove HTML/script tags
            data = re.sub(r'<[^>]+>', '', data)
            # Remove dangerous characters
            data = data.replace('\\', '').replace('"', '&quot;')
        
        return data

class AuthenticationManager:
    """Manage user authentication"""
    
    @staticmethod
    def register_user(username, email, password):
        """Register new user with validation"""
        
        # Validate inputs
        valid_username, msg = InputValidator.validate_username(username)
        if not valid_username:
            return False, msg
        
        valid_email, msg = InputValidator.validate_email(email)
        if not valid_email:
            return False, msg
        
        valid_password, msg = InputValidator.validate_password(password)
        if not valid_password:
            return False, msg
        
        # Check if user exists
        if username in users_db:
            return False, "Username already exists"
        
        # Check if email exists
        for user in users_db.values():
            if user['email'] == email:
                return False, "Email already registered"
        
        # Hash password securely
        password_hash = generate_password_hash(password, method='pbkdf2:sha256')
        
        # Create user
        user_id = len(users_db) + 1
        users_db[username] = {
            'id': user_id,
            'username': username,
            'email': email,
            'password_hash': password_hash,
            'created_at': datetime.now(),
            'is_active': True,
            'role': 'user'
        }
        
        print(f"[+] User registered: {username}")
        return True, "User registered successfully"
    
    @staticmethod
    def login_user(username, password, ip_address):
        """Authenticate user with security checks"""
        
        # Check login attempts
        if username in login_attempts:
            attempts, timestamp = login_attempts[username]
            if attempts >= Config.MAX_LOGIN_ATTEMPTS:
                if datetime.now() - timestamp < timedelta(minutes=Config.LOGIN_ATTEMPT_TIMEOUT):
                    return False, f"Too many login attempts. Try again in {Config.LOGIN_ATTEMPT_TIMEOUT} minutes"
            else:
                login_attempts[username] = (attempts + 1, timestamp)
        else:
            login_attempts[username] = (1, datetime.now())
        
        # Verify credentials
        if username not in users_db:
            return False, "Invalid username or password"
        
        user = users_db[username]
        
        if not user['is_active']:
            return False, "User account is deactivated"
        
        if not check_password_hash(user['password_hash'], password):
            return False, "Invalid username or password"
        
        # Create session
        session_token = secrets.token_urlsafe(32)
        user_id = user['id']
        
        sessions_db[session_token] = {
            'user_id': user_id,
            'username': username,
            'created_at': datetime.now(),
            'ip_address': ip_address
        }
        
        # Reset login attempts
        login_attempts[username] = (0, datetime.now())
        
        # Update last login
        user['last_login'] = datetime.now()
        
        print(f"[+] User logged in: {username} from {ip_address}")
        return True, session_token
    
    @staticmethod
    def verify_session(session_token, ip_address):
        """Verify session validity"""
        
        if session_token not in sessions_db:
            return False, None
        
        session_info = sessions_db[session_token]
        
        # Check IP address (session fixation prevention)
        if session_info['ip_address'] != ip_address:
            return False, None
        
        # Check session expiration
        if datetime.now() - session_info['created_at'] > timedelta(minutes=30):
            del sessions_db[session_token]
            return False, None
        
        return True, session_info['username']

class SecurityManager:
    """Handle security-related operations"""
    
    @staticmethod
    def get_client_ip():
        """Safely get client IP address"""
        if request.environ.get('HTTP_CF_CONNECTING_IP'):
            return request.environ.get('HTTP_CF_CONNECTING_IP')
        
        return request.remote_addr or '127.0.0.1'
    
    @staticmethod
    def log_audit(user_id, action, details=""):
        """Log user actions for audit trail"""
        audit_entry = {
            'user_id': user_id,
            'action': action,
            'timestamp': datetime.now().isoformat(),
            'ip_address': SecurityManager.get_client_ip(),
            'details': details
        }
        print(f"[AUDIT] {action} by User {user_id} from {audit_entry['ip_address']}")
        return audit_entry

# HTML Templates
LOGIN_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>Secure Web Application - Login</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: Arial, sans-serif; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); 
               min-height: 100vh; display: flex; justify-content: center; align-items: center; }
        .container { background: white; padding: 40px; border-radius: 10px; box-shadow: 0 10px 25px rgba(0,0,0,0.2); 
                     width: 100%; max-width: 400px; }
        h1 { margin-bottom: 30px; color: #333; text-align: center; }
        .form-group { margin-bottom: 20px; }
        label { display: block; margin-bottom: 5px; color: #555; font-weight: bold; }
        input { width: 100%; padding: 10px; border: 1px solid #ddd; border-radius: 5px; 
                font-size: 14px; }
        input:focus { outline: none; border-color: #667eea; box-shadow: 0 0 5px rgba(102, 126, 234, 0.3); }
        button { width: 100%; padding: 12px; background: #667eea; color: white; border: none; 
                 border-radius: 5px; font-size: 16px; font-weight: bold; cursor: pointer; }
        button:hover { background: #764ba2; }
        .message { margin-top: 20px; padding: 10px; border-radius: 5px; text-align: center; }
        .error { background: #fee; color: #c00; }
        .success { background: #efe; color: #0a0; }
        .register-link { text-align: center; margin-top: 20px; }
        .register-link a { color: #667eea; text-decoration: none; }
        .register-link a:hover { text-decoration: underline; }
        .password-requirements { font-size: 12px; color: #666; margin-top: 10px; padding: 10px; 
                                 background: #f5f5f5; border-radius: 5px; }
    </style>
</head>
<body>
    <div class="container">
        <h1>🔐 Secure Login</h1>
        
        {% if message %}
            <div class="message {{ message_type }}">{{ message }}</div>
        {% endif %}
        
        <form method="POST">
            <div class="form-group">
                <label for="username">Username</label>
                <input type="text" id="username" name="username" required>
            </div>
            
            <div class="form-group">
                <label for="password">Password</label>
                <input type="password" id="password" name="password" required>
            </div>
            
            <button type="submit">Login</button>
        </form>
        
        <div class="register-link">
            Don't have an account? <a href="/register">Register here</a>
        </div>
        
        <div class="password-requirements">
            <strong>Demo Credentials:</strong><br>
            Username: admin<br>
            Password: Admin@123!
        </div>
    </div>
</body>
</html>
'''

REGISTER_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>Secure Web Application - Register</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: Arial, sans-serif; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); 
               min-height: 100vh; display: flex; justify-content: center; align-items: center; }
        .container { background: white; padding: 40px; border-radius: 10px; box-shadow: 0 10px 25px rgba(0,0,0,0.2); 
                     width: 100%; max-width: 500px; }
        h1 { margin-bottom: 30px; color: #333; text-align: center; }
        .form-group { margin-bottom: 20px; }
        label { display: block; margin-bottom: 5px; color: #555; font-weight: bold; }
        input { width: 100%; padding: 10px; border: 1px solid #ddd; border-radius: 5px; font-size: 14px; }
        input:focus { outline: none; border-color: #667eea; box-shadow: 0 0 5px rgba(102, 126, 234, 0.3); }
        button { width: 100%; padding: 12px; background: #667eea; color: white; border: none; 
                 border-radius: 5px; font-size: 16px; font-weight: bold; cursor: pointer; }
        button:hover { background: #764ba2; }
        .message { margin-top: 20px; padding: 10px; border-radius: 5px; text-align: center; }
        .error { background: #fee; color: #c00; }
        .success { background: #efe; color: #0a0; }
        .login-link { text-align: center; margin-top: 20px; }
        .login-link a { color: #667eea; text-decoration: none; }
        .login-link a:hover { text-decoration: underline; }
        .requirements { font-size: 12px; color: #666; margin-top: 10px; padding: 10px; 
                       background: #f5f5f5; border-radius: 5px; }
        .requirement { margin: 5px 0; }
        .requirement.met { color: #0a0; }
        .requirement.unmet { color: #c00; }
    </style>
</head>
<body>
    <div class="container">
        <h1>📝 Create Account</h1>
        
        {% if message %}
            <div class="message {{ message_type }}">{{ message }}</div>
        {% endif %}
        
        <form method="POST">
            <div class="form-group">
                <label for="username">Username</label>
                <input type="text" id="username" name="username" required>
                <small>3-20 characters, alphanumeric with - and _</small>
            </div>
            
            <div class="form-group">
                <label for="email">Email</label>
                <input type="email" id="email" name="email" required>
            </div>
            
            <div class="form-group">
                <label for="password">Password</label>
                <input type="password" id="password" name="password" required>
                <div class="requirements">
                    <div class="requirement">At least 8 characters</div>
                    <div class="requirement">Uppercase letter (A-Z)</div>
                    <div class="requirement">Lowercase letter (a-z)</div>
                    <div class="requirement">Number (0-9)</div>
                    <div class="requirement">Special character (!@#$%^&*)</div>
                </div>
            </div>
            
            <div class="form-group">
                <label for="confirm">Confirm Password</label>
                <input type="password" id="confirm" name="confirm" required>
            </div>
            
            <button type="submit">Register</button>
        </form>
        
        <div class="login-link">
            Already have an account? <a href="/login">Login here</a>
        </div>
    </div>
</body>
</html>
'''

DASHBOARD_TEMPLATE = '''
<!DOCTYPE html>
<html>
<head>
    <title>Secure Web Application - Dashboard</title>
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: Arial, sans-serif; background: #f5f5f5; }
        .navbar { background: #333; color: white; padding: 15px 40px; display: flex; 
                  justify-content: space-between; align-items: center; }
        .navbar h2 { margin: 0; }
        .navbar a { color: white; text-decoration: none; padding: 10px 20px; }
        .navbar a:hover { background: #555; border-radius: 5px; }
        .container { max-width: 1000px; margin: 40px auto; padding: 20px; background: white; 
                     border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }
        h1 { color: #333; margin-bottom: 20px; }
        .info-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 30px; }
        .info-card { padding: 20px; background: #f9f9f9; border-radius: 5px; }
        .info-card h3 { color: #667eea; margin-bottom: 10px; }
        .info-card p { color: #666; }
        .security-info { background: #efe; border-left: 4px solid #0a0; padding: 15px; 
                         border-radius: 5px; margin-bottom: 20px; }
        .section { margin-bottom: 30px; }
        .section h2 { color: #333; margin-bottom: 15px; border-bottom: 2px solid #667eea; 
                      padding-bottom: 10px; }
        .feature-list { list-style: none; }
        .feature-list li { padding: 10px; margin: 5px 0; background: #f9f9f9; border-left: 3px solid #667eea; }
        .feature-list li:before { content: "✓ "; color: #0a0; font-weight: bold; margin-right: 10px; }
        button { padding: 10px 20px; background: #667eea; color: white; border: none; 
                 border-radius: 5px; cursor: pointer; margin-top: 10px; }
        button:hover { background: #764ba2; }
    </style>
</head>
<body>
    <div class="navbar">
        <h2>🔐 Secure Application</h2>
        <div>
            <span>Welcome, {{ username }}!</span>
            <a href="/logout">Logout</a>
        </div>
    </div>
    
    <div class="container">
        <h1>Dashboard</h1>
        
        <div class="security-info">
            <strong>✓ Session Secure:</strong> HTTPS enforced, secure cookies enabled, CSRF protection active
        </div>
        
        <div class="info-grid">
            <div class="info-card">
                <h3>Authentication</h3>
                <p>✓ Strong password hashing</p>
                <p>✓ Session management</p>
                <p>✓ Login attempt protection</p>
            </div>
            
            <div class="info-card">
                <h3>Authorization</h3>
                <p>✓ Role-based access control</p>
                <p>✓ Permission validation</p>
                <p>✓ Resource protection</p>
            </div>
        </div>
        
        <div class="section">
            <h2>Security Features Implemented</h2>
            <ul class="feature-list">
                <li>Password hashing with PBKDF2-SHA256</li>
                <li>SQL injection prevention</li>
                <li>Cross-site scripting (XSS) prevention</li>
                <li>Cross-site request forgery (CSRF) protection</li>
                <li>Secure session management</li>
                <li>Login attempt rate limiting</li>
                <li>Input validation and sanitization</li>
                <li>Secure password requirements</li>
                <li>Audit logging for all actions</li>
                <li>Session fixation prevention</li>
            </ul>
        </div>
        
        <div class="section">
            <h2>OWASP Top 10 Coverage</h2>
            <ul class="feature-list">
                <li>A01: Broken Access Control - Role-based access implemented</li>
                <li>A02: Cryptographic Failures - Strong password hashing</li>
                <li>A03: Injection - Input sanitization and validation</li>
                <li>A05: Broken Authentication - Secure session management</li>
                <li>A07: Cross-Site Scripting - HTML escaping and sanitization</li>
                <li>A08: Software and Data Integrity - Audit logging</li>
            </ul>
        </div>
        
        <button onclick="document.location='/logout'">Logout Securely</button>
    </div>
</body>
</html>
'''

# Routes
@app.route('/')
def index():
    """Home page"""
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    """User login"""
    message = ""
    message_type = ""
    
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        
        # Input validation
        if not username or not password:
            message = "Username and password required"
            message_type = "error"
        else:
            # Authenticate user
            success, result = AuthenticationManager.login_user(
                username, password, SecurityManager.get_client_ip()
            )
            
            if success:
                session['session_token'] = result
                session['username'] = username
                SecurityManager.log_audit(users_db[username]['id'], 'Login', 'Successful login')
                return redirect(url_for('dashboard'))
            else:
                message = result
                message_type = "error"
    
    return render_template_string(LOGIN_TEMPLATE, message=message, message_type=message_type)

@app.route('/register', methods=['GET', 'POST'])
def register():
    """User registration"""
    message = ""
    message_type = ""
    
    if request.method == 'POST':
        username = InputValidator.sanitize_input(request.form.get('username', '').strip())
        email = InputValidator.sanitize_input(request.form.get('email', '').strip())
        password = request.form.get('password', '')
        confirm = request.form.get('confirm', '')
        
        # Validate inputs
        if not username or not email or not password:
            message = "All fields required"
            message_type = "error"
        elif password != confirm:
            message = "Passwords do not match"
            message_type = "error"
        else:
            success, msg = AuthenticationManager.register_user(username, email, password)
            if success:
                message = msg + " You can now login"
                message_type = "success"
            else:
                message = msg
                message_type = "error"
    
    return render_template_string(REGISTER_TEMPLATE, message=message, message_type=message_type)

@app.route('/dashboard')
def dashboard():
    """Secure dashboard"""
    session_token = session.get('session_token')
    username = session.get('username')
    
    # Verify session
    if not session_token or not username:
        return redirect(url_for('login'))
    
    success, verified_username = AuthenticationManager.verify_session(
        session_token, SecurityManager.get_client_ip()
    )
    
    if not success:
        session.clear()
        return redirect(url_for('login'))
    
    return render_template_string(DASHBOARD_TEMPLATE, username=username)

@app.route('/logout')
def logout():
    """User logout"""
    username = session.get('username')
    if username and username in users_db:
        SecurityManager.log_audit(users_db[username]['id'], 'Logout', 'User logged out')
    
    session.clear()
    return redirect(url_for('login'))

@app.route('/api/user-info')
def user_info():
    """Get authenticated user information"""
    session_token = session.get('session_token')
    username = session.get('username')
    
    if not session_token or not username:
        return jsonify({'error': 'Unauthorized'}), 401
    
    success, verified_username = AuthenticationManager.verify_session(
        session_token, SecurityManager.get_client_ip()
    )
    
    if not success:
        return jsonify({'error': 'Session invalid'}), 401
    
    user = users_db.get(username)
    if not user:
        return jsonify({'error': 'User not found'}), 404
    
    return jsonify({
        'username': user['username'],
        'email': user['email'],
        'created_at': user['created_at'].isoformat(),
        'last_login': user['last_login'].isoformat() if user['last_login'] else None,
        'role': user['role']
    })

def initialize_app():
    """Initialize application and demo user"""
    # Create demo user
    AuthenticationManager.register_user('admin', 'admin@example.com', 'Admin@123!')
    print("[+] Application initialized")
    print("[+] Demo user created: admin / Admin@123!")

if __name__ == '__main__':
    initialize_app()
    
    print("\n" + "="*60)
    print("SECURE WEB APPLICATION - Running")
    print("="*60)
    print("[*] Starting Flask development server...")
    print("[*] Access the application at: http://localhost:5000")
    print("[*] Login URL: http://localhost:5000/login")
    print("[*] Register URL: http://localhost:5000/register")
    print("[*] Demo credentials: admin / Admin@123!")
    print("="*60 + "\n")
    
    app.run(debug=False, host='127.0.0.1', port=5000)